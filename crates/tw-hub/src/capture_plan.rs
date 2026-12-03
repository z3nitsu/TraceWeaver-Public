//! Passive, local Frida capability discovery and truthful recipe planning.
//!
//! This module does not start or attach to a target. The legacy recipe RPC
//! remains name-only; this is an adapter-side planning API, not Run control.

use crate::frida_supervisor::MAX_ADAPTER_AGENT_BYTES;
use crate::FridaAdapter;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tw_core::{
    AnalysisRecipe, CapabilityStatus, CaptureAdapterKind, CaptureBudgetProfile,
    CaptureFeatureTruth, CaptureLayerTruth, CaptureNodeCapabilityTruth, CapturePlanLayer,
    CapturePlanLimits, CapturePlanReason, CapturePlanTruth, CaptureTargetMode,
    EffectiveCapturePlan, NodeCapabilityModel, NodePlatform, CAPTURE_PLAN_TRUTH_VERSION,
    MAX_CAPTURE_PLAN_FEATURES, MAX_CAPTURE_PLAN_NAME_BYTES,
};

pub const MAX_PROBE_STDOUT_BYTES: usize = 1024;
pub const MAX_PROBE_STDERR_BYTES: usize = 1024;
pub const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TARGET_EXPORTS: usize = 64;
const MAX_TARGET_EXPORT_NAME_BYTES: usize = 128;
const MAX_FRIDA_VERSION_BYTES: usize = 64;
const PROBE_PYTHON_ARGS: [&str; 3] = ["-B", "-I", "-c"];

const PACKAGED_BRIDGE: &[u8] = include_bytes!("../../../integrations/frida/bridge.py");
const PACKAGED_SENSOR: &[u8] =
    include_bytes!("../../../integrations/frida/agent/traceweaver-agent.js");

const PROBE_SCRIPT: &str = r#"
import json
import errno
import fcntl
import os
import platform
import select
import struct
import sys

PIDFD_INFO_SIZE = 72
PIDFD_INFO_EXIT_MASK = 1 << 3
PIDFD_INFO_FORMAT = "=QQ11IiII"
PIDFD_GET_INFO_REQUEST = (3 << 30) | (PIDFD_INFO_SIZE << 16) | (0xff << 8) | 11

def pidfd_errno_status(error):
    if error.errno in (errno.ENOSYS, errno.ENOTTY, errno.EOPNOTSUPP):
        return "unsupported"
    return "unavailable"

def pidfd_get_info_status():
    if (not sys.platform.startswith("linux")
            or platform.machine().lower() not in ("x86_64", "amd64")
            or sys.byteorder != "little"
            or struct.calcsize(PIDFD_INFO_FORMAT) != PIDFD_INFO_SIZE
            or struct.calcsize("=QQ11I") != 60
            or PIDFD_GET_INFO_REQUEST != 0xC048FF0B
            or not hasattr(os, "pidfd_open") or not hasattr(os, "fork")
            or not hasattr(select, "poll")):
        return "unsupported"
    child = None
    pidfd = None
    read_fd = None
    write_fd = None
    try:
        read_fd, write_fd = os.pipe()
        child = os.fork()
        if child == 0:
            os.close(write_fd)
            try:
                os.read(read_fd, 1)
            finally:
                os.close(read_fd)
            os._exit(37)
        os.close(read_fd)
        read_fd = None
        try:
            pidfd = os.pidfd_open(child, 0)
        except OSError as error:
            return pidfd_errno_status(error)
        os.close(write_fd)
        write_fd = None
        poller = select.poll()
        poller.register(pidfd, select.POLLIN | select.POLLHUP)
        events = poller.poll(2000)
        poll_events = 0
        for _, event in events:
            poll_events |= event
        if (poll_events & select.POLLIN) == 0:
            return "unavailable"
        probe_child = child
        waited_pid, waited_status = os.waitpid(probe_child, 0)
        child = None
        if waited_pid != probe_child or waited_status != (37 << 8):
            return "unavailable"
        events = poller.poll(2000)
        for _, event in events:
            poll_events |= event
        if (poll_events & select.POLLHUP) == 0:
            return "unavailable"
        results = []
        for _ in range(2):
            buffer = bytearray(struct.pack(
                PIDFD_INFO_FORMAT, PIDFD_INFO_EXIT_MASK, 0, *([0] * 11), 0, 0, 0
            ))
            try:
                fcntl.ioctl(pidfd, PIDFD_GET_INFO_REQUEST, buffer, True)
            except OSError as error:
                return pidfd_errno_status(error)
            if len(buffer) != PIDFD_INFO_SIZE:
                return "unavailable"
            fields = struct.unpack(PIDFD_INFO_FORMAT, buffer)
            results.append((fields[0], fields[13]))
        return ("available" if results[0] == results[1]
                and results[0][0] & PIDFD_INFO_EXIT_MASK
                and results[0][1] == (37 << 8) else "unavailable")
    except (OSError, AttributeError, struct.error):
        return "unavailable"
    finally:
        for descriptor in (pidfd, read_fd, write_fd):
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
        if child is not None and child > 0:
            try:
                os.waitpid(child, 0)
            except (ChildProcessError, OSError):
                pass

pidfd_status = pidfd_get_info_status()
try:
    import frida
except ImportError:
    print(json.dumps({"status":"frida_unavailable","pidfd_get_info_status":pidfd_status}, separators=(",", ":")))
    raise SystemExit(0)
try:
    frida.get_local_device()
except Exception:
    print(json.dumps({"status":"device_unavailable","version":str(frida.__version__)[:64],"pidfd_get_info_status":pidfd_status}, separators=(",", ":")))
    raise SystemExit(0)
print(json.dumps({"status":"available","version":str(frida.__version__)[:64],"pidfd_get_info_status":pidfd_status}, separators=(",", ":")))
"#;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FridaProbeStatus {
    Available,
    PythonUnavailable,
    FridaUnavailable,
    LocalDeviceUnavailable,
    TimedOut,
    OutputExceeded,
    InvalidOutput,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FridaRuntimeProbe {
    pub status: FridaProbeStatus,
    pub frida_version: Option<String>,
    /// Truthful passive Node-local admission fact for selected-calls terminal
    /// status; generic Frida availability is intentionally independent.
    pub pidfd_get_info_status: CapabilityStatus,
}

impl FridaRuntimeProbe {
    pub fn available(&self) -> bool {
        self.status == FridaProbeStatus::Available
    }

    fn reason(&self) -> CapturePlanReason {
        match self.status {
            FridaProbeStatus::Available => CapturePlanReason::RuntimeHookReadinessUnproven,
            FridaProbeStatus::PythonUnavailable => CapturePlanReason::InterpreterUnavailable,
            FridaProbeStatus::FridaUnavailable => CapturePlanReason::RuntimeDependencyUnavailable,
            FridaProbeStatus::LocalDeviceUnavailable => CapturePlanReason::RuntimeUnavailable,
            FridaProbeStatus::TimedOut
            | FridaProbeStatus::OutputExceeded
            | FridaProbeStatus::InvalidOutput
            | FridaProbeStatus::Failed => CapturePlanReason::RuntimeDependencyUnavailable,
        }
    }
}

/// Bounded passive import/device-discovery probe. It never starts or attaches
/// to a process, and neither interpreter paths nor subprocess text are returned.
pub fn probe_python_frida(python: &Path) -> FridaRuntimeProbe {
    probe_python_frida_with_script(python, PROBE_SCRIPT)
}

fn probe_python_frida_with_script(python: &Path, script: &str) -> FridaRuntimeProbe {
    #[cfg(not(unix))]
    {
        let _ = (python, script);
        return FridaRuntimeProbe {
            status: FridaProbeStatus::Failed,
            frida_version: None,
            pidfd_get_info_status: CapabilityStatus::Unavailable,
        };
    }
    #[cfg(unix)]
    {
        if python.as_os_str().is_empty() || python.as_os_str().len() > 4096 {
            return FridaRuntimeProbe {
                status: FridaProbeStatus::PythonUnavailable,
                frida_version: None,
                pidfd_get_info_status: CapabilityStatus::Unavailable,
            };
        }
        let mut command = Command::new(python);
        command
            .args(PROBE_PYTHON_ARGS)
            .arg(script)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        use std::os::unix::process::CommandExt;
        command.process_group(0);
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(_) => {
                return FridaRuntimeProbe {
                    status: FridaProbeStatus::PythonUnavailable,
                    frida_version: None,
                    pidfd_get_info_status: CapabilityStatus::Unavailable,
                }
            }
        };
        match finish_probe_child(&mut child) {
            ProbeOutput::TimedOut => FridaRuntimeProbe {
                status: FridaProbeStatus::TimedOut,
                frida_version: None,
                pidfd_get_info_status: CapabilityStatus::Unavailable,
            },
            ProbeOutput::Exceeded => FridaRuntimeProbe {
                status: FridaProbeStatus::OutputExceeded,
                frida_version: None,
                pidfd_get_info_status: CapabilityStatus::Unavailable,
            },
            ProbeOutput::Failed => FridaRuntimeProbe {
                status: FridaProbeStatus::Failed,
                frida_version: None,
                pidfd_get_info_status: CapabilityStatus::Unavailable,
            },
            ProbeOutput::Exited(status, stdout, stderr_overflow) => {
                if !status.success() || stderr_overflow {
                    return FridaRuntimeProbe {
                        status: FridaProbeStatus::Failed,
                        frida_version: None,
                        pidfd_get_info_status: CapabilityStatus::Unavailable,
                    };
                }
                let Ok(payload) = serde_json::from_slice::<ProbePayload>(&stdout) else {
                    return FridaRuntimeProbe {
                        status: FridaProbeStatus::InvalidOutput,
                        frida_version: None,
                        pidfd_get_info_status: CapabilityStatus::Unavailable,
                    };
                };
                if payload.version.as_ref().is_some_and(|version| {
                    version.is_empty()
                        || version.len() > MAX_FRIDA_VERSION_BYTES
                        || !version
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b".+-_".contains(&byte))
                }) {
                    return FridaRuntimeProbe {
                        status: FridaProbeStatus::InvalidOutput,
                        frida_version: None,
                        pidfd_get_info_status: CapabilityStatus::Unavailable,
                    };
                }
                let status = match payload.status.as_str() {
                    "available" if payload.version.is_some() => FridaProbeStatus::Available,
                    "frida_unavailable" if payload.version.is_none() => {
                        FridaProbeStatus::FridaUnavailable
                    }
                    "device_unavailable" if payload.version.is_some() => {
                        FridaProbeStatus::LocalDeviceUnavailable
                    }
                    _ => FridaProbeStatus::InvalidOutput,
                };
                let Some(pidfd_status) = payload.pidfd_get_info_status.as_deref() else {
                    return FridaRuntimeProbe {
                        status: FridaProbeStatus::InvalidOutput,
                        frida_version: None,
                        pidfd_get_info_status: CapabilityStatus::Unavailable,
                    };
                };
                let pidfd_get_info_status = match pidfd_status {
                    "available" => CapabilityStatus::Available,
                    "unavailable" => CapabilityStatus::Unavailable,
                    "unsupported" => CapabilityStatus::Unsupported,
                    _ => {
                        return FridaRuntimeProbe {
                            status: FridaProbeStatus::InvalidOutput,
                            frida_version: None,
                            pidfd_get_info_status: CapabilityStatus::Unavailable,
                        }
                    }
                };
                FridaRuntimeProbe {
                    status,
                    frida_version: payload.version,
                    pidfd_get_info_status,
                }
            }
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbePayload {
    status: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    pidfd_get_info_status: Option<String>,
}

enum ProbeOutput {
    Exited(std::process::ExitStatus, Vec<u8>, bool),
    TimedOut,
    Exceeded,
    Failed,
}

#[cfg(unix)]
#[derive(Default)]
struct PipeRead {
    bytes: Vec<u8>,
    eof: bool,
    exceeded: bool,
    failed: bool,
}

#[cfg(unix)]
fn set_nonblocking<T: std::os::fd::AsRawFd>(pipe: &T) -> std::io::Result<()> {
    // SAFETY: fcntl only reads/updates flags for this live owned pipe fd.
    let flags = unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(unix)]
fn drain_available<R: Read>(pipe: &mut R, state: &mut PipeRead, maximum: usize) {
    let mut chunk = [0u8; 256];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => {
                state.eof = true;
                return;
            }
            Ok(count) => {
                let room = maximum.saturating_sub(state.bytes.len());
                state.bytes.extend_from_slice(&chunk[..count.min(room)]);
                state.exceeded |= count > room;
                if state.exceeded {
                    return;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                state.failed = true;
                return;
            }
        }
    }
}

fn finish_probe_child(child: &mut Child) -> ProbeOutput {
    #[cfg(not(unix))]
    {
        let _ = child.kill();
        let _ = child.wait();
        return ProbeOutput::Failed;
    }
    #[cfg(unix)]
    {
        let Some(mut stdout) = child.stdout.take() else {
            kill_probe_group(child);
            let _ = child.wait();
            return ProbeOutput::Failed;
        };
        let Some(mut stderr) = child.stderr.take() else {
            kill_probe_group(child);
            let _ = child.wait();
            return ProbeOutput::Failed;
        };
        if set_nonblocking(&stdout).is_err() || set_nonblocking(&stderr).is_err() {
            kill_probe_group(child);
            let _ = child.wait();
            return ProbeOutput::Failed;
        }
        let mut stdout_state = PipeRead::default();
        let mut stderr_state = PipeRead::default();
        let deadline = Instant::now() + MAX_PROBE_TIMEOUT;
        let mut timed_out = false;
        let status = loop {
            drain_available(&mut stdout, &mut stdout_state, MAX_PROBE_STDOUT_BYTES);
            drain_available(&mut stderr, &mut stderr_state, MAX_PROBE_STDERR_BYTES);
            if stdout_state.failed || stderr_state.failed {
                kill_probe_group(child);
                let _ = child.wait();
                return ProbeOutput::Failed;
            }
            if stdout_state.exceeded || stderr_state.exceeded {
                kill_probe_group(child);
                let _ = child.wait();
                break None;
            }
            match child.try_wait() {
                Ok(Some(status)) if stdout_state.eof && stderr_state.eof => break Some(status),
                Ok(Some(status)) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                    if Instant::now() >= deadline {
                        timed_out = true;
                        kill_probe_group(child);
                        let _ = child.wait();
                        break Some(status);
                    }
                }
                Ok(Some(status)) => {
                    // The direct child exited but a descendant may still hold a
                    // pipe open. Kill only this isolated probe process group.
                    timed_out = true;
                    kill_probe_group(child);
                    break Some(status);
                }
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Ok(None) => {
                    timed_out = true;
                    kill_probe_group(child);
                    break child.wait().ok();
                }
                Err(_) => {
                    kill_probe_group(child);
                    let _ = child.wait();
                    break None;
                }
            }
        };
        // Drain only for a bounded interval after termination. A descendant-held
        // pipe is a failed probe, never a reason to block the caller indefinitely.
        let drain_deadline = Instant::now() + Duration::from_millis(250);
        while (!stdout_state.eof || !stderr_state.eof) && Instant::now() < drain_deadline {
            drain_available(&mut stdout, &mut stdout_state, MAX_PROBE_STDOUT_BYTES);
            drain_available(&mut stderr, &mut stderr_state, MAX_PROBE_STDERR_BYTES);
            std::thread::sleep(Duration::from_millis(5));
        }
        if stdout_state.exceeded || stderr_state.exceeded {
            return ProbeOutput::Exceeded;
        }
        if !stdout_state.eof || !stderr_state.eof || stdout_state.failed || stderr_state.failed {
            kill_probe_group(child);
            return ProbeOutput::Failed;
        }
        if timed_out {
            return ProbeOutput::TimedOut;
        }
        match status {
            Some(status) => ProbeOutput::Exited(status, stdout_state.bytes, false),
            None => ProbeOutput::Failed,
        }
    }
}

#[cfg(unix)]
fn kill_probe_group(child: &Child) {
    // SAFETY: process_group(0) made the child the leader of a private group;
    // any descendants holding these pipes remain members of that group.
    unsafe {
        libc::kill(-(child.id() as i32), libc::SIGKILL);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedTargetFacts {
    pub target: String,
    pub platform: NodePlatform,
    pub architecture: String,
    pub sha256: String,
    /// Exact exports come from the trusted target allowlist keyed by SHA-256;
    /// this query never loads or executes the target to discover them.
    pub exported_functions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureAssetPin {
    pub expected_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanQueryError {
    InvalidRecipe,
    InvalidNodeModel,
    InvalidTargetFacts,
    InvalidAssetPin,
    UnenforceableLowerBudget,
}

#[derive(Clone, Copy)]
struct FeatureSpec {
    name: &'static str,
    required_export: Option<&'static str>,
    windows_only: bool,
    selected_call: bool,
}

const FEATURES: &[FeatureSpec] = &[
    FeatureSpec {
        name: "calls.selected",
        required_export: Some("traceweaver_consume"),
        windows_only: false,
        selected_call: true,
    },
    FeatureSpec {
        name: "dynamic_resolution",
        required_export: Some("traceweaver_resolve_fixture_target"),
        windows_only: false,
        selected_call: false,
    },
    FeatureSpec {
        name: "files.write",
        required_export: None,
        windows_only: true,
        selected_call: false,
    },
    FeatureSpec {
        name: "memory.change",
        required_export: Some("traceweaver_transform"),
        windows_only: false,
        selected_call: false,
    },
    FeatureSpec {
        name: "modules.lifecycle",
        required_export: None,
        windows_only: false,
        selected_call: false,
    },
    FeatureSpec {
        name: "network.connect",
        required_export: None,
        windows_only: true,
        selected_call: false,
    },
    FeatureSpec {
        name: "permissions.transition",
        required_export: Some("traceweaver_transition_fixture_page"),
        windows_only: false,
        selected_call: false,
    },
    FeatureSpec {
        name: "process.spawn",
        required_export: None,
        windows_only: true,
        selected_call: false,
    },
    FeatureSpec {
        name: "registry.write",
        required_export: None,
        windows_only: true,
        selected_call: false,
    },
    FeatureSpec {
        name: "strings.transform",
        required_export: Some("traceweaver_transform"),
        windows_only: false,
        selected_call: false,
    },
];

/// Whether the packaged Sensor has an explicit v1 producer for this feature.
/// This is the shared inventory boundary used by Hub validation; unknown
/// caller-advertised names never acquire producer support implicitly.
pub fn sensor_supports_feature(name: &str) -> bool {
    FEATURES.iter().any(|feature| feature.name == name)
}

pub fn sensor_supports_feature_on(name: &str, platform: NodePlatform) -> bool {
    FEATURES.iter().any(|feature| {
        feature.name == name && (!feature.windows_only || platform == NodePlatform::Windows)
    })
}

/// Read-only query that enriches the existing recipe plan. It uses explicit
/// allowlist target facts and exact packaged bridge/Sensor identities.
#[allow(clippy::too_many_arguments)]
pub fn query_capture_plan(
    adapter: &FridaAdapter,
    sensor_path: &Path,
    bridge_pin: &CaptureAssetPin,
    sensor_pin: &CaptureAssetPin,
    recipe: &AnalysisRecipe,
    node: &NodeCapabilityModel,
    target: Option<&TrustedTargetFacts>,
    target_mode: CaptureTargetMode,
) -> Result<EffectiveCapturePlan, PlanQueryError> {
    validate_query_inputs(recipe, node, target, bridge_pin, sensor_pin)?;
    let runtime = probe_python_frida(Path::new(&adapter.backend.python));
    let bridge_ok = trusted_asset_matches(
        &adapter.backend.bridge,
        bridge_pin,
        PACKAGED_BRIDGE,
        MAX_ADAPTER_AGENT_BYTES,
    );
    let sensor_ok = trusted_asset_matches(
        sensor_path,
        sensor_pin,
        PACKAGED_SENSOR,
        MAX_ADAPTER_AGENT_BYTES,
    );
    build_capture_plan(
        recipe,
        node,
        target,
        target_mode,
        RuntimeFacts {
            python_frida: runtime,
            bridge_ok,
            sensor_ok,
            adapter_supported: cfg!(unix),
            local_node_matches: local_node_matches(node),
            selected_call_export_override: None,
        },
    )
}

#[derive(Clone)]
struct RuntimeFacts {
    python_frida: FridaRuntimeProbe,
    bridge_ok: bool,
    sensor_ok: bool,
    adapter_supported: bool,
    local_node_matches: bool,
    /// Set only by the selected-call product query after bounded static ELF
    /// proof. Legacy fixtures continue using their fixed fixture export.
    selected_call_export_override: Option<String>,
}

/// Build the same effective-plan facts for a freshly prepared product
/// target. The selector override is populated only after static ELF proof;
/// this does not claim Sensor hook readiness or execution readiness.
#[allow(clippy::too_many_arguments)]
#[cfg(target_os = "linux")]
pub fn query_product_capture_plan(
    adapter: &FridaAdapter,
    sensor_path: &Path,
    bridge_pin: &CaptureAssetPin,
    sensor_pin: &CaptureAssetPin,
    profile: &tw_core::capture_profile::SelectedCallsProfile,
    prepared: &crate::target_preparation::PreparedTarget,
    node: &NodeCapabilityModel,
) -> Result<EffectiveCapturePlan, PlanQueryError> {
    if !cfg!(target_os = "linux") || std::env::consts::ARCH != "x86_64" {
        return Err(PlanQueryError::InvalidTargetFacts);
    }
    profile
        .validate()
        .map_err(|_| PlanQueryError::InvalidTargetFacts)?;
    let refreshed = crate::target_preparation::revalidate_prepared_target(prepared)
        .map_err(|_| PlanQueryError::InvalidTargetFacts)?;
    if refreshed.descriptor() != prepared.descriptor()
        || refreshed.descriptor_sha256() != prepared.descriptor_sha256()
    {
        return Err(PlanQueryError::InvalidTargetFacts);
    }
    let selector = prepared.descriptor().target().selector().export_name();
    let proof = crate::selected_call_adapter::verify_selected_export(prepared)
        .map_err(|_| PlanQueryError::InvalidTargetFacts)?;
    let _ = proof;
    let target_id =
        crate::selected_call_adapter::product_target_id(prepared.descriptor().target_sha256());
    let recipe = prepared
        .descriptor()
        .target()
        .analysis_recipe(profile, &target_id)
        .map_err(|_| PlanQueryError::InvalidRecipe)?;
    let target = TrustedTargetFacts {
        target: target_id,
        platform: NodePlatform::Linux,
        architecture: "x86_64".to_owned(),
        sha256: prepared.descriptor().target_sha256().to_owned(),
        exported_functions: vec![selector.to_owned()],
    };
    validate_query_inputs(&recipe, node, Some(&target), bridge_pin, sensor_pin)?;
    let runtime = probe_python_frida(Path::new(&adapter.backend.python));
    let bridge_ok = trusted_asset_matches(
        &adapter.backend.bridge,
        bridge_pin,
        PACKAGED_BRIDGE,
        MAX_ADAPTER_AGENT_BYTES,
    );
    let sensor_ok = trusted_asset_matches(
        sensor_path,
        sensor_pin,
        PACKAGED_SENSOR,
        MAX_ADAPTER_AGENT_BYTES,
    );
    build_capture_plan(
        &recipe,
        node,
        Some(&target),
        CaptureTargetMode::Spawn,
        RuntimeFacts {
            python_frida: runtime,
            bridge_ok,
            sensor_ok,
            adapter_supported: cfg!(target_os = "linux"),
            local_node_matches: local_node_matches(node),
            selected_call_export_override: Some(selector.to_owned()),
        },
    )
}

/// Deterministic unit-test plan construction. This deliberately supplies
/// synthetic local-runtime and packaged-asset facts and is never exported from
/// non-test builds; it keeps admission tests independent of a local Frida venv.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn test_product_capture_plan(
    profile: &tw_core::capture_profile::SelectedCallsProfile,
    prepared: &crate::target_preparation::PreparedTarget,
    node: &NodeCapabilityModel,
    bridge_pin: &CaptureAssetPin,
    sensor_pin: &CaptureAssetPin,
) -> Result<EffectiveCapturePlan, PlanQueryError> {
    profile
        .validate()
        .map_err(|_| PlanQueryError::InvalidTargetFacts)?;
    let selector = prepared.descriptor().target().selector().export_name();
    crate::selected_call_adapter::verify_selected_export(prepared)
        .map_err(|_| PlanQueryError::InvalidTargetFacts)?;
    let target_id =
        crate::selected_call_adapter::product_target_id(prepared.descriptor().target_sha256());
    let recipe = prepared
        .descriptor()
        .target()
        .analysis_recipe(profile, &target_id)
        .map_err(|_| PlanQueryError::InvalidRecipe)?;
    let target = TrustedTargetFacts {
        target: target_id,
        platform: NodePlatform::Linux,
        architecture: "x86_64".to_owned(),
        sha256: prepared.descriptor().target_sha256().to_owned(),
        exported_functions: vec![selector.to_owned()],
    };
    validate_query_inputs(&recipe, node, Some(&target), bridge_pin, sensor_pin)?;
    build_capture_plan(
        &recipe,
        node,
        Some(&target),
        CaptureTargetMode::Spawn,
        RuntimeFacts {
            python_frida: FridaRuntimeProbe {
                status: FridaProbeStatus::Available,
                frida_version: Some("test".into()),
                pidfd_get_info_status: CapabilityStatus::Available,
            },
            bridge_ok: true,
            sensor_ok: true,
            adapter_supported: true,
            local_node_matches: local_node_matches(node),
            selected_call_export_override: Some(selector.to_owned()),
        },
    )
}

fn local_node_matches(node: &NodeCapabilityModel) -> bool {
    let local_platform = match std::env::consts::OS {
        "linux" => NodePlatform::Linux,
        "windows" => NodePlatform::Windows,
        "macos" => NodePlatform::Macos,
        _ => NodePlatform::Other,
    };
    node.platform == local_platform && node.architecture == std::env::consts::ARCH
}

fn validate_query_inputs(
    recipe: &AnalysisRecipe,
    node: &NodeCapabilityModel,
    target: Option<&TrustedTargetFacts>,
    bridge_pin: &CaptureAssetPin,
    sensor_pin: &CaptureAssetPin,
) -> Result<(), PlanQueryError> {
    if recipe.target.trim().is_empty()
        || recipe.target.len() > crate::MAX_RECIPE_TARGET_BYTES
        || recipe.requested_capabilities.is_empty()
        || recipe.requested_capabilities.len() > MAX_CAPTURE_PLAN_FEATURES
        || recipe
            .requested_capabilities
            .iter()
            .any(|feature| feature.trim().is_empty() || feature.len() > MAX_CAPTURE_PLAN_NAME_BYTES)
        || recipe.string_bytes == 0
        || recipe.memory_bytes == 0
        || recipe.stack_frames == 0
        || recipe.timeout_seconds == 0
    {
        return Err(PlanQueryError::InvalidRecipe);
    }
    let valid_capabilities = |capabilities: &[tw_core::NodeCapability]| {
        capabilities.iter().all(|capability| {
            !capability.name.trim().is_empty()
                && capability.name.len() <= crate::MAX_CAPABILITY_NAME_BYTES
                && match capability.detail.as_ref() {
                    Some(detail) => detail.len() <= crate::MAX_CAPABILITY_DETAIL_BYTES,
                    None => true,
                }
        })
    };
    if node.node_id.0.len() > crate::MAX_NODE_ID_BYTES
        || node.architecture.len() > crate::MAX_ARCHITECTURE_BYTES
        || node.adapters.is_empty()
        || node.adapters.len() > crate::MAX_NODE_ADAPTERS
        || node.capture_capabilities.len() > crate::MAX_NODE_CAPABILITIES
        || node.environment_capabilities.len() > crate::MAX_NODE_CAPABILITIES
        || !valid_capabilities(&node.capture_capabilities)
        || !valid_capabilities(&node.environment_capabilities)
    {
        return Err(PlanQueryError::InvalidNodeModel);
    }
    node.validate()
        .map_err(|_| PlanQueryError::InvalidNodeModel)?;
    let capture_names: BTreeSet<&str> = node
        .capture_capabilities
        .iter()
        .map(|capability| capability.name.as_str())
        .collect();
    let environment_names: BTreeSet<&str> = node
        .environment_capabilities
        .iter()
        .map(|capability| capability.name.as_str())
        .collect();
    let duplicate_adapters = node
        .adapters
        .iter()
        .enumerate()
        .any(|(index, adapter)| node.adapters[index + 1..].contains(adapter));
    if duplicate_adapters
        || capture_names.len() != node.capture_capabilities.len()
        || environment_names.len() != node.environment_capabilities.len()
    {
        return Err(PlanQueryError::InvalidNodeModel);
    }
    validate_pin(bridge_pin)?;
    validate_pin(sensor_pin)?;
    if let Some(target) = target {
        if target.target.trim().is_empty()
            || target.target.len() > crate::MAX_RECIPE_TARGET_BYTES
            || target.sha256.len() != 64
            || !is_hex(&target.sha256)
            || target.architecture.trim().is_empty()
            || target.architecture.len() > MAX_CAPTURE_PLAN_NAME_BYTES
            || target.exported_functions.len() > MAX_TARGET_EXPORTS
            || target.exported_functions.iter().any(|export| {
                export.is_empty()
                    || export.len() > MAX_TARGET_EXPORT_NAME_BYTES
                    || !export
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_@$?".contains(&b))
            })
        {
            return Err(PlanQueryError::InvalidTargetFacts);
        }
        let unique: BTreeSet<&str> = target
            .exported_functions
            .iter()
            .map(String::as_str)
            .collect();
        if unique.len() != target.exported_functions.len() {
            return Err(PlanQueryError::InvalidTargetFacts);
        }
    }
    let lower_requested =
        recipe.string_bytes < 4096 || recipe.memory_bytes < 1024 || recipe.stack_frames < 16;
    if lower_requested {
        return Err(PlanQueryError::UnenforceableLowerBudget);
    }
    Ok(())
}

fn validate_pin(pin: &CaptureAssetPin) -> Result<(), PlanQueryError> {
    if pin.expected_sha256.len() != 64 || !is_hex(&pin.expected_sha256) {
        Err(PlanQueryError::InvalidAssetPin)
    } else {
        Ok(())
    }
}

fn is_hex(value: &str) -> bool {
    value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn trusted_asset_matches(
    path: &Path,
    pin: &CaptureAssetPin,
    packaged_bytes: &[u8],
    maximum: u64,
) -> bool {
    let packaged_hash = format!("{:x}", Sha256::digest(packaged_bytes));
    if !packaged_hash.eq_ignore_ascii_case(&pin.expected_sha256) {
        return false;
    }
    bounded_file_hash(path, maximum)
        .is_some_and(|actual| actual.eq_ignore_ascii_case(&pin.expected_sha256))
}

pub(crate) fn product_assets_match(
    bridge_path: &Path,
    sensor_path: &Path,
    bridge_pin: &CaptureAssetPin,
    sensor_pin: &CaptureAssetPin,
) -> bool {
    trusted_asset_matches(
        bridge_path,
        bridge_pin,
        PACKAGED_BRIDGE,
        MAX_ADAPTER_AGENT_BYTES,
    ) && trusted_asset_matches(
        sensor_path,
        sensor_pin,
        PACKAGED_SENSOR,
        MAX_ADAPTER_AGENT_BYTES,
    )
}

/// Compute immutable pins for the exact packaged bridge and Sensor after
/// checking each path component and file for symlinks or group/other write
/// access. This is used by the local runtime policy writer and read-only
/// planning; it never launches either asset.
#[cfg(unix)]
pub(crate) fn product_asset_pins(
    bridge_path: &Path,
    sensor_path: &Path,
) -> Option<(CaptureAssetPin, CaptureAssetPin)> {
    trusted_product_asset_path(bridge_path)?;
    trusted_product_asset_path(sensor_path)?;
    let bridge_sha = bounded_file_hash(bridge_path, crate::MAX_ADAPTER_AGENT_BYTES)?;
    let sensor_sha = bounded_file_hash(sensor_path, crate::MAX_ADAPTER_AGENT_BYTES)?;
    let expected_bridge = format!("{:x}", Sha256::digest(PACKAGED_BRIDGE));
    let expected_sensor = format!("{:x}", Sha256::digest(PACKAGED_SENSOR));
    if !bridge_sha.eq_ignore_ascii_case(&expected_bridge)
        || !sensor_sha.eq_ignore_ascii_case(&expected_sensor)
    {
        return None;
    }
    Some((
        CaptureAssetPin {
            expected_sha256: bridge_sha,
        },
        CaptureAssetPin {
            expected_sha256: sensor_sha,
        },
    ))
}

#[cfg(unix)]
fn trusted_product_asset_path(path: &Path) -> Option<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if !path.is_absolute() {
        return None;
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir => current.push(component.as_os_str()),
            Component::Normal(name) => current.push(name),
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => return None,
        }
        let metadata = std::fs::symlink_metadata(&current).ok()?;
        let sticky_shared_root = metadata.uid() == 0
            && metadata.permissions().mode() & 0o1000 != 0
            && metadata.permissions().mode() & 0o022 == 0o022;
        if metadata.file_type().is_symlink()
            || (metadata.uid() != unsafe { libc::geteuid() } && metadata.uid() != 0)
            || (metadata.permissions().mode() & 0o022 != 0 && !sticky_shared_root)
        {
            return None;
        }
        if current == path {
            if !metadata.is_file() {
                return None;
            }
        } else if !metadata.is_dir() {
            return None;
        }
    }
    Some(())
}

/// Validate a Node-local Python invocation path and its resolved executable.
/// Preserve the invocation path because Python virtual environments discover
/// `pyvenv.cfg` relative to it. This checks ownership and path protection, not
/// executable contents against changes made by its owner.
#[cfg(unix)]
pub(crate) fn product_python_executable(path: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if !path.is_absolute() {
        return None;
    }
    let canonical = path.canonicalize().ok()?;
    let trusted_resolved = |resolved: &Path| {
        let mut current = PathBuf::new();
        for component in resolved.components() {
            match component {
                Component::RootDir => current.push(component.as_os_str()),
                Component::Normal(name) => current.push(name),
                Component::CurDir | Component::ParentDir | Component::Prefix(_) => return None,
            }
            let metadata = std::fs::symlink_metadata(&current).ok()?;
            let sticky_shared_root = metadata.uid() == 0
                && metadata.permissions().mode() & 0o1000 != 0
                && metadata.permissions().mode() & 0o022 == 0o022;
            if metadata.file_type().is_symlink()
                || (metadata.uid() != unsafe { libc::geteuid() } && metadata.uid() != 0)
                || (metadata.permissions().mode() & 0o022 != 0 && !sticky_shared_root)
            {
                return None;
            }
            if current == resolved {
                if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
                    return None;
                }
            } else if !metadata.is_dir() {
                return None;
            }
        }
        Some(())
    };
    trusted_resolved(&canonical)?;

    let mut current = PathBuf::new();
    let components: Vec<Component<'_>> = path.components().collect();
    for (index, component) in components.iter().enumerate() {
        match component {
            Component::RootDir => current.push(component.as_os_str()),
            Component::Normal(name) => current.push(name),
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => return None,
        }
        let metadata = std::fs::symlink_metadata(&current).ok()?;
        let sticky_shared_root = metadata.uid() == 0
            && metadata.permissions().mode() & 0o1000 != 0
            && metadata.permissions().mode() & 0o022 == 0o022;
        let is_final = index + 1 == components.len();
        if (metadata.uid() != unsafe { libc::geteuid() } && metadata.uid() != 0)
            || (!is_final
                && (metadata.file_type().is_symlink()
                    || (metadata.permissions().mode() & 0o022 != 0 && !sticky_shared_root)))
        {
            return None;
        }
        if is_final {
            if metadata.file_type().is_symlink() {
                // The resolved executable and its full path were checked
                // above; the symlink itself must be controlled by this user
                // or root.
            } else if !metadata.is_file()
                || metadata.permissions().mode() & 0o111 == 0
                || metadata.permissions().mode() & 0o022 != 0
            {
                return None;
            }
        } else if !metadata.is_dir()
            || (metadata.permissions().mode() & 0o022 != 0 && !sticky_shared_root)
        {
            return None;
        }
    }
    Some(path.to_path_buf())
}

#[cfg(not(unix))]
pub(crate) fn product_python_executable(_path: &Path) -> Option<PathBuf> {
    None
}

#[cfg(not(unix))]
pub(crate) fn product_asset_pins(
    _bridge_path: &Path,
    _sensor_path: &Path,
) -> Option<(CaptureAssetPin, CaptureAssetPin)> {
    None
}

fn bounded_file_hash(path: &Path, maximum: u64) -> Option<String> {
    use std::fs::OpenOptions;
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > maximum {
        return None;
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let mut file = options.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 8192];
    loop {
        let count = file.read(&mut buffer).ok()?;
        if count == 0 {
            break;
        }
        total = total.checked_add(count as u64)?;
        if total > maximum {
            return None;
        }
        hasher.update(&buffer[..count]);
    }
    Some(format!("{:x}", hasher.finalize()))
}

fn build_capture_plan(
    recipe: &AnalysisRecipe,
    node: &NodeCapabilityModel,
    target: Option<&TrustedTargetFacts>,
    target_mode: CaptureTargetMode,
    runtime: RuntimeFacts,
) -> Result<EffectiveCapturePlan, PlanQueryError> {
    let mut requested = recipe.requested_capabilities.clone();
    requested.sort();
    requested.dedup();
    let requested_set: BTreeSet<&str> = requested.iter().map(String::as_str).collect();
    let target_platform_supported = target
        .is_some_and(|fact| matches!(fact.platform, NodePlatform::Linux | NodePlatform::Windows));
    let target_arch_supported = target.is_some_and(|fact| fact.architecture == "x86_64");
    let target_identity_matches = target.is_some_and(|fact| fact.target == recipe.target);
    let node_target_match = target.is_some_and(|fact| {
        fact.platform == node.platform && fact.architecture == node.architecture
    });
    let node_supported = matches!(node.platform, NodePlatform::Linux | NodePlatform::Windows)
        && node.architecture == "x86_64";
    let adapter_listed = node.adapters.contains(&CaptureAdapterKind::Frida);
    let adapter_available = adapter_listed && runtime.adapter_supported;
    let probe_available = runtime.python_frida.available();
    let common_ready = node_supported
        && adapter_available
        && runtime.local_node_matches
        && probe_available
        && runtime.bridge_ok
        && runtime.sensor_ok
        && target.is_some()
        && node_target_match
        && target_identity_matches
        && target_mode == CaptureTargetMode::Spawn;

    let node_capability_requirements = if runtime.selected_call_export_override.is_some() {
        let name = tw_core::NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS;
        let declared_status = node
            .capture_capabilities
            .iter()
            .find(|capability| capability.name == name)
            .map(|capability| capability.status);
        let observed_status = runtime.python_frida.pidfd_get_info_status;
        let reason = match (declared_status, observed_status) {
            (None, _) => Some(CapturePlanReason::MissingCapabilityDeclaration),
            (Some(CapabilityStatus::Available), CapabilityStatus::Available) => None,
            (Some(CapabilityStatus::Available), CapabilityStatus::Unsupported) => {
                Some(CapturePlanReason::RequestedFeatureUnavailable)
            }
            (Some(CapabilityStatus::Available), CapabilityStatus::Unavailable) => {
                Some(CapturePlanReason::RuntimeUnavailable)
            }
            (Some(CapabilityStatus::Unavailable | CapabilityStatus::Unsupported), _) => {
                Some(CapturePlanReason::RequestedFeatureUnavailable)
            }
        };
        vec![CaptureNodeCapabilityTruth {
            name: name.to_owned(),
            declared_status,
            observed_status: Some(observed_status),
            available: reason.is_none(),
            reason,
        }]
    } else {
        Vec::new()
    };

    let mut features = Vec::new();
    for spec in FEATURES {
        let requested = requested_set.contains(spec.name);
        let node_capability = node
            .capture_capabilities
            .iter()
            .find(|capability| capability.name == spec.name);
        // `sensor_supported` describes the packaged Sensor's implemented
        // inventory, not whether this particular target can use it. Keep it
        // true for known features even when the target platform is unsuitable.
        let sensor_supported = true;
        let reason = if target.is_some_and(|fact| {
            !target_platform_supported
                || (spec.windows_only && fact.platform != NodePlatform::Windows)
        }) {
            Some(CapturePlanReason::UnsupportedPlatform)
        } else if spec.selected_call && target.is_some() && !target_arch_supported {
            Some(CapturePlanReason::UnsupportedArchitecture)
        } else if !common_ready {
            common_reason(
                node,
                target,
                target_mode,
                adapter_listed,
                adapter_available,
                &runtime,
            )
        } else if !runtime.sensor_ok {
            Some(CapturePlanReason::CollectorAssetUntrusted)
        } else if (if spec.selected_call {
            runtime
                .selected_call_export_override
                .as_deref()
                .or(spec.required_export)
        } else {
            spec.required_export
        })
        .is_some_and(|required| {
            !target
                .unwrap()
                .exported_functions
                .iter()
                .any(|e| e == required)
        }) {
            Some(CapturePlanReason::TargetFeatureMissing)
        } else if node_capability.is_none() {
            Some(CapturePlanReason::MissingCapabilityDeclaration)
        } else if node_capability
            .is_some_and(|capability| capability.status != CapabilityStatus::Available)
        {
            Some(CapturePlanReason::RequestedFeatureUnavailable)
        } else {
            None
        };
        let available = reason.is_none();
        features.push(CaptureFeatureTruth {
            name: spec.name.to_owned(),
            requested,
            sensor_supported,
            available,
            enabled: requested && available,
            reason,
        });
    }
    for unknown in requested
        .iter()
        .filter(|name| !FEATURES.iter().any(|spec| spec.name == name.as_str()))
    {
        features.push(CaptureFeatureTruth {
            name: unknown.clone(),
            requested: true,
            sensor_supported: false,
            available: false,
            enabled: false,
            reason: Some(CapturePlanReason::UnknownFeature),
        });
    }
    features.sort_by(|left, right| left.name.cmp(&right.name));
    if features.len() > MAX_CAPTURE_PLAN_FEATURES {
        return Err(PlanQueryError::InvalidRecipe);
    }

    let mut reasons = BTreeSet::new();
    reasons.insert(CapturePlanReason::RuntimeHookReadinessUnproven);
    if features
        .iter()
        .any(|feature| feature.requested && !feature.available)
    {
        reasons.insert(CapturePlanReason::RequestedFeatureUnavailable);
    }
    if node_capability_requirements
        .iter()
        .any(|requirement| !requirement.available)
    {
        reasons.insert(CapturePlanReason::RequestedFeatureUnavailable);
    }
    if target_mode == CaptureTargetMode::Attach {
        reasons.insert(CapturePlanReason::UnsupportedTargetMode);
    }

    let requested_limits = CapturePlanLimits {
        string_bytes: recipe.string_bytes,
        memory_bytes: recipe.memory_bytes,
        stack_frames: recipe.stack_frames,
        timeout_seconds: recipe.timeout_seconds,
    };
    let budget_profile = CaptureBudgetProfile::BoundedObservationV1;
    let implementation_limits = budget_profile.limits();
    let effective_limits = CapturePlanLimits {
        string_bytes: recipe.string_bytes.min(implementation_limits.string_bytes),
        memory_bytes: recipe.memory_bytes.min(implementation_limits.memory_bytes),
        stack_frames: recipe.stack_frames.min(implementation_limits.stack_frames),
        timeout_seconds: recipe
            .timeout_seconds
            .min(implementation_limits.timeout_seconds),
    };
    if requested_limits != effective_limits {
        reasons.insert(CapturePlanReason::LimitReduced);
    }

    let mut layers = vec![
        layer(
            CapturePlanLayer::Node,
            node_supported && runtime.local_node_matches,
            if !node_supported {
                Some(
                    if !matches!(node.platform, NodePlatform::Linux | NodePlatform::Windows) {
                        CapturePlanReason::UnsupportedPlatform
                    } else {
                        CapturePlanReason::UnsupportedArchitecture
                    },
                )
            } else if !runtime.local_node_matches {
                Some(CapturePlanReason::NodeTargetMismatch)
            } else {
                None
            },
        ),
        layer(
            CapturePlanLayer::Adapter,
            adapter_available,
            (!adapter_listed)
                .then_some(CapturePlanReason::AdapterUnavailable)
                .or_else(|| {
                    (adapter_listed && !runtime.adapter_supported)
                        .then_some(CapturePlanReason::UnsupportedPlatform)
                }),
        ),
        layer(
            CapturePlanLayer::Interpreter,
            !matches!(
                runtime.python_frida.status,
                FridaProbeStatus::PythonUnavailable
            ),
            (runtime.python_frida.status == FridaProbeStatus::PythonUnavailable)
                .then_some(CapturePlanReason::InterpreterUnavailable),
        ),
        layer(
            CapturePlanLayer::Runtime,
            runtime.python_frida.available(),
            (!runtime.python_frida.available()).then_some(runtime.python_frida.reason()),
        ),
        layer(
            CapturePlanLayer::AdapterAsset,
            runtime.bridge_ok,
            (!runtime.bridge_ok).then_some(CapturePlanReason::AdapterAssetUntrusted),
        ),
        layer(
            CapturePlanLayer::CollectorAsset,
            runtime.sensor_ok,
            (!runtime.sensor_ok).then_some(CapturePlanReason::CollectorAssetUntrusted),
        ),
        layer(
            CapturePlanLayer::Target,
            target.is_some() && node_target_match && target_identity_matches,
            if target.is_none() {
                Some(CapturePlanReason::TargetFactsMissing)
            } else if !target_identity_matches {
                Some(CapturePlanReason::TargetIdentityMismatch)
            } else if !node_target_match {
                Some(CapturePlanReason::NodeTargetMismatch)
            } else {
                None
            },
        ),
        layer(
            CapturePlanLayer::Sensor,
            runtime.sensor_ok,
            (!runtime.sensor_ok).then_some(CapturePlanReason::CollectorAssetUntrusted),
        ),
    ];
    layers.sort_by_key(|entry| entry.layer);
    let truth = CapturePlanTruth {
        schema_version: CAPTURE_PLAN_TRUTH_VERSION,
        adapter_kind: CaptureAdapterKind::Frida,
        adapter_version: env!("CARGO_PKG_VERSION").to_owned(),
        collector_version: "0.1.0".to_owned(),
        collector_sha256: format!("{:x}", Sha256::digest(PACKAGED_SENSOR)),
        node_platform: node.platform.clone(),
        node_architecture: node.architecture.clone(),
        target_platform: target.map(|fact| fact.platform.clone()),
        target_architecture: target.map(|fact| fact.architecture.clone()),
        target_sha256: target.map(|fact| fact.sha256.clone()),
        runtime_version: runtime.python_frida.frida_version.clone(),
        target_mode,
        budget_profile,
        requested_limits: requested_limits.clone(),
        effective_limits: effective_limits.clone(),
        features,
        layers,
        node_capability_requirements,
        sensor_activation_configurable: true,
        runtime_hook_readiness_established: false,
        execution_ready: false,
        reasons: reasons.into_iter().collect(),
    };
    truth
        .validate()
        .map_err(|_| PlanQueryError::InvalidRecipe)?;

    let enabled: Vec<String> = truth
        .features
        .iter()
        .filter(|feature| feature.enabled)
        .map(|feature| feature.name.clone())
        .collect();
    let unavailable: Vec<String> = truth
        .features
        .iter()
        .filter(|feature| feature.requested && !feature.available)
        .map(|feature| feature.name.clone())
        .collect();
    let plan = EffectiveCapturePlan {
        requested_capabilities: requested,
        enabled_capabilities: enabled,
        unavailable_capabilities: unavailable,
        string_bytes: effective_limits.string_bytes,
        memory_bytes: effective_limits.memory_bytes,
        stack_frames: effective_limits.stack_frames,
        timeout_seconds: effective_limits.timeout_seconds,
        capture_truth: Some(truth),
    };
    plan.validate().map_err(|_| PlanQueryError::InvalidRecipe)?;
    Ok(plan)
}

fn layer(
    layer: CapturePlanLayer,
    available: bool,
    reason: Option<CapturePlanReason>,
) -> CaptureLayerTruth {
    CaptureLayerTruth {
        layer,
        available,
        reason,
    }
}

fn common_reason(
    node: &NodeCapabilityModel,
    target: Option<&TrustedTargetFacts>,
    target_mode: CaptureTargetMode,
    adapter_listed: bool,
    adapter_available: bool,
    runtime: &RuntimeFacts,
) -> Option<CapturePlanReason> {
    if !matches!(node.platform, NodePlatform::Linux | NodePlatform::Windows) {
        Some(CapturePlanReason::UnsupportedPlatform)
    } else if node.architecture != "x86_64" {
        Some(CapturePlanReason::UnsupportedArchitecture)
    } else if !runtime.local_node_matches {
        Some(CapturePlanReason::NodeTargetMismatch)
    } else if !adapter_listed {
        Some(CapturePlanReason::AdapterUnavailable)
    } else if !adapter_available {
        Some(CapturePlanReason::UnsupportedPlatform)
    } else if !runtime.python_frida.available() {
        Some(runtime.python_frida.reason())
    } else if !runtime.bridge_ok {
        Some(CapturePlanReason::AdapterAssetUntrusted)
    } else if !runtime.sensor_ok {
        Some(CapturePlanReason::CollectorAssetUntrusted)
    } else if target.is_none() {
        Some(CapturePlanReason::TargetFactsMissing)
    } else if target.is_some_and(|facts| {
        facts.target.is_empty()
            || facts.platform != node.platform
            || facts.architecture != node.architecture
    }) {
        Some(CapturePlanReason::NodeTargetMismatch)
    } else if target.is_some_and(|facts| !facts.sha256.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        Some(CapturePlanReason::TargetIdentityMismatch)
    } else if target_mode != CaptureTargetMode::Spawn {
        Some(CapturePlanReason::UnsupportedTargetMode)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tw_core::{NodeCapability, NodeId};

    fn node(platform: NodePlatform) -> NodeCapabilityModel {
        let mut capture_capabilities: Vec<_> = FEATURES
            .iter()
            .map(|feature| NodeCapability {
                name: feature.name.into(),
                status: CapabilityStatus::Available,
                detail: None,
            })
            .collect();
        if platform == NodePlatform::Linux {
            capture_capabilities.push(NodeCapability {
                name: tw_core::NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS.into(),
                status: CapabilityStatus::Available,
                detail: Some("behavioral pidfd_get_info probe passed".into()),
            });
        }
        NodeCapabilityModel {
            node_id: NodeId("fixture-node".into()),
            platform,
            architecture: "x86_64".into(),
            adapters: vec![CaptureAdapterKind::Frida],
            capture_capabilities,
            environment_capabilities: Vec::new(),
        }
    }

    fn recipe(requested: &[&str]) -> AnalysisRecipe {
        AnalysisRecipe {
            target: "fixture".into(),
            requested_capabilities: requested.iter().map(|value| (*value).into()).collect(),
            string_bytes: 8192,
            memory_bytes: 2048,
            stack_frames: 32,
            timeout_seconds: 700,
        }
    }

    fn target(platform: NodePlatform) -> TrustedTargetFacts {
        TrustedTargetFacts {
            target: "fixture".into(),
            platform,
            architecture: "x86_64".into(),
            sha256: "a".repeat(64),
            exported_functions: vec![
                "traceweaver_consume".into(),
                "traceweaver_resolve_fixture_target".into(),
                "traceweaver_transform".into(),
                "traceweaver_transition_fixture_page".into(),
            ],
        }
    }

    fn runtime() -> RuntimeFacts {
        RuntimeFacts {
            python_frida: FridaRuntimeProbe {
                status: FridaProbeStatus::Available,
                frida_version: Some("17.0".into()),
                pidfd_get_info_status: CapabilityStatus::Available,
            },
            bridge_ok: true,
            sensor_ok: true,
            adapter_supported: true,
            local_node_matches: true,
            selected_call_export_override: None,
        }
    }

    fn plan(platform: NodePlatform, requested: &[&str]) -> EffectiveCapturePlan {
        build_capture_plan(
            &recipe(requested),
            &node(platform.clone()),
            Some(&target(platform)),
            CaptureTargetMode::Spawn,
            runtime(),
        )
        .unwrap()
    }

    fn reason(plan: &EffectiveCapturePlan, feature: &str) -> Option<CapturePlanReason> {
        plan.capture_truth
            .as_ref()?
            .features
            .iter()
            .find(|value| value.name == feature)?
            .reason
    }

    #[test]
    fn inventory_is_separate_from_target_availability_and_intent() {
        let plan = plan(NodePlatform::Linux, &["strings.transform"]);
        let truth = plan.capture_truth.as_ref().unwrap();
        assert_eq!(truth.effective_limits.string_bytes, 4096);
        assert_eq!(truth.effective_limits.memory_bytes, 1024);
        assert_eq!(truth.effective_limits.stack_frames, 16);
        assert_eq!(truth.effective_limits.timeout_seconds, 600);
        assert!(truth.reasons.contains(&CapturePlanReason::LimitReduced));
        let windows_only = truth
            .features
            .iter()
            .find(|f| f.name == "registry.write")
            .unwrap();
        assert!(windows_only.sensor_supported);
        assert!(!windows_only.available);
        assert_eq!(
            windows_only.reason,
            Some(CapturePlanReason::UnsupportedPlatform)
        );
        let unrequested = truth
            .features
            .iter()
            .find(|f| f.name == "memory.change")
            .unwrap();
        assert!(unrequested.sensor_supported);
        assert!(unrequested.available);
        assert!(!unrequested.requested);
        assert!(!unrequested.enabled);
        let selected = truth
            .features
            .iter()
            .find(|feature| feature.name == "strings.transform")
            .unwrap();
        assert!(selected.requested);
        assert!(selected.available);
        assert!(selected.enabled);
        assert_eq!(
            reason(&plan, "registry.write"),
            Some(CapturePlanReason::UnsupportedPlatform)
        );
    }

    #[test]
    fn windows_inventory_is_implemented_even_when_adapter_cannot_run_there() {
        let mut facts = runtime();
        facts.adapter_supported = false;
        let plan = build_capture_plan(
            &recipe(&["files.write"]),
            &node(NodePlatform::Linux),
            Some(&target(NodePlatform::Linux)),
            CaptureTargetMode::Spawn,
            facts,
        )
        .unwrap();
        let feature = plan
            .capture_truth
            .as_ref()
            .unwrap()
            .features
            .iter()
            .find(|feature| feature.name == "files.write")
            .unwrap();
        assert!(feature.sensor_supported);
        assert!(!feature.available);
    }

    #[test]
    fn claimed_node_platform_must_match_the_local_host() {
        let mut facts = runtime();
        facts.local_node_matches = false;
        let model = node(NodePlatform::Windows);
        let plan = build_capture_plan(
            &recipe(&["files.write"]),
            &model,
            Some(&target(NodePlatform::Windows)),
            CaptureTargetMode::Spawn,
            facts,
        )
        .unwrap();
        let feature = plan
            .capture_truth
            .as_ref()
            .unwrap()
            .features
            .iter()
            .find(|feature| feature.name == "files.write")
            .unwrap();
        assert!(feature.sensor_supported);
        assert!(!feature.available);
        assert_eq!(feature.reason, Some(CapturePlanReason::NodeTargetMismatch));
    }

    #[test]
    fn missing_node_declaration_cannot_be_promoted_to_available() {
        let mut model = node(NodePlatform::Linux);
        model.capture_capabilities.clear();
        let plan = build_capture_plan(
            &recipe(&["strings.transform"]),
            &model,
            Some(&target(NodePlatform::Linux)),
            CaptureTargetMode::Spawn,
            runtime(),
        )
        .unwrap();
        let repeated = build_capture_plan(
            &recipe(&["strings.transform"]),
            &model,
            Some(&target(NodePlatform::Linux)),
            CaptureTargetMode::Spawn,
            runtime(),
        )
        .unwrap();
        assert_eq!(plan, repeated);
        let encoded = serde_json::to_vec(&plan).unwrap();
        let decoded: EffectiveCapturePlan = serde_json::from_slice(&encoded).unwrap();
        decoded.validate().unwrap();
        assert_eq!(serde_json::to_vec(&decoded).unwrap(), encoded);
        assert!(!String::from_utf8_lossy(&encoded).contains("observation_count"));
        let feature = plan
            .capture_truth
            .as_ref()
            .unwrap()
            .features
            .iter()
            .find(|feature| feature.name == "strings.transform")
            .unwrap();
        assert!(feature.sensor_supported);
        assert!(feature.requested);
        assert!(!feature.available);
        assert!(!feature.enabled);
        assert_eq!(
            feature.reason,
            Some(CapturePlanReason::MissingCapabilityDeclaration)
        );
        let absent_unrequested = plan
            .capture_truth
            .as_ref()
            .unwrap()
            .features
            .iter()
            .find(|feature| feature.name == "memory.change")
            .unwrap();
        assert!(absent_unrequested.sensor_supported);
        assert!(!absent_unrequested.requested);
        assert!(!absent_unrequested.available);
        assert!(!absent_unrequested.enabled);
        assert_eq!(
            absent_unrequested.reason,
            Some(CapturePlanReason::MissingCapabilityDeclaration)
        );
    }

    #[test]
    fn partial_node_snapshot_honors_available_and_explicitly_unavailable_entries() {
        let mut model = node(NodePlatform::Linux);
        model.capture_capabilities.retain(|capability| {
            capability.name == "strings.transform" || capability.name == "memory.change"
        });
        model
            .capture_capabilities
            .iter_mut()
            .find(|capability| capability.name == "memory.change")
            .unwrap()
            .status = CapabilityStatus::Unavailable;
        let plan = build_capture_plan(
            &recipe(&["memory.change", "modules.lifecycle", "strings.transform"]),
            &model,
            Some(&target(NodePlatform::Linux)),
            CaptureTargetMode::Spawn,
            runtime(),
        )
        .unwrap();
        let truth = plan.capture_truth.as_ref().unwrap();
        let unavailable = truth
            .features
            .iter()
            .find(|feature| feature.name == "memory.change")
            .unwrap();
        assert!(unavailable.sensor_supported);
        assert!(unavailable.requested);
        assert!(!unavailable.available);
        assert!(!unavailable.enabled);
        assert_eq!(
            unavailable.reason,
            Some(CapturePlanReason::RequestedFeatureUnavailable)
        );
        let enabled = truth
            .features
            .iter()
            .find(|feature| feature.name == "strings.transform")
            .unwrap();
        assert!(enabled.sensor_supported);
        assert!(enabled.requested);
        assert!(enabled.available);
        assert!(enabled.enabled);
        let missing = truth
            .features
            .iter()
            .find(|feature| feature.name == "modules.lifecycle")
            .unwrap();
        assert!(missing.sensor_supported);
        assert!(missing.requested);
        assert!(!missing.available);
        assert!(!missing.enabled);
        assert_eq!(
            missing.reason,
            Some(CapturePlanReason::MissingCapabilityDeclaration)
        );
    }

    #[test]
    fn effective_limits_cannot_exceed_immutable_budget_profile() {
        let mut plan = plan(NodePlatform::Linux, &["strings.transform"]);
        let truth = plan.capture_truth.as_mut().unwrap();
        truth.requested_limits = CapturePlanLimits {
            string_bytes: 8192,
            memory_bytes: 4096,
            stack_frames: 32,
            timeout_seconds: 1200,
        };
        truth.effective_limits = truth.requested_limits.clone();
        plan.string_bytes = 8192;
        plan.memory_bytes = 4096;
        plan.stack_frames = 32;
        plan.timeout_seconds = 1200;
        assert!(plan.validate().is_err());
    }

    #[test]
    fn passive_plan_reasons_are_specific_and_never_claim_hook_readiness() {
        let recipe = recipe(&["strings.transform"]);
        let node = node(NodePlatform::Linux);
        let target = target(NodePlatform::Linux);
        for (facts, expected) in [
            (
                RuntimeFacts {
                    python_frida: FridaRuntimeProbe {
                        status: FridaProbeStatus::PythonUnavailable,
                        frida_version: None,
                        pidfd_get_info_status: CapabilityStatus::Unavailable,
                    },
                    ..runtime()
                },
                CapturePlanReason::InterpreterUnavailable,
            ),
            (
                RuntimeFacts {
                    python_frida: FridaRuntimeProbe {
                        status: FridaProbeStatus::FridaUnavailable,
                        frida_version: None,
                        pidfd_get_info_status: CapabilityStatus::Unavailable,
                    },
                    ..runtime()
                },
                CapturePlanReason::RuntimeDependencyUnavailable,
            ),
            (
                RuntimeFacts {
                    bridge_ok: false,
                    ..runtime()
                },
                CapturePlanReason::AdapterAssetUntrusted,
            ),
            (
                RuntimeFacts {
                    sensor_ok: false,
                    ..runtime()
                },
                CapturePlanReason::CollectorAssetUntrusted,
            ),
        ] {
            let plan = build_capture_plan(
                &recipe,
                &node,
                Some(&target),
                CaptureTargetMode::Spawn,
                facts,
            )
            .unwrap();
            assert_eq!(reason(&plan, "strings.transform"), Some(expected));
            assert!(!plan.capture_truth.as_ref().unwrap().execution_ready);
            assert!(
                !plan
                    .capture_truth
                    .as_ref()
                    .unwrap()
                    .runtime_hook_readiness_established
            );
        }
    }

    #[test]
    fn attach_missing_export_unknown_feature_and_invalid_truth_fail_closed() {
        let mut facts = runtime();
        facts.local_node_matches = true;
        let model = node(NodePlatform::Linux);
        let mut target_facts = target(NodePlatform::Linux);
        target_facts
            .exported_functions
            .retain(|name| name != "traceweaver_transform");
        let no_export = build_capture_plan(
            &recipe(&["strings.transform"]),
            &model,
            Some(&target_facts),
            CaptureTargetMode::Spawn,
            facts.clone(),
        )
        .unwrap();
        assert_eq!(
            reason(&no_export, "strings.transform"),
            Some(CapturePlanReason::TargetFeatureMissing)
        );

        let attach = build_capture_plan(
            &recipe(&["strings.transform"]),
            &model,
            Some(&target(NodePlatform::Linux)),
            CaptureTargetMode::Attach,
            facts.clone(),
        )
        .unwrap();
        assert_eq!(
            reason(&attach, "strings.transform"),
            Some(CapturePlanReason::UnsupportedTargetMode)
        );

        let unknown = build_capture_plan(
            &recipe(&["future.unsupported"]),
            &model,
            Some(&target(NodePlatform::Linux)),
            CaptureTargetMode::Spawn,
            facts,
        )
        .unwrap();
        let feature = unknown
            .capture_truth
            .as_ref()
            .unwrap()
            .features
            .iter()
            .find(|f| f.name == "future.unsupported")
            .unwrap();
        assert!(!feature.sensor_supported);
        assert!(!feature.available);
        assert_eq!(feature.reason, Some(CapturePlanReason::UnknownFeature));

        let mut invalid = plan(NodePlatform::Linux, &["strings.transform"]);
        invalid.capture_truth.as_mut().unwrap().schema_version += 1;
        assert!(invalid.validate().is_err());
        let mut invalid = plan(NodePlatform::Linux, &["strings.transform"]);
        let truth = invalid.capture_truth.as_mut().unwrap();
        truth.features[0].available = false;
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn detailed_truth_rejects_feature_and_execution_claims_over_unavailable_layers() {
        let mut invalid = plan(NodePlatform::Linux, &["strings.transform"]);
        let truth = invalid.capture_truth.as_mut().unwrap();
        let runtime = truth
            .layers
            .iter_mut()
            .find(|layer| layer.layer == CapturePlanLayer::Runtime)
            .unwrap();
        runtime.available = false;
        runtime.reason = Some(CapturePlanReason::RuntimeUnavailable);
        assert!(invalid.validate().is_err());

        let mut invalid = plan(NodePlatform::Linux, &["strings.transform"]);
        let truth = invalid.capture_truth.as_mut().unwrap();
        let runtime = truth
            .layers
            .iter_mut()
            .find(|layer| layer.layer == CapturePlanLayer::Runtime)
            .unwrap();
        runtime.available = false;
        runtime.reason = Some(CapturePlanReason::RuntimeUnavailable);
        truth.execution_ready = true;
        truth.runtime_hook_readiness_established = true;
        truth.sensor_activation_configurable = true;
        truth.reasons.clear();
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn detailed_plan_serialization_is_stable_and_budget_inputs_are_bounded() {
        let first = plan(NodePlatform::Linux, &["strings.transform", "memory.change"]);
        let encoded = serde_json::to_vec(&first).unwrap();
        let decoded: EffectiveCapturePlan = serde_json::from_slice(&encoded).unwrap();
        decoded.validate().unwrap();
        assert_eq!(serde_json::to_vec(&decoded).unwrap(), encoded);
        assert!(!String::from_utf8_lossy(&encoded).contains("observation_count"));
        assert_eq!(
            first.requested_capabilities,
            vec!["memory.change", "strings.transform"]
        );

        let mut invalid_recipe = recipe(&["strings.transform"]);
        invalid_recipe.string_bytes = 0;
        let pins = CaptureAssetPin {
            expected_sha256: "a".repeat(64),
        };
        assert_eq!(
            validate_query_inputs(
                &invalid_recipe,
                &node(NodePlatform::Linux),
                Some(&target(NodePlatform::Linux)),
                &pins,
                &pins
            ),
            Err(PlanQueryError::InvalidRecipe)
        );
        invalid_recipe = recipe(&["strings.transform"]);
        invalid_recipe.string_bytes = 4095;
        assert_eq!(
            validate_query_inputs(
                &invalid_recipe,
                &node(NodePlatform::Linux),
                Some(&target(NodePlatform::Linux)),
                &pins,
                &pins
            ),
            Err(PlanQueryError::UnenforceableLowerBudget)
        );
    }

    #[test]
    fn caller_pin_does_not_trust_arbitrary_asset_content() {
        let path = std::env::temp_dir().join(format!(
            "traceweaver-untrusted-sensor-{}.js",
            std::process::id()
        ));
        let untrusted = b"operator-pinned-but-not-the-packaged-sensor";
        std::fs::write(&path, untrusted).unwrap();
        let pin = CaptureAssetPin {
            expected_sha256: format!("{:x}", Sha256::digest(untrusted)),
        };
        assert!(!trusted_asset_matches(
            &path,
            &pin,
            PACKAGED_SENSOR,
            MAX_ADAPTER_AGENT_BYTES,
        ));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn product_target_status_requirement_combines_registration_and_behavioral_probe() {
        let mut facts = runtime();
        facts.selected_call_export_override = Some("traceweaver_consume".into());
        let selected_recipe = recipe(&["calls.selected", "modules.lifecycle"]);
        let target = target(NodePlatform::Linux);
        let name = tw_core::NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS;

        for (observed_status, expected_available, expected_reason) in [
            (CapabilityStatus::Available, true, None),
            (
                CapabilityStatus::Unavailable,
                false,
                Some(CapturePlanReason::RuntimeUnavailable),
            ),
            (
                CapabilityStatus::Unsupported,
                false,
                Some(CapturePlanReason::RequestedFeatureUnavailable),
            ),
        ] {
            facts.python_frida.pidfd_get_info_status = observed_status;
            let registered_node = node(NodePlatform::Linux);
            let plan = build_capture_plan(
                &selected_recipe,
                &registered_node,
                Some(&target),
                CaptureTargetMode::Spawn,
                facts.clone(),
            )
            .unwrap();
            let truth = plan.capture_truth.as_ref().unwrap();
            assert_eq!(truth.node_capability_requirements.len(), 1);
            assert_eq!(truth.node_capability_requirements[0].name, name);
            assert_eq!(
                truth.node_capability_requirements[0].declared_status,
                Some(CapabilityStatus::Available)
            );
            assert_eq!(
                truth.node_capability_requirements[0].observed_status,
                Some(observed_status)
            );
            assert_eq!(
                truth.node_capability_requirements[0].available,
                expected_available
            );
            assert_eq!(
                truth.node_capability_requirements[0].reason,
                expected_reason
            );
            truth.validate().unwrap();
            assert_eq!(
                crate::validate_reported_plan(&plan, &registered_node, true).is_ok(),
                expected_available
            );
        }

        let mut unavailable_declaration = node(NodePlatform::Linux);
        unavailable_declaration
            .capture_capabilities
            .iter_mut()
            .find(|capability| capability.name == name)
            .unwrap()
            .status = CapabilityStatus::Unsupported;
        facts.python_frida.pidfd_get_info_status = CapabilityStatus::Available;
        let unavailable_plan = build_capture_plan(
            &selected_recipe,
            &unavailable_declaration,
            Some(&target),
            CaptureTargetMode::Spawn,
            facts.clone(),
        )
        .unwrap();
        let requirement = &unavailable_plan
            .capture_truth
            .as_ref()
            .unwrap()
            .node_capability_requirements[0];
        assert_eq!(
            requirement.declared_status,
            Some(CapabilityStatus::Unsupported)
        );
        assert!(!requirement.available);
        assert_eq!(
            requirement.reason,
            Some(CapturePlanReason::RequestedFeatureUnavailable)
        );
        assert!(
            crate::validate_reported_plan(&unavailable_plan, &unavailable_declaration, true)
                .is_err()
        );

        let mut missing_declaration = node(NodePlatform::Linux);
        missing_declaration
            .capture_capabilities
            .retain(|capability| capability.name != name);
        let missing_plan = build_capture_plan(
            &selected_recipe,
            &missing_declaration,
            Some(&target),
            CaptureTargetMode::Spawn,
            facts.clone(),
        )
        .unwrap();
        let requirement = &missing_plan
            .capture_truth
            .as_ref()
            .unwrap()
            .node_capability_requirements[0];
        assert_eq!(requirement.declared_status, None);
        assert!(!requirement.available);
        assert_eq!(
            requirement.reason,
            Some(CapturePlanReason::MissingCapabilityDeclaration)
        );
        assert!(crate::validate_reported_plan(&missing_plan, &missing_declaration, true).is_err());

        facts.selected_call_export_override = None;
        facts.python_frida.pidfd_get_info_status = CapabilityStatus::Unsupported;
        let generic = build_capture_plan(
            &recipe(&["strings.transform"]),
            &node(NodePlatform::Linux),
            Some(&target),
            CaptureTargetMode::Spawn,
            facts,
        )
        .unwrap();
        assert!(generic
            .capture_truth
            .as_ref()
            .unwrap()
            .node_capability_requirements
            .is_empty());
        assert!(crate::validate_reported_plan(&generic, &node(NodePlatform::Linux), false).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn asset_hashing_rejects_fifo_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let path = std::env::temp_dir().join(format!(
            "traceweaver-capture-plan-fifo-{}",
            std::process::id()
        ));
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: c_path is a valid NUL-terminated path for this test fixture.
        let result = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(result, 0);
        assert_eq!(bounded_file_hash(&path, 4096), None);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn query_rejects_duplicate_and_oversized_node_snapshot_fields() {
        let mut model = node(NodePlatform::Linux);
        model.capture_capabilities[1].name = model.capture_capabilities[0].name.clone();
        assert_eq!(
            validate_query_inputs(
                &recipe(&["strings.transform"]),
                &model,
                Some(&target(NodePlatform::Linux)),
                &CaptureAssetPin {
                    expected_sha256: "a".repeat(64)
                },
                &CaptureAssetPin {
                    expected_sha256: "b".repeat(64)
                },
            ),
            Err(PlanQueryError::InvalidNodeModel)
        );

        let mut model = node(NodePlatform::Linux);
        model.node_id.0 = "n".repeat(crate::MAX_NODE_ID_BYTES + 1);
        assert_eq!(
            validate_query_inputs(
                &recipe(&["strings.transform"]),
                &model,
                Some(&target(NodePlatform::Linux)),
                &CaptureAssetPin {
                    expected_sha256: "a".repeat(64)
                },
                &CaptureAssetPin {
                    expected_sha256: "b".repeat(64)
                },
            ),
            Err(PlanQueryError::InvalidNodeModel)
        );

        let mut model = node(NodePlatform::Linux);
        model.adapters = vec![CaptureAdapterKind::Frida; crate::MAX_NODE_ADAPTERS + 1];
        assert_eq!(
            validate_query_inputs(
                &recipe(&["strings.transform"]),
                &model,
                Some(&target(NodePlatform::Linux)),
                &CaptureAssetPin {
                    expected_sha256: "a".repeat(64),
                },
                &CaptureAssetPin {
                    expected_sha256: "b".repeat(64),
                },
            ),
            Err(PlanQueryError::InvalidNodeModel)
        );
    }

    #[cfg(unix)]
    #[test]
    fn passive_probe_validates_payload_and_kills_bounded_output_spam() {
        let python = Path::new("python3");
        let available = probe_python_frida_with_script(
            python,
            "print('{\"status\":\"available\",\"version\":\"test\",\"pidfd_get_info_status\":\"available\"}')",
        );
        assert_eq!(available.status, FridaProbeStatus::Available);
        assert_eq!(available.frida_version.as_deref(), Some("test"));
        assert_eq!(available.pidfd_get_info_status, CapabilityStatus::Available);

        let unsupported = probe_python_frida_with_script(
            python,
            "print('{\"status\":\"available\",\"version\":\"test\",\"pidfd_get_info_status\":\"unsupported\"}')",
        );
        assert_eq!(unsupported.status, FridaProbeStatus::Available);
        assert_eq!(
            unsupported.pidfd_get_info_status,
            CapabilityStatus::Unsupported
        );

        let unavailable = probe_python_frida_with_script(
            python,
            "print('{\"status\":\"available\",\"version\":\"test\",\"pidfd_get_info_status\":\"unavailable\"}')",
        );
        assert_eq!(unavailable.status, FridaProbeStatus::Available);
        assert_eq!(
            unavailable.pidfd_get_info_status,
            CapabilityStatus::Unavailable
        );

        let classifier = PROBE_SCRIPT
            .split("def pidfd_errno_status(error):\n")
            .nth(1)
            .unwrap()
            .split("\ndef pidfd_get_info_status():")
            .next()
            .unwrap();
        let classify_errno = |errno_name: &str| {
            let script = format!(
                "import errno\n\ndef pidfd_errno_status(error):\n{classifier}\nprint('{{\"status\":\"available\",\"version\":\"test\",\"pidfd_get_info_status\":\"' + pidfd_errno_status(OSError(errno.{errno_name}, 'probe')) + '\"}}')"
            );
            probe_python_frida_with_script(python, &script)
        };
        assert_eq!(
            classify_errno("EINVAL").pidfd_get_info_status,
            CapabilityStatus::Unavailable
        );
        assert_eq!(
            classify_errno("ENOSYS").pidfd_get_info_status,
            CapabilityStatus::Unsupported
        );

        let oversized_stdout = probe_python_frida_with_script(
            python,
            "import os\nwhile True: os.write(1, b'x' * 4096)",
        );
        assert_eq!(oversized_stdout.status, FridaProbeStatus::OutputExceeded);

        let oversized_stderr = probe_python_frida_with_script(
            python,
            "import os\nwhile True: os.write(2, b'x' * 4096)",
        );
        assert_eq!(oversized_stderr.status, FridaProbeStatus::OutputExceeded);

        let malformed = probe_python_frida_with_script(python, "print('not-json')");
        assert_eq!(malformed.status, FridaProbeStatus::InvalidOutput);
        assert_eq!(
            malformed.pidfd_get_info_status,
            CapabilityStatus::Unavailable
        );
    }

    #[cfg(unix)]
    #[test]
    fn passive_probe_uses_exact_isolated_python_args_without_bytecode_writes() {
        assert_eq!(PROBE_PYTHON_ARGS, ["-B", "-I", "-c"]);

        let result = probe_python_frida_with_script(
            Path::new("python3"),
            "import json, sys\nassert sys.argv == ['-c']\nassert sys.flags.isolated == 1\nassert sys.dont_write_bytecode\nprint('{\"status\":\"frida_unavailable\",\"pidfd_get_info_status\":\"unsupported\"}')",
        );
        assert_eq!(result.status, FridaProbeStatus::FridaUnavailable);
        assert_eq!(result.pidfd_get_info_status, CapabilityStatus::Unsupported);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    #[ignore = "qualifies the running kernel by forking and reaping one owned exit-37 child"]
    fn linux_pidfd_exit_probe_observes_post_reap_hup_and_stable_status() {
        let capability_probe = PROBE_SCRIPT.split("\npidfd_status =").next().unwrap();
        let script = format!(
            "{capability_probe}\nprint(json.dumps({{\"status\":\"available\",\"version\":\"test\",\"pidfd_get_info_status\":pidfd_get_info_status()}}, separators=(\",\", \":\")))"
        );
        let result = probe_python_frida_with_script(Path::new("python3"), &script);
        assert_eq!(result.status, FridaProbeStatus::Available);
        assert_eq!(result.pidfd_get_info_status, CapabilityStatus::Available);
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "requires a local Python/Frida runtime; performs passive discovery only"]
    fn real_passive_query_smoke_never_starts_a_target() {
        let python = std::env::var("TRACEWEAVER_FRIDA_PYTHON").unwrap_or_else(|_| "python3".into());
        let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let bridge = repository.join("integrations/frida/bridge.py");
        let sensor = repository.join("integrations/frida/agent/traceweaver-agent.js");
        let bridge_pin = CaptureAssetPin {
            expected_sha256: format!("{:x}", Sha256::digest(PACKAGED_BRIDGE)),
        };
        let sensor_pin = CaptureAssetPin {
            expected_sha256: format!("{:x}", Sha256::digest(PACKAGED_SENSOR)),
        };
        let platform = match std::env::consts::OS {
            "linux" => NodePlatform::Linux,
            "windows" => NodePlatform::Windows,
            "macos" => NodePlatform::Macos,
            _ => NodePlatform::Other,
        };
        let mut model = node(platform.clone());
        model.architecture = std::env::consts::ARCH.into();
        let target = TrustedTargetFacts {
            target: "passive-smoke-fixture".into(),
            platform: platform.clone(),
            architecture: model.architecture.clone(),
            sha256: "b".repeat(64),
            exported_functions: vec!["traceweaver_consume".into()],
        };
        let recipe = AnalysisRecipe {
            target: target.target.clone(),
            requested_capabilities: vec!["calls.selected".into()],
            string_bytes: 4096,
            memory_bytes: 1024,
            stack_frames: 16,
            timeout_seconds: 60,
        };
        let adapter = FridaAdapter {
            backend: crate::PythonBridgeBackend { python, bridge },
        };
        let plan = query_capture_plan(
            &adapter,
            &sensor,
            &bridge_pin,
            &sensor_pin,
            &recipe,
            &model,
            Some(&target),
            CaptureTargetMode::Spawn,
        )
        .unwrap();
        let truth = plan.capture_truth.as_ref().unwrap();
        assert!(truth.runtime_version.is_some());
        for required_layer in [
            CapturePlanLayer::Interpreter,
            CapturePlanLayer::Runtime,
            CapturePlanLayer::AdapterAsset,
            CapturePlanLayer::CollectorAsset,
        ] {
            assert!(truth
                .layers
                .iter()
                .any(|layer| layer.layer == required_layer && layer.available));
        }
        assert!(truth
            .features
            .iter()
            .any(|feature| feature.name == "calls.selected" && feature.sensor_supported));
        assert!(!truth.execution_ready);
        assert!(!truth.runtime_hook_readiness_established);
    }
}
