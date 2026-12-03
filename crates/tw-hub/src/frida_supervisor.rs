//! Bounded subprocess supervision for the existing Python/Frida bridge.
//!
//! Collector bytes are deliberately not parsed here. They remain untrusted and
//! are handed to `tw-ingest` by the caller.

#[cfg(unix)]
use crate::MAX_ADAPTER_PATH_BYTES;
use crate::{FridaAdapter, FridaCaptureRequest, MAX_ADAPTER_LINE_BYTES};
#[cfg(unix)]
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::collections::VecDeque;
use std::fmt;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

pub const MAX_ADAPTER_CAPTURE_FRAMES: usize = 10_000;
pub const MAX_ADAPTER_CAPTURE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ADAPTER_QUEUE_FRAMES: usize = 256;
pub const MAX_ADAPTER_QUEUE_BYTES: usize = 1024 * 1024;
pub const MAX_ADAPTER_STDERR_TAIL_BYTES: usize = 64 * 1024;
pub const MAX_ADAPTER_AGENT_BYTES: u64 = 1024 * 1024;
pub const MAX_ADAPTER_TARGET_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_ADAPTER_CONTROL_FRAME_BYTES: usize = 512;
pub const MAX_ADAPTER_CONTROL_TOTAL_BYTES: usize = 4096;
pub const MAX_ADAPTER_CONTROL_MESSAGES: usize = 8;
const MAX_PRODUCT_CONTROL_FRAME_BYTES: usize = 64 * 1024;
const MAX_PRODUCT_CONTROL_TOTAL_BYTES: usize = 64 * 1024;
const MAX_PRODUCT_CONTROL_MESSAGES: usize = 12;
pub const MAX_ADAPTER_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_ADAPTER_CAPTURE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
pub const MAX_ADAPTER_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

#[cfg(unix)]
const READ_CHUNK_BYTES: usize = 8192;
const POLL_INTERVAL: Duration = Duration::from_millis(20);

#[derive(Clone, Debug)]
pub struct AdapterLimits {
    pub startup_timeout: Duration,
    pub capture_timeout: Duration,
    pub shutdown_grace: Duration,
    pub max_frames: usize,
    pub max_bytes: usize,
    pub queue_frames: usize,
    pub queue_bytes: usize,
    pub stderr_tail_bytes: usize,
}

impl Default for AdapterLimits {
    fn default() -> Self {
        Self {
            startup_timeout: MAX_ADAPTER_STARTUP_TIMEOUT,
            capture_timeout: MAX_ADAPTER_CAPTURE_TIMEOUT,
            shutdown_grace: MAX_ADAPTER_SHUTDOWN_GRACE,
            max_frames: MAX_ADAPTER_CAPTURE_FRAMES,
            max_bytes: MAX_ADAPTER_CAPTURE_BYTES,
            queue_frames: MAX_ADAPTER_QUEUE_FRAMES,
            queue_bytes: MAX_ADAPTER_QUEUE_BYTES,
            stderr_tail_bytes: MAX_ADAPTER_STDERR_TAIL_BYTES,
        }
    }
}

impl AdapterLimits {
    fn validate(&self) -> Result<(), CaptureFailureCode> {
        if self.startup_timeout.is_zero()
            || self.startup_timeout > MAX_ADAPTER_STARTUP_TIMEOUT
            || self.capture_timeout.is_zero()
            || self.capture_timeout > MAX_ADAPTER_CAPTURE_TIMEOUT
            || self.shutdown_grace.is_zero()
            || self.shutdown_grace > MAX_ADAPTER_SHUTDOWN_GRACE
            || self.max_frames == 0
            || self.max_frames > MAX_ADAPTER_CAPTURE_FRAMES
            || self.max_bytes == 0
            || self.max_bytes > MAX_ADAPTER_CAPTURE_BYTES
            || self.queue_frames == 0
            || self.queue_frames > MAX_ADAPTER_QUEUE_FRAMES
            || self.queue_bytes < MAX_ADAPTER_LINE_BYTES
            || self.queue_bytes > MAX_ADAPTER_QUEUE_BYTES
            || self.stderr_tail_bytes > MAX_ADAPTER_STDERR_TAIL_BYTES
        {
            return Err(CaptureFailureCode::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Default)]
pub struct CaptureCancellation(Arc<CancellationState>);

/// One-way product readiness fact recorded from the supervisor control
/// channel, independently of capture completion or failure.
pub(crate) struct ProductReadinessProof {
    verified: AtomicBool,
    on_verified: Option<Box<dyn Fn(tw_core::ManagedProductReadinessProof) + Send + Sync>>,
}

impl Default for ProductReadinessProof {
    fn default() -> Self {
        Self {
            verified: AtomicBool::new(false),
            on_verified: None,
        }
    }
}

impl ProductReadinessProof {
    pub(crate) fn with_callback(
        callback: impl Fn(tw_core::ManagedProductReadinessProof) + Send + Sync + 'static,
    ) -> Self {
        Self {
            verified: AtomicBool::new(false),
            on_verified: Some(Box::new(callback)),
        }
    }

    pub(crate) fn verified(&self) -> bool {
        self.verified.load(Ordering::SeqCst)
    }

    fn mark_verified(&self, proof: tw_core::ManagedProductReadinessProof) {
        if !self.verified.swap(true, Ordering::SeqCst) {
            if let Some(callback) = &self.on_verified {
                callback(proof);
            }
        }
    }
}

#[derive(Default)]
struct CancellationState {
    cancelled: AtomicBool,
    timed_out: AtomicBool,
    startup_timed_out: AtomicBool,
}

impl CaptureCancellation {
    pub fn cancel(&self) {
        self.0.cancelled.store(true, Ordering::SeqCst);
    }

    fn is_cancelled(&self) -> bool {
        self.0.cancelled.load(Ordering::SeqCst)
            || self.0.timed_out.load(Ordering::SeqCst)
            || self.0.startup_timed_out.load(Ordering::SeqCst)
    }

    fn failure_code(&self) -> CaptureFailureCode {
        if self.0.startup_timed_out.load(Ordering::SeqCst) {
            CaptureFailureCode::StartupTimeout
        } else if self.0.timed_out.load(Ordering::SeqCst) {
            CaptureFailureCode::CaptureTimeout
        } else {
            CaptureFailureCode::Cancelled
        }
    }

    fn abort_for_timeout(&self) {
        self.0.timed_out.store(true, Ordering::SeqCst);
    }

    fn abort_for_startup_timeout(&self) {
        self.0.startup_timed_out.store(true, Ordering::SeqCst);
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdapterDiagnostics {
    /// Escaped printable excerpt only. Never parsed as collector evidence.
    pub stderr_tail: String,
    pub stderr_bytes_seen: u64,
    pub stderr_bytes_omitted: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureReport {
    pub frame_count: usize,
    pub collector_bytes: usize,
    pub bridge_exit_code: Option<i32>,
    pub target_pid: u32,
    pub session_id: String,
    pub detach_reason: String,
    /// Product captures carry a bounded kernel pidfd proof. Generic captures
    /// leave this unavailable and retain their legacy lifecycle semantics.
    pub terminal_status: Option<TargetTerminalStatusProof>,
    pub product_capture_proof: Option<tw_core::ManagedProductCaptureProof>,
    pub target_exit_confirmed: bool,
    pub cleanup_confirmed: bool,
    pub diagnostics: AdapterDiagnostics,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetTerminalStatusProof {
    pub state: String,
    pub provenance: TerminalStatusProvenance,
    pub authority: String,
    pub pidfd_binding: String,
    pub pid: u32,
    pub ppid: u32,
    pub start_time: u64,
    pub pollin_observed: bool,
    pub pollhup_observed: bool,
    pub query_count: usize,
    pub queries_stable: bool,
    pub requested_mask: u64,
    pub query_categories: Vec<String>,
    pub returned_masks: Vec<Option<u64>>,
    pub raw_statuses: Vec<Option<i32>>,
    pub kind: Option<String>,
    pub exit_code: Option<u8>,
    pub signal: Option<u8>,
    pub core_dumped: Option<bool>,
    pub unavailable_reason: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalStatusProvenance {
    ObservedBeforeCleanupIntent,
    ObservedAfterCleanupIntent,
}

#[cfg(unix)]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SpawnedTargetIdentity {
    pid: u32,
    ppid: u32,
    start_time: u64,
    target_sha256: String,
    runtime_main_path: String,
}

#[cfg(unix)]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProductSensorAcknowledgement {
    status: String,
    export_name: String,
    abi: String,
    target_sha256: String,
    module_path: String,
    module_base: String,
    module_size: u64,
    hook_address: String,
}

/// Bounded data-only setup for the selected-calls product path. This is
/// serialized over a private inherited socket, never interpolated into Sensor
/// source or printed as a command-line argument.
#[cfg(unix)]
#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProductExecutionConfig {
    pub schema_version: u32,
    pub profile_name: String,
    pub profile_version: u32,
    pub profile_schema_version: u32,
    pub profile_definition_sha256: String,
    pub executable_path: String,
    pub target_sha256: String,
    pub object: ProductObjectIdentity,
    pub export_name: String,
    pub abi: String,
    pub elf_type: String,
    pub module_offset_hex: String,
    pub literal_arguments: Vec<String>,
    pub duration_seconds: u32,
    pub bridge_sha256: String,
    pub sensor_sha256: String,
}

#[cfg(unix)]
#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProductObjectIdentity {
    pub device: u64,
    pub inode: u64,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub mtime_seconds: i64,
    pub mtime_nanoseconds: i64,
    pub ctime_seconds: i64,
    pub ctime_nanoseconds: i64,
}

#[cfg(unix)]
const PIDFD_INFO_EXIT_MASK: u64 = 1 << 3;

#[cfg(unix)]
fn parse_hex_u64(value: &str) -> Option<u64> {
    let digits = value.strip_prefix("0x").unwrap_or(value);
    if digits.is_empty()
        || digits.len() > 16
        || !digits.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

#[cfg(unix)]
fn valid_product_epoch_token(token: &str) -> bool {
    token.len() == 32
        && token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(unix)]
fn product_epoch_correlates(
    protocol_version: Option<u32>,
    binding_token: Option<&str>,
    token: Option<&str>,
    pid: Option<u32>,
    expected_pid: u32,
    expected_binding_token: &str,
    expected_token: &str,
) -> bool {
    protocol_version == Some(2)
        && binding_token == Some(expected_binding_token)
        && valid_product_epoch_token(expected_binding_token)
        && pid == Some(expected_pid)
        && token == Some(expected_token)
        && valid_product_epoch_token(expected_token)
}

#[cfg(unix)]
fn interrupted_cleanup_is_confirmed(target_exit: Option<&str>, cleanup: Option<bool>) -> bool {
    target_exit == Some("confirmed") && cleanup == Some(true)
}

#[cfg(unix)]
fn product_sensor_ack_matches(
    acknowledgement: &ProductSensorAcknowledgement,
    identity: &SpawnedTargetIdentity,
    product: &ProductExecutionConfig,
) -> bool {
    let Some(base) = parse_hex_u64(&acknowledgement.module_base) else {
        return false;
    };
    let Some(address) = parse_hex_u64(&acknowledgement.hook_address) else {
        return false;
    };
    let Some(offset) = parse_hex_u64(&product.module_offset_hex) else {
        return false;
    };
    let Some(end) = base.checked_add(acknowledgement.module_size) else {
        return false;
    };
    acknowledgement.status == "ready"
        && acknowledgement.export_name == product.export_name
        && acknowledgement.abi == product.abi
        && acknowledgement.target_sha256 == product.target_sha256
        && acknowledgement.target_sha256 == identity.target_sha256
        && acknowledgement.module_path == identity.runtime_main_path
        && acknowledgement.module_size > 0
        && base.checked_add(offset) == Some(address)
        && base <= address
        && address < end
}

#[cfg(unix)]
fn proc_process_identity(pid: u32) -> Option<(u32, u64)> {
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    let closing = stat.iter().rposition(|byte| *byte == b')')?;
    let fields = stat
        .get(closing + 1..)?
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|field| !field.is_empty())
        .collect::<Vec<_>>();
    let ppid = std::str::from_utf8(fields.get(1)?).ok()?.parse().ok()?;
    let start_time = std::str::from_utf8(fields.get(19)?).ok()?.parse().ok()?;
    (ppid > 0 && start_time > 0).then_some((ppid, start_time))
}

#[cfg(unix)]
fn live_target_identity_matches(
    bridge_pid: u32,
    identity: &SpawnedTargetIdentity,
    product: &ProductExecutionConfig,
) -> bool {
    if identity.pid == 0
        || identity.ppid != bridge_pid
        || identity.start_time == 0
        || identity.runtime_main_path.is_empty()
        || !identity.runtime_main_path.starts_with('/')
        || identity.target_sha256 != product.target_sha256
        || product.object.size == 0
        || product.object.size > MAX_ADAPTER_TARGET_BYTES
    {
        return false;
    }
    let Some(before) = proc_process_identity(identity.pid) else {
        return false;
    };
    if before != (identity.ppid, identity.start_time) {
        return false;
    }
    let Ok(executable_path) = std::fs::read_link(format!("/proc/{}/exe", identity.pid)) else {
        return false;
    };
    if executable_path.to_str() != Some(identity.runtime_main_path.as_str()) {
        return false;
    }
    let Ok(mut executable) = std::fs::File::open(format!("/proc/{}/exe", identity.pid)) else {
        return false;
    };
    let Ok(metadata) = executable.metadata() else {
        return false;
    };
    if metadata.len() != product.object.size
        || metadata.len() > MAX_ADAPTER_TARGET_BYTES
        || !product_object_metadata_matches(&metadata, &product.object)
    {
        return false;
    }
    let mut digest = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 8192];
    loop {
        let Ok(read) = executable.read(&mut buffer) else {
            return false;
        };
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > product.object.size || total > MAX_ADAPTER_TARGET_BYTES {
            return false;
        }
        digest.update(&buffer[..read]);
    }
    total == product.object.size
        && proc_process_identity(identity.pid) == Some(before)
        && std::fs::read_link(format!("/proc/{}/exe", identity.pid))
            .ok()
            .and_then(|path| path.into_os_string().into_string().ok())
            .as_deref()
            == Some(identity.runtime_main_path.as_str())
        && format!("{:x}", digest.finalize()) == product.target_sha256
}

#[cfg(unix)]
fn product_object_metadata_matches(
    metadata: &std::fs::Metadata,
    identity: &ProductObjectIdentity,
) -> bool {
    use std::os::unix::fs::MetadataExt;

    metadata.dev() == identity.device
        && metadata.ino() == identity.inode
        && metadata.size() == identity.size
        && metadata.mode() == identity.mode
        && metadata.uid() == identity.uid
        && metadata.mtime() == identity.mtime_seconds
        && metadata.mtime_nsec() == identity.mtime_nanoseconds
        && metadata.ctime() == identity.ctime_seconds
        && metadata.ctime_nsec() == identity.ctime_nanoseconds
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DecodedTargetWaitStatus {
    Exited(u8),
    Signaled { signal: u8, core_dumped: bool },
}

#[cfg(unix)]
fn decode_target_wait_status(raw_status: i32) -> Option<DecodedTargetWaitStatus> {
    if !(0..=0xffff).contains(&raw_status) {
        return None;
    }
    if raw_status & 0x7f == 0 {
        if raw_status & 0x80 != 0 {
            return None;
        }
        return Some(DecodedTargetWaitStatus::Exited(
            ((raw_status >> 8) & 0xff) as u8,
        ));
    }
    let signal = (raw_status & 0x7f) as u8;
    if signal == 0x7f || signal > 64 || raw_status & 0xff00 != 0 {
        return None;
    }
    Some(DecodedTargetWaitStatus::Signaled {
        signal,
        core_dumped: raw_status & 0x80 != 0,
    })
}

#[cfg(unix)]
fn terminal_query_is_well_formed(
    category: &str,
    mask: Option<u64>,
    raw_status: Option<i32>,
) -> bool {
    match category {
        "ok" => {
            mask.is_some_and(|mask| mask & PIDFD_INFO_EXIT_MASK != 0)
                && raw_status.is_some_and(|status| decode_target_wait_status(status).is_some())
        }
        "missing_exit" => {
            mask.is_some_and(|mask| mask & PIDFD_INFO_EXIT_MASK == 0) && raw_status.is_some()
        }
        "invalid_wait_status" => {
            mask.is_some_and(|mask| mask & PIDFD_INFO_EXIT_MASK != 0)
                && raw_status.is_some_and(|status| decode_target_wait_status(status).is_none())
        }
        "abi_unsupported" | "unsupported" | "invalid_request" | "permission" | "ioctl_error"
        | "invalid_response" => mask.is_none() && raw_status.is_none(),
        _ => false,
    }
}

#[cfg(unix)]
fn validate_terminal_status(
    proof: &TargetTerminalStatusProof,
    identity: &SpawnedTargetIdentity,
) -> bool {
    if proof.pid != identity.pid
        || proof.ppid != identity.ppid
        || proof.start_time != identity.start_time
        || proof.authority != "pidfd_get_info"
        || proof.pidfd_binding != "exact_target"
        || proof.requested_mask != PIDFD_INFO_EXIT_MASK
        || proof.query_count != proof.query_categories.len()
        || proof.query_categories.len() != proof.returned_masks.len()
        || proof.query_categories.len() != proof.raw_statuses.len()
        || !matches!(proof.query_count, 0 | 2)
    {
        return false;
    }
    if proof.state == "unavailable" {
        let allowed_reasons = [
            "abi_unsupported",
            "unsupported",
            "invalid_request",
            "permission",
            "ioctl_error",
            "invalid_response",
            "missing_exit",
            "invalid_wait_status",
            "unstable_status",
            "pidfd_missing_pollin",
            "pidfd_missing_hup",
        ];
        let reason_valid = proof
            .unavailable_reason
            .as_deref()
            .is_some_and(|reason| allowed_reasons.contains(&reason));
        let query_shape_valid = if proof.query_count == 0 {
            proof.query_categories.is_empty()
                && proof.returned_masks.is_empty()
                && proof.raw_statuses.is_empty()
                && !proof.queries_stable
                && match proof.unavailable_reason.as_deref() {
                    Some("pidfd_missing_pollin") => !proof.pollin_observed,
                    Some("pidfd_missing_hup") => proof.pollin_observed && !proof.pollhup_observed,
                    _ => false,
                }
        } else {
            let stable_results = proof.query_categories[0] == proof.query_categories[1]
                && proof.returned_masks[0] == proof.returned_masks[1]
                && proof.raw_statuses[0] == proof.raw_statuses[1];
            let reason_matches_queries = if stable_results {
                proof.unavailable_reason.as_deref() == Some(proof.query_categories[0].as_str())
                    && proof.query_categories[0] != "ok"
            } else {
                proof.unavailable_reason.as_deref() == Some("unstable_status")
            };
            proof.pollin_observed
                && proof.pollhup_observed
                && (0..2).all(|index| {
                    terminal_query_is_well_formed(
                        &proof.query_categories[index],
                        proof.returned_masks[index],
                        proof.raw_statuses[index],
                    )
                })
                && proof.queries_stable == stable_results
                && reason_matches_queries
        };
        return reason_valid
            && query_shape_valid
            && proof.kind.is_none()
            && proof.exit_code.is_none()
            && proof.signal.is_none()
            && proof.core_dumped.is_none();
    }
    if proof.state != "known"
        || !proof.pollin_observed
        || !proof.pollhup_observed
        || proof.query_count != 2
        || !proof.queries_stable
        || proof.query_categories != ["ok", "ok"]
        || proof.returned_masks.len() != 2
        || proof.raw_statuses.len() != 2
        || proof
            .returned_masks
            .iter()
            .any(|mask| mask.is_none_or(|value| value & PIDFD_INFO_EXIT_MASK == 0))
        || proof.returned_masks[0] != proof.returned_masks[1]
        || proof.raw_statuses[0].is_none()
        || proof.raw_statuses[0] != proof.raw_statuses[1]
        || proof.unavailable_reason.is_some()
    {
        return false;
    }
    match decode_target_wait_status(proof.raw_statuses[0].unwrap_or_default()) {
        Some(DecodedTargetWaitStatus::Exited(code)) => {
            proof.kind.as_deref() == Some("exited")
                && proof.exit_code == Some(code)
                && proof.signal.is_none()
                && proof.core_dumped.is_none()
        }
        Some(DecodedTargetWaitStatus::Signaled {
            signal,
            core_dumped,
        }) => {
            proof.kind.as_deref() == Some("signaled")
                && proof.exit_code.is_none()
                && proof.signal == Some(signal)
                && proof.core_dumped == Some(core_dumped)
        }
        None => false,
    }
}

#[cfg(unix)]
fn managed_terminal_status_proof(
    proof: &TargetTerminalStatusProof,
) -> Option<tw_core::ManagedLinuxPidfdStatusProof> {
    use tw_core::{
        ManagedLinuxPidfdStatusKind as Kind, ManagedLinuxPidfdStatusProof as Proof,
        ManagedLinuxPidfdStatusProvenance as Provenance, ManagedLinuxPidfdStatusState as State,
    };
    let state = match proof.state.as_str() {
        "known" => State::Known,
        "unavailable" => State::Unavailable,
        _ => return None,
    };
    let provenance = match proof.provenance {
        TerminalStatusProvenance::ObservedBeforeCleanupIntent => {
            Provenance::ObservedBeforeCleanupIntent
        }
        TerminalStatusProvenance::ObservedAfterCleanupIntent => {
            Provenance::ObservedAfterCleanupIntent
        }
    };
    let kind = match proof.kind.as_deref() {
        None => None,
        Some("exited") => Some(Kind::Exited),
        Some("signaled") => Some(Kind::Signaled),
        _ => return None,
    };
    let query_categories = proof
        .query_categories
        .iter()
        .map(|category| match category.as_str() {
            "ok" => Some(tw_core::ManagedLinuxPidfdQueryCategory::Ok),
            "abi_unsupported" => Some(tw_core::ManagedLinuxPidfdQueryCategory::AbiUnsupported),
            "unsupported" => Some(tw_core::ManagedLinuxPidfdQueryCategory::Unsupported),
            "invalid_request" => Some(tw_core::ManagedLinuxPidfdQueryCategory::InvalidRequest),
            "permission" => Some(tw_core::ManagedLinuxPidfdQueryCategory::Permission),
            "ioctl_error" => Some(tw_core::ManagedLinuxPidfdQueryCategory::IoctlError),
            "invalid_response" => Some(tw_core::ManagedLinuxPidfdQueryCategory::InvalidResponse),
            "missing_exit" => Some(tw_core::ManagedLinuxPidfdQueryCategory::MissingExit),
            "invalid_wait_status" => {
                Some(tw_core::ManagedLinuxPidfdQueryCategory::InvalidWaitStatus)
            }
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    let unavailable_reason = match proof.unavailable_reason.as_deref() {
        None => None,
        Some("abi_unsupported") => {
            Some(tw_core::ManagedLinuxPidfdUnavailableReason::AbiUnsupported)
        }
        Some("unsupported") => Some(tw_core::ManagedLinuxPidfdUnavailableReason::Unsupported),
        Some("invalid_request") => {
            Some(tw_core::ManagedLinuxPidfdUnavailableReason::InvalidRequest)
        }
        Some("permission") => Some(tw_core::ManagedLinuxPidfdUnavailableReason::Permission),
        Some("ioctl_error") => Some(tw_core::ManagedLinuxPidfdUnavailableReason::IoctlError),
        Some("invalid_response") => {
            Some(tw_core::ManagedLinuxPidfdUnavailableReason::InvalidResponse)
        }
        Some("missing_exit") => Some(tw_core::ManagedLinuxPidfdUnavailableReason::MissingExit),
        Some("invalid_wait_status") => {
            Some(tw_core::ManagedLinuxPidfdUnavailableReason::InvalidWaitStatus)
        }
        Some("unstable_status") => {
            Some(tw_core::ManagedLinuxPidfdUnavailableReason::UnstableStatus)
        }
        Some("pidfd_missing_pollin") => {
            Some(tw_core::ManagedLinuxPidfdUnavailableReason::PidfdMissingPollin)
        }
        Some("pidfd_missing_hup") => {
            Some(tw_core::ManagedLinuxPidfdUnavailableReason::PidfdMissingHup)
        }
        Some(_) => return None,
    };
    Some(Proof {
        schema_version: 1,
        state,
        provenance,
        authority: tw_core::ManagedLinuxPidfdAuthority::PidfdGetInfo,
        pidfd_binding: tw_core::ManagedLinuxPidfdBinding::ExactTarget,
        pid: proof.pid,
        ppid: proof.ppid,
        start_time: proof.start_time,
        pollin_observed: proof.pollin_observed,
        pollhup_observed: proof.pollhup_observed,
        query_count: proof.query_count,
        queries_stable: proof.queries_stable,
        requested_mask: proof.requested_mask,
        query_categories,
        returned_masks: proof.returned_masks.clone(),
        raw_statuses: proof.raw_statuses.clone(),
        kind,
        exit_code: proof.exit_code,
        signal: proof.signal,
        core_dumped: proof.core_dumped,
        unavailable_reason,
    })
}

#[cfg(unix)]
fn managed_product_capture_proof(
    binding: Option<&(String, SpawnedTargetIdentity)>,
    epoch: Option<&(String, String, SpawnedTargetIdentity, String)>,
    terminal_status: Option<&TargetTerminalStatusProof>,
    target_exit_confirmed: bool,
    cleanup_confirmed: bool,
) -> Option<tw_core::ManagedProductCaptureProof> {
    use tw_core::{
        ManagedProductCaptureProof as Proof, ManagedProductCleanupProvenance as Cleanup,
        ManagedProductObservationEpochProof as Epoch, ManagedProductTargetBindingProof as Binding,
        ManagedProductTargetOwner as Owner,
    };
    let (binding_token, identity) = binding?;
    let binding_token_sha256 = tw_core::sha256_hex(binding_token.as_bytes());
    let observation_epoch = epoch.map(|(epoch_binding, token, _identity, ack_sha)| Epoch {
        binding_token_sha256: tw_core::sha256_hex(epoch_binding.as_bytes()),
        epoch_token_sha256: tw_core::sha256_hex(token.as_bytes()),
        sensor_ack_sha256: ack_sha.clone(),
        accepted_before_resume: true,
    });
    let terminal_status = terminal_status.and_then(managed_terminal_status_proof);
    let proof = Proof {
        schema_version: Proof::VERSION,
        target_binding: Binding {
            pid: identity.pid,
            ppid: identity.ppid,
            start_time: identity.start_time,
            target_sha256: identity.target_sha256.clone(),
            binding_token_sha256: binding_token_sha256.clone(),
        },
        observation_epoch_unavailable_reason: observation_epoch
            .is_none()
            .then_some(tw_core::ManagedProductObservationEpochUnavailableReason::NotAccepted),
        observation_epoch,
        terminal_status_unavailable_reason: terminal_status
            .is_none()
            .then_some(tw_core::ManagedProductTerminalStatusUnavailableReason::ProofNotReceived),
        terminal_status,
        cleanup: Cleanup {
            target_owner: Owner::BridgeSpawnedTarget,
            target_exit_confirmed,
            cleanup_confirmed,
        },
    };
    proof.validate().ok()?;
    Some(proof)
}

#[cfg(unix)]
fn managed_product_readiness_proof(
    binding: Option<&(String, SpawnedTargetIdentity)>,
    epoch: Option<&(String, String, SpawnedTargetIdentity, String)>,
) -> Option<tw_core::ManagedProductReadinessProof> {
    let (binding_token, identity) = binding?;
    let (epoch_binding, epoch_token, epoch_identity, sensor_ack_sha256) = epoch?;
    if epoch_binding != binding_token || epoch_identity != identity {
        return None;
    }
    let proof = tw_core::ManagedProductReadinessProof {
        schema_version: tw_core::ManagedProductReadinessProof::VERSION,
        target_binding: tw_core::ManagedProductTargetBindingProof {
            pid: identity.pid,
            ppid: identity.ppid,
            start_time: identity.start_time,
            target_sha256: identity.target_sha256.clone(),
            binding_token_sha256: tw_core::sha256_hex(binding_token.as_bytes()),
        },
        observation_epoch: tw_core::ManagedProductObservationEpochProof {
            binding_token_sha256: tw_core::sha256_hex(epoch_binding.as_bytes()),
            epoch_token_sha256: tw_core::sha256_hex(epoch_token.as_bytes()),
            sensor_ack_sha256: sensor_ack_sha256.clone(),
            accepted_before_resume: true,
        },
    };
    proof.validate().ok()?;
    Some(proof)
}

#[cfg(unix)]
fn terminal_status_failure(proof: &TargetTerminalStatusProof) -> Option<CaptureFailureCode> {
    match (proof.state.as_str(), proof.kind.as_deref()) {
        ("known", Some("signaled"))
            if proof.provenance == TerminalStatusProvenance::ObservedBeforeCleanupIntent =>
        {
            Some(CaptureFailureCode::TargetCrashed)
        }
        ("unavailable", _) => Some(CaptureFailureCode::TargetStatusUnavailable),
        _ => None,
    }
}

#[cfg(unix)]
fn pre_epoch_terminal_status_failure(
    proof: &TargetTerminalStatusProof,
) -> Option<CaptureFailureCode> {
    (proof.state == "known"
        && proof.kind.as_deref() == Some("signaled")
        && proof.provenance == TerminalStatusProvenance::ObservedBeforeCleanupIntent)
        .then_some(CaptureFailureCode::TargetCrashed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureFailureCode {
    InvalidLimits,
    InvalidAssets,
    UnsupportedPlatform,
    SpawnFailed,
    StartupTimeout,
    StartupFailed,
    FridaUnavailable,
    DeviceDiscoveryFailed,
    TargetSpawnFailed,
    AttachFailed,
    SensorLoadFailed,
    TargetResumeFailed,
    ControlProtocol,
    MissingReadiness,
    CollectorFrameTooLarge,
    CaptureLimitExceeded,
    QueueReaderFailed,
    CaptureTimeout,
    Cancelled,
    ConsumerFailed,
    BridgeFailed,
    DetachedWithoutResult,
    TargetCleanupUnconfirmed,
    TargetCrashed,
    TargetStatusUnavailable,
    SensorRuntimeFailure,
    TargetIdentityMismatch,
    ProductHookUnavailable,
    UndrainedFrames,
    CaptureNotFinished,
    PollTimeout,
    WatchdogStartFailed,
}

impl CaptureFailureCode {
    fn message(self) -> &'static str {
        match self {
            Self::InvalidLimits => "adapter limits are invalid",
            Self::InvalidAssets => "adapter assets failed bounded preflight",
            Self::UnsupportedPlatform => "supervised Frida adapter requires Unix control sockets",
            Self::SpawnFailed => "unable to start the Frida bridge",
            Self::StartupTimeout => "Frida bridge readiness timed out",
            Self::StartupFailed => "Frida bridge startup failed",
            Self::FridaUnavailable => "Python Frida runtime is unavailable",
            Self::DeviceDiscoveryFailed => "Frida could not discover its local device",
            Self::TargetSpawnFailed => "Frida could not spawn the requested target",
            Self::AttachFailed => "Frida could not attach to the spawned target",
            Self::SensorLoadFailed => "Frida could not load the Sensor script",
            Self::TargetResumeFailed => "Frida could not resume the spawned target",
            Self::ControlProtocol => "Frida bridge control protocol failed",
            Self::MissingReadiness => "Frida bridge exited without readiness",
            Self::CollectorFrameTooLarge => "collector frame exceeded adapter bound",
            Self::CaptureLimitExceeded => "capture exceeded configured frame or byte limit",
            Self::QueueReaderFailed => "bounded bridge output reader failed",
            Self::CaptureTimeout => "Frida capture timed out",
            Self::Cancelled => "Frida capture was cancelled",
            Self::ConsumerFailed => "collector consumer rejected a frame",
            Self::BridgeFailed => "Frida bridge exited unsuccessfully",
            Self::DetachedWithoutResult => "Frida bridge ended without a detach result",
            Self::TargetCleanupUnconfirmed => "Frida target cleanup was not confirmed",
            Self::TargetCrashed => "Frida reported that the target crashed",
            Self::TargetStatusUnavailable => "target terminal status is unavailable",
            Self::SensorRuntimeFailure => "Frida Sensor reported an operational runtime failure",
            Self::TargetIdentityMismatch => {
                "spawned target executable did not match prepared identity"
            }
            Self::ProductHookUnavailable => {
                "selected product export could not be verified and hooked"
            }
            Self::UndrainedFrames => "capture frames must be drained before waiting for success",
            Self::CaptureNotFinished => "capture is still running",
            Self::PollTimeout => "no capture frame became available before the poll timeout",
            Self::WatchdogStartFailed => "unable to start bounded capture watchdog",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureFailure {
    pub code: CaptureFailureCode,
    pub target_pid: Option<u32>,
    pub target_cleanup_confirmed: Option<bool>,
    pub bridge_forced_kill: bool,
    pub bridge_exit_code: Option<i32>,
    pub terminal_status: Option<Box<TargetTerminalStatusProof>>,
    pub product_capture_proof: Option<Box<tw_core::ManagedProductCaptureProof>>,
    pub diagnostics: AdapterDiagnostics,
}

impl fmt::Display for CaptureFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code.message())
    }
}

impl std::error::Error for CaptureFailure {}

#[cfg(unix)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlMessage {
    #[serde(rename = "type")]
    kind: String,
    run_id: String,
    #[serde(default)]
    protocol_version: Option<u32>,
    #[serde(default)]
    epoch_token: Option<String>,
    #[serde(default)]
    binding_token: Option<String>,
    #[serde(default)]
    target_identity: Option<SpawnedTargetIdentity>,
    #[serde(default)]
    sensor_ack: Option<ProductSensorAcknowledgement>,
    #[serde(default)]
    terminal_status: Option<TargetTerminalStatusProof>,
    #[serde(default)]
    pid: Option<u32>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    target_exit: Option<String>,
    #[serde(default)]
    cleanup_confirmed: Option<bool>,
    #[serde(default)]
    detached: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    stage: Option<String>,
    #[serde(default)]
    crashed: Option<bool>,
    #[serde(default)]
    target_identity_verified: Option<bool>,
    #[serde(default)]
    product_hook_ready: Option<bool>,
}

#[cfg(unix)]
#[derive(Debug)]
enum ControlEvent {
    Message(Box<ControlMessage>),
    Error,
    Closed,
}

#[cfg(unix)]
#[derive(Default)]
struct StderrTail {
    bytes: VecDeque<u8>,
    total: u64,
    limit: usize,
}

#[cfg(unix)]
impl StderrTail {
    fn push(&mut self, incoming: &[u8]) {
        self.total = self.total.saturating_add(incoming.len() as u64);
        if self.limit == 0 {
            return;
        }
        for byte in incoming {
            if self.bytes.len() == self.limit {
                self.bytes.pop_front();
            }
            self.bytes.push_back(*byte);
        }
    }

    fn diagnostics(&self) -> AdapterDiagnostics {
        let mut escaped = String::new();
        let shown_raw_bytes = self.bytes.len().min(512);
        for byte in self
            .bytes
            .iter()
            .rev()
            .copied()
            .take(shown_raw_bytes)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
        {
            if byte.is_ascii_graphic() || byte == b' ' {
                escaped.push(char::from(byte));
            } else {
                escaped.push_str(&format!("\\x{byte:02x}"));
            }
        }
        AdapterDiagnostics {
            stderr_tail: escaped,
            stderr_bytes_seen: self.total,
            stderr_bytes_omitted: self.total.saturating_sub(shown_raw_bytes as u64),
        }
    }
}

#[derive(Default)]
struct FrameQueueState {
    frames: VecDeque<Vec<u8>>,
    bytes: usize,
    closed: bool,
}

struct FrameQueue {
    state: Mutex<FrameQueueState>,
    changed: Condvar,
    max_frames: usize,
    max_bytes: usize,
}

struct FrameQueueClose<'a>(&'a FrameQueue);

impl Drop for FrameQueueClose<'_> {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl FrameQueue {
    fn new(max_frames: usize, max_bytes: usize) -> Self {
        Self {
            state: Mutex::new(FrameQueueState::default()),
            changed: Condvar::new(),
            max_frames,
            max_bytes,
        }
    }

    fn push(&self, frame: Vec<u8>, cancelled: impl Fn() -> bool) -> Result<(), ()> {
        let mut state = self.state.lock().map_err(|_| ())?;
        while !state.closed
            && !cancelled()
            && (state.frames.len() >= self.max_frames
                || state.bytes.saturating_add(frame.len()) > self.max_bytes)
        {
            state = self
                .changed
                .wait_timeout(state, POLL_INTERVAL)
                .map_err(|_| ())?
                .0;
        }
        if state.closed || cancelled() {
            return Err(());
        }
        state.bytes += frame.len();
        state.frames.push_back(frame);
        self.changed.notify_all();
        Ok(())
    }

    fn pop(&self, timeout: Duration) -> Option<Vec<u8>> {
        let mut state = self.state.lock().ok()?;
        if state.frames.is_empty() && !state.closed {
            let (new_state, _) = self.changed.wait_timeout(state, timeout).ok()?;
            state = new_state;
        }
        let frame = state.frames.pop_front()?;
        state.bytes = state.bytes.saturating_sub(frame.len());
        self.changed.notify_all();
        Some(frame)
    }

    fn close(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.closed = true;
            self.changed.notify_all();
        }
    }

    fn is_empty(&self) -> bool {
        self.state
            .lock()
            .map(|state| state.frames.is_empty())
            .unwrap_or(true)
    }

    fn is_closed(&self) -> bool {
        self.state.lock().map(|state| state.closed).unwrap_or(true)
    }
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameReadError {
    TooLong,
    Io,
}

#[cfg(unix)]
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    limit: usize,
) -> Result<Option<Vec<u8>>, FrameReadError> {
    let mut line = Vec::with_capacity(limit.min(1024));
    loop {
        let available = reader.fill_buf().map_err(|_| FrameReadError::Io)?;
        if available.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Ok(Some(line))
            };
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(available.len(), |index| index + 1);
        let content_len = take - usize::from(newline.is_some());
        if line.len().saturating_add(content_len) > limit {
            return Err(FrameReadError::TooLong);
        }
        line.extend_from_slice(&available[..content_len]);
        reader.consume(take);
        if newline.is_some() {
            return Ok(Some(line));
        }
    }
}

#[cfg(unix)]
fn bounded_asset(path: &Path, max_size: u64) -> Result<PathBuf, CaptureFailureCode> {
    if path.as_os_str().is_empty() || path.as_os_str().len() > MAX_ADAPTER_PATH_BYTES {
        return Err(CaptureFailureCode::InvalidAssets);
    }
    let canonical = path
        .canonicalize()
        .map_err(|_| CaptureFailureCode::InvalidAssets)?;
    let metadata = std::fs::metadata(&canonical).map_err(|_| CaptureFailureCode::InvalidAssets)?;
    if !metadata.is_file() || metadata.len() > max_size {
        return Err(CaptureFailureCode::InvalidAssets);
    }
    Ok(canonical)
}

#[cfg(unix)]
fn prepared_request(
    request: &FridaCaptureRequest,
) -> Result<FridaCaptureRequest, CaptureFailureCode> {
    request
        .validate()
        .map_err(|_| CaptureFailureCode::InvalidAssets)?;
    let mut prepared = request.clone();
    prepared.target = bounded_asset(&request.target, MAX_ADAPTER_TARGET_BYTES)?;
    prepared.agent = bounded_asset(&request.agent, MAX_ADAPTER_AGENT_BYTES)?;
    Ok(prepared)
}

#[cfg(unix)]
fn prepared_product_request(
    request: &FridaCaptureRequest,
    product: &ProductExecutionConfig,
) -> Result<FridaCaptureRequest, CaptureFailureCode> {
    request
        .validate()
        .map_err(|_| CaptureFailureCode::InvalidAssets)?;
    if request.target.to_str() != Some(product.executable_path.as_str())
        || request.target.as_os_str().len() > MAX_ADAPTER_PATH_BYTES
        || product.executable_path.is_empty()
        || product.executable_path.len() > MAX_ADAPTER_PATH_BYTES
        || product.target_sha256 != request.target_sha256
        || product.schema_version != 1
        || product.profile_name != tw_core::capture_profile::SELECTED_CALLS_PROFILE_NAME
        || product.profile_version != tw_core::capture_profile::SELECTED_CALLS_PROFILE_VERSION
        || product.profile_schema_version
            != tw_core::capture_profile::SELECTED_CALLS_PROFILE_SCHEMA_VERSION
        || product.abi != "sysv64-u64-u32"
        || product.literal_arguments.len() > tw_core::capture_profile::MAX_PRODUCT_ARGUMENTS
        || product.literal_arguments.iter().any(|argument| {
            argument.contains('\0')
                || argument.len() > tw_core::capture_profile::MAX_PRODUCT_ARGUMENT_BYTES
        })
        || product
            .literal_arguments
            .iter()
            .fold(0usize, |total, argument| {
                total.saturating_add(argument.len()).saturating_add(1)
            })
            > tw_core::capture_profile::MAX_PRODUCT_ARGUMENTS_TOTAL_BYTES
        || product.duration_seconds == 0
        || product.duration_seconds > tw_core::capture_profile::MAX_PRODUCT_DURATION_SECONDS
        || product.module_offset_hex.is_empty()
        || product.module_offset_hex.len() > 16
        || !product
            .module_offset_hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(CaptureFailureCode::InvalidAssets);
    }
    let mut prepared = request.clone();
    // Keep the already-validated UTF-8 executable path byte-for-byte; only the
    // packaged Sensor path uses the legacy bounded asset canonicalizer.
    prepared.agent = bounded_asset(&request.agent, MAX_ADAPTER_AGENT_BYTES)?;
    Ok(prepared)
}

#[cfg(unix)]
fn bounded_bridge(path: &Path) -> Result<PathBuf, CaptureFailureCode> {
    bounded_asset(path, MAX_ADAPTER_AGENT_BYTES)
}

fn valid_enabled_features(features: &[String]) -> bool {
    features.len() <= tw_core::MAX_CAPTURE_PLAN_FEATURES
        && features.windows(2).all(|pair| pair[0] < pair[1])
        && features
            .iter()
            .all(|feature| crate::capture_plan::sensor_supports_feature(feature))
}

#[derive(Clone, Copy)]
enum ReadinessState {
    Pending,
    Ready,
    Failed(CaptureFailureCode),
}

struct CaptureReadiness {
    state: Mutex<ReadinessState>,
    changed: Condvar,
}

impl CaptureReadiness {
    fn new() -> Self {
        Self {
            state: Mutex::new(ReadinessState::Pending),
            changed: Condvar::new(),
        }
    }

    fn mark_ready(&self) {
        if let Ok(mut state) = self.state.lock() {
            *state = ReadinessState::Ready;
            self.changed.notify_all();
        }
    }

    fn mark_failed(&self, code: CaptureFailureCode) {
        if let Ok(mut state) = self.state.lock() {
            if matches!(*state, ReadinessState::Pending) {
                *state = ReadinessState::Failed(code);
                self.changed.notify_all();
            }
        }
    }
}

impl FridaAdapter {
    /// Start a supervised capture with a bounded pull queue. The returned
    /// handle owns the worker and its child supervision; dropping it cancels
    /// capture and joins bounded cleanup.
    pub fn capture_pull(
        &self,
        request: &FridaCaptureRequest,
    ) -> Result<CapturePullHandle, CaptureFailure> {
        self.capture_pull_with_limits(request, &AdapterLimits::default())
    }

    pub fn capture_pull_with_limits(
        &self,
        request: &FridaCaptureRequest,
        limits: &AdapterLimits,
    ) -> Result<CapturePullHandle, CaptureFailure> {
        self.capture_pull_with_limits_and_features(request, limits, None)
    }

    pub fn capture_pull_with_features(
        &self,
        request: &FridaCaptureRequest,
        enabled_features: &[String],
    ) -> Result<CapturePullHandle, CaptureFailure> {
        self.capture_pull_with_limits_and_features(
            request,
            &AdapterLimits::default(),
            Some(enabled_features),
        )
    }

    pub fn capture_pull_with_limits_and_features(
        &self,
        request: &FridaCaptureRequest,
        limits: &AdapterLimits,
        enabled_features: Option<&[String]>,
    ) -> Result<CapturePullHandle, CaptureFailure> {
        if limits.validate().is_err()
            || limits.queue_frames < 2
            || limits.queue_bytes < MAX_ADAPTER_LINE_BYTES.saturating_mul(2)
            || enabled_features.is_some_and(|features| !valid_enabled_features(features))
        {
            return Err(CaptureFailure::new(
                CaptureFailureCode::InvalidLimits,
                None,
                None,
                false,
                AdapterDiagnostics::default(),
            ));
        }
        let adapter = self.clone();
        let request = request.clone();
        let enabled_features = enabled_features.map(<[String]>::to_vec);
        let mut worker_limits = limits.clone();
        worker_limits.queue_frames = 1;
        worker_limits.queue_bytes = MAX_ADAPTER_LINE_BYTES;
        let output = Arc::new(FrameQueue::new(
            limits.queue_frames - 1,
            limits.queue_bytes - MAX_ADAPTER_LINE_BYTES,
        ));
        let cancellation = CaptureCancellation::default();
        let worker_cancellation = cancellation.clone();
        let worker_output = output.clone();
        let readiness = Arc::new(CaptureReadiness::new());
        let worker_readiness = readiness.clone();
        let result = Arc::new(Mutex::new(None));
        let worker_result = result.clone();
        let join = thread::Builder::new()
            .name("tw-frida-capture".into())
            .spawn(move || {
                let mut consume = |frame: &[u8]| {
                    worker_output.push(frame.to_vec(), || worker_cancellation.is_cancelled())
                };
                let captured = match enabled_features.as_deref() {
                    Some(features) => adapter.capture_stream_with_features_and_cancel(
                        &request,
                        &worker_limits,
                        &worker_cancellation,
                        Some(features),
                        &mut consume,
                        Some(&worker_readiness),
                    ),
                    None => adapter.capture_stream_with_limits_and_cancel_with_readiness(
                        &request,
                        &worker_limits,
                        &worker_cancellation,
                        &mut consume,
                        Some(&worker_readiness),
                    ),
                };
                if let Err(failure) = &captured {
                    worker_readiness.mark_failed(failure.code);
                }
                worker_output.close();
                if let Ok(mut slot) = worker_result.lock() {
                    *slot = Some(captured);
                }
            })
            .map_err(|_| {
                CaptureFailure::new(
                    CaptureFailureCode::SpawnFailed,
                    None,
                    None,
                    false,
                    AdapterDiagnostics::default(),
                )
            })?;
        Ok(CapturePullHandle {
            output,
            cancellation,
            result,
            readiness,
            join: Some(join),
        })
    }

    pub fn capture_stream<F>(
        &self,
        request: &FridaCaptureRequest,
        consumer: F,
    ) -> Result<CaptureReport, CaptureFailure>
    where
        F: FnMut(&[u8]) -> Result<(), ()>,
    {
        self.capture_stream_with_limits_and_cancel(
            request,
            &AdapterLimits::default(),
            &CaptureCancellation::default(),
            consumer,
        )
    }

    pub fn capture_stream_with_limits<F>(
        &self,
        request: &FridaCaptureRequest,
        limits: &AdapterLimits,
        consumer: F,
    ) -> Result<CaptureReport, CaptureFailure>
    where
        F: FnMut(&[u8]) -> Result<(), ()>,
    {
        self.capture_stream_with_limits_and_cancel(
            request,
            limits,
            &CaptureCancellation::default(),
            consumer,
        )
    }

    pub fn capture_stream_with_limits_and_cancel<F>(
        &self,
        request: &FridaCaptureRequest,
        limits: &AdapterLimits,
        cancellation: &CaptureCancellation,
        mut consumer: F,
    ) -> Result<CaptureReport, CaptureFailure>
    where
        F: FnMut(&[u8]) -> Result<(), ()>,
    {
        self.capture_stream_with_limits_and_cancel_with_readiness(
            request,
            limits,
            cancellation,
            &mut consumer,
            None,
        )
    }

    pub(crate) fn capture_product_stream_with_limits_and_cancel<F>(
        &self,
        request: &FridaCaptureRequest,
        product: &ProductExecutionConfig,
        limits: &AdapterLimits,
        cancellation: &CaptureCancellation,
        product_readiness: &ProductReadinessProof,
        mut consumer: F,
    ) -> Result<CaptureReport, CaptureFailure>
    where
        F: FnMut(&[u8]) -> Result<(), ()>,
    {
        #[cfg(unix)]
        {
            self.capture_unix(
                request,
                limits,
                CaptureUnixInputs {
                    cancellation,
                    consumer: &mut consumer,
                    enabled_features: None,
                    product: Some(product),
                    readiness: None,
                    product_readiness: Some(product_readiness),
                    watchdog_spawner: spawn_watchdog_thread,
                },
            )
        }
        #[cfg(not(unix))]
        {
            let _ = (request, product, limits, cancellation, consumer);
            Err(CaptureFailure::new(
                CaptureFailureCode::UnsupportedPlatform,
                None,
                None,
                false,
                AdapterDiagnostics::default(),
            ))
        }
    }

    fn capture_stream_with_limits_and_cancel_with_readiness<F>(
        &self,
        request: &FridaCaptureRequest,
        limits: &AdapterLimits,
        cancellation: &CaptureCancellation,
        consumer: &mut F,
        readiness: Option<&CaptureReadiness>,
    ) -> Result<CaptureReport, CaptureFailure>
    where
        F: FnMut(&[u8]) -> Result<(), ()>,
    {
        self.capture_stream_with_features_and_cancel(
            request,
            limits,
            cancellation,
            None,
            consumer,
            readiness,
        )
    }

    fn capture_stream_with_features_and_cancel<F>(
        &self,
        request: &FridaCaptureRequest,
        limits: &AdapterLimits,
        cancellation: &CaptureCancellation,
        enabled_features: Option<&[String]>,
        consumer: &mut F,
        readiness: Option<&CaptureReadiness>,
    ) -> Result<CaptureReport, CaptureFailure>
    where
        F: FnMut(&[u8]) -> Result<(), ()>,
    {
        if enabled_features.is_some_and(|features| !valid_enabled_features(features)) {
            return Err(CaptureFailure::new(
                CaptureFailureCode::InvalidAssets,
                None,
                None,
                false,
                AdapterDiagnostics::default(),
            ));
        }
        #[cfg(unix)]
        {
            self.capture_unix(
                request,
                limits,
                CaptureUnixInputs {
                    cancellation,
                    consumer,
                    enabled_features,
                    product: None,
                    readiness,
                    product_readiness: None,
                    watchdog_spawner: spawn_watchdog_thread,
                },
            )
        }
        #[cfg(not(unix))]
        {
            let _ = (
                request,
                limits,
                cancellation,
                consumer,
                enabled_features,
                product,
                readiness,
            );
            Err(CaptureFailure::new(
                CaptureFailureCode::UnsupportedPlatform,
                None,
                None,
                false,
                AdapterDiagnostics::default(),
            ))
        }
    }

    #[cfg(all(test, unix))]
    fn capture_with_watchdog_spawner<F>(
        &self,
        request: &FridaCaptureRequest,
        limits: &AdapterLimits,
        consumer: &mut F,
        spawner: WatchdogSpawner,
    ) -> Result<CaptureReport, CaptureFailure>
    where
        F: FnMut(&[u8]) -> Result<(), ()>,
    {
        self.capture_unix(
            request,
            limits,
            CaptureUnixInputs {
                cancellation: &CaptureCancellation::default(),
                consumer,
                enabled_features: None,
                product: None,
                readiness: None,
                product_readiness: None,
                watchdog_spawner: spawner,
            },
        )
    }

    #[cfg(unix)]
    fn capture_unix<F>(
        &self,
        request: &FridaCaptureRequest,
        limits: &AdapterLimits,
        inputs: CaptureUnixInputs<'_, F>,
    ) -> Result<CaptureReport, CaptureFailure>
    where
        F: FnMut(&[u8]) -> Result<(), ()>,
    {
        let CaptureUnixInputs {
            cancellation,
            consumer,
            enabled_features,
            product,
            readiness,
            product_readiness,
            watchdog_spawner,
        } = inputs;
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        use std::os::unix::process::CommandExt;

        let fail = |code, pid, cleanup, forced, diagnostics| {
            CaptureFailure::new(code, pid, cleanup, forced, diagnostics)
        };
        if limits.validate().is_err() {
            return Err(fail(
                CaptureFailureCode::InvalidLimits,
                None,
                None,
                false,
                AdapterDiagnostics::default(),
            ));
        }
        if self.backend.python.is_empty() || self.backend.python.len() > MAX_ADAPTER_PATH_BYTES {
            return Err(fail(
                CaptureFailureCode::InvalidAssets,
                None,
                None,
                false,
                AdapterDiagnostics::default(),
            ));
        }
        let prepared = match match product {
            Some(product) => prepared_product_request(request, product),
            None => prepared_request(request),
        } {
            Ok(prepared) => prepared,
            Err(code) => {
                return Err(fail(code, None, None, false, AdapterDiagnostics::default()));
            }
        };
        let bridge_path = match bounded_bridge(&self.backend.bridge) {
            Ok(path) => path,
            Err(code) => {
                return Err(fail(code, None, None, false, AdapterDiagnostics::default()));
            }
        };
        if let Some(product) = product {
            let bridge_pin = crate::capture_plan::CaptureAssetPin {
                expected_sha256: product.bridge_sha256.clone(),
            };
            let sensor_pin = crate::capture_plan::CaptureAssetPin {
                expected_sha256: product.sensor_sha256.clone(),
            };
            if !crate::capture_plan::product_assets_match(
                &bridge_path,
                &prepared.agent,
                &bridge_pin,
                &sensor_pin,
            ) {
                return Err(fail(
                    CaptureFailureCode::InvalidAssets,
                    None,
                    None,
                    false,
                    AdapterDiagnostics::default(),
                ));
            }
        }

        let (parent_control, child_control) = UnixStream::pair().map_err(|_| {
            fail(
                CaptureFailureCode::SpawnFailed,
                None,
                None,
                false,
                AdapterDiagnostics::default(),
            )
        })?;
        // Keep protocol sockets away from stdin/stdout/stderr even if the
        // parent process started with one of those descriptors closed.
        let parent_control = promote_control_fd(parent_control).map_err(|_| {
            fail(
                CaptureFailureCode::SpawnFailed,
                None,
                None,
                false,
                AdapterDiagnostics::default(),
            )
        })?;
        let child_control = promote_control_fd(child_control).map_err(|_| {
            fail(
                CaptureFailureCode::SpawnFailed,
                None,
                None,
                false,
                AdapterDiagnostics::default(),
            )
        })?;
        let product_pair = if product.is_some() {
            let (parent, child) = UnixStream::pair().map_err(|_| {
                fail(
                    CaptureFailureCode::SpawnFailed,
                    None,
                    None,
                    false,
                    AdapterDiagnostics::default(),
                )
            })?;
            Some((
                promote_control_fd(parent).map_err(|_| {
                    fail(
                        CaptureFailureCode::SpawnFailed,
                        None,
                        None,
                        false,
                        AdapterDiagnostics::default(),
                    )
                })?,
                promote_control_fd(child).map_err(|_| {
                    fail(
                        CaptureFailureCode::SpawnFailed,
                        None,
                        None,
                        false,
                        AdapterDiagnostics::default(),
                    )
                })?,
            ))
        } else {
            None
        };
        let (parent_product, child_product) = match product_pair {
            Some((parent, child)) => (Some(parent), Some(child)),
            None => (None, None),
        };
        let parent_fd = parent_control.as_raw_fd();
        let child_fd = child_control.as_raw_fd();
        let parent_product_fd = parent_product.as_ref().map(AsRawFd::as_raw_fd);
        let child_product_fd = child_product.as_ref().map(AsRawFd::as_raw_fd);
        let mut command = Command::new(&self.backend.python);
        command
            .arg(bridge_path)
            .args(prepared.bridge_arguments())
            .arg("--control-fd")
            .arg("3")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if product.is_some() {
            command.arg("--product").arg("--product-config-fd").arg("4");
        } else if let Some(features) = enabled_features {
            command.arg("--managed-features");
            for feature in features {
                command.arg("--enabled-feature").arg(feature);
            }
        }
        // SAFETY: the child duplicates only owned control/config sockets to
        // fixed descriptors and closes the parent's copies before exec.
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(child_fd, 3) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if let Some(product_fd) = child_product_fd {
                    if libc::dup2(product_fd, 4) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                for descriptor in [3, 4] {
                    if descriptor == 4 && child_product_fd.is_none() {
                        continue;
                    }
                    let flags = libc::fcntl(descriptor, libc::F_GETFD);
                    if flags < 0
                        || libc::fcntl(descriptor, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                for descriptor in [
                    parent_fd,
                    child_fd,
                    parent_product_fd.unwrap_or(-1),
                    child_product_fd.unwrap_or(-1),
                ] {
                    if descriptor > 4 {
                        libc::close(descriptor);
                    }
                }
                Ok(())
            });
        }
        let mut child = command.spawn().map_err(|_| {
            fail(
                CaptureFailureCode::SpawnFailed,
                None,
                None,
                false,
                AdapterDiagnostics::default(),
            )
        })?;
        let bridge_pid = child.id();
        drop(child_control);
        drop(child_product);
        if let (Some(mut stream), Some(product)) = (parent_product, product) {
            stream
                .set_write_timeout(Some(limits.startup_timeout))
                .map_err(|_| {
                    let _ = child.kill();
                    let _ = child.wait();
                    fail(
                        CaptureFailureCode::SpawnFailed,
                        None,
                        None,
                        true,
                        AdapterDiagnostics::default(),
                    )
                })?;
            let encoded = serde_json::to_vec(product).map_err(|_| {
                let _ = child.kill();
                let _ = child.wait();
                fail(
                    CaptureFailureCode::InvalidAssets,
                    None,
                    None,
                    true,
                    AdapterDiagnostics::default(),
                )
            })?;
            if encoded.len() > 128 * 1024
                || stream.write_all(&encoded).is_err()
                || stream.shutdown(std::net::Shutdown::Write).is_err()
            {
                let _ = child.kill();
                let _ = child.wait();
                return Err(fail(
                    CaptureFailureCode::SpawnFailed,
                    None,
                    None,
                    true,
                    AdapterDiagnostics::default(),
                ));
            }
        }
        let control_writer = parent_control.try_clone().map_err(|_| {
            let _ = child.kill();
            let _ = child.wait();
            fail(
                CaptureFailureCode::SpawnFailed,
                None,
                None,
                true,
                AdapterDiagnostics::default(),
            )
        })?;
        let product_mode = product.is_some();
        let control_events =
            spawn_control_reader(parent_control, request.run_id.clone(), product_mode);
        let stderr_tail = Arc::new(Mutex::new(StderrTail {
            limit: limits.stderr_tail_bytes,
            ..StderrTail::default()
        }));
        let stderr_done = Arc::new(AtomicBool::new(false));
        let reader_error = Arc::new(Mutex::new(None));
        if let Some(stderr) = child.stderr.take() {
            spawn_stderr_reader(
                stderr,
                stderr_tail.clone(),
                stderr_done.clone(),
                reader_error.clone(),
            );
        }

        let queue = Arc::new(FrameQueue::new(limits.queue_frames, limits.queue_bytes));
        let stdout_done = Arc::new(AtomicBool::new(false));
        if let Some(stdout) = child.stdout.take() {
            spawn_stdout_reader(
                stdout,
                queue.clone(),
                stdout_done.clone(),
                reader_error.clone(),
            );
        }
        let mut guard =
            BridgeChildGuard::new(child, control_writer, request.run_id.clone(), product_mode);
        self.consume_supervised_stream(
            request,
            limits,
            cancellation,
            consumer,
            &mut guard,
            queue.clone(),
            &stdout_done,
            &stderr_done,
            &stderr_tail,
            &reader_error,
            control_events,
            product,
            bridge_pid,
            readiness,
            product_readiness,
            watchdog_spawner,
        )
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    fn consume_supervised_stream<F>(
        &self,
        request: &FridaCaptureRequest,
        limits: &AdapterLimits,
        cancellation: &CaptureCancellation,
        consumer: &mut F,
        guard: &mut BridgeChildGuard,
        queue: Arc<FrameQueue>,
        stdout_done: &AtomicBool,
        stderr_done: &AtomicBool,
        stderr_tail: &Mutex<StderrTail>,
        reader_error: &Mutex<Option<CaptureFailureCode>>,
        control_events: std::sync::mpsc::Receiver<ControlEvent>,
        product: Option<&ProductExecutionConfig>,
        bridge_pid: u32,
        readiness: Option<&CaptureReadiness>,
        product_readiness: Option<&ProductReadinessProof>,
        watchdog_spawner: WatchdogSpawner,
    ) -> Result<CaptureReport, CaptureFailure>
    where
        F: FnMut(&[u8]) -> Result<(), ()>,
    {
        let product_mode = product.is_some();
        let started = Instant::now();
        let startup_deadline = started + limits.startup_timeout;
        let mut capture_deadline = None;
        let mut ready: Option<(u32, String)> = None;
        let mut finished: Option<ControlMessage> = None;
        let mut product_binding: Option<(String, SpawnedTargetIdentity)> = None;
        let mut product_epoch: Option<(String, String, SpawnedTargetIdentity, String)> = None;
        let mut failed_terminal_status = None;
        let mut failed_target_pid = None;
        let mut failed_target_cleanup_confirmed = None;
        let mut failed_target_exit_confirmed = false;
        let mut failed_cleanup_confirmed = false;
        let mut failure = None;
        let mut forced_kill = false;
        let mut frame_count = 0usize;
        let mut collector_bytes = 0usize;
        let mut stop_deadline = None;
        let mut control_closed = false;
        let capture_deadline_shared = Arc::new(Mutex::new(None));
        let _close_queue = FrameQueueClose(queue.as_ref());
        let mut watchdog = CaptureWatchdog::start(
            guard.handle.clone(),
            cancellation.clone(),
            startup_deadline,
            capture_deadline_shared.clone(),
            limits.shutdown_grace,
            queue.clone(),
            watchdog_spawner,
        )
        .map_err(|code| {
            CaptureFailure::new(code, None, None, false, AdapterDiagnostics::default())
        })?;
        loop {
            if let Ok(error) = reader_error.lock() {
                if let Some(code) = *error {
                    failure.get_or_insert(code);
                }
            }
            if failure.is_none() && cancellation.is_cancelled() {
                failure = Some(cancellation.failure_code());
            }
            if failure.is_none() {
                if let Some(deadline) = capture_deadline {
                    if Instant::now() >= deadline {
                        failure = Some(CaptureFailureCode::CaptureTimeout);
                    }
                } else if Instant::now() >= startup_deadline {
                    failure = Some(CaptureFailureCode::StartupTimeout);
                }
            }

            if failure.is_some() && stop_deadline.is_none() {
                guard.request_stop();
                stop_deadline = Some(Instant::now() + limits.shutdown_grace);
            }

            if ready.is_some() {
                if let Some(frame) = queue.pop(POLL_INTERVAL) {
                    frame_count = frame_count.saturating_add(1);
                    collector_bytes = collector_bytes.saturating_add(frame.len());
                    if frame_count > limits.max_frames || collector_bytes > limits.max_bytes {
                        failure.get_or_insert(CaptureFailureCode::CaptureLimitExceeded);
                    } else if failure.is_none() && consumer(&frame).is_err() {
                        failure = Some(if cancellation.is_cancelled() {
                            cancellation.failure_code()
                        } else {
                            CaptureFailureCode::ConsumerFailed
                        });
                    }
                    if cancellation.is_cancelled() {
                        failure.get_or_insert(cancellation.failure_code());
                    }
                }
            }

            if let Ok(event) = control_events.try_recv() {
                match event {
                    ControlEvent::Message(message) => {
                        let message = *message;
                        if message.run_id != request.run_id {
                            failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                        } else {
                            match message.kind.as_str() {
                                "target_bound"
                                    if product_mode
                                        && ready.is_none()
                                        && finished.is_none()
                                        && product_binding.is_none()
                                        && product_epoch.is_none() =>
                                {
                                    let Some(product) = product else {
                                        failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                                        continue;
                                    };
                                    let Some(pid) = message.pid.filter(|pid| *pid > 0) else {
                                        failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                                        continue;
                                    };
                                    let Some(binding_token) = message
                                        .binding_token
                                        .clone()
                                        .filter(|token| valid_product_epoch_token(token))
                                    else {
                                        failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                                        continue;
                                    };
                                    let Some(identity) = message.target_identity.as_ref() else {
                                        failure.get_or_insert(
                                            CaptureFailureCode::TargetIdentityMismatch,
                                        );
                                        continue;
                                    };
                                    if message.protocol_version != Some(2)
                                        || identity.pid != pid
                                        || !live_target_identity_matches(
                                            bridge_pid, identity, product,
                                        )
                                    {
                                        failure.get_or_insert(
                                            CaptureFailureCode::TargetIdentityMismatch,
                                        );
                                        continue;
                                    }
                                    if guard
                                        .accept_product_target_binding(pid, &binding_token)
                                        .is_err()
                                    {
                                        failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                                        continue;
                                    }
                                    product_binding = Some((binding_token, identity.clone()));
                                }
                                "epoch_started"
                                    if product_mode
                                        && ready.is_none()
                                        && finished.is_none()
                                        && product_binding.is_some()
                                        && product_epoch.is_none() =>
                                {
                                    let Some(product) = product else {
                                        failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                                        continue;
                                    };
                                    let Some((bound_token, identity)) = product_binding.as_ref()
                                    else {
                                        failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                                        continue;
                                    };
                                    let Some(pid) = message.pid.filter(|pid| *pid > 0) else {
                                        failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                                        continue;
                                    };
                                    let Some(token) = message
                                        .epoch_token
                                        .clone()
                                        .filter(|token| valid_product_epoch_token(token))
                                    else {
                                        failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                                        continue;
                                    };
                                    let Some(binding_token) = message.binding_token.as_deref()
                                    else {
                                        failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                                        continue;
                                    };
                                    if message.protocol_version != Some(2)
                                        || identity.pid != pid
                                        || binding_token != bound_token
                                    {
                                        failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                                        continue;
                                    }
                                    let Some(acknowledgement) = message.sensor_ack.as_ref() else {
                                        failure.get_or_insert(
                                            CaptureFailureCode::ProductHookUnavailable,
                                        );
                                        continue;
                                    };
                                    if !product_sensor_ack_matches(
                                        acknowledgement,
                                        identity,
                                        product,
                                    ) {
                                        failure.get_or_insert(
                                            CaptureFailureCode::ProductHookUnavailable,
                                        );
                                        continue;
                                    }
                                    let sensor_ack_sha256 =
                                        match serde_json::to_vec(acknowledgement) {
                                            Ok(bytes) => tw_core::sha256_hex(&bytes),
                                            Err(_) => {
                                                failure.get_or_insert(
                                                    CaptureFailureCode::ControlProtocol,
                                                );
                                                continue;
                                            }
                                        };
                                    if guard
                                        .accept_product_epoch(pid, binding_token, &token)
                                        .is_err()
                                    {
                                        failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                                        continue;
                                    }
                                    product_epoch = Some((
                                        binding_token.to_owned(),
                                        token,
                                        identity.clone(),
                                        sensor_ack_sha256,
                                    ));
                                }
                                "ready" if ready.is_none() && finished.is_none() => {
                                    let Some(pid) = message.pid.filter(|pid| *pid > 0) else {
                                        failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                                        continue;
                                    };
                                    let Some(session_id) = message
                                        .session_id
                                        .clone()
                                        .filter(|id| !id.is_empty() && id.len() <= 256)
                                    else {
                                        failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                                        continue;
                                    };
                                    if message.target_exit.as_deref() != Some("unknown") {
                                        failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                                        continue;
                                    }
                                    if product_mode {
                                        let Some((binding_token, token, identity, _ack_sha256)) =
                                            product_epoch.as_ref()
                                        else {
                                            failure
                                                .get_or_insert(CaptureFailureCode::ControlProtocol);
                                            continue;
                                        };
                                        if !product_epoch_correlates(
                                            message.protocol_version,
                                            message.binding_token.as_deref(),
                                            message.epoch_token.as_deref(),
                                            message.pid,
                                            identity.pid,
                                            binding_token,
                                            token,
                                        ) || pid != identity.pid
                                        {
                                            failure
                                                .get_or_insert(CaptureFailureCode::ControlProtocol);
                                            continue;
                                        }
                                    } else if message.protocol_version.is_some()
                                        || message.epoch_token.is_some()
                                        || message.binding_token.is_some()
                                        || message.target_identity.is_some()
                                        || message.sensor_ack.is_some()
                                        || message.terminal_status.is_some()
                                    {
                                        failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                                        continue;
                                    }
                                    if product_mode
                                        && message.target_identity_verified != Some(true)
                                    {
                                        failure.get_or_insert(
                                            CaptureFailureCode::TargetIdentityMismatch,
                                        );
                                        continue;
                                    }
                                    if product_mode && message.product_hook_ready != Some(true) {
                                        failure.get_or_insert(
                                            CaptureFailureCode::ProductHookUnavailable,
                                        );
                                        continue;
                                    }
                                    if product_mode {
                                        let Some(readiness_proof) = managed_product_readiness_proof(
                                            product_binding.as_ref(),
                                            product_epoch.as_ref(),
                                        ) else {
                                            failure
                                                .get_or_insert(CaptureFailureCode::ControlProtocol);
                                            continue;
                                        };
                                        let Some(product_readiness) = product_readiness else {
                                            failure
                                                .get_or_insert(CaptureFailureCode::ControlProtocol);
                                            continue;
                                        };
                                        product_readiness.mark_verified(readiness_proof);
                                    }
                                    ready = Some((pid, session_id));
                                    if let Some(readiness) = readiness {
                                        readiness.mark_ready();
                                    }
                                    capture_deadline =
                                        Some(Instant::now() + limits.capture_timeout);
                                    if let Ok(mut deadline) = capture_deadline_shared.lock() {
                                        *deadline = capture_deadline;
                                    }
                                }
                                "failed" => {
                                    if (product_mode && message.protocol_version != Some(2))
                                        || (!product_mode && message.protocol_version.is_some())
                                    {
                                        failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                                        continue;
                                    }
                                    if message.stage.as_deref() == Some("interrupted")
                                        && !ready.as_ref().is_some_and(|(pid, session_id)| {
                                            message.pid == Some(*pid)
                                                && message.session_id.as_deref()
                                                    == Some(session_id.as_str())
                                        })
                                    {
                                        failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                                        continue;
                                    }
                                    if product_mode {
                                        let binding_correlated = match product_binding.as_ref() {
                                            Some((binding_token, identity)) => {
                                                message.binding_token.as_deref()
                                                    == Some(binding_token.as_str())
                                                    && message.pid == Some(identity.pid)
                                                    && message.terminal_status.as_ref().is_none_or(
                                                        |proof| {
                                                            validate_terminal_status(
                                                                proof, identity,
                                                            )
                                                        },
                                                    )
                                            }
                                            None => {
                                                message.binding_token.is_none()
                                                    && message.terminal_status.is_none()
                                            }
                                        };
                                        let epoch_correlated = match product_epoch.as_ref() {
                                            Some((
                                                binding_token,
                                                epoch_token,
                                                identity,
                                                _ack_sha256,
                                            )) => product_epoch_correlates(
                                                message.protocol_version,
                                                message.binding_token.as_deref(),
                                                message.epoch_token.as_deref(),
                                                message.pid,
                                                identity.pid,
                                                binding_token,
                                                epoch_token,
                                            ),
                                            None => message.epoch_token.is_none(),
                                        };
                                        if !binding_correlated || !epoch_correlated {
                                            failure
                                                .get_or_insert(CaptureFailureCode::ControlProtocol);
                                            continue;
                                        }
                                    }
                                    failed_target_pid = message.pid;
                                    if message.target_exit.is_some()
                                        || message.cleanup_confirmed.is_some()
                                    {
                                        failed_target_exit_confirmed =
                                            message.target_exit.as_deref() == Some("confirmed");
                                        failed_cleanup_confirmed =
                                            message.cleanup_confirmed == Some(true);
                                        failed_target_cleanup_confirmed =
                                            Some(interrupted_cleanup_is_confirmed(
                                                message.target_exit.as_deref(),
                                                message.cleanup_confirmed,
                                            ));
                                    }
                                    failed_terminal_status = message.terminal_status.clone();
                                    let code = match message.stage.as_deref() {
                                        Some("agent_asset") => CaptureFailureCode::InvalidAssets,
                                        Some("frida_import") => {
                                            CaptureFailureCode::FridaUnavailable
                                        }
                                        Some("device_discovery") => {
                                            CaptureFailureCode::DeviceDiscoveryFailed
                                        }
                                        Some("target_spawn") => {
                                            CaptureFailureCode::TargetSpawnFailed
                                        }
                                        Some("target_identity") => {
                                            CaptureFailureCode::TargetIdentityMismatch
                                        }
                                        Some("target_bound") => CaptureFailureCode::ControlProtocol,
                                        Some("attach") => CaptureFailureCode::AttachFailed,
                                        Some("script_load") => CaptureFailureCode::SensorLoadFailed,
                                        Some("product_hook") => {
                                            CaptureFailureCode::ProductHookUnavailable
                                        }
                                        Some("resume") => CaptureFailureCode::TargetResumeFailed,
                                        Some("sensor_runtime") => {
                                            CaptureFailureCode::SensorRuntimeFailure
                                        }
                                        Some("interrupted")
                                            if interrupted_cleanup_is_confirmed(
                                                message.target_exit.as_deref(),
                                                message.cleanup_confirmed,
                                            ) =>
                                        {
                                            CaptureFailureCode::Cancelled
                                        }
                                        Some("interrupted") => {
                                            CaptureFailureCode::TargetCleanupUnconfirmed
                                        }
                                        _ => CaptureFailureCode::StartupFailed,
                                    };
                                    let code = if ready.is_none() {
                                        message
                                            .terminal_status
                                            .as_ref()
                                            .and_then(pre_epoch_terminal_status_failure)
                                            .unwrap_or(code)
                                    } else {
                                        code
                                    };
                                    failure.get_or_insert(code);
                                    if stop_deadline.is_none() {
                                        guard.request_stop();
                                        stop_deadline =
                                            Some(Instant::now() + limits.shutdown_grace);
                                    }
                                }
                                "finished" if ready.is_some() && finished.is_none() => {
                                    let (pid, session_id) = ready.as_ref().expect("ready checked");
                                    let product_terminal_valid = if product_mode {
                                        match (
                                            product_epoch.as_ref(),
                                            message.terminal_status.as_ref(),
                                        ) {
                                            (
                                                Some((binding_token, token, identity, _ack_sha256)),
                                                Some(proof),
                                            ) => {
                                                product_epoch_correlates(
                                                    message.protocol_version,
                                                    message.binding_token.as_deref(),
                                                    message.epoch_token.as_deref(),
                                                    message.pid,
                                                    identity.pid,
                                                    binding_token,
                                                    token,
                                                ) && validate_terminal_status(proof, identity)
                                                    && message.crashed
                                                        == Some(
                                                            proof.state == "known"
                                                                && proof.kind.as_deref()
                                                                    == Some("signaled")
                                                                && proof.provenance
                                                                    == TerminalStatusProvenance::ObservedBeforeCleanupIntent,
                                                        )
                                            }
                                            _ => false,
                                        }
                                    } else {
                                        message.protocol_version.is_none()
                                            && message.epoch_token.is_none()
                                            && message.binding_token.is_none()
                                            && message.target_identity.is_none()
                                            && message.sensor_ack.is_none()
                                            && message.terminal_status.is_none()
                                    };
                                    if message.pid != Some(*pid)
                                        || message.session_id.as_deref() != Some(session_id)
                                        || message.detached.is_none()
                                        || message.cleanup_confirmed.is_none()
                                        || message.crashed.is_none()
                                        || !matches!(
                                            message.target_exit.as_deref(),
                                            Some("unknown" | "confirmed")
                                        )
                                        || message
                                            .reason
                                            .as_ref()
                                            .is_none_or(|reason| reason.len() > 96)
                                        || !product_terminal_valid
                                        || (product_mode && message.binding_token.is_none())
                                    {
                                        failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                                    } else {
                                        finished = Some(message);
                                    }
                                }
                                _ => {
                                    failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                                }
                            }
                        }
                    }
                    ControlEvent::Error => {
                        failure.get_or_insert(CaptureFailureCode::ControlProtocol);
                    }
                    ControlEvent::Closed => control_closed = true,
                }
            }

            if let Some(deadline) = stop_deadline {
                if Instant::now() >= deadline {
                    forced_kill = guard.kill_bridge();
                    queue.close();
                    break;
                }
            }

            match guard.try_wait() {
                Ok(Some(status)) => {
                    guard.close_control();
                    if status.code() != Some(0) {
                        failure.get_or_insert(CaptureFailureCode::BridgeFailed);
                    }
                    if stdout_done.load(Ordering::SeqCst)
                        && stderr_done.load(Ordering::SeqCst)
                        && control_closed
                        && queue.is_empty()
                    {
                        if ready.is_none() && failure.is_none() {
                            failure = Some(CaptureFailureCode::MissingReadiness);
                        }
                        if finished.is_none() && failure.is_none() {
                            failure = Some(CaptureFailureCode::DetachedWithoutResult);
                        }
                        break;
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    failure.get_or_insert(CaptureFailureCode::BridgeFailed);
                }
            }
        }

        queue.close();
        watchdog.stop();
        let forced_kill = watchdog.forced_kill.load(Ordering::SeqCst) || forced_kill;
        let status = guard.wait_bounded(limits.shutdown_grace);
        let diagnostics = stderr_tail
            .lock()
            .map(|tail| tail.diagnostics())
            .unwrap_or_default();
        let (target_pid, target_cleanup_confirmed) = match (&ready, &finished) {
            (Some((pid, _)), Some(done)) => (Some(*pid), done.cleanup_confirmed),
            _ => (
                ready.as_ref().map(|(pid, _)| *pid).or(failed_target_pid),
                failed_target_cleanup_confirmed,
            ),
        };
        let terminal_status = finished
            .as_ref()
            .and_then(|message| message.terminal_status.clone())
            .or_else(|| failed_terminal_status.clone());
        let target_exit_confirmed = terminal_status
            .as_ref()
            .is_some_and(|proof| proof.state == "known")
            || finished
                .as_ref()
                .is_some_and(|message| message.target_exit.as_deref() == Some("confirmed"))
            || failed_target_exit_confirmed;
        let cleanup_confirmed = finished
            .as_ref()
            .is_some_and(|message| message.cleanup_confirmed == Some(true))
            || failed_cleanup_confirmed;
        let product_capture_proof = managed_product_capture_proof(
            product_binding.as_ref(),
            product_epoch.as_ref(),
            terminal_status.as_ref(),
            target_exit_confirmed,
            cleanup_confirmed,
        );
        if let Some(code) = failure {
            return Err(CaptureFailure::new(
                code,
                target_pid,
                target_cleanup_confirmed,
                forced_kill,
                diagnostics,
            )
            .with_bridge_exit_code(status.as_ref().and_then(ExitStatus::code))
            .with_terminal_status(terminal_status)
            .with_product_capture_proof(product_capture_proof));
        }
        let (Some((target_pid, session_id)), Some(done), Some(status)) = (ready, finished, status)
        else {
            return Err(CaptureFailure::new(
                CaptureFailureCode::DetachedWithoutResult,
                target_pid,
                target_cleanup_confirmed,
                forced_kill,
                diagnostics,
            )
            .with_product_capture_proof(product_capture_proof));
        };
        if !status.success() {
            return Err(CaptureFailure::new(
                CaptureFailureCode::BridgeFailed,
                Some(target_pid),
                done.cleanup_confirmed,
                forced_kill,
                diagnostics,
            )
            .with_bridge_exit_code(status.code())
            .with_terminal_status(done.terminal_status.clone())
            .with_product_capture_proof(product_capture_proof.clone()));
        }
        if done.detached != Some(true) {
            return Err(CaptureFailure::new(
                CaptureFailureCode::DetachedWithoutResult,
                Some(target_pid),
                done.cleanup_confirmed,
                forced_kill,
                diagnostics,
            )
            .with_bridge_exit_code(status.code())
            .with_terminal_status(done.terminal_status.clone())
            .with_product_capture_proof(product_capture_proof.clone()));
        }
        if product_mode
            && (done.cleanup_confirmed != Some(true)
                || done.target_exit.as_deref() != Some("confirmed"))
        {
            return Err(CaptureFailure::new(
                CaptureFailureCode::TargetCleanupUnconfirmed,
                Some(target_pid),
                done.cleanup_confirmed,
                forced_kill,
                diagnostics,
            )
            .with_bridge_exit_code(status.code())
            .with_terminal_status(done.terminal_status.clone())
            .with_product_capture_proof(product_capture_proof.clone()));
        }
        if product_mode {
            if let Some(code) = done
                .terminal_status
                .as_ref()
                .and_then(terminal_status_failure)
            {
                return Err(CaptureFailure::new(
                    code,
                    Some(target_pid),
                    done.cleanup_confirmed,
                    forced_kill,
                    diagnostics,
                )
                .with_bridge_exit_code(status.code())
                .with_terminal_status(done.terminal_status.clone())
                .with_product_capture_proof(product_capture_proof.clone()));
            }
        } else if done.crashed == Some(true) {
            return Err(CaptureFailure::new(
                CaptureFailureCode::TargetCrashed,
                Some(target_pid),
                done.cleanup_confirmed,
                forced_kill,
                diagnostics,
            )
            .with_bridge_exit_code(status.code())
            .with_terminal_status(done.terminal_status.clone())
            .with_product_capture_proof(product_capture_proof.clone()));
        }
        if done.cleanup_confirmed != Some(true) || done.target_exit.as_deref() != Some("confirmed")
        {
            return Err(CaptureFailure::new(
                CaptureFailureCode::TargetCleanupUnconfirmed,
                Some(target_pid),
                done.cleanup_confirmed,
                forced_kill,
                diagnostics,
            )
            .with_bridge_exit_code(status.code()));
        }
        Ok(CaptureReport {
            frame_count,
            collector_bytes,
            bridge_exit_code: status.code(),
            target_pid,
            session_id,
            detach_reason: done.reason.unwrap_or_default(),
            terminal_status: done.terminal_status.clone(),
            product_capture_proof,
            target_exit_confirmed: true,
            cleanup_confirmed: true,
            diagnostics,
        })
    }
}

#[cfg(unix)]
fn promote_control_fd(
    stream: std::os::unix::net::UnixStream,
) -> std::io::Result<std::os::unix::net::UnixStream> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let duplicated = unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 4) };
    if duplicated < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fcntl returned a new owned descriptor; the original stream is
    // dropped after constructing the replacement.
    let replacement = unsafe { std::os::unix::net::UnixStream::from_raw_fd(duplicated) };
    Ok(replacement)
}

impl CaptureFailure {
    fn new(
        code: CaptureFailureCode,
        target_pid: Option<u32>,
        target_cleanup_confirmed: Option<bool>,
        bridge_forced_kill: bool,
        diagnostics: AdapterDiagnostics,
    ) -> Self {
        Self {
            code,
            target_pid,
            target_cleanup_confirmed,
            bridge_forced_kill,
            bridge_exit_code: None,
            terminal_status: None,
            product_capture_proof: None,
            diagnostics,
        }
    }

    fn with_bridge_exit_code(mut self, code: Option<i32>) -> Self {
        self.bridge_exit_code = code;
        self
    }

    fn with_terminal_status(mut self, proof: Option<TargetTerminalStatusProof>) -> Self {
        self.terminal_status = proof.map(Box::new);
        self
    }

    fn with_product_capture_proof(
        mut self,
        proof: Option<tw_core::ManagedProductCaptureProof>,
    ) -> Self {
        self.product_capture_proof = proof.map(Box::new);
        self
    }
}

pub struct CapturePullHandle {
    output: Arc<FrameQueue>,
    cancellation: CaptureCancellation,
    result: Arc<Mutex<Option<Result<CaptureReport, CaptureFailure>>>>,
    readiness: Arc<CaptureReadiness>,
    join: Option<thread::JoinHandle<()>>,
}

impl CapturePullHandle {
    /// Wait for the isolated supervisor's validated `ready` control message.
    /// Collector frames may be queued before readiness, but are not proof that
    /// the backend has resumed the target.
    pub fn wait_ready(&self, timeout: Duration) -> Result<(), CaptureFailure> {
        let deadline = Instant::now() + timeout;
        let mut state = self.readiness.state.lock().map_err(|_| {
            CaptureFailure::new(
                CaptureFailureCode::BridgeFailed,
                None,
                None,
                false,
                AdapterDiagnostics::default(),
            )
        })?;
        loop {
            match *state {
                ReadinessState::Ready => return Ok(()),
                ReadinessState::Failed(code) => {
                    return Err(CaptureFailure::new(
                        code,
                        None,
                        None,
                        false,
                        AdapterDiagnostics::default(),
                    ));
                }
                ReadinessState::Pending => {}
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(CaptureFailure::new(
                    CaptureFailureCode::PollTimeout,
                    None,
                    None,
                    false,
                    AdapterDiagnostics::default(),
                ));
            }
            let (next, result) = self
                .readiness
                .changed
                .wait_timeout(state, deadline.saturating_duration_since(now))
                .map_err(|_| {
                    CaptureFailure::new(
                        CaptureFailureCode::BridgeFailed,
                        None,
                        None,
                        false,
                        AdapterDiagnostics::default(),
                    )
                })?;
            state = next;
            if result.timed_out() && matches!(*state, ReadinessState::Pending) {
                return Err(CaptureFailure::new(
                    CaptureFailureCode::PollTimeout,
                    None,
                    None,
                    false,
                    AdapterDiagnostics::default(),
                ));
            }
        }
    }

    /// Return the next raw collector frame, or `None` after the stream closes.
    pub fn next_frame(&self, timeout: Duration) -> Result<Option<Vec<u8>>, CaptureFailure> {
        if let Some(frame) = self.output.pop(timeout) {
            return Ok(Some(frame));
        }
        if self.output.is_closed() {
            Ok(None)
        } else {
            Err(CaptureFailure::new(
                CaptureFailureCode::PollTimeout,
                None,
                None,
                false,
                AdapterDiagnostics::default(),
            ))
        }
    }

    /// Request cancellation without waiting for a consumer to drain frames.
    pub fn stop(&self) {
        self.cancellation.cancel();
        self.output.close();
    }

    /// Join after the caller has drained the pull queue. This cannot report a
    /// successful capture while silently discarding queued evidence.
    pub fn wait(&mut self) -> Result<CaptureReport, CaptureFailure> {
        let undrained = || {
            CaptureFailure::new(
                CaptureFailureCode::UndrainedFrames,
                None,
                None,
                false,
                AdapterDiagnostics::default(),
            )
        };
        if !self.output.is_closed() {
            return Err(CaptureFailure::new(
                CaptureFailureCode::CaptureNotFinished,
                None,
                None,
                false,
                AdapterDiagnostics::default(),
            ));
        }
        if !self.output.is_empty() {
            return Err(undrained());
        }
        if let Some(join) = self.join.take() {
            if join.join().is_err() {
                return Err(CaptureFailure::new(
                    CaptureFailureCode::BridgeFailed,
                    None,
                    None,
                    false,
                    AdapterDiagnostics::default(),
                ));
            }
        }
        if !self.output.is_empty() {
            return Err(undrained());
        }
        self.result
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
            .unwrap_or_else(|| {
                Err(CaptureFailure::new(
                    CaptureFailureCode::BridgeFailed,
                    None,
                    None,
                    false,
                    AdapterDiagnostics::default(),
                ))
            })
    }
}

impl Drop for CapturePullHandle {
    fn drop(&mut self) {
        self.stop();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(unix)]
#[derive(Clone)]
struct BridgeChildHandle {
    child: Arc<Mutex<Option<Child>>>,
    control: Arc<Mutex<Option<std::os::unix::net::UnixStream>>>,
    run_id: Arc<String>,
    product_mode: bool,
    stop_sent: Arc<AtomicBool>,
}

#[cfg(unix)]
impl BridgeChildHandle {
    fn send_control_message(&self, message: serde_json::Value) -> std::io::Result<()> {
        let mut encoded = serde_json::to_vec(&message).map_err(std::io::Error::other)?;
        encoded.push(b'\n');
        let mut control = self
            .control
            .lock()
            .map_err(|_| std::io::Error::other("bridge control lock poisoned"))?;
        control
            .as_mut()
            .ok_or_else(|| std::io::Error::other("bridge control channel is closed"))?
            .write_all(&encoded)
    }

    fn request_stop(&self) {
        if self.stop_sent.swap(true, Ordering::SeqCst) {
            return;
        }
        let mut request = serde_json::json!({
            "type": "stop",
            "run_id": self.run_id.as_str(),
        });
        if self.product_mode {
            request["protocol_version"] = serde_json::json!(2);
        }
        let Ok(mut encoded) = serde_json::to_vec(&request) else {
            return;
        };
        encoded.push(b'\n');
        if let Ok(mut control) = self.control.lock() {
            if let Some(control) = control.as_mut() {
                let _ = control.write_all(&encoded);
            }
        }
    }

    fn try_wait(&self) -> std::io::Result<Option<ExitStatus>> {
        let mut child = self
            .child
            .lock()
            .map_err(|_| std::io::Error::other("bridge child lock poisoned"))?;
        match child.as_mut() {
            Some(child) => child.try_wait(),
            None => Ok(None),
        }
    }

    fn close_control(&self) {
        if let Ok(mut control) = self.control.lock() {
            control.take();
        }
    }

    fn kill_bridge(&self) -> bool {
        let Ok(mut child) = self.child.lock() else {
            return false;
        };
        let Some(child) = child.as_mut() else {
            return false;
        };
        match child.try_wait() {
            Ok(Some(_)) => false,
            Ok(None) => child.kill().is_ok(),
            Err(_) => false,
        }
    }

    fn wait_bounded(&self, grace: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + grace;
        loop {
            if let Ok(Some(status)) = self.try_wait() {
                return Some(status);
            }
            if Instant::now() >= deadline {
                break;
            }
            thread::sleep(POLL_INTERVAL);
        }
        let mut child = self.child.lock().ok()?;
        let child = child.as_mut()?;
        let _ = child.kill();
        child.wait().ok()
    }
}

#[cfg(unix)]
struct BridgeChildGuard {
    handle: BridgeChildHandle,
}

#[cfg(unix)]
impl BridgeChildGuard {
    fn new(
        child: Child,
        control: std::os::unix::net::UnixStream,
        run_id: String,
        product_mode: bool,
    ) -> Self {
        let _ = control.set_write_timeout(Some(Duration::from_millis(100)));
        Self {
            handle: BridgeChildHandle {
                child: Arc::new(Mutex::new(Some(child))),
                control: Arc::new(Mutex::new(Some(control))),
                run_id: Arc::new(run_id),
                product_mode,
                stop_sent: Arc::new(AtomicBool::new(false)),
            },
        }
    }

    fn request_stop(&self) {
        self.handle.request_stop();
    }

    fn accept_product_target_binding(&self, pid: u32, binding_token: &str) -> std::io::Result<()> {
        self.handle.send_control_message(serde_json::json!({
            "type": "target_bound_accepted",
            "run_id": self.handle.run_id.as_str(),
            "protocol_version": 2,
            "pid": pid,
            "binding_token": binding_token,
        }))
    }

    fn accept_product_epoch(
        &self,
        pid: u32,
        binding_token: &str,
        epoch_token: &str,
    ) -> std::io::Result<()> {
        self.handle.send_control_message(serde_json::json!({
            "type": "epoch_accepted",
            "run_id": self.handle.run_id.as_str(),
            "protocol_version": 2,
            "pid": pid,
            "binding_token": binding_token,
            "epoch_token": epoch_token,
        }))
    }

    fn close_control(&self) {
        self.handle.close_control();
    }

    fn try_wait(&self) -> std::io::Result<Option<ExitStatus>> {
        self.handle.try_wait()
    }

    fn kill_bridge(&self) -> bool {
        self.handle.kill_bridge()
    }

    fn wait_bounded(&self, grace: Duration) -> Option<ExitStatus> {
        self.handle.wait_bounded(grace)
    }
}

#[cfg(unix)]
impl Drop for BridgeChildGuard {
    fn drop(&mut self) {
        if self.handle.try_wait().ok().flatten().is_none() {
            self.handle.request_stop();
            let _ = self.handle.wait_bounded(MAX_ADAPTER_SHUTDOWN_GRACE);
        }
    }
}

#[cfg(unix)]
struct CaptureWatchdog {
    stop: Arc<AtomicBool>,
    forced_kill: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

#[cfg(unix)]
type WatchdogTask = Box<dyn FnOnce() + Send + 'static>;

#[cfg(unix)]
type WatchdogSpawner = fn(WatchdogTask) -> std::io::Result<thread::JoinHandle<()>>;

#[cfg(unix)]
struct CaptureUnixInputs<'a, F> {
    cancellation: &'a CaptureCancellation,
    consumer: &'a mut F,
    enabled_features: Option<&'a [String]>,
    product: Option<&'a ProductExecutionConfig>,
    readiness: Option<&'a CaptureReadiness>,
    product_readiness: Option<&'a ProductReadinessProof>,
    watchdog_spawner: WatchdogSpawner,
}

#[cfg(unix)]
fn spawn_watchdog_thread(task: WatchdogTask) -> std::io::Result<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name("tw-frida-watchdog".into())
        .spawn(task)
}

#[cfg(unix)]
impl CaptureWatchdog {
    fn start(
        bridge: BridgeChildHandle,
        cancellation: CaptureCancellation,
        startup_deadline: Instant,
        capture_deadline: Arc<Mutex<Option<Instant>>>,
        shutdown_grace: Duration,
        queue: Arc<FrameQueue>,
        spawner: WatchdogSpawner,
    ) -> Result<Self, CaptureFailureCode> {
        let stop = Arc::new(AtomicBool::new(false));
        let forced_kill = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let thread_forced = forced_kill.clone();
        let task: WatchdogTask = Box::new(move || loop {
            if thread_stop.load(Ordering::SeqCst) {
                break;
            }
            let capture_phase = capture_deadline.lock().ok().and_then(|value| *value);
            let deadline = capture_phase.unwrap_or(startup_deadline);
            if cancellation.is_cancelled() || Instant::now() >= deadline {
                if !cancellation.is_cancelled() {
                    if capture_phase.is_some() {
                        cancellation.abort_for_timeout();
                    } else {
                        cancellation.abort_for_startup_timeout();
                    }
                }
                bridge.request_stop();
                queue.close();
                let stop_deadline = Instant::now() + shutdown_grace;
                loop {
                    if thread_stop.load(Ordering::SeqCst)
                        || bridge.try_wait().ok().flatten().is_some()
                    {
                        return;
                    }
                    if Instant::now() >= stop_deadline {
                        thread_forced.store(bridge.kill_bridge(), Ordering::SeqCst);
                        return;
                    }
                    thread::sleep(POLL_INTERVAL);
                }
            }
            thread::sleep(POLL_INTERVAL);
        });
        let join = spawner(task);
        let join = join.map_err(|_| CaptureFailureCode::WatchdogStartFailed)?;
        Ok(Self {
            stop,
            forced_kill,
            join: Some(join),
        })
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(unix)]
impl Drop for CaptureWatchdog {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(unix)]
fn product_control_shape_is_valid(line: &[u8], message: &ControlMessage) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(line) else {
        return false;
    };
    let Some(object) = value.as_object() else {
        return false;
    };
    let exact = |keys: &[&str]| {
        object.len() == keys.len() && keys.iter().all(|key| object.contains_key(*key))
    };
    match message.kind.as_str() {
        "target_bound" => exact(&[
            "type",
            "run_id",
            "protocol_version",
            "pid",
            "binding_token",
            "target_identity",
        ]),
        "epoch_started" => exact(&[
            "type",
            "run_id",
            "protocol_version",
            "pid",
            "binding_token",
            "epoch_token",
            "sensor_ack",
        ]),
        "ready" => exact(&[
            "type",
            "run_id",
            "protocol_version",
            "pid",
            "session_id",
            "target_exit",
            "target_identity_verified",
            "product_hook_ready",
            "binding_token",
            "epoch_token",
        ]),
        "finished" => exact(&[
            "type",
            "run_id",
            "protocol_version",
            "pid",
            "session_id",
            "detached",
            "crashed",
            "reason",
            "target_exit",
            "cleanup_confirmed",
            "binding_token",
            "epoch_token",
            "terminal_status",
        ]),
        "failed" => {
            let required = ["type", "run_id", "protocol_version", "stage"];
            let optional = [
                "pid",
                "session_id",
                "target_exit",
                "cleanup_confirmed",
                "binding_token",
                "epoch_token",
                "terminal_status",
            ];
            object.len() >= required.len()
                && required.iter().all(|key| object.contains_key(*key))
                && object
                    .keys()
                    .all(|key| required.contains(&key.as_str()) || optional.contains(&key.as_str()))
                && matches!(
                    message.stage.as_deref(),
                    Some(
                        "agent_asset"
                            | "frida_import"
                            | "product_config"
                            | "device_discovery"
                            | "target_spawn"
                            | "target_identity"
                            | "target_bound"
                            | "control_supervision"
                            | "attach"
                            | "script_load"
                            | "product_hook"
                            | "resume"
                            | "sensor_runtime"
                            | "interrupted"
                    )
                )
                && (message.stage.as_deref() != Some("sensor_runtime")
                    || (message.pid.is_some()
                        && message.session_id.is_some()
                        && message.target_exit.is_some()
                        && message.cleanup_confirmed.is_some()
                        && message.terminal_status.is_some()
                        && message.epoch_token.is_some()))
                && (message.stage.as_deref() != Some("interrupted")
                    || (message.pid.is_some()
                        && message.session_id.is_some()
                        && message.target_exit.is_some()
                        && message.cleanup_confirmed.is_some()
                        && message.epoch_token.is_some()))
        }
        _ => false,
    }
}

#[cfg(unix)]
fn control_line_uses_product_fields(line: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(line) else {
        return true;
    };
    let Some(object) = value.as_object() else {
        return true;
    };
    const PRODUCT_FIELDS: &[&str] = &[
        "protocol_version",
        "binding_token",
        "epoch_token",
        "target_identity",
        "sensor_ack",
        "terminal_status",
        "target_identity_verified",
        "product_hook_ready",
    ];
    object
        .keys()
        .any(|key| PRODUCT_FIELDS.contains(&key.as_str()))
}

#[cfg(unix)]
fn spawn_control_reader(
    stream: std::os::unix::net::UnixStream,
    run_id: String,
    product_mode: bool,
) -> std::sync::mpsc::Receiver<ControlEvent> {
    use std::os::unix::net::UnixStream;
    let message_limit = if product_mode {
        MAX_PRODUCT_CONTROL_MESSAGES
    } else {
        MAX_ADAPTER_CONTROL_MESSAGES
    };
    let (sender, receiver) = std::sync::mpsc::sync_channel(message_limit);
    let spawn_error = sender.clone();
    let spawned = thread::Builder::new()
        .name("tw-frida-control".into())
        .spawn(move || {
            let cloned: std::io::Result<UnixStream> = stream.try_clone();
            let Ok(read_stream) = cloned else {
                let _ = sender.send(ControlEvent::Error);
                return;
            };
            let mut reader = BufReader::new(read_stream);
            let mut total = 0usize;
            let mut legacy_total = 0usize;
            let mut messages = 0usize;
            loop {
                let frame_limit = if product_mode {
                    MAX_PRODUCT_CONTROL_FRAME_BYTES
                } else {
                    MAX_ADAPTER_CONTROL_FRAME_BYTES
                };
                match read_bounded_line(&mut reader, frame_limit - 1) {
                    Ok(Some(line)) => {
                        total = total.saturating_add(line.len() + 1);
                        messages += 1;
                        let total_limit = if product_mode {
                            MAX_PRODUCT_CONTROL_TOTAL_BYTES
                        } else {
                            MAX_ADAPTER_CONTROL_TOTAL_BYTES
                        };
                        if total > total_limit || messages > message_limit {
                            let _ = sender.send(ControlEvent::Error);
                            break;
                        }
                        match serde_json::from_slice::<ControlMessage>(&line) {
                            Ok(message) if message.run_id == run_id => {
                                let within_bound = if product_mode {
                                    message.protocol_version == Some(2)
                                        && line.len() < MAX_PRODUCT_CONTROL_FRAME_BYTES
                                        && product_control_shape_is_valid(&line, &message)
                                } else {
                                    legacy_total = legacy_total.saturating_add(line.len() + 1);
                                    message.protocol_version.is_none()
                                        && !control_line_uses_product_fields(&line)
                                        && line.len() < MAX_ADAPTER_CONTROL_FRAME_BYTES
                                        && legacy_total <= MAX_ADAPTER_CONTROL_TOTAL_BYTES
                                };
                                if !within_bound {
                                    let _ = sender.send(ControlEvent::Error);
                                    break;
                                }
                                if sender
                                    .send(ControlEvent::Message(Box::new(message)))
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            _ => {
                                let _ = sender.send(ControlEvent::Error);
                                break;
                            }
                        }
                    }
                    Ok(None) => {
                        let _ = sender.send(ControlEvent::Closed);
                        break;
                    }
                    Err(_) => {
                        let _ = sender.send(ControlEvent::Error);
                        break;
                    }
                }
            }
        });
    if spawned.is_err() {
        let _ = spawn_error.send(ControlEvent::Error);
    }
    receiver
}

#[cfg(unix)]
fn spawn_stdout_reader(
    stdout: impl Read + Send + 'static,
    queue: Arc<FrameQueue>,
    done: Arc<AtomicBool>,
    reader_error: Arc<Mutex<Option<CaptureFailureCode>>>,
) {
    let spawn_error = reader_error.clone();
    let spawn_done = done.clone();
    let spawn_queue = queue.clone();
    let spawned = thread::Builder::new()
        .name("tw-frida-stdout".into())
        .spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                match read_bounded_line(&mut reader, MAX_ADAPTER_LINE_BYTES) {
                    Ok(Some(frame)) => {
                        if frame.is_empty() {
                            continue;
                        }
                        if queue.push(frame, || false).is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(read_error) => {
                        if let Ok(mut error) = reader_error.lock() {
                            *error = Some(match read_error {
                                FrameReadError::TooLong => {
                                    CaptureFailureCode::CollectorFrameTooLarge
                                }
                                FrameReadError::Io => CaptureFailureCode::QueueReaderFailed,
                            });
                        }
                        break;
                    }
                }
            }
            done.store(true, Ordering::SeqCst);
            queue.changed.notify_all();
        });
    if spawned.is_err() {
        if let Ok(mut error) = spawn_error.lock() {
            *error = Some(CaptureFailureCode::QueueReaderFailed);
        }
        spawn_done.store(true, Ordering::SeqCst);
        spawn_queue.close();
    }
}

#[cfg(unix)]
fn spawn_stderr_reader(
    mut stderr: impl Read + Send + 'static,
    tail: Arc<Mutex<StderrTail>>,
    done: Arc<AtomicBool>,
    reader_error: Arc<Mutex<Option<CaptureFailureCode>>>,
) {
    let spawn_done = done.clone();
    let spawn_error = reader_error.clone();
    let spawned = thread::Builder::new()
        .name("tw-frida-stderr".into())
        .spawn(move || {
            let mut chunk = [0u8; READ_CHUNK_BYTES];
            loop {
                match stderr.read(&mut chunk) {
                    Ok(0) => break,
                    Err(_) => {
                        if let Ok(mut error) = reader_error.lock() {
                            *error = Some(CaptureFailureCode::QueueReaderFailed);
                        }
                        break;
                    }
                    Ok(count) => {
                        if let Ok(mut tail) = tail.lock() {
                            tail.push(&chunk[..count]);
                        }
                    }
                }
            }
            done.store(true, Ordering::SeqCst);
        });
    if spawned.is_err() {
        if let Ok(mut error) = spawn_error.lock() {
            *error = Some(CaptureFailureCode::QueueReaderFailed);
        }
        spawn_done.store(true, Ordering::SeqCst);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::sync::atomic::AtomicU64;

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Assets(PathBuf);

    impl Assets {
        fn new(script: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "traceweaver-frida-supervisor-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).unwrap();
            std::fs::write(path.join("target"), b"fixture").unwrap();
            std::fs::write(path.join("agent.js"), b"// fixture").unwrap();
            std::fs::write(path.join("bridge.py"), script).unwrap();
            Self(path)
        }

        fn request(&self) -> FridaCaptureRequest {
            FridaCaptureRequest {
                target: self.0.join("target"),
                agent: self.0.join("agent.js"),
                target_sha256: "a".repeat(64),
                run_id: "run-supervisor-test".into(),
            }
        }

        fn adapter(&self) -> FridaAdapter {
            FridaAdapter {
                backend: crate::PythonBridgeBackend {
                    python: "python3".into(),
                    bridge: self.0.join("bridge.py"),
                },
            }
        }
    }

    impl Drop for Assets {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn bridge_script(crashed: bool, collector: &str) -> String {
        let crashed = if crashed { "True" } else { "False" };
        format!(
            r#"import json,socket,sys
c=socket.socket(fileno=3)
run=sys.argv[sys.argv.index('--run-id')+1]
def send(m):
 m['run_id']=run
 c.sendall(json.dumps(m,separators=(',',':')).encode()+bytes([10]))
send({{'type':'ready','pid':42,'session_id':'s','target_exit':'unknown'}})
sys.stdout.write({collector:?})
sys.stdout.flush()
send({{'type':'finished','pid':42,'session_id':'s','detached':True,'crashed':{crashed},'reason':'process-terminated','target_exit':'confirmed','cleanup_confirmed':True}})
"#
        )
    }

    #[test]
    fn supervised_stream_hands_raw_frame_to_the_real_ingestor() {
        let assets = Assets::new(&bridge_script(
            false,
            "{\"protocol_version\":2,\"message_type\":\"traceweaver.event\",\"payload\":{\"event_type\":\"session_started\",\"sequence\":1,\"observed_at\":\"2026-09-15T12:00:00Z\",\"agent_version\":\"test\",\"process_id\":42,\"executable_path\":\"fixture\"}}",
        ));
        let mut ingestor = tw_ingest::Ingestor::new("run-supervisor-test");
        let mut records = Vec::new();
        let report = assets
            .adapter()
            .capture_stream(&assets.request(), |frame| {
                records.extend(ingestor.ingest(frame));
                Ok(())
            })
            .unwrap();
        assert_eq!(report.frame_count, 1);
        assert_eq!(records.len(), 1);
    }

    #[test]
    fn target_path_is_passed_as_one_structured_argument_without_shell_parsing() {
        let assets = Assets::new("");
        let target = assets.0.join("fixture ; touch marker");
        std::fs::write(&target, b"fixture").unwrap();
        let expected = format!("{target:?}");
        let script = format!(
            r#"import json,socket,sys
c=socket.socket(fileno=3)
run=sys.argv[sys.argv.index('--run-id')+1]
target=sys.argv[sys.argv.index('--target')+1]
if target != {expected}:
 raise SystemExit(9)
def send(m):
 m['run_id']=run
 c.sendall(json.dumps(m).encode()+bytes([10]))
send({{'type':'ready','pid':42,'session_id':'s','target_exit':'unknown'}})
send({{'type':'finished','pid':42,'session_id':'s','detached':True,'crashed':False,'reason':'process-terminated','target_exit':'confirmed','cleanup_confirmed':True}})
"#
        );
        std::fs::write(assets.0.join("bridge.py"), script).unwrap();
        let mut request = assets.request();
        request.target = target;
        let report = assets
            .adapter()
            .capture_stream(&request, |_| Ok(()))
            .unwrap();
        assert_eq!(report.bridge_exit_code, Some(0));
    }

    #[test]
    fn pull_handle_requires_drain_before_success() {
        let frame = "{\"protocol_version\":2,\"message_type\":\"traceweaver.event\",\"payload\":{\"event_type\":\"session_started\",\"sequence\":1,\"observed_at\":\"2026-09-15T12:00:00Z\",\"agent_version\":\"test\",\"process_id\":42,\"executable_path\":\"fixture\"}}\n";
        let assets = Assets::new(&bridge_script(false, frame));
        let mut pull = assets.adapter().capture_pull(&assets.request()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !pull.output.is_closed() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            pull.wait().unwrap_err().code,
            CaptureFailureCode::UndrainedFrames
        );
        assert!(pull.next_frame(Duration::from_secs(1)).unwrap().is_some());
        assert!(pull.next_frame(Duration::from_secs(1)).unwrap().is_none());
        assert_eq!(pull.wait().unwrap().frame_count, 1);
    }

    #[test]
    fn pull_readiness_comes_from_control_ready_not_early_sensor_frames() {
        let frame = r#"{"protocol_version":2,"message_type":"traceweaver.event","payload":{"event_type":"session_started","sequence":1,"observed_at":"2026-09-15T12:00:00Z","agent_version":"test","process_id":42,"executable_path":"fixture"}}"#;
        let script = format!(
            r#"import json,socket,sys,time
c=socket.socket(fileno=3)
run=sys.argv[sys.argv.index('--run-id')+1]
sys.stdout.write({frame:?}+chr(10)); sys.stdout.flush()
time.sleep(0.2)
def send(m):
 m['run_id']=run
 c.sendall(json.dumps(m).encode()+bytes([10]))
send({{'type':'ready','pid':42,'session_id':'s','target_exit':'unknown'}})
send({{'type':'finished','pid':42,'session_id':'s','detached':True,'crashed':False,'reason':'process-terminated','target_exit':'confirmed','cleanup_confirmed':True}})
"#
        );
        let assets = Assets::new(&script);
        let mut pull = assets.adapter().capture_pull(&assets.request()).unwrap();
        assert_eq!(
            pull.wait_ready(Duration::from_millis(30)).unwrap_err().code,
            CaptureFailureCode::PollTimeout
        );
        pull.wait_ready(Duration::from_secs(2)).unwrap();
        let received = pull.next_frame(Duration::from_secs(1)).unwrap().unwrap();
        assert_eq!(received, frame.as_bytes());
        assert!(pull.next_frame(Duration::from_secs(1)).unwrap().is_none());
        assert_eq!(pull.wait().unwrap().frame_count, 1);
    }

    #[test]
    fn pull_handle_rejects_combined_queue_below_minimum_capacity() {
        let assets = Assets::new("");
        let limits = AdapterLimits {
            queue_frames: 1,
            ..AdapterLimits::default()
        };
        assert_eq!(
            assets
                .adapter()
                .capture_pull_with_limits(&assets.request(), &limits)
                .err()
                .unwrap()
                .code,
            CaptureFailureCode::InvalidLimits
        );
    }

    #[test]
    fn pull_queue_backpressure_is_aborted_by_capture_deadline() {
        let script = r#"import json,socket,sys,time
c=socket.socket(fileno=3)
run=sys.argv[sys.argv.index('--run-id')+1]
c.sendall(json.dumps({'type':'ready','run_id':run,'pid':42,'session_id':'s','target_exit':'unknown'}).encode()+bytes([10]))
for seq in range(1,10):
 sys.stdout.buffer.write(json.dumps({'protocol_version':2,'message_type':'traceweaver.event','payload':{'event_type':'session_started','sequence':seq,'observed_at':'2026-09-15T12:00:00Z','agent_version':'test','process_id':42,'executable_path':'fixture'}}).encode()+bytes([10]))
sys.stdout.flush()
time.sleep(30)
"#;
        let assets = Assets::new(script);
        let limits = AdapterLimits {
            capture_timeout: Duration::from_millis(100),
            shutdown_grace: Duration::from_millis(100),
            queue_frames: 2,
            queue_bytes: MAX_ADAPTER_LINE_BYTES * 2,
            ..AdapterLimits::default()
        };
        let mut pull = assets
            .adapter()
            .capture_pull_with_limits(&assets.request(), &limits)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !pull.output.is_closed() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            pull.output.is_closed(),
            "deadline failed to release blocked pull producer"
        );
        while pull.next_frame(Duration::from_millis(5)).unwrap().is_some() {}
        let error = pull.wait().unwrap_err();
        assert_eq!(error.code, CaptureFailureCode::CaptureTimeout);
        assert!(error.bridge_forced_kill);
    }

    #[test]
    fn supervised_stream_does_not_treat_crashed_detach_as_success() {
        let assets = Assets::new(&bridge_script(true, ""));
        let error = assets
            .adapter()
            .capture_stream(&assets.request(), |_| Ok(()))
            .unwrap_err();
        assert_eq!(error.code, CaptureFailureCode::TargetCrashed);
        assert_eq!(error.target_cleanup_confirmed, Some(true));
    }

    #[test]
    fn malformed_and_invalid_utf8_frames_reach_the_real_ingestor_unchanged() {
        let script = r#"import json,socket,sys
c=socket.socket(fileno=3)
run=sys.argv[sys.argv.index('--run-id')+1]
def send(m):
 m['run_id']=run
 c.sendall(json.dumps(m).encode()+bytes([10]))
send({'type':'ready','pid':42,'session_id':'s','target_exit':'unknown'})
sys.stdout.buffer.write(b'not-json'+bytes([10,255,10]))
send({'type':'finished','pid':42,'session_id':'s','detached':True,'crashed':False,'reason':'process-terminated','target_exit':'confirmed','cleanup_confirmed':True})
"#;
        let assets = Assets::new(script);
        let mut ingestor = tw_ingest::Ingestor::new("run-supervisor-test");
        let mut raw = Vec::new();
        let mut records = Vec::new();
        let report = assets
            .adapter()
            .capture_stream(&assets.request(), |frame| {
                raw.push(frame.to_vec());
                records.extend(ingestor.ingest(frame));
                Ok(())
            })
            .unwrap();
        assert_eq!(report.frame_count, 2);
        assert_eq!(raw, vec![b"not-json".to_vec(), vec![0xff]]);
        assert_eq!(records.len(), 2);
    }

    #[test]
    fn final_unterminated_frame_is_handed_to_ingestor_for_diagnostics() {
        let assets = Assets::new(&bridge_script(false, "not-json"));
        let mut ingestor = tw_ingest::Ingestor::new("run-supervisor-test");
        let mut raw = Vec::new();
        let report = assets
            .adapter()
            .capture_stream(&assets.request(), |frame| {
                raw.push(frame.to_vec());
                let records = ingestor.ingest(frame);
                assert!(matches!(
                    records.first(),
                    Some(tw_core::TraceRecord::Diagnostic(diagnostic))
                        if diagnostic.code == "malformed_json"
                ));
                Ok(())
            })
            .unwrap();
        assert_eq!(report.frame_count, 1);
        assert_eq!(raw, vec![b"not-json".to_vec()]);
    }

    #[test]
    fn oversized_frame_fails_without_forwarding_a_truncated_prefix() {
        let script = r#"import json,socket,sys
c=socket.socket(fileno=3)
run=sys.argv[sys.argv.index('--run-id')+1]
c.sendall(json.dumps({'type':'ready','run_id':run,'pid':42,'session_id':'s','target_exit':'unknown'}).encode()+bytes([10]))
sys.stdout.buffer.write(b'x'*(16384+1)+bytes([10]))
sys.stdout.flush()
c.recv(512)
"#;
        let assets = Assets::new(script);
        let mut forwarded = 0usize;
        let error = assets
            .adapter()
            .capture_stream(&assets.request(), |frame| {
                forwarded += frame.len();
                Ok(())
            })
            .unwrap_err();
        assert_eq!(error.code, CaptureFailureCode::CollectorFrameTooLarge);
        assert_eq!(forwarded, 0);
    }

    #[test]
    fn frida_import_failure_has_a_safe_stage_category() {
        let script = r#"import json,socket,sys
c=socket.socket(fileno=3)
run=sys.argv[sys.argv.index('--run-id')+1]
c.sendall(json.dumps({'type':'failed','run_id':run,'stage':'frida_import'}).encode()+bytes([10]))
"#;
        let assets = Assets::new(script);
        let limits = AdapterLimits {
            shutdown_grace: Duration::from_millis(100),
            ..AdapterLimits::default()
        };
        let error = assets
            .adapter()
            .capture_stream_with_limits(&assets.request(), &limits, |_| Ok(()))
            .unwrap_err();
        assert_eq!(error.code, CaptureFailureCode::FridaUnavailable);
    }

    #[test]
    fn bridge_eof_without_readiness_is_not_an_empty_success() {
        let assets = Assets::new("pass\n");
        let limits = AdapterLimits {
            startup_timeout: Duration::from_millis(300),
            shutdown_grace: Duration::from_millis(100),
            ..AdapterLimits::default()
        };
        let error = assets
            .adapter()
            .capture_stream_with_limits(&assets.request(), &limits, |_| Ok(()))
            .unwrap_err();
        assert_eq!(error.code, CaptureFailureCode::MissingReadiness);
    }

    #[test]
    fn startup_timeout_terminates_a_hung_bridge() {
        let assets = Assets::new("import time\ntime.sleep(30)\n");
        let limits = AdapterLimits {
            startup_timeout: Duration::from_millis(100),
            shutdown_grace: Duration::from_millis(100),
            ..AdapterLimits::default()
        };
        let error = assets
            .adapter()
            .capture_stream_with_limits(&assets.request(), &limits, |_| Ok(()))
            .unwrap_err();
        assert_eq!(error.code, CaptureFailureCode::StartupTimeout);
        assert!(error.bridge_forced_kill);
    }

    #[test]
    fn nonzero_bridge_exit_is_failure_even_after_valid_terminal_message() {
        let script = r#"import json,socket,sys
c=socket.socket(fileno=3)
run=sys.argv[sys.argv.index('--run-id')+1]
def send(m):
 m['run_id']=run
 c.sendall(json.dumps(m).encode()+bytes([10]))
send({'type':'ready','pid':42,'session_id':'s','target_exit':'unknown'})
send({'type':'finished','pid':42,'session_id':'s','detached':True,'crashed':False,'reason':'process-terminated','target_exit':'confirmed','cleanup_confirmed':True})
sys.exit(7)
"#;
        let assets = Assets::new(script);
        let error = assets
            .adapter()
            .capture_stream(&assets.request(), |_| Ok(()))
            .unwrap_err();
        assert_eq!(error.code, CaptureFailureCode::BridgeFailed);
        assert_eq!(error.bridge_exit_code, Some(7));
    }

    #[test]
    fn mismatched_control_identity_is_rejected() {
        let script = r#"import json,socket
c=socket.socket(fileno=3)
c.sendall(json.dumps({'type':'ready','run_id':'other','pid':42,'session_id':'s','target_exit':'unknown'}).encode()+bytes([10]))
"#;
        let assets = Assets::new(script);
        let limits = AdapterLimits {
            startup_timeout: Duration::from_millis(500),
            shutdown_grace: Duration::from_millis(100),
            ..AdapterLimits::default()
        };
        let error = assets
            .adapter()
            .capture_stream_with_limits(&assets.request(), &limits, |_| Ok(()))
            .unwrap_err();
        assert_eq!(error.code, CaptureFailureCode::ControlProtocol);
    }

    #[test]
    fn dropping_pull_handle_requests_owned_bridge_cleanup() {
        let marker = std::env::temp_dir().join(format!(
            "traceweaver-frida-pull-drop-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let script = format!(
            r#"import json,socket,sys
c=socket.socket(fileno=3)
run=sys.argv[sys.argv.index('--run-id')+1]
c.sendall(json.dumps({{'type':'ready','run_id':run,'pid':42,'session_id':'s','target_exit':'unknown'}}).encode()+bytes([10]))
c.recv(512)
open({marker:?},'w').write('stopped')
"#
        );
        let assets = Assets::new(&script);
        {
            let pull = assets.adapter().capture_pull(&assets.request()).unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            while !pull.output.is_closed() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
            assert!(!pull.output.is_closed());
            drop(pull);
        }
        assert!(marker.exists());
        let _ = std::fs::remove_file(marker);
    }

    #[test]
    fn stderr_is_continuously_drained_and_only_a_bounded_tail_is_retained() {
        let script = r#"import json,socket,sys
c=socket.socket(fileno=3)
run=sys.argv[sys.argv.index('--run-id')+1]
def send(m):
 m['run_id']=run
 c.sendall(json.dumps(m).encode()+bytes([10]))
send({'type':'ready','pid':42,'session_id':'s','target_exit':'unknown'})
sys.stderr.write('x'*200000)
sys.stderr.flush()
sys.stdout.buffer.write(b'frame'+bytes([10]))
send({'type':'finished','pid':42,'session_id':'s','detached':True,'crashed':False,'reason':'process-terminated','target_exit':'confirmed','cleanup_confirmed':True})
"#;
        let assets = Assets::new(script);
        let limits = AdapterLimits {
            stderr_tail_bytes: 16,
            ..AdapterLimits::default()
        };
        let report = assets
            .adapter()
            .capture_stream_with_limits(&assets.request(), &limits, |_| Ok(()))
            .unwrap();
        assert_eq!(report.diagnostics.stderr_bytes_seen, 200000);
        assert_eq!(report.diagnostics.stderr_tail.len(), 16);
        assert_eq!(report.diagnostics.stderr_bytes_omitted, 199984);
    }

    #[test]
    fn stderr_omitted_count_includes_bytes_hidden_by_display_excerpt() {
        let mut tail = StderrTail {
            limit: MAX_ADAPTER_STDERR_TAIL_BYTES,
            ..StderrTail::default()
        };
        tail.push(&vec![b'x'; 1000]);
        let diagnostics = tail.diagnostics();
        assert_eq!(diagnostics.stderr_tail.len(), 512);
        assert_eq!(diagnostics.stderr_bytes_omitted, 488);
    }

    #[test]
    fn stderr_diagnostics_escape_control_and_non_ascii_bytes_with_bounded_counts() {
        let mut tail = StderrTail {
            limit: MAX_ADAPTER_STDERR_TAIL_BYTES,
            ..StderrTail::default()
        };
        let mut input = vec![b'x'; 600];
        input.extend_from_slice(b"\x1b[31m printable\n");
        input.extend_from_slice("\u{202e}\u{00e9}".as_bytes());
        input.extend_from_slice(b" end");
        tail.push(&input);

        let diagnostics = tail.diagnostics();
        assert!(diagnostics.stderr_tail.is_ascii());
        assert!(diagnostics
            .stderr_tail
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' '));
        assert!(diagnostics
            .stderr_tail
            .contains(r"\x1b[31m printable\x0a\xe2\x80\xae\xc3\xa9 end"));
        assert_eq!(diagnostics.stderr_bytes_seen, input.len() as u64);
        assert_eq!(
            diagnostics.stderr_bytes_omitted,
            input.len().saturating_sub(512) as u64
        );
    }

    fn product_config_for_status_tests() -> ProductExecutionConfig {
        ProductExecutionConfig {
            schema_version: 1,
            profile_name: tw_core::capture_profile::SELECTED_CALLS_PROFILE_NAME.into(),
            profile_version: tw_core::capture_profile::SELECTED_CALLS_PROFILE_VERSION,
            profile_schema_version: tw_core::capture_profile::SELECTED_CALLS_PROFILE_SCHEMA_VERSION,
            profile_definition_sha256: "a".repeat(64),
            executable_path: "/tmp/target-fixture".into(),
            target_sha256: "b".repeat(64),
            object: ProductObjectIdentity {
                device: 1,
                inode: 2,
                size: 3,
                mode: 0o100500,
                uid: 1000,
                mtime_seconds: 1,
                mtime_nanoseconds: 0,
                ctime_seconds: 1,
                ctime_nanoseconds: 0,
            },
            export_name: "selected_call".into(),
            abi: "sysv64-u64-u32".into(),
            elf_type: "et_dyn_pie".into(),
            module_offset_hex: "1234".into(),
            literal_arguments: Vec::new(),
            duration_seconds: 60,
            bridge_sha256: "c".repeat(64),
            sensor_sha256: "d".repeat(64),
        }
    }

    fn status_test_identity() -> SpawnedTargetIdentity {
        SpawnedTargetIdentity {
            pid: 4242,
            ppid: 12,
            start_time: 9876,
            target_sha256: "b".repeat(64),
            runtime_main_path: "/tmp/canonical-target".into(),
        }
    }

    fn product_target_bound_json(path: &str, run_id: &str) -> serde_json::Value {
        serde_json::json!({
            "type": "target_bound",
            "run_id": run_id,
            "protocol_version": 2,
            "pid": 42,
            "binding_token": "abcdef0123456789abcdef0123456789",
            "target_identity": {
                "pid": 42,
                "ppid": 12,
                "start_time": 9876,
                "target_sha256": "b".repeat(64),
                "runtime_main_path": path,
            },
        })
    }

    #[cfg(unix)]
    fn product_epoch_started_json(path: &str, run_id: &str) -> serde_json::Value {
        serde_json::json!({
            "type": "epoch_started",
            "run_id": run_id,
            "protocol_version": 2,
            "pid": 42,
            "binding_token": "abcdef0123456789abcdef0123456789",
            "epoch_token": "0123456789abcdef0123456789abcdef",
            "sensor_ack": {
                "status": "ready",
                "export_name": "selected_call",
                "abi": "sysv64-u64-u32",
                "target_sha256": "b".repeat(64),
                "module_path": path,
                "module_base": "0x700000",
                "module_size": 65536,
                "hook_address": "0x701234",
            },
        })
    }

    #[test]
    fn product_control_bounds_accept_a_maximum_legal_escaped_path() {
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let path = format!(
            "/{}",
            (0..15)
                .map(|_| format!("{}/", "\u{1}".repeat(255)))
                .collect::<String>()
                + &"\u{1}".repeat(254)
        );
        assert_eq!(path.len(), 4095);
        let run_id = "max-path";
        let binding = serde_json::to_vec(&product_target_bound_json(&path, run_id)).unwrap();
        let epoch = serde_json::to_vec(&product_epoch_started_json(&path, run_id)).unwrap();
        let ready = serde_json::to_vec(&serde_json::json!({
            "type": "ready", "run_id": run_id, "protocol_version": 2,
            "pid": 42, "session_id": "s", "target_exit": "unknown",
            "target_identity_verified": true, "product_hook_ready": true,
            "binding_token": "abcdef0123456789abcdef0123456789",
            "epoch_token": "0123456789abcdef0123456789abcdef",
        }))
        .unwrap();
        let finished = serde_json::to_vec(&serde_json::json!({
            "type": "finished", "run_id": run_id, "protocol_version": 2,
            "pid": 42, "session_id": "s", "detached": true,
            "crashed": false, "reason": "done", "target_exit": "confirmed",
            "cleanup_confirmed": true,
            "binding_token": "abcdef0123456789abcdef0123456789",
            "epoch_token": "0123456789abcdef0123456789abcdef",
            "terminal_status": null,
        }))
        .unwrap();
        let lines = [binding, epoch, ready, finished];
        let total = lines.iter().map(|line| line.len() + 1).sum::<usize>();
        assert!(lines
            .iter()
            .all(|line| line.len() < MAX_PRODUCT_CONTROL_FRAME_BYTES));
        assert!(total <= MAX_PRODUCT_CONTROL_TOTAL_BYTES);

        let (mut writer, reader_stream) = UnixStream::pair().unwrap();
        let events = spawn_control_reader(reader_stream, run_id.into(), true);
        for line in lines {
            writer.write_all(&line).unwrap();
            writer.write_all(b"\n").unwrap();
        }
        writer.shutdown(std::net::Shutdown::Write).unwrap();
        for _ in 0..4 {
            assert!(matches!(
                events.recv_timeout(Duration::from_secs(1)).unwrap(),
                ControlEvent::Message(_)
            ));
        }
        assert!(matches!(
            events.recv_timeout(Duration::from_secs(1)).unwrap(),
            ControlEvent::Closed
        ));
    }

    #[test]
    fn product_control_reader_rejects_frame_total_and_message_overruns() {
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let legal_path = format!(
            "/{}",
            (0..15)
                .map(|_| format!("{}/", "\u{1}".repeat(255)))
                .collect::<String>()
                + &"\u{1}".repeat(254)
        );
        let oversized_path = format!("/{}", "\u{1}".repeat(14000));
        let oversized_frame =
            serde_json::to_vec(&product_target_bound_json(&oversized_path, "bounds")).unwrap();
        assert!(oversized_frame.len() + 1 > MAX_PRODUCT_CONTROL_FRAME_BYTES);
        let (mut writer, reader_stream) = UnixStream::pair().unwrap();
        let events = spawn_control_reader(reader_stream, "bounds".into(), true);
        let oversized_write = writer
            .write_all(&oversized_frame)
            .and_then(|()| writer.write_all(b"\n"));
        if let Err(error) = oversized_write {
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        }
        assert!(matches!(
            events.recv_timeout(Duration::from_secs(1)).unwrap(),
            ControlEvent::Error
        ));
        drop(writer);

        let legal_epoch =
            serde_json::to_vec(&product_epoch_started_json(&legal_path, "bounds")).unwrap();
        assert!(legal_epoch.len() < MAX_PRODUCT_CONTROL_FRAME_BYTES);
        assert!((legal_epoch.len() + 1) * 3 > MAX_PRODUCT_CONTROL_TOTAL_BYTES);
        let (mut writer, reader_stream) = UnixStream::pair().unwrap();
        let events = spawn_control_reader(reader_stream, "bounds".into(), true);
        for _ in 0..2 {
            writer.write_all(&legal_epoch).unwrap();
            writer.write_all(b"\n").unwrap();
        }
        assert!(matches!(
            events.recv_timeout(Duration::from_secs(1)).unwrap(),
            ControlEvent::Message(_)
        ));
        assert!(matches!(
            events.recv_timeout(Duration::from_secs(1)).unwrap(),
            ControlEvent::Message(_)
        ));
        let third_write = writer
            .write_all(&legal_epoch)
            .and_then(|()| writer.write_all(b"\n"));
        if let Err(error) = third_write {
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        }
        assert!(matches!(
            events.recv_timeout(Duration::from_secs(1)).unwrap(),
            ControlEvent::Error
        ));
        drop(writer);

        let (mut writer, reader_stream) = UnixStream::pair().unwrap();
        let events = spawn_control_reader(reader_stream, "count".into(), true);
        let message = serde_json::to_vec(&serde_json::json!({
            "type": "failed", "run_id": "count", "protocol_version": 2,
            "stage": "agent_asset",
        }))
        .unwrap();
        for _ in 0..=MAX_PRODUCT_CONTROL_MESSAGES {
            writer.write_all(&message).unwrap();
            writer.write_all(b"\n").unwrap();
        }
        for _ in 0..MAX_PRODUCT_CONTROL_MESSAGES {
            assert!(matches!(
                events.recv_timeout(Duration::from_secs(1)).unwrap(),
                ControlEvent::Message(_)
            ));
        }
        assert!(matches!(
            events.recv_timeout(Duration::from_secs(1)).unwrap(),
            ControlEvent::Error
        ));
    }

    #[test]
    fn generic_v1_failed_rejects_product_fields_even_when_null() {
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let (mut writer, reader_stream) = UnixStream::pair().unwrap();
        let events = spawn_control_reader(reader_stream, "legacy".into(), false);
        let line = serde_json::to_vec(&serde_json::json!({
            "type": "failed",
            "run_id": "legacy",
            "stage": "frida_import",
            "protocol_version": null,
            "binding_token": null,
            "epoch_token": null,
            "target_identity": null,
            "sensor_ack": null,
            "terminal_status": null,
            "target_identity_verified": null,
            "product_hook_ready": null,
        }))
        .unwrap();
        assert!(line.len() < MAX_ADAPTER_CONTROL_FRAME_BYTES);
        writer.write_all(&line).unwrap();
        writer.write_all(b"\n").unwrap();
        assert!(matches!(
            events.recv_timeout(Duration::from_secs(1)).unwrap(),
            ControlEvent::Error
        ));
    }

    fn known_status_proof(raw_status: i32) -> TargetTerminalStatusProof {
        let decoded = decode_target_wait_status(raw_status).expect("test status is valid");
        let (kind, exit_code, signal, core_dumped) = match decoded {
            DecodedTargetWaitStatus::Exited(code) => ("exited", Some(code), None, None),
            DecodedTargetWaitStatus::Signaled {
                signal,
                core_dumped,
            } => ("signaled", None, Some(signal), Some(core_dumped)),
        };
        TargetTerminalStatusProof {
            state: "known".into(),
            provenance: TerminalStatusProvenance::ObservedBeforeCleanupIntent,
            authority: "pidfd_get_info".into(),
            pidfd_binding: "exact_target".into(),
            pid: 4242,
            ppid: 12,
            start_time: 9876,
            pollin_observed: true,
            pollhup_observed: true,
            query_count: 2,
            queries_stable: true,
            requested_mask: PIDFD_INFO_EXIT_MASK,
            query_categories: vec!["ok".into(), "ok".into()],
            returned_masks: vec![Some(PIDFD_INFO_EXIT_MASK); 2],
            raw_statuses: vec![Some(raw_status); 2],
            kind: Some(kind.into()),
            exit_code,
            signal,
            core_dumped,
            unavailable_reason: None,
        }
    }

    #[test]
    fn product_wait_status_decoder_is_strict_and_preserves_all_signals() {
        assert_eq!(
            decode_target_wait_status(0),
            Some(DecodedTargetWaitStatus::Exited(0))
        );
        assert_eq!(
            decode_target_wait_status(37 << 8),
            Some(DecodedTargetWaitStatus::Exited(37))
        );
        assert_eq!(
            decode_target_wait_status(139),
            Some(DecodedTargetWaitStatus::Signaled {
                signal: 11,
                core_dumped: true,
            })
        );
        assert_eq!(
            decode_target_wait_status(139 << 8),
            Some(DecodedTargetWaitStatus::Exited(139))
        );
        assert_eq!(
            decode_target_wait_status(11),
            Some(DecodedTargetWaitStatus::Signaled {
                signal: 11,
                core_dumped: false,
            })
        );
        assert_eq!(
            decode_target_wait_status(15),
            Some(DecodedTargetWaitStatus::Signaled {
                signal: 15,
                core_dumped: false,
            })
        );
        assert_eq!(decode_target_wait_status(-1), None);
        assert_eq!(decode_target_wait_status(0x80), None);
        assert_eq!(decode_target_wait_status(0x7f), None);
        assert_eq!(decode_target_wait_status(0x1_0000), None);
    }

    #[test]
    fn product_terminal_proof_requires_two_stable_exit_valid_queries() {
        let identity = status_test_identity();
        for raw_status in [0, 37 << 8] {
            let proof = known_status_proof(raw_status);
            assert!(validate_terminal_status(&proof, &identity));
            assert_eq!(terminal_status_failure(&proof), None);
        }

        let mut signaled = known_status_proof(11);
        assert!(validate_terminal_status(&signaled, &identity));
        assert_eq!(
            terminal_status_failure(&signaled),
            Some(CaptureFailureCode::TargetCrashed)
        );
        let segv = known_status_proof(139);
        assert!(validate_terminal_status(&segv, &identity));
        assert_eq!(
            terminal_status_failure(&segv),
            Some(CaptureFailureCode::TargetCrashed)
        );
        let exit_139 = known_status_proof(139 << 8);
        assert!(validate_terminal_status(&exit_139, &identity));
        assert_eq!(terminal_status_failure(&exit_139), None);
        let non_segv_signal = known_status_proof(15);
        assert!(validate_terminal_status(&non_segv_signal, &identity));
        assert_eq!(
            terminal_status_failure(&non_segv_signal),
            Some(CaptureFailureCode::TargetCrashed)
        );
        let mut cleanup_signal = known_status_proof(9);
        cleanup_signal.provenance = TerminalStatusProvenance::ObservedAfterCleanupIntent;
        assert!(validate_terminal_status(&cleanup_signal, &identity));
        assert_eq!(terminal_status_failure(&cleanup_signal), None);
        assert_eq!(pre_epoch_terminal_status_failure(&cleanup_signal), None);
        assert_eq!(
            pre_epoch_terminal_status_failure(&known_status_proof(11)),
            Some(CaptureFailureCode::TargetCrashed)
        );
        assert_eq!(
            pre_epoch_terminal_status_failure(&known_status_proof(0)),
            None
        );
        assert_eq!(
            pre_epoch_terminal_status_failure(&known_status_proof(37 << 8)),
            None
        );
        signaled.raw_statuses[1] = Some(15);
        assert!(!validate_terminal_status(&signaled, &identity));

        let mut unavailable = TargetTerminalStatusProof {
            state: "unavailable".into(),
            provenance: TerminalStatusProvenance::ObservedAfterCleanupIntent,
            authority: "pidfd_get_info".into(),
            pidfd_binding: "exact_target".into(),
            pid: identity.pid,
            ppid: identity.ppid,
            start_time: identity.start_time,
            pollin_observed: true,
            pollhup_observed: true,
            query_count: 2,
            queries_stable: true,
            requested_mask: PIDFD_INFO_EXIT_MASK,
            query_categories: vec!["unsupported".into(), "unsupported".into()],
            returned_masks: vec![None, None],
            raw_statuses: vec![None, None],
            kind: None,
            exit_code: None,
            signal: None,
            core_dumped: None,
            unavailable_reason: Some("unsupported".into()),
        };
        assert!(validate_terminal_status(&unavailable, &identity));
        assert_eq!(pre_epoch_terminal_status_failure(&unavailable), None);
        assert_eq!(
            terminal_status_failure(&unavailable),
            Some(CaptureFailureCode::TargetStatusUnavailable)
        );
        unavailable.unavailable_reason = None;
        assert!(!validate_terminal_status(&unavailable, &identity));
        unavailable.unavailable_reason = Some("permission".into());
        assert!(!validate_terminal_status(&unavailable, &identity));
        unavailable.unavailable_reason = Some("unrecognized_reason".into());
        assert!(!validate_terminal_status(&unavailable, &identity));
        let mut unstable_queries = unavailable.clone();
        unstable_queries.query_categories = vec!["unsupported".into(), "permission".into()];
        unstable_queries.queries_stable = false;
        unstable_queries.unavailable_reason = Some("unstable_status".into());
        assert!(validate_terminal_status(&unstable_queries, &identity));
        unstable_queries.unavailable_reason = Some("unsupported".into());
        assert!(!validate_terminal_status(&unstable_queries, &identity));

        let mut missing_exit = known_status_proof(0);
        missing_exit.returned_masks[1] = Some(0);
        assert!(!validate_terminal_status(&missing_exit, &identity));
        let mut wrong_authority = known_status_proof(0);
        wrong_authority.authority = "waitpid".into();
        assert!(!validate_terminal_status(&wrong_authority, &identity));
        let mut wrong_binding = known_status_proof(0);
        wrong_binding.pidfd_binding = "other_process".into();
        assert!(!validate_terminal_status(&wrong_binding, &identity));
        let mut missing_pollin = known_status_proof(0);
        missing_pollin.pollin_observed = false;
        assert!(!validate_terminal_status(&missing_pollin, &identity));
        let mut missing_pollhup = known_status_proof(0);
        missing_pollhup.pollhup_observed = false;
        assert!(!validate_terminal_status(&missing_pollhup, &identity));
        let mut wrong_count = known_status_proof(0);
        wrong_count.query_count = 1;
        assert!(!validate_terminal_status(&wrong_count, &identity));
        let mut mismatched_mask = known_status_proof(0);
        mismatched_mask.returned_masks[1] = Some(PIDFD_INFO_EXIT_MASK | 1);
        assert!(!validate_terminal_status(&mismatched_mask, &identity));
        let mut inconsistent_stability = known_status_proof(0);
        inconsistent_stability.queries_stable = false;
        assert!(!validate_terminal_status(
            &inconsistent_stability,
            &identity
        ));
        let mut wrong_identity = known_status_proof(0);
        wrong_identity.start_time += 1;
        assert!(!validate_terminal_status(&wrong_identity, &identity));
        let mut wrong_decode = known_status_proof(37 << 8);
        wrong_decode.exit_code = Some(0);
        assert!(!validate_terminal_status(&wrong_decode, &identity));
    }

    #[test]
    fn product_durable_proof_hashes_only_supervisor_accepted_facts() {
        let identity = status_test_identity();
        let binding_token = "abcdef0123456789abcdef0123456789".to_owned();
        let epoch_token = "0123456789abcdef0123456789abcdef".to_owned();
        let acknowledgement = ProductSensorAcknowledgement {
            status: "ready".into(),
            export_name: "selected_call".into(),
            abi: "sysv64-u64-u32".into(),
            target_sha256: identity.target_sha256.clone(),
            module_path: identity.runtime_main_path.clone(),
            module_base: "0x700000".into(),
            module_size: 65536,
            hook_address: "0x701234".into(),
        };
        let accepted_ack_bytes = serde_json::to_vec(&acknowledgement).unwrap();
        let ack_sha256 = tw_core::sha256_hex(&accepted_ack_bytes);
        let binding = (binding_token.clone(), identity.clone());
        let epoch = (
            binding_token.clone(),
            epoch_token.clone(),
            identity.clone(),
            ack_sha256.clone(),
        );
        let terminal_status = known_status_proof(37 << 8);
        assert!(validate_terminal_status(&terminal_status, &identity));
        let proof = managed_product_capture_proof(
            Some(&binding),
            Some(&epoch),
            Some(&terminal_status),
            true,
            true,
        )
        .expect("accepted product facts produce a durable proof");
        proof.validate().unwrap();
        assert_eq!(
            proof.target_binding.binding_token_sha256,
            tw_core::sha256_hex(binding_token.as_bytes())
        );
        let epoch_proof = proof.observation_epoch.as_ref().unwrap();
        assert_eq!(
            epoch_proof.epoch_token_sha256,
            tw_core::sha256_hex(epoch_token.as_bytes())
        );
        assert_eq!(epoch_proof.sensor_ack_sha256, ack_sha256);
        assert!(epoch_proof.accepted_before_resume);
        assert_eq!(proof.terminal_status.as_ref().unwrap().exit_code, Some(37));

        let partial = managed_product_capture_proof(Some(&binding), None, None, false, false)
            .expect("accepted binding preserves explicit later unavailability");
        assert_eq!(partial.observation_epoch, None);
        assert_eq!(
            partial.observation_epoch_unavailable_reason,
            Some(tw_core::ManagedProductObservationEpochUnavailableReason::NotAccepted)
        );
        assert_eq!(partial.terminal_status, None);
        assert_eq!(
            partial.terminal_status_unavailable_reason,
            Some(tw_core::ManagedProductTerminalStatusUnavailableReason::ProofNotReceived)
        );
    }

    #[test]
    fn product_epoch_token_and_message_correlation_are_strict() {
        let token = "0123456789abcdef0123456789abcdef";
        let other_token = "f".repeat(32);
        assert!(valid_product_epoch_token(token));
        assert!(!valid_product_epoch_token(
            "0123456789ABCDEF0123456789abcdef"
        ));
        assert!(!valid_product_epoch_token("0123456789abcdef"));
        let binding_token = "abcdef0123456789abcdef0123456789";
        assert!(product_epoch_correlates(
            Some(2),
            Some(binding_token),
            Some(token),
            Some(42),
            42,
            binding_token,
            token
        ));
        assert!(!product_epoch_correlates(
            Some(1),
            Some(binding_token),
            Some(token),
            Some(42),
            42,
            binding_token,
            token
        ));
        assert!(!product_epoch_correlates(
            Some(2),
            Some(binding_token),
            Some(token),
            Some(43),
            42,
            binding_token,
            token
        ));
        assert!(!product_epoch_correlates(
            Some(2),
            Some(binding_token),
            Some(other_token.as_str()),
            Some(42),
            42,
            binding_token,
            token
        ));
        assert!(!product_epoch_correlates(
            Some(2),
            Some(token),
            Some(token),
            Some(42),
            42,
            binding_token,
            token
        ));
        assert!(interrupted_cleanup_is_confirmed(
            Some("confirmed"),
            Some(true)
        ));
        assert!(!interrupted_cleanup_is_confirmed(
            Some("unknown"),
            Some(true)
        ));
        assert!(!interrupted_cleanup_is_confirmed(
            Some("confirmed"),
            Some(false)
        ));
        assert!(!interrupted_cleanup_is_confirmed(None, Some(true)));
    }

    #[test]
    fn product_sensor_ack_must_match_identity_and_selected_module_facts() {
        let identity = status_test_identity();
        let product = product_config_for_status_tests();
        let acknowledgement = ProductSensorAcknowledgement {
            status: "ready".into(),
            export_name: product.export_name.clone(),
            abi: product.abi.clone(),
            target_sha256: product.target_sha256.clone(),
            module_path: identity.runtime_main_path.clone(),
            module_base: "0x700000".into(),
            module_size: 0x10000,
            hook_address: "0x701234".into(),
        };
        assert!(product_sensor_ack_matches(
            &acknowledgement,
            &identity,
            &product
        ));

        // The configured executable path may be a symlink; Sensor reports the
        // canonical live /proc/<pid>/exe path instead.
        assert_ne!(identity.runtime_main_path, product.executable_path);
        let mut configured_symlink_path = acknowledgement.clone();
        configured_symlink_path.module_path = product.executable_path.clone();
        assert!(!product_sensor_ack_matches(
            &configured_symlink_path,
            &identity,
            &product
        ));

        let mut wrong_target = acknowledgement.clone();
        wrong_target.target_sha256 = "e".repeat(64);
        assert!(!product_sensor_ack_matches(
            &wrong_target,
            &identity,
            &product
        ));
        let mut wrong_address = acknowledgement.clone();
        wrong_address.hook_address = "0x701235".into();
        assert!(!product_sensor_ack_matches(
            &wrong_address,
            &identity,
            &product
        ));
    }

    #[test]
    fn product_live_identity_checks_proc_start_time_and_rejects_recycled_identity() {
        use std::os::unix::fs::MetadataExt;

        struct ReapOnDrop(std::process::Child);
        impl Drop for ReapOnDrop {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        // Use a harmless small system executable so the test exercises the
        // positive /proc identity path without the test harness exceeding the
        // product's bounded target size.
        let child = ReapOnDrop(
            std::process::Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .expect("spawn bounded identity fixture"),
        );
        let pid = child.0.id();
        let expected_ppid = std::process::id();
        let (ppid, start_time) = proc_process_identity(pid).expect("current process identity");
        assert_eq!(ppid, expected_ppid);
        assert_eq!(proc_process_identity(pid), Some((ppid, start_time)));
        let runtime_main_path = std::fs::read_link(format!("/proc/{pid}/exe"))
            .unwrap()
            .into_os_string()
            .into_string()
            .unwrap();
        let executable_bytes = std::fs::read(format!("/proc/{pid}/exe")).unwrap();
        let metadata = std::fs::metadata(format!("/proc/{pid}/exe")).unwrap();
        let mut product = product_config_for_status_tests();
        product.executable_path = "/bin/sleep".into();
        product.target_sha256 = format!("{:x}", Sha256::digest(&executable_bytes));
        product.object = ProductObjectIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.size(),
            mode: metadata.mode(),
            uid: metadata.uid(),
            mtime_seconds: metadata.mtime(),
            mtime_nanoseconds: metadata.mtime_nsec(),
            ctime_seconds: metadata.ctime(),
            ctime_nanoseconds: metadata.ctime_nsec(),
        };
        let identity = SpawnedTargetIdentity {
            pid,
            ppid,
            start_time,
            target_sha256: product.target_sha256.clone(),
            runtime_main_path: runtime_main_path.clone(),
        };
        assert_ne!(product.executable_path, identity.runtime_main_path);
        assert_eq!(proc_process_identity(pid), Some((ppid, start_time)));
        assert_eq!(identity.target_sha256, product.target_sha256);
        assert_eq!(
            std::fs::read_link(format!("/proc/{pid}/exe"))
                .unwrap()
                .to_str(),
            Some(identity.runtime_main_path.as_str())
        );
        assert!(product_object_metadata_matches(&metadata, &product.object));
        assert_eq!(metadata.len(), executable_bytes.len() as u64);
        assert_eq!(
            format!("{:x}", Sha256::digest(&executable_bytes)),
            product.target_sha256
        );
        assert!(live_target_identity_matches(ppid, &identity, &product));
        let mut wrong_configured_object = product.clone();
        wrong_configured_object.object.inode += 1;
        assert!(!live_target_identity_matches(
            ppid,
            &identity,
            &wrong_configured_object
        ));
        let mut recycled = identity.clone();
        recycled.start_time += 1;
        assert_ne!(
            proc_process_identity(pid),
            Some((recycled.ppid, recycled.start_time))
        );
        assert!(!live_target_identity_matches(ppid, &recycled, &product));

        let mut wrong_pid = identity.clone();
        wrong_pid.pid = expected_ppid;
        assert!(!live_target_identity_matches(ppid, &wrong_pid, &product));

        let mut wrong_executable = identity.clone();
        wrong_executable.runtime_main_path.push_str(".mismatch");
        assert!(!live_target_identity_matches(
            ppid,
            &wrong_executable,
            &product
        ));

        let wrong_sha256 = "e".repeat(64);
        let mut wrong_sha_identity = identity.clone();
        wrong_sha_identity.target_sha256 = wrong_sha256.clone();
        let mut wrong_sha_product = product.clone();
        wrong_sha_product.target_sha256 = wrong_sha256;
        assert!(!live_target_identity_matches(
            ppid,
            &wrong_sha_identity,
            &wrong_sha_product
        ));
    }

    #[test]
    fn watchdog_stops_owned_bridge_while_consumer_callback_is_blocked() {
        use std::sync::mpsc;

        let marker_root = std::env::temp_dir().join(format!(
            "traceweaver-frida-stop-marker-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let script = format!(
            r#"import json,socket,sys
c=socket.socket(fileno=3)
run=sys.argv[sys.argv.index('--run-id')+1]
c.sendall(json.dumps({{'type':'ready','run_id':run,'pid':42,'session_id':'s','target_exit':'unknown'}}).encode()+bytes([10]))
sys.stdout.buffer.write(b'{{}}'+bytes([10]))
sys.stdout.flush()
c.recv(512)
open({marker_root:?},'w').write('stopped')
"#
        );
        let assets = Assets::new(&script);
        let cancellation = CaptureCancellation::default();
        let cancel_copy = cancellation.clone();
        let adapter = assets.adapter();
        let request = assets.request();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            adapter.capture_stream_with_limits_and_cancel(
                &request,
                &AdapterLimits::default(),
                &cancel_copy,
                |_| {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Ok(())
                },
            )
        });
        entered_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        cancellation.cancel();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !marker_root.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            marker_root.exists(),
            "watchdog did not send stop independently"
        );
        release_tx.send(()).unwrap();
        let error = worker.join().unwrap().unwrap_err();
        assert_eq!(error.code, CaptureFailureCode::Cancelled);
        let _ = std::fs::remove_file(marker_root);
    }

    #[test]
    fn watchdog_thread_start_failure_fails_before_callback_and_stops_bridge() {
        fn reject_watchdog(_: WatchdogTask) -> std::io::Result<thread::JoinHandle<()>> {
            Err(std::io::Error::other("injected watchdog spawn failure"))
        }

        let marker = std::env::temp_dir().join(format!(
            "traceweaver-frida-watchdog-failure-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let script = format!(
            r#"import json,socket,sys
c=socket.socket(fileno=3)
run=sys.argv[sys.argv.index('--run-id')+1]
c.sendall(json.dumps({{'type':'ready','run_id':run,'pid':42,'session_id':'s','target_exit':'unknown'}}).encode()+bytes([10]))
c.recv(512)
open({marker:?},'w').write('stopped')
"#
        );
        let assets = Assets::new(&script);
        let limits = AdapterLimits {
            shutdown_grace: Duration::from_millis(500),
            ..AdapterLimits::default()
        };
        let mut callback_count = 0;
        let error = assets
            .adapter()
            .capture_with_watchdog_spawner(
                &assets.request(),
                &limits,
                &mut |_| {
                    callback_count += 1;
                    Ok(())
                },
                reject_watchdog,
            )
            .unwrap_err();
        assert_eq!(error.code, CaptureFailureCode::WatchdogStartFailed);
        assert_eq!(callback_count, 0);
        assert!(marker.exists(), "failed startup did not stop the child");
        let _ = std::fs::remove_file(marker);
    }

    #[test]
    #[ignore = "requires the local Frida Python environment and existing benign dynamic-loading fixture"]
    fn real_frida_supervises_existing_benign_dynamic_loading_fixture() {
        let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let workspace = workspace.canonicalize().unwrap();
        let target = workspace.join("target/debug/tw-test-dynamic-loading");
        let agent = workspace.join("integrations/frida/agent/traceweaver-agent.js");
        let bridge = workspace.join("integrations/frida/bridge.py");
        let python = std::env::var_os("TRACEWEAVER_FRIDA_PYTHON")
            .map(PathBuf::from)
            .unwrap_or_else(|| workspace.join(".venv/bin/python"));
        assert!(std::fs::metadata(&target).unwrap().len() <= 6 * 1024 * 1024);
        let bytes = std::fs::read(&target).unwrap();
        let target_sha256 = format!("{:x}", Sha256::digest(&bytes));
        let request = FridaCaptureRequest {
            target,
            agent,
            target_sha256,
            run_id: "run-real-frida-smoke".into(),
        };
        let adapter = FridaAdapter {
            backend: crate::PythonBridgeBackend {
                python: python.to_string_lossy().into_owned(),
                bridge,
            },
        };
        let mut ingestor = tw_ingest::Ingestor::new(&request.run_id);
        let mut selected_calls = 0usize;
        let mut pull = adapter.capture_pull(&request).unwrap();
        loop {
            match pull.next_frame(Duration::from_millis(250)) {
                Ok(Some(frame)) => {
                    for record in ingestor.ingest(&frame) {
                        if matches!(record, tw_core::TraceRecord::CallObservation(_)) {
                            selected_calls += 1;
                        }
                    }
                }
                Ok(None) => break,
                Err(error) if error.code == CaptureFailureCode::PollTimeout => continue,
                Err(error) => panic!("real Frida stream failed: {error}"),
            }
        }
        let report = pull.wait().unwrap();
        assert!(report.cleanup_confirmed);
        assert!(report.bridge_exit_code.is_some());
        assert!(report.frame_count > 0);
        assert!(
            selected_calls > 0,
            "fixture emitted no validated selected-call records"
        );
    }
}
