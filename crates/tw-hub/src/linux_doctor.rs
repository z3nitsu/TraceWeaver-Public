//! Bounded, read-only host diagnostics. This is a capability preflight, not
//! capture admission or a compatibility certification.

use serde::Serialize;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use tw_core::CapabilityStatus;
use tw_hub::capture_plan::{probe_python_frida, FridaProbeStatus, FridaRuntimeProbe};

const MAX_OPTION_BYTES: usize = 4096;
const MAX_OS_RELEASE_BYTES: usize = 8 * 1024;
const MAX_PROC_FILE_BYTES: usize = 1024 * 1024;
const LINUX_SUPPORT_MANIFEST_VERSION: u32 = 1;
#[cfg(test)]
const LINUX_SUPPORT_MANIFEST: &str = include_str!("../../../docs/linux-support.json");

#[derive(Clone, Debug, PartialEq, Eq)]
struct DoctorOptions {
    python: PathBuf,
    format: OutputFormat,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EnvironmentFacts {
    linux: bool,
    distro_id: Option<String>,
    distro_version_id: Option<String>,
    distro_pretty_name: Option<String>,
    kernel_release: Option<String>,
    architecture: String,
    libc_family: &'static str,
    root_filesystem_type: Option<String>,
    yama_ptrace_scope: Option<u8>,
    seccomp_mode: Option<u8>,
    running_as_root: bool,
}

#[derive(Clone, Debug, Serialize)]
struct DoctorReport {
    schema_version: u32,
    support_manifest_version: u32,
    environment: EnvironmentReport,
    runtime: RuntimeReport,
    selected_calls_v1: SelectedCallsReport,
    limits: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
struct EnvironmentReport {
    linux: bool,
    distribution_id: Option<String>,
    distribution_version_id: Option<String>,
    distribution_pretty_name: Option<String>,
    kernel_release: Option<String>,
    architecture: String,
    libc_family: &'static str,
    libc_qualification: &'static str,
    root_filesystem_type: Option<String>,
    filesystem_feature_qualification: &'static str,
    security_policy: SecurityPolicyReport,
}

#[derive(Clone, Debug, Serialize)]
struct SecurityPolicyReport {
    running_as_root: bool,
    yama_ptrace_scope: Option<u8>,
    current_process_seccomp_mode: Option<u8>,
    target_instrumentation_permission: &'static str,
}

#[derive(Clone, Debug, Serialize)]
struct RuntimeReport {
    python_frida_probe: &'static str,
    frida_version: Option<String>,
    pidfd_get_info_exit: &'static str,
    ghidra: &'static str,
}

#[derive(Clone, Debug, Serialize)]
struct SelectedCallsReport {
    observed_prerequisites: Vec<&'static str>,
    missing_prerequisites: Vec<&'static str>,
    prerequisite_status: &'static str,
    execution_admission: &'static str,
}

impl DoctorOptions {
    fn parse(args: Vec<String>) -> Result<Self, String> {
        let mut python = None;
        let mut format = None;
        let mut args = args.into_iter();
        while let Some(option) = args.next() {
            let value = args
                .next()
                .ok_or_else(|| format!("{option} requires a value"))?;
            if value.is_empty() || value.len() > MAX_OPTION_BYTES {
                return Err("doctor option value is empty or exceeds 4096 bytes".into());
            }
            match option.as_str() {
                "--python" if python.is_none() => python = Some(PathBuf::from(value)),
                "--format" if format.is_none() => {
                    format = Some(match value.as_str() {
                        "text" => OutputFormat::Text,
                        "json" => OutputFormat::Json,
                        _ => return Err("doctor --format must be text or json".into()),
                    });
                }
                "--python" | "--format" => return Err("duplicate doctor option".into()),
                _ => return Err(format!("unsupported doctor option {option}")),
            }
        }
        Ok(Self {
            python: python.unwrap_or_else(|| PathBuf::from("python3")),
            format: format.unwrap_or(OutputFormat::Text),
        })
    }
}

pub(crate) fn run(args: Vec<String>) -> Result<(), String> {
    if args.len() == 1 && matches!(args[0].as_str(), "--help" | "-h") {
        println!("Usage: tw-hub doctor [--python PATH] [--format text|json]\nReports bounded local Linux facts and passively checks Python/Frida plus PIDFD_GET_INFO EXIT. It never inspects a target, changes settings, or requests root. The PIDFD behavioral check may create and reap one owned disposable child.");
        return Ok(());
    }
    let options = DoctorOptions::parse(args)?;
    let report = build_report(
        collect_environment_facts(),
        probe_python_frida(&options.python),
    );
    match options.format {
        OutputFormat::Text => print_text(&report),
        OutputFormat::Json => println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|_| "cannot serialize bounded doctor report")?
        ),
    }
    Ok(())
}

fn build_report(facts: EnvironmentFacts, probe: FridaRuntimeProbe) -> DoctorReport {
    let mut observed_prerequisites = Vec::new();
    let mut missing_prerequisites = Vec::new();

    if facts.linux {
        observed_prerequisites.push("linux");
    } else {
        missing_prerequisites.push("linux");
    }
    if facts.architecture == "x86_64" {
        observed_prerequisites.push("x86_64");
    } else {
        missing_prerequisites.push("x86_64");
    }
    if probe.available() {
        observed_prerequisites.push("python_frida_local_device");
    } else {
        missing_prerequisites.push("python_frida_local_device");
    }
    if probe.pidfd_get_info_status == CapabilityStatus::Available {
        observed_prerequisites.push("pidfd_get_info_exit");
    } else {
        missing_prerequisites.push("pidfd_get_info_exit");
    }

    DoctorReport {
        schema_version: 1,
        support_manifest_version: LINUX_SUPPORT_MANIFEST_VERSION,
        environment: EnvironmentReport {
            linux: facts.linux,
            distribution_id: facts.distro_id,
            distribution_version_id: facts.distro_version_id,
            distribution_pretty_name: facts.distro_pretty_name,
            kernel_release: facts.kernel_release,
            architecture: facts.architecture,
            libc_family: facts.libc_family,
            libc_qualification: "not_established_by_doctor",
            root_filesystem_type: facts.root_filesystem_type,
            filesystem_feature_qualification: "not_tested_filesystem_semantics",
            security_policy: SecurityPolicyReport {
                running_as_root: facts.running_as_root,
                yama_ptrace_scope: facts.yama_ptrace_scope,
                current_process_seccomp_mode: facts.seccomp_mode,
                target_instrumentation_permission: "not_tested_no_target_process_inspected",
            },
        },
        runtime: RuntimeReport {
            python_frida_probe: probe_status_name(&probe.status),
            frida_version: probe.frida_version,
            pidfd_get_info_exit: capability_status_name(probe.pidfd_get_info_status),
            ghidra: "not_checked",
        },
        selected_calls_v1: SelectedCallsReport {
            prerequisite_status: if missing_prerequisites.is_empty() {
                "prerequisites_observed"
            } else {
                "prerequisites_missing"
            },
            observed_prerequisites,
            missing_prerequisites,
            execution_admission: "not_assessed_by_doctor",
        },
        limits: vec![
            "Doctor observations are not capture-plan admission or full distro acceptance.",
            "The Frida check performs bounded import and local-device discovery only; it does not instrument a target.",
            "The PIDFD_GET_INFO EXIT check runs before Frida import; handled Frida unavailability does not erase it, but a combined probe failure leaves PIDFD unestablished.",
            "Python runs with -B to suppress bytecode cache writes; imported Python/native dependencies may still perform their own filesystem writes.",
            "The libc family is inferred from this process map; its version and binary minimum are not established.",
            "Filesystem feature semantics and SELinux/AppArmor policy are not exercised.",
        ],
    }
}

fn probe_status_name(status: &FridaProbeStatus) -> &'static str {
    match status {
        FridaProbeStatus::Available => "available",
        FridaProbeStatus::PythonUnavailable => "python_unavailable",
        FridaProbeStatus::FridaUnavailable => "frida_unavailable",
        FridaProbeStatus::LocalDeviceUnavailable => "local_device_unavailable",
        FridaProbeStatus::TimedOut => "timed_out",
        FridaProbeStatus::OutputExceeded => "output_exceeded",
        FridaProbeStatus::InvalidOutput => "invalid_probe_output",
        FridaProbeStatus::Failed => "probe_failed",
    }
}

fn capability_status_name(status: CapabilityStatus) -> &'static str {
    match status {
        CapabilityStatus::Available => "available",
        CapabilityStatus::Unsupported => "unsupported",
        CapabilityStatus::Unavailable => "unavailable",
    }
}

fn collect_environment_facts() -> EnvironmentFacts {
    let os_release =
        read_bounded(Path::new("/etc/os-release"), MAX_OS_RELEASE_BYTES).unwrap_or_default();
    let kernel_release = read_bounded(Path::new("/proc/sys/kernel/osrelease"), 256)
        .and_then(|value| clean_text(&value, 128));
    let status =
        read_bounded(Path::new("/proc/self/status"), MAX_PROC_FILE_BYTES).unwrap_or_default();
    let distro_id = os_release_field(&os_release, "ID").and_then(|value| clean_text(&value, 64));
    let distro_version_id =
        os_release_field(&os_release, "VERSION_ID").and_then(|value| clean_text(&value, 64));
    let distro_pretty_name =
        os_release_field(&os_release, "PRETTY_NAME").and_then(|value| clean_text(&value, 128));

    EnvironmentFacts {
        linux: cfg!(target_os = "linux"),
        distro_id,
        distro_version_id,
        distro_pretty_name,
        kernel_release,
        architecture: std::env::consts::ARCH.to_owned(),
        libc_family: detect_libc_family(),
        root_filesystem_type: detect_root_filesystem_type(),
        yama_ptrace_scope: read_decimal_file("/proc/sys/kernel/yama/ptrace_scope", 3),
        seccomp_mode: status.lines().find_map(|line| {
            line.strip_prefix("Seccomp:")
                .and_then(|value| parse_decimal(value, 2))
        }),
        running_as_root: effective_uid_is_root(),
    }
}

fn read_bounded(path: &Path, maximum: usize) -> Option<String> {
    let file = File::open(path).ok()?;
    let mut bytes = Vec::with_capacity(maximum.min(4096));
    file.take(maximum.saturating_add(1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > maximum {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn os_release_field(text: &str, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    let value = text
        .lines()
        .find_map(|line| line.trim().strip_prefix(prefix.as_str()))?
        .trim();
    if value.len() >= 2 {
        let bytes = value.as_bytes();
        if (bytes[0] == b'"' && bytes[value.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[value.len() - 1] == b'\'')
        {
            let inner = &value[1..value.len() - 1];
            if bytes[0] == b'\'' {
                return Some(inner.to_owned());
            }
            return Some(unescape_double_quoted(inner));
        }
    }
    Some(value.to_owned())
}

fn unescape_double_quoted(value: &str) -> String {
    let mut result = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(character) = chars.next() {
        if character == '\\' {
            match chars.next() {
                Some(escaped @ ('\\' | '"' | '$' | '`')) => result.push(escaped),
                Some(other) => {
                    result.push('\\');
                    result.push(other);
                }
                None => result.push('\\'),
            }
        } else {
            result.push(character);
        }
    }
    result
}

fn clean_text(value: &str, maximum: usize) -> Option<String> {
    let cleaned: String = value
        .trim()
        .chars()
        .filter(|character| character.is_ascii_alphanumeric() || " ._()+/-,:".contains(*character))
        .take(maximum)
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

fn read_decimal_file(path: &str, maximum: u8) -> Option<u8> {
    let value = read_bounded(Path::new(path), 16)?;
    parse_decimal(&value, maximum)
}

fn parse_decimal(value: &str, maximum: u8) -> Option<u8> {
    let parsed = value.trim().parse::<u8>().ok()?;
    (parsed <= maximum).then_some(parsed)
}

fn detect_libc_family() -> &'static str {
    let Some(maps) = read_bounded(Path::new("/proc/self/maps"), MAX_PROC_FILE_BYTES) else {
        return "unknown";
    };
    parse_libc_family(&maps)
}

fn parse_libc_family(maps: &str) -> &'static str {
    let mut glibc = false;
    let mut musl = false;

    for line in maps.lines() {
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        if fields.len() < 6 || !valid_proc_map_header(&fields[..5]) {
            continue;
        }
        let path = fields[5..].join(" ");
        if !path.starts_with('/') {
            continue;
        }
        let path = path.strip_suffix(" (deleted)").unwrap_or(&path);
        let name = path.rsplit('/').next().unwrap_or_default();
        glibc |= name == "libc.so.6" || is_versioned_loader(name, "ld-linux");
        musl |= is_musl_loader(name) || is_musl_libc(name);
    }

    match (glibc, musl) {
        (true, false) => "glibc",
        (false, true) => "musl",
        _ => "unknown",
    }
}

fn valid_proc_map_header(fields: &[&str]) -> bool {
    let [range, permissions, offset, device, inode] = fields else {
        return false;
    };
    let Some((start, end)) = range.split_once('-') else {
        return false;
    };
    let address_valid =
        u64::from_str_radix(start, 16).is_ok() && u64::from_str_radix(end, 16).is_ok();
    let permission_bytes = permissions.as_bytes();
    let permissions_valid = permission_bytes.len() == 4
        && matches!(permission_bytes[0], b'r' | b'-')
        && matches!(permission_bytes[1], b'w' | b'-')
        && matches!(permission_bytes[2], b'x' | b'-')
        && matches!(permission_bytes[3], b'p' | b's');
    let offset_valid = u64::from_str_radix(offset, 16).is_ok();
    let device_valid = device.split_once(':').is_some_and(|(major, minor)| {
        u64::from_str_radix(major, 16).is_ok() && u64::from_str_radix(minor, 16).is_ok()
    });
    address_valid
        && permissions_valid
        && offset_valid
        && device_valid
        && inode.parse::<u64>().is_ok()
}

fn is_versioned_loader(name: &str, prefix: &str) -> bool {
    let Some(suffix) = name.strip_prefix(prefix) else {
        return false;
    };
    let Some((architecture, version)) = suffix.rsplit_once(".so.") else {
        return false;
    };
    let architecture_valid = if architecture.is_empty() {
        suffix.starts_with(".so.")
    } else {
        architecture.strip_prefix('-').is_some_and(|architecture| {
            !architecture.is_empty()
                && architecture
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
    };
    architecture_valid
        && !version.is_empty()
        && version
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
}

fn is_musl_loader(name: &str) -> bool {
    is_musl_soname(name, "ld-musl-")
}

fn is_musl_libc(name: &str) -> bool {
    is_musl_soname(name, "libc.musl-")
}

fn is_musl_soname(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .and_then(|suffix| suffix.strip_suffix(".so.1"))
        .is_some_and(|architecture| !architecture.is_empty())
}

#[cfg(test)]
fn proc_map(path: &str) -> String {
    format!("7f0000000000-7f0000001000 r-xp 00000000 08:01 12345 {path}")
}

#[cfg(test)]
mod libc_parser_tests {
    use super::*;

    #[test]
    fn recognizes_standard_glibc_and_musl_mappings() {
        assert_eq!(
            parse_libc_family(&proc_map("/lib/x86_64-linux-gnu/libc.so.6")),
            "glibc"
        );
        assert_eq!(
            parse_libc_family(&proc_map("/lib64/ld-linux-x86-64.so.2")),
            "glibc"
        );
        assert_eq!(parse_libc_family(&proc_map("/lib/ld-linux.so.2")), "glibc");
        assert_eq!(
            parse_libc_family(&proc_map("/lib/ld-musl-x86_64.so.1")),
            "musl"
        );
        assert_eq!(
            parse_libc_family(&proc_map("/lib/libc.musl-x86_64.so.1")),
            "musl"
        );
    }

    #[test]
    fn leaves_empty_static_ambiguous_and_misleading_maps_unknown() {
        assert_eq!(parse_libc_family(""), "unknown");
        assert_eq!(
            parse_libc_family(&proc_map("/opt/traceweaver/static-binary")),
            "unknown"
        );
        let ambiguous = format!(
            "{}\n{}",
            proc_map("/lib/libc.so.6"),
            proc_map("/lib/ld-musl-x86_64.so.1")
        );
        assert_eq!(parse_libc_family(&ambiguous), "unknown");
        let misleading = format!(
            "{}\n{}\n{}\n{}",
            proc_map("/tmp/libc.so.6.backup"),
            proc_map("/tmp/libc.musl-x86_64.so.1.disabled"),
            proc_map("/tmp/ld-musl-.so.1"),
            "not-a-proc-maps-line /usr/lib/libc.so.6"
        );
        assert_eq!(parse_libc_family(&misleading), "unknown");
    }
}

fn detect_root_filesystem_type() -> Option<String> {
    let mountinfo = read_bounded(Path::new("/proc/self/mountinfo"), MAX_PROC_FILE_BYTES)?;
    mountinfo.lines().find_map(|line| {
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        if fields.get(4).copied() != Some("/") {
            return None;
        }
        let separator = fields.iter().position(|field| *field == "-")?;
        clean_text(fields.get(separator + 1).copied()?, 64)
    })
}

#[cfg(target_os = "linux")]
fn effective_uid_is_root() -> bool {
    // SAFETY: geteuid reads the effective user ID of this process.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(target_os = "linux"))]
fn effective_uid_is_root() -> bool {
    false
}

fn missing_prerequisites_text(selected_calls: &SelectedCallsReport) -> Option<String> {
    let missing = &selected_calls.missing_prerequisites;
    if missing.is_empty() {
        return None;
    }
    let mut text = format!("Missing: {}", missing.join(", "));
    if missing.contains(&"python_frida_local_device") {
        text.push_str(concat!(
            "\nNext step: Rerun `tw-hub doctor --python /absolute/path/to/trusted-frida-python`, ",
            "then use the same explicit interpreter with `tw-hub node-product-runtime configure --python`."
        ));
    }
    Some(text)
}

fn print_text(report: &DoctorReport) {
    let environment = &report.environment;
    let distribution = environment
        .distribution_pretty_name
        .as_deref()
        .or(environment.distribution_id.as_deref())
        .unwrap_or("unknown");
    println!(
        "TraceWeaver environment doctor (schema v{})",
        report.schema_version
    );
    println!("Linux: {}", environment.linux);
    println!("Distribution: {distribution}");
    println!(
        "Kernel: {}",
        environment.kernel_release.as_deref().unwrap_or("unknown")
    );
    println!("Architecture: {}", environment.architecture);
    println!(
        "libc family: {} (version/compatibility not qualified)",
        environment.libc_family
    );
    println!(
        "Root filesystem: {} (required filesystem operations not tested)",
        environment
            .root_filesystem_type
            .as_deref()
            .unwrap_or("unknown")
    );
    println!("Python/Frida probe: {}", report.runtime.python_frida_probe);
    if let Some(version) = &report.runtime.frida_version {
        println!("Frida version: {version}");
    }
    println!(
        "PIDFD_GET_INFO EXIT: {} (bounded behavioral probe)",
        report.runtime.pidfd_get_info_exit
    );
    println!(
        "selected-calls-v1 prerequisites: {}",
        report.selected_calls_v1.prerequisite_status
    );
    if let Some(text) = missing_prerequisites_text(&report.selected_calls_v1) {
        println!("{text}");
    }
    println!("Execution admission: not assessed by doctor");
    println!(
        "Instrumentation permission: {}",
        environment
            .security_policy
            .target_instrumentation_permission
    );
    println!("No system settings changed; no target process inspected.");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(architecture: &str, libc_family: &'static str) -> EnvironmentFacts {
        EnvironmentFacts {
            linux: true,
            distro_id: Some("testlinux".into()),
            distro_version_id: Some("1".into()),
            distro_pretty_name: Some("Test Linux 1".into()),
            kernel_release: Some("6.1".into()),
            architecture: architecture.into(),
            libc_family,
            root_filesystem_type: None,
            yama_ptrace_scope: Some(3),
            seccomp_mode: Some(2),
            running_as_root: false,
        }
    }

    fn probe(status: FridaProbeStatus, pidfd: CapabilityStatus) -> FridaRuntimeProbe {
        let frida_version = (status == FridaProbeStatus::Available).then(|| "17.17.0".into());
        FridaRuntimeProbe {
            status,
            frida_version,
            pidfd_get_info_status: pidfd,
        }
    }

    #[test]
    fn unsupported_pidfd_keeps_generic_frida_fact_but_marks_selected_calls_missing() {
        let report = build_report(
            facts("x86_64", "glibc"),
            probe(FridaProbeStatus::Available, CapabilityStatus::Unsupported),
        );
        assert_eq!(report.runtime.python_frida_probe, "available");
        assert_eq!(report.runtime.pidfd_get_info_exit, "unsupported");
        assert!(report
            .selected_calls_v1
            .observed_prerequisites
            .contains(&"python_frida_local_device"));
        assert_eq!(
            report.selected_calls_v1.missing_prerequisites,
            vec!["pidfd_get_info_exit"]
        );
        assert_eq!(
            report.selected_calls_v1.execution_admission,
            "not_assessed_by_doctor"
        );
    }

    #[test]
    fn missing_python_or_frida_is_reported_without_claiming_capture_support() {
        let report = build_report(
            facts("x86_64", "glibc"),
            probe(
                FridaProbeStatus::FridaUnavailable,
                CapabilityStatus::Available,
            ),
        );
        assert_eq!(report.runtime.python_frida_probe, "frida_unavailable");
        assert!(report
            .selected_calls_v1
            .missing_prerequisites
            .contains(&"python_frida_local_device"));
        assert_eq!(
            report.selected_calls_v1.execution_admission,
            "not_assessed_by_doctor"
        );
    }

    #[test]
    fn missing_python_frida_prerequisite_has_one_fixed_human_next_step() {
        for status in [
            FridaProbeStatus::PythonUnavailable,
            FridaProbeStatus::FridaUnavailable,
            FridaProbeStatus::LocalDeviceUnavailable,
            FridaProbeStatus::TimedOut,
            FridaProbeStatus::OutputExceeded,
            FridaProbeStatus::InvalidOutput,
            FridaProbeStatus::Failed,
        ] {
            let report = build_report(
                facts("x86_64", "glibc"),
                probe(status, CapabilityStatus::Available),
            );
            let text = missing_prerequisites_text(&report.selected_calls_v1).unwrap();
            assert_eq!(
                text,
                concat!(
                    "Missing: python_frida_local_device\n",
                    "Next step: Rerun `tw-hub doctor --python /absolute/path/to/trusted-frida-python`, ",
                    "then use the same explicit interpreter with `tw-hub node-product-runtime configure --python`."
                )
            );
        }
    }

    #[test]
    fn available_python_frida_does_not_suggest_interpreter_recovery() {
        let report = |pidfd| {
            build_report(
                facts("x86_64", "glibc"),
                probe(FridaProbeStatus::Available, pidfd),
            )
        };
        assert_eq!(
            missing_prerequisites_text(&report(CapabilityStatus::Available).selected_calls_v1),
            None
        );
        assert_eq!(
            missing_prerequisites_text(&report(CapabilityStatus::Unavailable).selected_calls_v1)
                .as_deref(),
            Some("Missing: pidfd_get_info_exit")
        );
    }

    #[test]
    fn missing_runtime_guidance_does_not_reflect_probe_strings_or_enter_json() {
        let options =
            DoctorOptions::parse(vec!["--python".into(), "/untrusted/python".into()]).unwrap();
        let marker = "untrusted diagnostic\x1b[2J";
        let mut frida_probe = probe(
            FridaProbeStatus::LocalDeviceUnavailable,
            CapabilityStatus::Available,
        );
        frida_probe.frida_version = Some(marker.into());
        let report = build_report(facts("x86_64", "glibc"), frida_probe);
        let guidance = missing_prerequisites_text(&report.selected_calls_v1).unwrap();
        assert!(!guidance.contains(options.python.to_str().unwrap()));
        assert!(!guidance.contains("untrusted diagnostic") && !guidance.contains('\x1b'));

        let json = serde_json::to_string_pretty(&report).unwrap();
        assert!(!json.contains("Next step:") && !json.contains("trusted-frida-python"));
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 6);
        assert_eq!(value["schema_version"], 1);
        assert_eq!(
            value["runtime"],
            serde_json::json!({
                "python_frida_probe": "local_device_unavailable",
                "frida_version": marker,
                "pidfd_get_info_exit": "available",
                "ghidra": "not_checked"
            })
        );
        assert_eq!(
            value["selected_calls_v1"],
            serde_json::json!({
                "observed_prerequisites": ["linux", "x86_64", "pidfd_get_info_exit"],
                "missing_prerequisites": ["python_frida_local_device"],
                "prerequisite_status": "prerequisites_missing",
                "execution_admission": "not_assessed_by_doctor"
            })
        );
    }

    #[test]
    fn unsupported_architecture_is_not_admitted_even_if_runtime_probes_pass() {
        let report = build_report(
            facts("aarch64", "glibc"),
            probe(FridaProbeStatus::Available, CapabilityStatus::Available),
        );
        assert!(report
            .selected_calls_v1
            .missing_prerequisites
            .contains(&"x86_64"));
        assert_eq!(
            report.selected_calls_v1.prerequisite_status,
            "prerequisites_missing"
        );
    }

    #[test]
    fn musl_and_unknown_libc_remain_unqualified_not_implicitly_unsupported() {
        for libc_family in ["musl", "unknown"] {
            let report = build_report(
                facts("x86_64", libc_family),
                probe(FridaProbeStatus::Available, CapabilityStatus::Available),
            );
            assert_eq!(report.environment.libc_family, libc_family);
            assert_eq!(
                report.environment.libc_qualification,
                "not_established_by_doctor"
            );
            assert_eq!(
                report.selected_calls_v1.execution_admission,
                "not_assessed_by_doctor"
            );
        }
    }

    #[test]
    fn restrictive_security_policy_and_unknown_filesystem_do_not_claim_permission() {
        let report = build_report(
            facts("x86_64", "glibc"),
            probe(FridaProbeStatus::Available, CapabilityStatus::Available),
        );
        assert_eq!(
            report.environment.security_policy.yama_ptrace_scope,
            Some(3)
        );
        assert_eq!(
            report
                .environment
                .security_policy
                .target_instrumentation_permission,
            "not_tested_no_target_process_inspected"
        );
        assert_eq!(report.environment.root_filesystem_type, None);
        assert_eq!(
            report.environment.filesystem_feature_qualification,
            "not_tested_filesystem_semantics"
        );
    }

    #[test]
    fn public_support_descriptor_has_minimal_operator_facing_shape() {
        let manifest: serde_json::Value = serde_json::from_str(LINUX_SUPPORT_MANIFEST).unwrap();
        let check_text_list = |value: &serde_json::Value, minimum, maximum| {
            let values = value.as_array().unwrap();
            assert!((minimum..=maximum).contains(&values.len()));
            assert!(values.iter().all(|value| {
                value
                    .as_str()
                    .is_some_and(|text| !text.is_empty() && text.len() <= 256)
            }));
        };
        let object = manifest.as_object().unwrap();
        assert_eq!(
            object
                .keys()
                .map(String::as_str)
                .collect::<std::collections::BTreeSet<_>>(),
            ["limits", "manifest_version", "scope", "title", "workflows"]
                .into_iter()
                .collect()
        );
        assert_eq!(
            manifest["manifest_version"].as_u64(),
            Some(LINUX_SUPPORT_MANIFEST_VERSION as u64)
        );
        for field in ["title", "scope"] {
            let value = manifest[field].as_str().unwrap();
            assert!(!value.is_empty() && value.len() <= 256);
        }

        let workflows = manifest["workflows"].as_array().unwrap();
        assert_eq!(workflows.len(), 9);
        let workflow_ids = workflows
            .iter()
            .map(|workflow| workflow["id"].as_str().unwrap())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            workflow_ids,
            [
                "connected-analyst-interface",
                "ghidra-static-correlation",
                "generic-runtime-instrumentation",
                "hub-service",
                "local-selected-call-adapter",
                "managed-selected-calls-v1",
                "managed-node-service",
                "offline-evidence-ingestion-and-replay",
                "cli-and-source-installation",
            ]
            .into_iter()
            .collect()
        );
        for workflow in workflows {
            let fields = workflow.as_object().unwrap();
            assert!(fields.contains_key("id") && fields.contains_key("known_requirements"));
            assert!(fields
                .keys()
                .all(|key| matches!(key.as_str(), "id" | "known_requirements" | "limits")));
            check_text_list(&workflow["known_requirements"], 1, 6);
            if let Some(limits) = fields.get("limits") {
                check_text_list(limits, 1, 4);
            }
        }

        let descriptor_text = manifest.to_string();
        for required_fact in [
            "x86-64 ELF target",
            "PIDFD_GET_INFO EXIT",
            "x86_64-unknown-linux-gnu",
            "Cargo 1.98.1",
            "directly from the Cargo target directory",
            "Existing capture-plan and Node policy checks remain authoritative",
            "Hub Client API binds to loopback",
            "writable local copy of the saved run",
            "Local saved-run browsing is separate from Node enrollment and mTLS",
        ] {
            assert!(descriptor_text.contains(required_fact));
        }
        for limit in [
            "No Linux distribution or kernel support range",
            "minimum glibc version",
            "musl runtime support",
            "do not inspect target access permissions, grant capture admission",
        ] {
            assert!(descriptor_text.contains(limit));
        }
        assert!(!descriptor_text.contains("/home/"));
        assert!(!descriptor_text.contains("/tmp/"));
        assert!(!descriptor_text.contains("C:\\"));
        assert!(!descriptor_text.contains("sha256"));
        let lower_descriptor = descriptor_text.to_lowercase();
        for private_marker in [
            "receipt",
            "test results",
            "tested_scope",
            "passed",
            "blocked",
            "prompt",
            "history",
            "ubuntu",
        ] {
            assert!(!lower_descriptor.contains(private_marker));
        }
        assert!(!descriptor_text
            .split(|ch: char| !ch.is_ascii_hexdigit())
            .any(|token| { token.len() == 64 && token.chars().all(|ch| ch.is_ascii_hexdigit()) }));

        check_text_list(&manifest["limits"], 1, 8);
    }

    #[test]
    fn doctor_does_not_treat_reported_prerequisites_as_execution_admission() {
        let report = build_report(
            facts("x86_64", "glibc"),
            probe(FridaProbeStatus::Available, CapabilityStatus::Available),
        );
        assert_eq!(
            report.selected_calls_v1.prerequisite_status,
            "prerequisites_observed"
        );
        assert_eq!(
            report.selected_calls_v1.execution_admission,
            "not_assessed_by_doctor"
        );
        let serialized = serde_json::to_value(report).unwrap();
        assert!(serialized.get("declared_capabilities").is_none());
    }

    #[test]
    fn os_release_parser_handles_quotes_without_evaluating_shell_syntax() {
        assert_eq!(
            os_release_field("PRETTY_NAME=\"Test Linux \\\"stable\\\"\"", "PRETTY_NAME"),
            Some("Test Linux \"stable\"".into())
        );
        assert_eq!(
            os_release_field("ID=$(touch /tmp/not-created)", "ID"),
            Some("$(touch /tmp/not-created)".into())
        );
    }

    #[test]
    fn option_parser_rejects_repeated_unknown_and_unbounded_options() {
        assert!(DoctorOptions::parse(vec![
            "--format".into(),
            "json".into(),
            "--format".into(),
            "text".into()
        ])
        .is_err());
        assert!(DoctorOptions::parse(vec!["--oops".into(), "x".into()]).is_err());
        assert!(DoctorOptions::parse(vec!["--python".into(), "x".repeat(4097)]).is_err());
    }
}
