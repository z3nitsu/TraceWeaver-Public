use serde::Serialize;
use std::error::Error;
use std::fmt;
use std::io::{self, Write};
use std::path::Path;
use tw_core::{
    BundleContentIdentity, DiagnosticSeverity, RunManifest, TraceBundle, TraceLoadLimits,
    TraceRecord,
};

const SUMMARY_SCHEMA_VERSION: u32 = 1;
const MAX_OUTPUT_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ErrorCategory {
    InvalidArguments,
    BundleUnavailable,
    UnsafeBundleInput,
    InvalidBundle,
    #[cfg(not(unix))]
    UnsupportedPlatform,
    OutputError,
    OutputLimit,
}

impl fmt::Display for ErrorCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidArguments => "support_summary_error=invalid_arguments",
            Self::BundleUnavailable => "support_summary_error=bundle_unavailable",
            Self::UnsafeBundleInput => "support_summary_error=unsafe_bundle_input",
            Self::InvalidBundle => "support_summary_error=invalid_bundle",
            #[cfg(not(unix))]
            Self::UnsupportedPlatform => "support_summary_error=unsupported_platform",
            Self::OutputError => "support_summary_error=output_error",
            Self::OutputLimit => "support_summary_error=output_limit",
        })
    }
}

impl Error for ErrorCategory {}

#[derive(Serialize)]
struct SupportSummary {
    support_summary_schema_version: u32,
    product_version: &'static str,
    trace_schema_version: u32,
    bundle_content_sha256: String,
    collection_completed: bool,
    manifest_counts: ManifestCounts,
    record_counts: RecordCounts,
    diagnostic_severity_counts: DiagnosticSeverityCounts,
}

#[derive(Serialize)]
struct ManifestCounts {
    observations: u64,
    diagnostics: u64,
    lifecycle: u64,
    findings: u64,
    hypotheses: u64,
    correlations: u64,
    static_mappings: u64,
    dynamic_resolutions: u64,
    permission_transitions: u64,
    file_activities: u64,
    registry_writes: u64,
    network_activities: u64,
    process_activities: u64,
    modules: u64,
}

#[derive(Serialize, Default)]
struct RecordCounts {
    total: u64,
    call_observations: u64,
    observations: u64,
    memory_observations: u64,
    lifecycle: u64,
    diagnostics: u64,
    findings: u64,
    hypotheses: u64,
    correlations: u64,
    static_mappings: u64,
    dynamic_resolutions: u64,
    permission_transitions: u64,
    file_activities: u64,
    registry_writes: u64,
    network_activities: u64,
    process_activities: u64,
}

#[derive(Serialize, Default)]
struct DiagnosticSeverityCounts {
    warning: u64,
    error: u64,
}

pub fn command(args: &[String]) -> Result<(), Box<dyn Error>> {
    command_to(args, &mut io::stdout().lock()).map_err(|error| Box::new(error) as Box<dyn Error>)
}

fn command_to(args: &[String], output: &mut impl Write) -> Result<(), ErrorCategory> {
    let bytes = render(args)?;
    output
        .write_all(&bytes)
        .map_err(|_| ErrorCategory::OutputError)
}

fn render(args: &[String]) -> Result<Vec<u8>, ErrorCategory> {
    if args.len() != 1 || args[0].starts_with('-') {
        return Err(ErrorCategory::InvalidArguments);
    }
    render_bundle(Path::new(&args[0]))
}

#[cfg(unix)]
fn render_bundle(path: &Path) -> Result<Vec<u8>, ErrorCategory> {
    let (manifest_file, events_file, manifest_watch, events_watch, manifest_before, events_before) =
        open_bundle_files(path)?;
    let limits = TraceLoadLimits::default();
    let (bundle, identity) =
        TraceBundle::load_from_files_with_content_identity(manifest_file, events_file, limits)
            .map_err(|_| ErrorCategory::InvalidBundle)?;
    if file_snapshot(&manifest_watch)? != manifest_before
        || file_snapshot(&events_watch)? != events_before
    {
        return Err(ErrorCategory::UnsafeBundleInput);
    }
    let summary = make_summary(&bundle.manifest, &bundle.records, &identity);
    let mut output = serde_json::to_vec(&summary).map_err(|_| ErrorCategory::OutputError)?;
    if output.len() + 1 > MAX_OUTPUT_BYTES {
        return Err(ErrorCategory::OutputLimit);
    }
    output.push(b'\n');
    Ok(output)
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileSnapshot {
    device: u64,
    inode: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

#[cfg(unix)]
fn file_snapshot(file: &std::fs::File) -> Result<FileSnapshot, ErrorCategory> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file
        .metadata()
        .map_err(|_| ErrorCategory::BundleUnavailable)?;
    if !metadata.is_file() {
        return Err(ErrorCategory::UnsafeBundleInput);
    }
    Ok(FileSnapshot {
        device: metadata.dev(),
        inode: metadata.ino(),
        size: metadata.size(),
        mtime: metadata.mtime(),
        mtime_nsec: metadata.mtime_nsec(),
        ctime: metadata.ctime(),
        ctime_nsec: metadata.ctime_nsec(),
    })
}

#[cfg(unix)]
fn open_bundle_files(
    path: &Path,
) -> Result<
    (
        std::fs::File,
        std::fs::File,
        std::fs::File,
        std::fs::File,
        FileSnapshot,
        FileSnapshot,
    ),
    ErrorCategory,
> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    let path =
        CString::new(path.as_os_str().as_bytes()).map_err(|_| ErrorCategory::BundleUnavailable)?;
    let flags =
        libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let directory_fd = unsafe { libc::open(path.as_ptr(), flags) };
    if directory_fd < 0 {
        return Err(ErrorCategory::BundleUnavailable);
    }
    let directory = unsafe { std::fs::File::from_raw_fd(directory_fd) };
    if !directory
        .metadata()
        .map_err(|_| ErrorCategory::BundleUnavailable)?
        .is_dir()
    {
        return Err(ErrorCategory::BundleUnavailable);
    }
    let manifest = open_bundle_child(&directory, b"manifest.json\0")?;
    let events = open_bundle_child(&directory, b"events.jsonl\0")?;
    let manifest_before = file_snapshot(&manifest)?;
    let events_before = file_snapshot(&events)?;
    let manifest_watch = manifest
        .try_clone()
        .map_err(|_| ErrorCategory::BundleUnavailable)?;
    let events_watch = events
        .try_clone()
        .map_err(|_| ErrorCategory::BundleUnavailable)?;
    Ok((
        manifest,
        events,
        manifest_watch,
        events_watch,
        manifest_before,
        events_before,
    ))
}

#[cfg(unix)]
fn open_bundle_child(
    directory: &std::fs::File,
    name: &'static [u8],
) -> Result<std::fs::File, ErrorCategory> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr().cast(), flags) };
    if fd < 0 {
        return Err(ErrorCategory::BundleUnavailable);
    }
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

#[cfg(not(unix))]
fn render_bundle(_path: &Path) -> Result<Vec<u8>, ErrorCategory> {
    Err(ErrorCategory::UnsupportedPlatform)
}

#[cfg(unix)]
fn make_summary(
    manifest: &RunManifest,
    records: &[TraceRecord],
    identity: &BundleContentIdentity,
) -> SupportSummary {
    let mut record_counts = RecordCounts {
        total: records.len() as u64,
        ..RecordCounts::default()
    };
    let mut severity_counts = DiagnosticSeverityCounts::default();
    for record in records {
        match record {
            TraceRecord::CallObservation(_) => record_counts.call_observations += 1,
            TraceRecord::Observation(_) => record_counts.observations += 1,
            TraceRecord::MemoryObservation(_) => record_counts.memory_observations += 1,
            TraceRecord::Lifecycle(_) => record_counts.lifecycle += 1,
            TraceRecord::Diagnostic(value) => {
                record_counts.diagnostics += 1;
                match value.severity {
                    DiagnosticSeverity::Warning => severity_counts.warning += 1,
                    DiagnosticSeverity::Error => severity_counts.error += 1,
                }
            }
            TraceRecord::Finding(_) => record_counts.findings += 1,
            TraceRecord::Hypothesis(_) => record_counts.hypotheses += 1,
            TraceRecord::Correlation(_) => record_counts.correlations += 1,
            TraceRecord::VerifiedStaticMapping(_) => record_counts.static_mappings += 1,
            TraceRecord::DynamicResolutionObservation(_) => record_counts.dynamic_resolutions += 1,
            TraceRecord::PermissionTransitionObservation(_) => {
                record_counts.permission_transitions += 1
            }
            TraceRecord::FileActivityObservation(_) => record_counts.file_activities += 1,
            TraceRecord::RegistryWriteObservation(_) => record_counts.registry_writes += 1,
            TraceRecord::NetworkActivityObservation(_) => record_counts.network_activities += 1,
            TraceRecord::ProcessActivityObservation(_) => record_counts.process_activities += 1,
        }
    }
    SupportSummary {
        support_summary_schema_version: SUMMARY_SCHEMA_VERSION,
        product_version: env!("CARGO_PKG_VERSION"),
        trace_schema_version: manifest.schema_version,
        bundle_content_sha256: identity.digest.clone(),
        collection_completed: manifest.completed,
        manifest_counts: ManifestCounts {
            observations: manifest.observation_count,
            diagnostics: manifest.diagnostic_count,
            lifecycle: manifest.lifecycle_count,
            findings: manifest.finding_count,
            hypotheses: manifest.hypothesis_count,
            correlations: manifest.correlation_count,
            static_mappings: manifest.static_mapping_count,
            dynamic_resolutions: manifest.dynamic_resolution_count,
            permission_transitions: manifest.permission_transition_count,
            file_activities: manifest.file_activity_count,
            registry_writes: manifest.registry_write_count,
            network_activities: manifest.network_activity_count,
            process_activities: manifest.process_activity_count,
            modules: manifest.modules.len() as u64,
        },
        record_counts,
        diagnostic_severity_counts: severity_counts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::ffi::OsStrExt;
    #[cfg(unix)]
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tw_core::{
        DerivationSource, Diagnostic, DiagnosticId, EventId, EvidenceId, Finding, FindingId,
        FindingSeverity, HexAddress, LifecycleData, LifecycleObservation, ModuleInfo,
        ObservationSource, RunManifest, TraceBundleWriter, TraceRecord, COLLECTOR_PROTOCOL_VERSION,
        TRACE_SCHEMA_VERSION,
    };

    #[cfg(unix)]
    fn fixture(completed: bool) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "tw-support-summary-{}-{unique}",
            std::process::id()
        ));
        let run_id = "RUN_SECRET_SENTINEL";
        let module = ModuleInfo {
            module_id: "MODULE_ID_SECRET_SENTINEL".into(),
            name: "MODULE_NAME_SECRET_SENTINEL".into(),
            path: "MODULE_PATH_SECRET_SENTINEL".into(),
            base_address: HexAddress(0x1000),
            size: 4096,
            sha256: Some("e".repeat(64)),
        };
        let source = ObservationSource {
            backend: "test".into(),
            agent_version: "test".into(),
            protocol_version: COLLECTOR_PROTOCOL_VERSION,
        };
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer
            .append(&TraceRecord::Lifecycle(LifecycleObservation {
                schema_version: TRACE_SCHEMA_VERSION,
                event_id: EventId("EVENT_SECRET_SENTINEL".into()),
                evidence_id: EvidenceId("EVIDENCE_SECRET_SENTINEL".into()),
                run_id: run_id.into(),
                sequence: 1,
                observed_at: "time".into(),
                source,
                data: Box::new(LifecycleData::ModuleLoaded {
                    process_id: 1,
                    module_instance_id: "MODULE_INSTANCE_SECRET_SENTINEL".into(),
                    module,
                }),
            }))
            .unwrap();
        let control = char::from(27);
        for (index, severity) in [DiagnosticSeverity::Warning, DiagnosticSeverity::Error]
            .into_iter()
            .enumerate()
        {
            writer
                .append(&TraceRecord::Diagnostic(Diagnostic {
                    schema_version: TRACE_SCHEMA_VERSION,
                    diagnostic_id: DiagnosticId(format!("DIAGNOSTIC_ID_SECRET_SENTINEL_{index}")),
                    run_id: run_id.into(),
                    severity,
                    code: format!("DIAGNOSTIC_CODE_SECRET_SENTINEL_{index}"),
                    message: format!("DIAGNOSTIC_MESSAGE_SECRET_SENTINEL_{index}{control}"),
                    raw_sha256: None,
                    raw_excerpt: Some(format!("DIAGNOSTIC_RAW_PAYLOAD_SECRET_SENTINEL{control}")),
                }))
                .unwrap();
        }
        writer
            .append(&TraceRecord::Finding(Finding {
                schema_version: TRACE_SCHEMA_VERSION,
                finding_id: FindingId("FINDING_ID_SECRET_SENTINEL".into()),
                run_id: run_id.into(),
                claim: "ANALYST_CLAIM_SECRET_SENTINEL".into(),
                severity: FindingSeverity::High,
                created_at: "time".into(),
                source: DerivationSource::Analyst {
                    identifier: "ANALYST_NAME_SECRET_SENTINEL".into(),
                },
                evidence_ids: vec![EvidenceId("EVIDENCE_SECRET_SENTINEL".into())],
            }))
            .unwrap();
        writer
            .finish_with_completion(
                RunManifest::new(
                    run_id.into(),
                    "time".into(),
                    "TARGET_PATH_SECRET_SENTINEL".into(),
                    "TARGET_HASH_SECRET_SENTINEL".into(),
                ),
                completed,
            )
            .unwrap();
        directory
    }

    #[cfg(unix)]
    fn rendered(directory: &Path) -> Vec<u8> {
        render(&[directory.to_string_lossy().into_owned()]).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn counts_completion_and_digest_are_deterministic_for_complete_and_partial_bundles() {
        for completed in [true, false] {
            let directory = fixture(completed);
            let manifest_before = fs::read(directory.join("manifest.json")).unwrap();
            let events_before = fs::read(directory.join("events.jsonl")).unwrap();
            let first = rendered(&directory);
            let second = rendered(&directory);
            assert_eq!(first, second);
            assert!(first.len() <= MAX_OUTPUT_BYTES);
            let summary: serde_json::Value = serde_json::from_slice(&first).unwrap();
            assert_eq!(summary["support_summary_schema_version"], 1);
            assert_eq!(summary["product_version"], env!("CARGO_PKG_VERSION"));
            assert_eq!(summary["trace_schema_version"], TRACE_SCHEMA_VERSION);
            assert_eq!(summary["collection_completed"], completed);
            assert_eq!(summary["bundle_content_sha256"].as_str().unwrap().len(), 64);
            assert_eq!(summary["manifest_counts"]["diagnostics"], 2);
            assert_eq!(summary["manifest_counts"]["lifecycle"], 1);
            assert_eq!(summary["manifest_counts"]["findings"], 1);
            assert_eq!(summary["record_counts"]["total"], 4);
            assert_eq!(summary["record_counts"]["diagnostics"], 2);
            assert_eq!(summary["record_counts"]["lifecycle"], 1);
            assert_eq!(summary["record_counts"]["findings"], 1);
            assert_eq!(summary["diagnostic_severity_counts"]["warning"], 1);
            assert_eq!(summary["diagnostic_severity_counts"]["error"], 1);
            assert_eq!(
                fs::read(directory.join("manifest.json")).unwrap(),
                manifest_before
            );
            assert_eq!(
                fs::read(directory.join("events.jsonl")).unwrap(),
                events_before
            );
            fs::remove_dir_all(directory).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn stored_user_strings_and_sensitive_fields_never_appear_in_output() {
        let directory = fixture(true);
        let output = String::from_utf8(rendered(&directory)).unwrap();
        for sentinel in [
            "RUN_SECRET_SENTINEL",
            "TARGET_PATH_SECRET_SENTINEL",
            "TARGET_HASH_SECRET_SENTINEL",
            "MODULE_ID_SECRET_SENTINEL",
            "MODULE_NAME_SECRET_SENTINEL",
            "MODULE_PATH_SECRET_SENTINEL",
            "DIAGNOSTIC_ID_SECRET_SENTINEL",
            "DIAGNOSTIC_CODE_SECRET_SENTINEL",
            "DIAGNOSTIC_MESSAGE_SECRET_SENTINEL",
            "DIAGNOSTIC_RAW_PAYLOAD_SECRET_SENTINEL",
            "FINDING_ID_SECRET_SENTINEL",
            "ANALYST_CLAIM_SECRET_SENTINEL",
            "ANALYST_NAME_SECRET_SENTINEL",
        ] {
            assert!(!output.contains(sentinel));
        }
        assert!(!output.contains(char::from(27)));
        assert!(!output.contains(&"e".repeat(64)));
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn invalid_arguments_missing_corrupt_and_unsupported_inputs_are_redacted() {
        let mut stdout = Vec::new();
        let error =
            command_to(&["ARG_SECRET_SENTINEL".into(), "extra".into()], &mut stdout).unwrap_err();
        assert_eq!(error.to_string(), "support_summary_error=invalid_arguments");
        assert!(stdout.is_empty());

        let missing = std::env::temp_dir().join("MISSING_PATH_SECRET_SENTINEL");
        let error = command_to(&[missing.to_string_lossy().into_owned()], &mut stdout).unwrap_err();
        assert_eq!(
            error.to_string(),
            "support_summary_error=bundle_unavailable"
        );
        assert!(stdout.is_empty());
        assert!(!error.to_string().contains("MISSING_PATH_SECRET_SENTINEL"));

        let corrupt = fixture(true);
        fs::write(corrupt.join("events.jsonl"), b"{broken\n").unwrap();
        let error = command_to(&[corrupt.to_string_lossy().into_owned()], &mut stdout).unwrap_err();
        assert_eq!(error.to_string(), "support_summary_error=invalid_bundle");
        assert!(stdout.is_empty());
        fs::remove_dir_all(corrupt).unwrap();

        let unsupported = fixture(true);
        let manifest_path = unsupported.join("manifest.json");
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        manifest["schema_version"] = serde_json::json!(999);
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let error =
            command_to(&[unsupported.to_string_lossy().into_owned()], &mut stdout).unwrap_err();
        assert_eq!(error.to_string(), "support_summary_error=invalid_bundle");
        assert!(stdout.is_empty());
        fs::remove_dir_all(unsupported).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn fifo_bundle_input_is_rejected_without_reading_it() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "tw-support-summary-fifo-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        fs::write(directory.join("manifest.json"), b"{}").unwrap();
        let fifo = directory.join("events.jsonl");
        let fifo_c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        let mut stdout = Vec::new();
        let error =
            command_to(&[directory.to_string_lossy().into_owned()], &mut stdout).unwrap_err();
        assert_eq!(
            error.to_string(),
            "support_summary_error=unsafe_bundle_input"
        );
        assert!(stdout.is_empty());
        fs::remove_dir_all(directory).unwrap();
    }
}
