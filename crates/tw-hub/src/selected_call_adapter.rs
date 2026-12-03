//! Product-only selected-call execution over the existing bounded Frida
//! supervisor and strict `tw-ingest` boundary.

use crate::capture_plan::CaptureAssetPin;
use crate::frida_supervisor::{
    AdapterLimits, CaptureCancellation, CaptureFailure, CaptureFailureCode, CaptureReport,
    ProductExecutionConfig, ProductObjectIdentity, ProductReadinessProof,
};
use crate::{FridaAdapter, FridaCaptureRequest};
use std::cell::RefCell;
use std::fmt;
use std::path::Path;
use std::time::Duration;
use tw_core::capture_profile::{ProductTargetAbi, ProductTargetSpec, SelectedCallsProfile};
use tw_core::{
    CaptureBudgetProfile, CapturePlanReason, CaptureTargetMode, EffectiveCapturePlan, TraceRecord,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StaticExportError {
    UnsupportedPlatform,
    TargetChanged,
    InvalidElf,
    Missing,
    Ambiguous,
    UnsupportedType,
    UnsupportedVersion,
}

impl fmt::Display for StaticExportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnsupportedPlatform => "selected export inspection requires Linux",
            Self::TargetChanged => "target changed during selected export inspection",
            Self::InvalidElf => "target dynamic export tables are malformed or unsupported",
            Self::Missing => "selected export is not defined in the target executable",
            Self::Ambiguous => "selected export has ambiguous definitions",
            Self::UnsupportedType => "selected export is not one supported defined function",
            Self::UnsupportedVersion => "versioned selected exports are unsupported",
        })
    }
}

impl std::error::Error for StaticExportError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaticExportProof {
    module_offset: u64,
}

impl StaticExportProof {
    pub const fn module_offset(self) -> u64 {
        self.module_offset
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProductCaptureAdmissionError {
    UnsupportedPlatform,
    InvalidProfile,
    InvalidPlan,
    InvalidAssets,
    InvalidRunId,
    TargetChanged,
    StaticExport(StaticExportError),
}

impl fmt::Display for ProductCaptureAdmissionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnsupportedPlatform => "selected-calls capture requires Linux x86-64",
            Self::InvalidProfile => "selected-calls profile does not match the prepared target",
            Self::InvalidPlan => {
                "effective plan does not enable exactly the selected-calls profile"
            }
            Self::InvalidAssets => "packaged Frida assets do not match their accepted pins",
            Self::InvalidRunId => "selected-calls run identifier is invalid",
            Self::TargetChanged => "prepared target no longer matches its verified descriptor",
            Self::StaticExport(error) => return error.fmt(formatter),
        })
    }
}

impl std::error::Error for ProductCaptureAdmissionError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProductCaptureRootFailure {
    Capture(CaptureFailureCode),
    IngestionRejected,
    RecordConsumerStopped,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProductIngestionReport {
    pub frames_received: usize,
    pub locally_validated_frames: usize,
    pub rejected_frames: usize,
    pub records_streamed: usize,
    pub diagnostics_retained: usize,
}

/// Adapter output only. It does not publish a bundle or establish a managed
/// Run outcome; an accepted evidence prefix is retained if capture later fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProductCaptureResult {
    pub profile: SelectedCallsProfile,
    pub target_descriptor_sha256: String,
    pub ingestion: ProductIngestionReport,
    pub capture_report: Result<CaptureReport, CaptureFailure>,
    pub root_failure: Option<ProductCaptureRootFailure>,
    pub cleanup_confirmed: Option<bool>,
    /// True if the supervisor observed a valid ready control message containing
    /// both post-spawn identity and pre-resume hook proofs, regardless of the
    /// eventual capture result.
    pub identity_and_hook_ready: bool,
}

type ProductValidatedFrameCallback<'a> =
    dyn for<'frame, 'record> FnMut(&'frame [u8], &'record [TraceRecord]) -> Result<(), ()> + 'a;
type ProductRejectedRecordsCallback<'a> =
    dyn for<'record> FnMut(&'record [TraceRecord]) -> Result<(), ()> + 'a;

pub(crate) struct ProductCaptureCallbacks<'a> {
    pub supervisor_queue_bytes: usize,
    pub on_ready: Box<dyn Fn(tw_core::ManagedProductReadinessProof) + Send + Sync + 'static>,
    pub on_validated_frame: Box<ProductValidatedFrameCallback<'a>>,
    pub on_rejected_records: Box<ProductRejectedRecordsCallback<'a>>,
}

pub(crate) const PRODUCT_CALLBACK_HANDOFF_QUEUE_FRAMES: usize = 32;
pub(crate) const PRODUCT_CALLBACK_HANDOFF_QUEUE_BYTES: usize =
    PRODUCT_CALLBACK_HANDOFF_QUEUE_FRAMES * crate::MAX_ADAPTER_LINE_BYTES;

fn ingest_and_forward_product_frame<Validated, Rejected>(
    ingestor: &mut tw_ingest::Ingestor,
    ingestion: &mut ProductIngestionReport,
    frame: &[u8],
    ingestion_rejected: &mut bool,
    record_consumer_stopped: &mut bool,
    on_validated_frame: &mut Validated,
    on_rejected_records: &mut Rejected,
) -> Result<(), ()>
where
    Validated: for<'frame, 'record> FnMut(&'frame [u8], &'record [TraceRecord]) -> Result<(), ()>,
    Rejected: for<'record> FnMut(&'record [TraceRecord]) -> Result<(), ()>,
{
    ingestion.frames_received = ingestion.frames_received.saturating_add(1);
    match ingestor.ingest_evidence_frame(frame) {
        Ok(frame_records) => {
            ingestion.locally_validated_frames =
                ingestion.locally_validated_frames.saturating_add(1);
            ingestion.records_streamed = ingestion
                .records_streamed
                .saturating_add(frame_records.len());
            ingestion.diagnostics_retained = ingestion.diagnostics_retained.saturating_add(
                frame_records
                    .iter()
                    .filter(|record| matches!(record, TraceRecord::Diagnostic(_)))
                    .count(),
            );
            if on_validated_frame(frame, &frame_records).is_err() {
                *record_consumer_stopped = true;
                return Err(());
            }
            Ok(())
        }
        Err(rejected) => {
            *ingestion_rejected = true;
            ingestion.rejected_frames = ingestion.rejected_frames.saturating_add(1);
            ingestion.diagnostics_retained = ingestion
                .diagnostics_retained
                .saturating_add(rejected.len());
            let _ = on_rejected_records(&rejected);
            Err(())
        }
    }
}

/// Build the existing strict selected-call event shape without pointer
/// reads. This data object is kept public for deterministic no-runtime tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProductCallConfiguration {
    pub export_name: String,
    pub abi: ProductTargetAbi,
    pub plan_id: &'static str,
}

pub const PRODUCT_CALL_PLAN_ID: &str = "selected-calls-v1-sysv64-u64-u32-v1";

/// Stable target identity derived from the verified object digest, never
/// from a caller-selected path or execution token.
pub fn product_target_id(target_sha256: &str) -> String {
    target_sha256.to_ascii_lowercase()
}

/// Inspect only bounded ELF program/dynamic-symbol tables. The returned
/// address is relative to Frida's main-module base and is later compared with
/// the runtime exact export address by the shipped Sensor.
pub(crate) fn verify_selected_export(
    prepared: &crate::target_preparation::PreparedTarget,
) -> Result<StaticExportProof, StaticExportError> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = prepared;
        Err(StaticExportError::UnsupportedPlatform)
    }
    #[cfg(target_os = "linux")]
    {
        use crate::target_preparation::revalidate_prepared_target;
        let original = prepared.descriptor();
        let verified =
            revalidate_prepared_target(prepared).map_err(|_| StaticExportError::TargetChanged)?;
        if verified.descriptor() != original
            || verified.descriptor_sha256() != original.descriptor_sha256()
        {
            return Err(StaticExportError::TargetChanged);
        }
        let selector = original.target().selector().export_name();
        // Itanium-mangled C++ names fit the C identifier alphabet. Keep the
        // product selector conservative rather than treating one as a C name.
        if selector.starts_with("_Z") {
            return Err(StaticExportError::UnsupportedType);
        }
        let (proof, digest) = inspect_elf_export(original, selector)?;
        let verified_after =
            revalidate_prepared_target(prepared).map_err(|_| StaticExportError::TargetChanged)?;
        if verified_after.descriptor() != original
            || digest != original.target_sha256()
            || verified_after.descriptor_sha256() != original.descriptor_sha256()
        {
            return Err(StaticExportError::TargetChanged);
        }
        Ok(proof)
    }
}

/// Execute one selected-calls capture. The effective plan is validated as
/// authoritative input; this entry point never negotiates or upgrades it.
#[allow(clippy::too_many_arguments)]
pub fn capture_selected_calls(
    adapter: &FridaAdapter,
    sensor_path: &Path,
    bridge_pin: &CaptureAssetPin,
    sensor_pin: &CaptureAssetPin,
    profile: &SelectedCallsProfile,
    prepared: &crate::target_preparation::PreparedTarget,
    plan: &EffectiveCapturePlan,
    run_id: &str,
    cancellation: &CaptureCancellation,
    on_records: impl FnMut(&[TraceRecord]) -> Result<(), ()>,
) -> Result<ProductCaptureResult, ProductCaptureAdmissionError> {
    let on_records = RefCell::new(on_records);
    capture_selected_calls_with_callbacks(
        adapter,
        sensor_path,
        bridge_pin,
        sensor_pin,
        profile,
        prepared,
        plan,
        run_id,
        cancellation,
        ProductCaptureCallbacks {
            supervisor_queue_bytes: crate::frida_supervisor::MAX_ADAPTER_QUEUE_BYTES,
            on_ready: Box::new(|_| {}),
            on_validated_frame: Box::new(|_, records| (on_records.borrow_mut())(records)),
            on_rejected_records: Box::new(|records| (on_records.borrow_mut())(records)),
        },
    )
}

/// Managed-only variant that reports the supervisor's actual hook-ready proof
/// and each original frame only after `tw-ingest` accepts it. The original
/// public adapter entry point remains unchanged for standalone callers.
#[allow(clippy::too_many_arguments)]
pub(crate) fn capture_selected_calls_with_callbacks(
    adapter: &FridaAdapter,
    sensor_path: &Path,
    bridge_pin: &CaptureAssetPin,
    sensor_pin: &CaptureAssetPin,
    profile: &SelectedCallsProfile,
    prepared: &crate::target_preparation::PreparedTarget,
    plan: &EffectiveCapturePlan,
    run_id: &str,
    cancellation: &CaptureCancellation,
    callbacks: ProductCaptureCallbacks<'_>,
) -> Result<ProductCaptureResult, ProductCaptureAdmissionError> {
    let ProductCaptureCallbacks {
        supervisor_queue_bytes,
        on_ready,
        mut on_validated_frame,
        mut on_rejected_records,
    } = callbacks;
    if !cfg!(target_os = "linux") || std::env::consts::ARCH != "x86_64" {
        return Err(ProductCaptureAdmissionError::UnsupportedPlatform);
    }
    profile
        .validate()
        .map_err(|_| ProductCaptureAdmissionError::InvalidProfile)?;
    let descriptor = prepared.descriptor();
    descriptor
        .validate()
        .map_err(|_| ProductCaptureAdmissionError::TargetChanged)?;
    if descriptor.profile() != profile
        || descriptor.target().platform()
            != tw_core::capture_profile::ProductTargetPlatform::LinuxX86_64
        || descriptor.target().mode() != tw_core::capture_profile::ProductTargetMode::Spawn
        || descriptor.target().selector().abi() != ProductTargetAbi::Sysv64U64U32
        || prepared.descriptor_sha256() != descriptor.descriptor_sha256()
        || !valid_run_id(run_id)
    {
        return Err(if !valid_run_id(run_id) {
            ProductCaptureAdmissionError::InvalidRunId
        } else {
            ProductCaptureAdmissionError::InvalidProfile
        });
    }
    validate_effective_plan(plan, descriptor.target(), descriptor.target_sha256())?;
    let static_export =
        verify_selected_export(prepared).map_err(ProductCaptureAdmissionError::StaticExport)?;
    let bridge_path = Path::new(&adapter.backend.bridge);
    if !crate::capture_plan::product_assets_match(bridge_path, sensor_path, bridge_pin, sensor_pin)
        || !plan.capture_truth.as_ref().is_some_and(|truth| {
            truth
                .collector_sha256
                .eq_ignore_ascii_case(&sensor_pin.expected_sha256)
        })
    {
        return Err(ProductCaptureAdmissionError::InvalidAssets);
    }

    // Freshly reopen/hash/check the target immediately before entering the
    // supervisor. The supervisor rechecks the packaged asset pins immediately
    // before spawning the bridge; post-spawn /proc proof remains separate.
    let fresh = crate::target_preparation::revalidate_prepared_target(prepared)
        .map_err(|_| ProductCaptureAdmissionError::TargetChanged)?;
    if fresh.descriptor() != descriptor
        || fresh.descriptor_sha256() != descriptor.descriptor_sha256()
    {
        return Err(ProductCaptureAdmissionError::TargetChanged);
    }

    let target = descriptor.target();
    let object = descriptor.object();
    let config = ProductExecutionConfig {
        schema_version: 1,
        profile_name: profile.name().to_owned(),
        profile_version: profile.version(),
        profile_schema_version: profile.schema_version(),
        profile_definition_sha256: profile.definition_sha256().to_owned(),
        executable_path: target.executable_path().to_owned(),
        target_sha256: descriptor.target_sha256().to_owned(),
        object: ProductObjectIdentity {
            device: object.device(),
            inode: object.inode(),
            size: object.size(),
            mode: object.mode(),
            uid: object.uid(),
            mtime_seconds: object.mtime_seconds(),
            mtime_nanoseconds: object.mtime_nanoseconds(),
            ctime_seconds: object.ctime_seconds(),
            ctime_nanoseconds: object.ctime_nanoseconds(),
        },
        export_name: target.selector().export_name().to_owned(),
        abi: "sysv64-u64-u32".to_owned(),
        elf_type: match descriptor.elf_type() {
            crate::target_preparation::PreparedElfType::EtExec => "et_exec",
            crate::target_preparation::PreparedElfType::EtDynPie => "et_dyn_pie",
        }
        .to_owned(),
        module_offset_hex: format!("{:x}", static_export.module_offset()),
        literal_arguments: target.literal_arguments().to_vec(),
        duration_seconds: plan.timeout_seconds,
        bridge_sha256: bridge_pin.expected_sha256.to_ascii_lowercase(),
        sensor_sha256: sensor_pin.expected_sha256.to_ascii_lowercase(),
    };
    let request = FridaCaptureRequest {
        target: target.executable_path().into(),
        agent: sensor_path.to_path_buf(),
        target_sha256: descriptor.target_sha256().to_owned(),
        run_id: run_id.to_owned(),
    };
    let limits = AdapterLimits {
        capture_timeout: Duration::from_secs(u64::from(plan.timeout_seconds)),
        queue_bytes: supervisor_queue_bytes,
        ..AdapterLimits::default()
    };
    let mut ingestor = tw_ingest::Ingestor::with_limits(
        run_id,
        crate::MAX_ADAPTER_LINE_BYTES,
        CaptureBudgetProfile::BoundedObservationV1
            .limits()
            .string_bytes as usize,
    );
    let mut ingestion = ProductIngestionReport::default();
    let mut ingestion_rejected = false;
    let mut record_consumer_stopped = false;
    let product_readiness = ProductReadinessProof::with_callback(on_ready);
    let capture_report = adapter.capture_product_stream_with_limits_and_cancel(
        &request,
        &config,
        &limits,
        cancellation,
        &product_readiness,
        |frame| {
            ingest_and_forward_product_frame(
                &mut ingestor,
                &mut ingestion,
                frame,
                &mut ingestion_rejected,
                &mut record_consumer_stopped,
                &mut on_validated_frame,
                &mut on_rejected_records,
            )
        },
    );
    let root_failure = if ingestion_rejected {
        Some(ProductCaptureRootFailure::IngestionRejected)
    } else if record_consumer_stopped {
        Some(ProductCaptureRootFailure::RecordConsumerStopped)
    } else {
        capture_report
            .as_ref()
            .err()
            .map(|failure| ProductCaptureRootFailure::Capture(failure.code))
    };
    let cleanup_confirmed = match &capture_report {
        Ok(report) => Some(report.cleanup_confirmed),
        Err(failure) => failure.target_cleanup_confirmed,
    };
    let identity_and_hook_ready = product_readiness.verified();
    Ok(ProductCaptureResult {
        profile: profile.clone(),
        target_descriptor_sha256: descriptor.descriptor_sha256().to_owned(),
        ingestion,
        capture_report,
        root_failure,
        cleanup_confirmed,
        identity_and_hook_ready,
    })
}

fn validate_effective_plan(
    plan: &EffectiveCapturePlan,
    target: &ProductTargetSpec,
    target_sha256: &str,
) -> Result<(), ProductCaptureAdmissionError> {
    plan.validate()
        .map_err(|_| ProductCaptureAdmissionError::InvalidPlan)?;
    let Some(truth) = plan.capture_truth.as_ref() else {
        return Err(ProductCaptureAdmissionError::InvalidPlan);
    };
    truth
        .validate()
        .map_err(|_| ProductCaptureAdmissionError::InvalidPlan)?;
    let required = ["calls.selected", "modules.lifecycle"];
    let budget = CaptureBudgetProfile::BoundedObservationV1.limits();
    if !plan
        .requested_capabilities
        .iter()
        .map(String::as_str)
        .eq(required)
        || !plan
            .enabled_capabilities
            .iter()
            .map(String::as_str)
            .eq(required)
        || !plan.unavailable_capabilities.is_empty()
        || plan.string_bytes != budget.string_bytes
        || plan.memory_bytes != budget.memory_bytes
        || plan.stack_frames != budget.stack_frames
        || plan.timeout_seconds != truth.effective_limits.timeout_seconds
        || truth.budget_profile != CaptureBudgetProfile::BoundedObservationV1
        || truth.requested_limits.string_bytes != budget.string_bytes
        || truth.requested_limits.memory_bytes != budget.memory_bytes
        || truth.requested_limits.stack_frames != budget.stack_frames
        || truth.requested_limits.timeout_seconds != target.duration_seconds()
        || truth.effective_limits.string_bytes != budget.string_bytes
        || truth.effective_limits.memory_bytes != budget.memory_bytes
        || truth.effective_limits.stack_frames != budget.stack_frames
        || truth.effective_limits.timeout_seconds != target.duration_seconds()
        || truth.target_mode != CaptureTargetMode::Spawn
        || truth.target_platform != Some(tw_core::NodePlatform::Linux)
        || truth.target_architecture.as_deref() != Some("x86_64")
        || truth.target_sha256.as_deref() != Some(target_sha256)
        || truth.node_platform != tw_core::NodePlatform::Linux
        || truth.node_architecture != "x86_64"
        || truth.adapter_kind != tw_core::CaptureAdapterKind::Frida
        || !truth.sensor_activation_configurable
        || truth.runtime_hook_readiness_established
        || truth.execution_ready
        || !truth
            .reasons
            .contains(&CapturePlanReason::RuntimeHookReadinessUnproven)
        || truth.reasons.len() != 1
        || truth.reasons.contains(&CapturePlanReason::LimitReduced)
        || truth.layers.len() != tw_core::MAX_CAPTURE_PLAN_LAYERS
        || truth.layers.iter().any(|layer| !layer.available)
    {
        return Err(ProductCaptureAdmissionError::InvalidPlan);
    }
    for feature in &truth.features {
        let required_feature = required.contains(&feature.name.as_str());
        if required_feature {
            if !feature.requested
                || !feature.available
                || !feature.enabled
                || !feature.sensor_supported
            {
                return Err(ProductCaptureAdmissionError::InvalidPlan);
            }
        } else if feature.requested || feature.enabled {
            return Err(ProductCaptureAdmissionError::InvalidPlan);
        }
    }
    if required
        .iter()
        .any(|name| !truth.features.iter().any(|feature| feature.name == *name))
    {
        return Err(ProductCaptureAdmissionError::InvalidPlan);
    }
    Ok(())
}

fn valid_run_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= crate::MAX_RUN_ID_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
        && value != "."
        && value != ".."
}

#[cfg(target_os = "linux")]
const MAX_DYNAMIC_BYTES: u64 = 1024 * 1024;
#[cfg(target_os = "linux")]
const MAX_DYNAMIC_SYMBOLS: u32 = 1_000_000;
#[cfg(target_os = "linux")]
const MAX_HASH_TABLE_BYTES: u64 = 16 * 1024 * 1024;
#[cfg(target_os = "linux")]
const MAX_STRING_TABLE_BYTES: u64 = 16 * 1024 * 1024;
#[cfg(target_os = "linux")]
const ELF64_HEADER_BYTES: u64 = 64;
#[cfg(target_os = "linux")]
const ELF64_PROGRAM_HEADER_BYTES: u64 = 56;
#[cfg(target_os = "linux")]
const ELF64_SYMBOL_BYTES: u64 = 24;
#[cfg(target_os = "linux")]
const ELF64_DYNAMIC_BYTES: u64 = 16;
#[cfg(target_os = "linux")]
const ELF_PAGE_BYTES: u64 = 4096;

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct LoadSegment {
    offset: u64,
    virtual_address: u64,
    file_size: u64,
    memory_size: u64,
    flags: u32,
}

#[cfg(target_os = "linux")]
fn inspect_elf_export(
    descriptor: &crate::target_preparation::TargetDescriptor,
    selected_name: &str,
) -> Result<(StaticExportProof, String), StaticExportError> {
    use sha2::{Digest, Sha256};
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let path = Path::new(descriptor.target().executable_path());
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = options
        .open(path)
        .map_err(|_| StaticExportError::TargetChanged)?;
    let expected = descriptor.object();
    let before = file
        .metadata()
        .map_err(|_| StaticExportError::TargetChanged)?;
    if !before.is_file()
        || before.dev() != expected.device()
        || before.ino() != expected.inode()
        || before.size() != expected.size()
        || before.mode() != expected.mode()
        || before.uid() != expected.uid()
        || before.mtime() != expected.mtime_seconds()
        || before.mtime_nsec() != expected.mtime_nanoseconds()
        || before.ctime() != expected.ctime_seconds()
        || before.ctime_nsec() != expected.ctime_nanoseconds()
    {
        return Err(StaticExportError::TargetChanged);
    }
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 8192];
    let mut reader = file
        .try_clone()
        .map_err(|_| StaticExportError::TargetChanged)?;
    loop {
        let count = reader
            .read(&mut buffer)
            .map_err(|_| StaticExportError::TargetChanged)?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or(StaticExportError::TargetChanged)?;
        if total > crate::MAX_ADAPTER_TARGET_BYTES || total > expected.size() {
            return Err(StaticExportError::TargetChanged);
        }
        hasher.update(&buffer[..count]);
    }
    if total != expected.size() {
        return Err(StaticExportError::TargetChanged);
    }
    let mut digest = String::with_capacity(64);
    for byte in hasher.finalize() {
        use fmt::Write as _;
        let _ = write!(digest, "{byte:02x}");
    }
    if digest != descriptor.target_sha256() {
        return Err(StaticExportError::TargetChanged);
    }
    let proof = parse_dynamic_export(&file, expected.size(), selected_name)?;
    let after = file
        .metadata()
        .map_err(|_| StaticExportError::TargetChanged)?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.size() != after.size()
        || before.mode() != after.mode()
        || before.uid() != after.uid()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
    {
        return Err(StaticExportError::TargetChanged);
    }
    Ok((proof, digest))
}

#[cfg(target_os = "linux")]
fn parse_dynamic_export(
    file: &std::fs::File,
    size: u64,
    selected_name: &str,
) -> Result<StaticExportProof, StaticExportError> {
    let mut header = [0u8; ELF64_HEADER_BYTES as usize];
    read_exact_at(file, &mut header, 0)?;
    if &header[..4] != b"\x7fELF"
        || header[4] != 2
        || header[5] != 1
        || header[6] != 1
        || read_u16(&header, 18)? != 62
        || read_u32(&header, 20)? != 1
        || read_u16(&header, 52)? != 64
    {
        return Err(StaticExportError::InvalidElf);
    }
    let elf_type = read_u16(&header, 16)?;
    if elf_type != 2 && elf_type != 3 {
        return Err(StaticExportError::InvalidElf);
    }
    let phoff = read_u64(&header, 32)?;
    let phentsize = read_u16(&header, 54)?;
    let phnum = read_u16(&header, 56)?;
    if phoff < ELF64_HEADER_BYTES
        || phentsize as u64 != ELF64_PROGRAM_HEADER_BYTES
        || phnum == 0
        || phnum > 1024
    {
        return Err(StaticExportError::InvalidElf);
    }
    let ph_size = ELF64_PROGRAM_HEADER_BYTES
        .checked_mul(u64::from(phnum))
        .ok_or(StaticExportError::InvalidElf)?;
    if checked_range(phoff, ph_size, size).is_none() {
        return Err(StaticExportError::InvalidElf);
    }
    let mut loads = Vec::new();
    let mut dynamic = None;
    for index in 0..phnum {
        let offset = phoff
            .checked_add(ELF64_PROGRAM_HEADER_BYTES * u64::from(index))
            .ok_or(StaticExportError::InvalidElf)?;
        let mut entry = [0u8; ELF64_PROGRAM_HEADER_BYTES as usize];
        read_exact_at(file, &mut entry, offset)?;
        let kind = read_u32(&entry, 0)?;
        let flags = read_u32(&entry, 4)?;
        let file_offset = read_u64(&entry, 8)?;
        let virtual_address = read_u64(&entry, 16)?;
        let file_size = read_u64(&entry, 32)?;
        let memory_size = read_u64(&entry, 40)?;
        if file_size > memory_size || checked_range(file_offset, file_size, size).is_none() {
            return Err(StaticExportError::InvalidElf);
        }
        match kind {
            1 => {
                virtual_address
                    .checked_add(memory_size)
                    .ok_or(StaticExportError::InvalidElf)?;
                loads.push(LoadSegment {
                    offset: file_offset,
                    virtual_address,
                    file_size,
                    memory_size,
                    flags,
                });
            }
            2 => match dynamic.replace((virtual_address, file_size)) {
                None => {}
                Some(_) => return Err(StaticExportError::InvalidElf),
            },
            _ => {}
        }
    }
    if loads.is_empty() || loads.len() > 128 {
        return Err(StaticExportError::InvalidElf);
    }
    let dynamic = dynamic.ok_or(StaticExportError::InvalidElf)?;
    if dynamic.1 == 0 || dynamic.1 > MAX_DYNAMIC_BYTES || dynamic.1 % ELF64_DYNAMIC_BYTES != 0 {
        return Err(StaticExportError::InvalidElf);
    }
    let dynamic_offset = virtual_to_file_offset(&loads, dynamic.0, dynamic.1)
        .ok_or(StaticExportError::InvalidElf)?;
    let mut tags = std::collections::BTreeMap::<i64, u64>::new();
    let mut saw_null = false;
    for index in 0..(dynamic.1 / ELF64_DYNAMIC_BYTES) {
        let at = dynamic_offset
            .checked_add(index * ELF64_DYNAMIC_BYTES)
            .ok_or(StaticExportError::InvalidElf)?;
        let mut entry = [0u8; ELF64_DYNAMIC_BYTES as usize];
        read_exact_at(file, &mut entry, at)?;
        let tag = i64::from_le_bytes(
            entry[..8]
                .try_into()
                .map_err(|_| StaticExportError::InvalidElf)?,
        );
        let value = read_u64(&entry, 8)?;
        if tag == 0 {
            saw_null = true;
            break;
        }
        if matches!(tag, 4 | 5 | 6 | 10 | 11 | 0x6fff_fef5 | 0x6fff_fff0)
            && tags.insert(tag, value).is_some()
        {
            return Err(StaticExportError::InvalidElf);
        }
    }
    if !saw_null {
        return Err(StaticExportError::InvalidElf);
    }
    let symtab = *tags.get(&6).ok_or(StaticExportError::InvalidElf)?;
    let strtab = *tags.get(&5).ok_or(StaticExportError::InvalidElf)?;
    let strsz = *tags.get(&10).ok_or(StaticExportError::InvalidElf)?;
    if tags.get(&11) != Some(&ELF64_SYMBOL_BYTES)
        || strsz == 0
        || strsz > size
        || strsz > MAX_STRING_TABLE_BYTES
    {
        return Err(StaticExportError::InvalidElf);
    }
    let symbol_count = match (tags.get(&4), tags.get(&0x6fff_fef5)) {
        (Some(hash), Some(gnu_hash)) => {
            let sysv = sysv_symbol_count(file, &loads, *hash, size)?;
            let gnu = gnu_symbol_count(file, &loads, *gnu_hash, size)?;
            if sysv != gnu {
                return Err(StaticExportError::InvalidElf);
            }
            sysv
        }
        (Some(hash), None) => sysv_symbol_count(file, &loads, *hash, size)?,
        (None, Some(hash)) => gnu_symbol_count(file, &loads, *hash, size)?,
        (None, None) => return Err(StaticExportError::InvalidElf),
    };
    if symbol_count == 0 || symbol_count > MAX_DYNAMIC_SYMBOLS {
        return Err(StaticExportError::InvalidElf);
    }
    let symbol_table_size = ELF64_SYMBOL_BYTES
        .checked_mul(u64::from(symbol_count))
        .ok_or(StaticExportError::InvalidElf)?;
    if symbol_table_size > MAX_HASH_TABLE_BYTES {
        return Err(StaticExportError::InvalidElf);
    }
    let symbol_table_offset = virtual_to_file_offset(&loads, symtab, symbol_table_size)
        .ok_or(StaticExportError::InvalidElf)?;
    let string_table_offset =
        virtual_to_file_offset(&loads, strtab, strsz).ok_or(StaticExportError::InvalidElf)?;
    let version_table_offset = match tags.get(&0x6fff_fff0) {
        Some(address) => Some(
            virtual_to_file_offset(
                &loads,
                *address,
                u64::from(symbol_count)
                    .checked_mul(2)
                    .ok_or(StaticExportError::InvalidElf)?,
            )
            .ok_or(StaticExportError::InvalidElf)?,
        ),
        None => None,
    };
    let symbol_bytes_len =
        usize::try_from(symbol_table_size).map_err(|_| StaticExportError::InvalidElf)?;
    let mut symbol_bytes = vec![0u8; symbol_bytes_len];
    read_exact_at(file, &mut symbol_bytes, symbol_table_offset)?;
    let string_bytes_len = usize::try_from(strsz).map_err(|_| StaticExportError::InvalidElf)?;
    let mut string_bytes = vec![0u8; string_bytes_len];
    read_exact_at(file, &mut string_bytes, string_table_offset)?;
    let mut version_bytes = if let Some(version_offset) = version_table_offset {
        let version_length = u64::from(symbol_count)
            .checked_mul(2)
            .ok_or(StaticExportError::InvalidElf)?;
        let mut bytes =
            vec![0u8; usize::try_from(version_length).map_err(|_| StaticExportError::InvalidElf)?];
        read_exact_at(file, &mut bytes, version_offset)?;
        Some(bytes)
    } else {
        None
    };
    let min_load_page = loads
        .iter()
        .map(|load| load.virtual_address & !(ELF_PAGE_BYTES - 1))
        .min()
        .ok_or(StaticExportError::InvalidElf)?;
    let selected_bytes = selected_name.as_bytes();
    let mut matches = Vec::new();
    for index in 0..symbol_count {
        let symbol_start = usize::try_from(ELF64_SYMBOL_BYTES * u64::from(index))
            .map_err(|_| StaticExportError::InvalidElf)?;
        let symbol = &symbol_bytes[symbol_start..symbol_start + ELF64_SYMBOL_BYTES as usize];
        let name_offset = u64::from(read_u32(symbol, 0)?);
        if name_offset >= strsz {
            return Err(StaticExportError::InvalidElf);
        }
        let binding = symbol[4] >> 4;
        let symbol_type = symbol[4] & 0x0f;
        let visibility = symbol[5] & 0x03;
        let section_index = read_u16(symbol, 6)?;
        if section_index == 0 || !matches!(binding, 1 | 2) || !matches!(visibility, 0 | 3) {
            continue;
        }
        if selected_bytes.len() + 1 > strsz.saturating_sub(name_offset) as usize {
            continue;
        }
        let name_start = usize::try_from(name_offset).map_err(|_| StaticExportError::InvalidElf)?;
        let name_end = name_start
            .checked_add(selected_bytes.len() + 1)
            .ok_or(StaticExportError::InvalidElf)?;
        let Some(name) = string_bytes.get(name_start..name_end) else {
            return Err(StaticExportError::InvalidElf);
        };
        if name[..selected_bytes.len()] != *selected_bytes || name[selected_bytes.len()] != 0 {
            continue;
        }
        if section_index >= 0xff00 || symbol_type != 2 {
            return Err(StaticExportError::UnsupportedType);
        }
        if let Some(versions) = version_bytes.as_mut() {
            let version_start =
                usize::try_from(2 * u64::from(index)).map_err(|_| StaticExportError::InvalidElf)?;
            let version =
                u16::from_le_bytes([versions[version_start], versions[version_start + 1]]);
            if version & 0x7fff != 1 || version & 0x8000 != 0 {
                return Err(StaticExportError::UnsupportedVersion);
            }
        }
        let value = read_u64(symbol, 8)?;
        let executable_load = loads.iter().any(|load| {
            load.flags & 1 != 0
                && value >= load.virtual_address
                && value < load.virtual_address.saturating_add(load.memory_size)
        });
        if !executable_load || value < min_load_page {
            return Err(StaticExportError::UnsupportedType);
        }
        matches.push(value - min_load_page);
    }
    match matches.as_slice() {
        [] => Err(StaticExportError::Missing),
        [module_offset] => Ok(StaticExportProof {
            module_offset: *module_offset,
        }),
        _ => Err(StaticExportError::Ambiguous),
    }
}

#[cfg(target_os = "linux")]
fn sysv_symbol_count(
    file: &std::fs::File,
    loads: &[LoadSegment],
    address: u64,
    size: u64,
) -> Result<u32, StaticExportError> {
    let header_offset =
        virtual_to_file_offset(loads, address, 8).ok_or(StaticExportError::InvalidElf)?;
    let mut header = [0u8; 8];
    read_exact_at(file, &mut header, header_offset)?;
    let buckets = read_u32(&header, 0)?;
    let chains = read_u32(&header, 4)?;
    if buckets == 0 || buckets > MAX_DYNAMIC_SYMBOLS || chains == 0 || chains > MAX_DYNAMIC_SYMBOLS
    {
        return Err(StaticExportError::InvalidElf);
    }
    let words = u64::from(buckets)
        .checked_add(u64::from(chains))
        .ok_or(StaticExportError::InvalidElf)?;
    let bytes = 8u64
        .checked_add(words.checked_mul(4).ok_or(StaticExportError::InvalidElf)?)
        .ok_or(StaticExportError::InvalidElf)?;
    if bytes > MAX_HASH_TABLE_BYTES {
        return Err(StaticExportError::InvalidElf);
    }
    let table_offset =
        virtual_to_file_offset(loads, address, bytes).ok_or(StaticExportError::InvalidElf)?;
    if checked_range(table_offset, bytes, size).is_none() {
        return Err(StaticExportError::InvalidElf);
    }
    let mut table = vec![0u8; usize::try_from(bytes).map_err(|_| StaticExportError::InvalidElf)?];
    read_exact_at(file, &mut table, table_offset)?;
    for offset in (8..table.len()).step_by(4) {
        let word = table
            .get(offset..offset + 4)
            .ok_or(StaticExportError::InvalidElf)?;
        if read_u32(word, 0)? >= chains {
            return Err(StaticExportError::InvalidElf);
        }
    }
    Ok(chains)
}

#[cfg(target_os = "linux")]
fn gnu_symbol_count(
    file: &std::fs::File,
    loads: &[LoadSegment],
    address: u64,
    size: u64,
) -> Result<u32, StaticExportError> {
    let header_offset =
        virtual_to_file_offset(loads, address, 16).ok_or(StaticExportError::InvalidElf)?;
    let mut header = [0u8; 16];
    read_exact_at(file, &mut header, header_offset)?;
    let bucket_count = read_u32(&header, 0)?;
    let symbol_offset = read_u32(&header, 4)?;
    let bloom_count = read_u32(&header, 8)?;
    if bucket_count == 0
        || bloom_count == 0
        || symbol_offset == 0
        || symbol_offset > MAX_DYNAMIC_SYMBOLS
        || bucket_count > MAX_DYNAMIC_SYMBOLS
        || bloom_count > MAX_DYNAMIC_SYMBOLS
    {
        return Err(StaticExportError::InvalidElf);
    }
    let bucket_address = address
        .checked_add(16)
        .and_then(|value| value.checked_add(u64::from(bloom_count) * 8))
        .ok_or(StaticExportError::InvalidElf)?;
    let chain_address = bucket_address
        .checked_add(u64::from(bucket_count) * 4)
        .ok_or(StaticExportError::InvalidElf)?;
    let bloom_bytes = u64::from(bloom_count)
        .checked_mul(8)
        .ok_or(StaticExportError::InvalidElf)?;
    let bucket_bytes = u64::from(bucket_count)
        .checked_mul(4)
        .ok_or(StaticExportError::InvalidElf)?;
    let header_table_bytes = 16u64
        .checked_add(bloom_bytes)
        .and_then(|value| value.checked_add(bucket_bytes))
        .ok_or(StaticExportError::InvalidElf)?;
    if header_table_bytes > MAX_HASH_TABLE_BYTES {
        return Err(StaticExportError::InvalidElf);
    }
    let header_table_offset = virtual_to_file_offset(loads, address, header_table_bytes)
        .ok_or(StaticExportError::InvalidElf)?;
    let mut header_table =
        vec![0u8; usize::try_from(header_table_bytes).map_err(|_| StaticExportError::InvalidElf)?];
    read_exact_at(file, &mut header_table, header_table_offset)?;
    let bucket_start =
        usize::try_from(16 + bloom_bytes).map_err(|_| StaticExportError::InvalidElf)?;
    let bucket_table = &header_table[bucket_start..bucket_start + bucket_bytes as usize];
    let (chain_offset, chain_available) =
        virtual_file_region(loads, chain_address, size).ok_or(StaticExportError::InvalidElf)?;
    let max_chain_symbols =
        (chain_available / 4).min(u64::from(MAX_DYNAMIC_SYMBOLS.saturating_sub(symbol_offset)));
    if max_chain_symbols == 0 || max_chain_symbols.saturating_mul(4) > MAX_HASH_TABLE_BYTES {
        return Err(StaticExportError::InvalidElf);
    }
    let mut chain_table = vec![
        0u8;
        usize::try_from(max_chain_symbols * 4)
            .map_err(|_| StaticExportError::InvalidElf)?
    ];
    read_exact_at(file, &mut chain_table, chain_offset)?;
    let mut terminal_indexes =
        vec![None; usize::try_from(max_chain_symbols).map_err(|_| StaticExportError::InvalidElf)?];
    let mut maximum = symbol_offset.saturating_sub(1);
    let mut total_chain_steps = 0u32;
    for offset in (0..bucket_table.len()).step_by(4) {
        let word = bucket_table
            .get(offset..offset + 4)
            .ok_or(StaticExportError::InvalidElf)?;
        let first = read_u32(word, 0)?;
        if first == 0 {
            continue;
        }
        if first < symbol_offset || first >= MAX_DYNAMIC_SYMBOLS {
            return Err(StaticExportError::InvalidElf);
        }
        let first_chain_index = first
            .checked_sub(symbol_offset)
            .ok_or(StaticExportError::InvalidElf)?;
        if let Some(terminal) = terminal_indexes
            .get(first_chain_index as usize)
            .and_then(|value| *value)
        {
            maximum = maximum.max(terminal);
            continue;
        }
        let mut index = first;
        let mut path = Vec::new();
        let terminal = loop {
            let chain_index = index
                .checked_sub(symbol_offset)
                .ok_or(StaticExportError::InvalidElf)?;
            if let Some(cached_terminal) = terminal_indexes
                .get(chain_index as usize)
                .and_then(|value| *value)
            {
                break cached_terminal;
            }
            let start = usize::try_from(u64::from(chain_index) * 4)
                .map_err(|_| StaticExportError::InvalidElf)?;
            let bytes = chain_table
                .get(start..start + 4)
                .ok_or(StaticExportError::InvalidElf)?;
            let chain = read_u32(bytes, 0)?;
            total_chain_steps = total_chain_steps.saturating_add(1);
            if total_chain_steps > MAX_DYNAMIC_SYMBOLS {
                return Err(StaticExportError::InvalidElf);
            }
            path.push(chain_index as usize);
            if chain & 1 != 0 {
                break index;
            }
            index = index.checked_add(1).ok_or(StaticExportError::InvalidElf)?;
            if index >= MAX_DYNAMIC_SYMBOLS {
                return Err(StaticExportError::InvalidElf);
            }
        };
        for chain_index in path {
            if let Some(slot) = terminal_indexes.get_mut(chain_index) {
                *slot = Some(terminal);
            }
        }
        maximum = maximum.max(terminal);
    }
    maximum
        .checked_add(1)
        .filter(|count| *count > 0 && *count <= MAX_DYNAMIC_SYMBOLS)
        .ok_or(StaticExportError::InvalidElf)
}

#[cfg(target_os = "linux")]
fn virtual_to_file_offset(loads: &[LoadSegment], address: u64, length: u64) -> Option<u64> {
    let end = address.checked_add(length)?;
    let mut result = None;
    for load in loads {
        let segment_end = load.virtual_address.checked_add(load.file_size)?;
        if address >= load.virtual_address && end <= segment_end {
            let offset = load
                .offset
                .checked_add(address.checked_sub(load.virtual_address)?)?;
            if result.is_some_and(|previous| previous != offset) {
                return None;
            }
            result = Some(offset);
        }
    }
    result
}

#[cfg(target_os = "linux")]
fn virtual_file_region(loads: &[LoadSegment], address: u64, total: u64) -> Option<(u64, u64)> {
    let mut found = None;
    for load in loads {
        let end = load.virtual_address.checked_add(load.file_size)?;
        if address >= load.virtual_address && address < end {
            let offset = load
                .offset
                .checked_add(address.checked_sub(load.virtual_address)?)?;
            let remaining = end.checked_sub(address)?;
            if found.is_some_and(|(previous_offset, previous_remaining)| {
                previous_offset != offset || previous_remaining != remaining
            }) {
                return None;
            }
            found = Some((offset, remaining.min(total.saturating_sub(offset))));
        }
    }
    found
}

#[cfg(target_os = "linux")]
fn checked_range(offset: u64, length: u64, total: u64) -> Option<()> {
    offset
        .checked_add(length)
        .filter(|end| *end <= total)
        .map(|_| ())
}

#[cfg(target_os = "linux")]
fn read_exact_at(
    file: &std::fs::File,
    buffer: &mut [u8],
    offset: u64,
) -> Result<(), StaticExportError> {
    use std::os::unix::fs::FileExt;
    let mut read = 0usize;
    while read < buffer.len() {
        let current = offset
            .checked_add(read as u64)
            .ok_or(StaticExportError::InvalidElf)?;
        match file.read_at(&mut buffer[read..], current) {
            Ok(0) => return Err(StaticExportError::InvalidElf),
            Ok(count) => read += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(StaticExportError::InvalidElf),
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, StaticExportError> {
    let value = bytes
        .get(offset..offset + 2)
        .ok_or(StaticExportError::InvalidElf)?;
    Ok(u16::from_le_bytes(
        value
            .try_into()
            .map_err(|_| StaticExportError::InvalidElf)?,
    ))
}

#[cfg(target_os = "linux")]
fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, StaticExportError> {
    let value = bytes
        .get(offset..offset + 4)
        .ok_or(StaticExportError::InvalidElf)?;
    Ok(u32::from_le_bytes(
        value
            .try_into()
            .map_err(|_| StaticExportError::InvalidElf)?,
    ))
}

#[cfg(target_os = "linux")]
fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, StaticExportError> {
    let value = bytes
        .get(offset..offset + 8)
        .ok_or(StaticExportError::InvalidElf)?;
    Ok(u64::from_le_bytes(
        value
            .try_into()
            .map_err(|_| StaticExportError::InvalidElf)?,
    ))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::capture_plan::{query_product_capture_plan, CaptureAssetPin};
    use sha2::Digest;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tw_core::{
        CapabilityStatus, CaptureAdapterKind, NodeCapability, NodeCapabilityModel, NodeId,
        NodePlatform,
    };

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

    struct FixtureDirectory(PathBuf);

    impl FixtureDirectory {
        fn new() -> Self {
            let id = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "traceweaver-selected-call-{}-{id}",
                std::process::id()
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for FixtureDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn compile_smoke_target(directory: &FixtureDirectory, executable_type: &str) -> PathBuf {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let source = root.join("integrations/frida/product_smoke_target.c");
        let output = directory.path().join(executable_type);
        let mut command = Command::new("cc");
        command
            .arg("-rdynamic")
            .arg("-Wl,--hash-style=both")
            .arg(if executable_type == "pie" {
                "-fPIE"
            } else {
                "-fno-pie"
            })
            .arg(if executable_type == "pie" {
                "-pie"
            } else {
                "-no-pie"
            })
            .arg(source)
            .arg("-ldl")
            .arg("-o")
            .arg(&output);
        let status = command
            .status()
            .expect("cc is needed for generated ELF fixture");
        assert!(
            status.success(),
            "generated benign ELF fixture must compile"
        );
        fs::set_permissions(&output, fs::Permissions::from_mode(0o700)).unwrap();
        output
    }

    fn compile_versioned_smoke_target(directory: &FixtureDirectory) -> PathBuf {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let source = root.join("integrations/frida/product_smoke_target.c");
        let version_script = directory.path().join("version.map");
        fs::write(
            &version_script,
            "TW_1 { global: traceweaver_smoke_selected; local: *; };\n",
        )
        .unwrap();
        let output = directory.path().join("versioned");
        let status = Command::new("cc")
            .args(["-rdynamic", "-Wl,--hash-style=both", "-fPIE", "-pie"])
            .arg(&source)
            .arg("-ldl")
            .arg(format!("-Wl,--version-script={}", version_script.display()))
            .arg("-o")
            .arg(&output)
            .status()
            .expect("cc is needed for generated versioned ELF fixture");
        assert!(status.success(), "versioned ELF fixture must compile");
        fs::set_permissions(&output, fs::Permissions::from_mode(0o700)).unwrap();
        output
    }

    fn duplicate_selected_dynsym(path: &Path, selected_name: &str) {
        let mut bytes = fs::read(path).unwrap();
        let program_offset = read_u64(&bytes, 32).unwrap();
        let program_entry_bytes = u64::from(read_u16(&bytes, 54).unwrap());
        let program_count = read_u16(&bytes, 56).unwrap();
        let mut loads = Vec::new();
        let mut dynamic = None;
        for index in 0..u64::from(program_count) {
            let entry = usize::try_from(program_offset + index * program_entry_bytes).unwrap();
            let kind = read_u32(&bytes, entry).unwrap();
            let file_offset = read_u64(&bytes, entry + 8).unwrap();
            let virtual_address = read_u64(&bytes, entry + 16).unwrap();
            let file_size = read_u64(&bytes, entry + 32).unwrap();
            if kind == 1 {
                loads.push((file_offset, virtual_address, file_size));
            } else if kind == 2 {
                dynamic = Some((file_offset, file_size));
            }
        }
        let address_to_offset = |address: u64, length: u64| {
            let end = address.checked_add(length)?;
            let mut found = None;
            for &(file_offset, virtual_address, file_size) in &loads {
                if address >= virtual_address && end <= virtual_address.checked_add(file_size)? {
                    let candidate = file_offset.checked_add(address - virtual_address)?;
                    if found.is_some_and(|previous| previous != candidate) {
                        return None;
                    }
                    found = Some(candidate);
                }
            }
            found.and_then(|offset| usize::try_from(offset).ok())
        };
        let (dynamic_offset, dynamic_size) = dynamic.expect("ELF has PT_DYNAMIC");
        let mut tags = std::collections::BTreeMap::new();
        for index in 0..dynamic_size / ELF64_DYNAMIC_BYTES {
            let entry = usize::try_from(dynamic_offset + index * ELF64_DYNAMIC_BYTES).unwrap();
            let tag = i64::from_le_bytes(bytes[entry..entry + 8].try_into().unwrap());
            if tag == 0 {
                break;
            }
            let value = read_u64(&bytes, entry + 8).unwrap();
            if matches!(tag, 4 | 5 | 6 | 10 | 11 | 0x6fff_fff0) {
                tags.insert(tag, value);
            }
        }
        assert_eq!(tags.get(&11), Some(&ELF64_SYMBOL_BYTES));
        let hash_offset = address_to_offset(*tags.get(&4).expect("DT_HASH"), 8).unwrap();
        let symbol_count = read_u32(&bytes, hash_offset + 4).unwrap();
        let symbol_table_offset = address_to_offset(
            *tags.get(&6).expect("DT_SYMTAB"),
            u64::from(symbol_count) * ELF64_SYMBOL_BYTES,
        )
        .unwrap();
        let string_table_offset = address_to_offset(
            *tags.get(&5).expect("DT_STRTAB"),
            *tags.get(&10).expect("DT_STRSZ"),
        )
        .unwrap();
        let string_table_size = usize::try_from(*tags.get(&10).unwrap()).unwrap();
        let version_table_offset = tags
            .get(&0x6fff_fff0)
            .map(|address| address_to_offset(*address, u64::from(symbol_count) * 2).unwrap());
        let symbol_name = |index: u32| {
            let offset = symbol_table_offset + index as usize * ELF64_SYMBOL_BYTES as usize;
            let name_offset = read_u32(&bytes, offset).unwrap() as usize;
            let start = string_table_offset + name_offset;
            let end = start + string_table_size.saturating_sub(name_offset);
            let name = &bytes[start..end];
            let terminator = name.iter().position(|byte| *byte == 0).unwrap();
            &name[..terminator]
        };
        let selected_index = (0..symbol_count)
            .find(|index| symbol_name(*index) == selected_name.as_bytes())
            .expect("selected export appears in dynamic symbols");
        let selected_offset =
            symbol_table_offset + selected_index as usize * ELF64_SYMBOL_BYTES as usize;
        let selected_version = version_table_offset.map_or(1, |version_offset| {
            read_u16(&bytes, version_offset + selected_index as usize * 2).unwrap() & 0x7fff
        });
        let destination_index = (0..symbol_count)
            .find(|index| {
                if *index == selected_index {
                    return false;
                }
                let offset = symbol_table_offset + *index as usize * ELF64_SYMBOL_BYTES as usize;
                let info = bytes[offset + 4];
                let visibility = bytes[offset + 5] & 0x03;
                let section = read_u16(&bytes, offset + 6).unwrap();
                let version = version_table_offset.map_or(1, |version_offset| {
                    read_u16(&bytes, version_offset + *index as usize * 2).unwrap() & 0x7fff
                });
                section != 0
                    && section < 0xff00
                    && matches!(info >> 4, 1 | 2)
                    && info & 0x0f == 2
                    && matches!(visibility, 0 | 3)
                    && version == selected_version
            })
            .expect("another visible defined function has compatible version metadata");
        assert_ne!(symbol_name(destination_index), selected_name.as_bytes());
        let destination_offset =
            symbol_table_offset + destination_index as usize * ELF64_SYMBOL_BYTES as usize;
        let selected_record = bytes[selected_offset..selected_offset + 24].to_vec();
        bytes[destination_offset..destination_offset + 24].copy_from_slice(&selected_record);
        fs::write(path, bytes).unwrap();
    }

    fn set_selected_dynsym_type(path: &Path, selected_name: &str, symbol_type: u8) {
        use std::os::unix::fs::FileExt;

        assert!(symbol_type <= 0x0f);
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        let file_size = file.metadata().unwrap().len();
        // First apply the production parser's full bounded validation to this
        // known-good ordinary export. The offsets below use the same checked
        // ELF, PT_LOAD, SysV hash, and virtual-address helpers.
        parse_dynamic_export(&file, file_size, selected_name)
            .expect("ordinary fixture export must pass bounded ELF parsing");

        let mut header = [0u8; ELF64_HEADER_BYTES as usize];
        read_exact_at(&file, &mut header, 0).unwrap();
        assert_eq!(&header[..4], b"\x7fELF");
        assert_eq!(header[4], 2);
        assert_eq!(header[5], 1);
        assert_eq!(read_u16(&header, 18).unwrap(), 62);
        let phoff = read_u64(&header, 32).unwrap();
        let phentsize = read_u16(&header, 54).unwrap();
        let phnum = read_u16(&header, 56).unwrap();
        assert_eq!(u64::from(phentsize), ELF64_PROGRAM_HEADER_BYTES);
        assert!(phnum > 0 && phnum <= 1024);
        let ph_size = ELF64_PROGRAM_HEADER_BYTES * u64::from(phnum);
        assert!(checked_range(phoff, ph_size, file_size).is_some());

        let mut loads = Vec::new();
        let mut dynamic = None;
        for index in 0..u64::from(phnum) {
            let offset = phoff + index * ELF64_PROGRAM_HEADER_BYTES;
            let mut entry = [0u8; ELF64_PROGRAM_HEADER_BYTES as usize];
            read_exact_at(&file, &mut entry, offset).unwrap();
            let kind = read_u32(&entry, 0).unwrap();
            let flags = read_u32(&entry, 4).unwrap();
            let file_offset = read_u64(&entry, 8).unwrap();
            let virtual_address = read_u64(&entry, 16).unwrap();
            let segment_file_size = read_u64(&entry, 32).unwrap();
            let memory_size = read_u64(&entry, 40).unwrap();
            assert!(segment_file_size <= memory_size);
            assert!(checked_range(file_offset, segment_file_size, file_size).is_some());
            match kind {
                1 => loads.push(LoadSegment {
                    offset: file_offset,
                    virtual_address,
                    file_size: segment_file_size,
                    memory_size,
                    flags,
                }),
                2 => assert!(dynamic
                    .replace((virtual_address, segment_file_size))
                    .is_none()),
                _ => {}
            }
        }
        assert!(!loads.is_empty() && loads.len() <= 128);
        let (dynamic_address, dynamic_size) = dynamic.expect("fixture has PT_DYNAMIC");
        assert!(dynamic_size > 0 && dynamic_size <= MAX_DYNAMIC_BYTES);
        assert_eq!(dynamic_size % ELF64_DYNAMIC_BYTES, 0);
        let dynamic_offset = virtual_to_file_offset(&loads, dynamic_address, dynamic_size).unwrap();
        let mut tags = std::collections::BTreeMap::new();
        let mut saw_null = false;
        for index in 0..dynamic_size / ELF64_DYNAMIC_BYTES {
            let offset = dynamic_offset + index * ELF64_DYNAMIC_BYTES;
            let mut entry = [0u8; ELF64_DYNAMIC_BYTES as usize];
            read_exact_at(&file, &mut entry, offset).unwrap();
            let tag = i64::from_le_bytes(entry[..8].try_into().unwrap());
            if tag == 0 {
                saw_null = true;
                break;
            }
            if matches!(tag, 4 | 5 | 6 | 10 | 11 | 0x6fff_fef5 | 0x6fff_fff0) {
                assert!(tags.insert(tag, read_u64(&entry, 8).unwrap()).is_none());
            }
        }
        assert!(saw_null);
        let hash = *tags.get(&4).expect("fixture has a SysV hash table");
        let symbol_count = sysv_symbol_count(&file, &loads, hash, file_size).unwrap();
        assert!(symbol_count > 0 && symbol_count <= MAX_DYNAMIC_SYMBOLS);
        let symbol_table_size = ELF64_SYMBOL_BYTES * u64::from(symbol_count);
        assert!(symbol_table_size <= MAX_HASH_TABLE_BYTES);
        let symbol_table_offset = virtual_to_file_offset(
            &loads,
            *tags.get(&6).expect("fixture has DT_SYMTAB"),
            symbol_table_size,
        )
        .unwrap();
        let string_table_size = *tags.get(&10).expect("fixture has DT_STRSZ");
        assert!(string_table_size > 0 && string_table_size <= MAX_STRING_TABLE_BYTES);
        let string_table_offset = virtual_to_file_offset(
            &loads,
            *tags.get(&5).expect("fixture has DT_STRTAB"),
            string_table_size,
        )
        .unwrap();
        assert_eq!(tags.get(&11), Some(&ELF64_SYMBOL_BYTES));
        let mut symbols = vec![0; usize::try_from(symbol_table_size).unwrap()];
        read_exact_at(&file, &mut symbols, symbol_table_offset).unwrap();
        let mut strings = vec![0; usize::try_from(string_table_size).unwrap()];
        read_exact_at(&file, &mut strings, string_table_offset).unwrap();

        let mut selected_offset = None;
        for index in 0..symbol_count {
            let offset = usize::try_from(u64::from(index) * ELF64_SYMBOL_BYTES).unwrap();
            let symbol = &symbols[offset..offset + ELF64_SYMBOL_BYTES as usize];
            let name_offset = usize::try_from(read_u32(symbol, 0).unwrap()).unwrap();
            let name_bytes = strings
                .get(name_offset..)
                .expect("symbol name is in string table");
            let name_end = name_bytes.iter().position(|byte| *byte == 0).unwrap();
            let binding = symbol[4] >> 4;
            let visibility = symbol[5] & 0x03;
            let section = read_u16(symbol, 6).unwrap();
            if matches!(binding, 1 | 2)
                && matches!(visibility, 0 | 3)
                && section != 0
                && name_bytes[..name_end] == *selected_name.as_bytes()
            {
                assert!(selected_offset
                    .replace(symbol_table_offset + u64::from(index) * ELF64_SYMBOL_BYTES)
                    .is_none());
            }
        }
        let info_offset = selected_offset.expect("fixture export appears in dynsym") + 4;
        let mut info = [0u8; 1];
        read_exact_at(&file, &mut info, info_offset).unwrap();
        assert_eq!(info[0] & 0x0f, 2, "fixture export is an ordinary function");
        let updated = (info[0] & 0xf0) | symbol_type;
        assert_eq!(file.write_at(&[updated], info_offset).unwrap(), 1);
        file.sync_all().unwrap();
    }

    fn prepared_target(
        path: &Path,
        export_name: &str,
        arguments: Vec<String>,
    ) -> crate::target_preparation::PreparedTarget {
        let profile = SelectedCallsProfile::builtin();
        let target = ProductTargetSpec::new(
            path.to_string_lossy().into_owned(),
            export_name.into(),
            arguments,
            Some(10),
        )
        .unwrap();
        crate::target_preparation::prepare_target(&profile, &target).unwrap()
    }

    fn local_node() -> NodeCapabilityModel {
        NodeCapabilityModel {
            node_id: NodeId("selected-call-local-smoke".into()),
            platform: NodePlatform::Linux,
            architecture: "x86_64".into(),
            adapters: vec![CaptureAdapterKind::Frida],
            capture_capabilities: [
                "calls.selected",
                "modules.lifecycle",
                tw_core::NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS,
            ]
            .into_iter()
            .map(|name| NodeCapability {
                name: name.into(),
                status: CapabilityStatus::Available,
                detail: None,
            })
            .collect(),
            environment_capabilities: Vec::new(),
        }
    }

    fn packaged_asset_pin(path: &Path) -> CaptureAssetPin {
        let bytes = fs::read(path).unwrap();
        CaptureAssetPin {
            expected_sha256: format!("{:x}", sha2::Sha256::digest(bytes)),
        }
    }

    #[test]
    fn product_raw_frame_callback_runs_only_after_ingest_acceptance() {
        let mut ingestor = tw_ingest::Ingestor::with_limits(
            "managed-run",
            crate::MAX_ADAPTER_LINE_BYTES,
            tw_core::CaptureBudgetProfile::BoundedObservationV1
                .limits()
                .string_bytes as usize,
        );
        let mut report = ProductIngestionReport::default();
        let mut rejected_by_ingest = false;
        let mut consumer_stopped = false;
        let mut forwarded = Vec::<Vec<u8>>::new();
        let mut rejected_frames = 0usize;
        let malformed = b"{not-json";

        let rejected_result = ingest_and_forward_product_frame(
            &mut ingestor,
            &mut report,
            malformed,
            &mut rejected_by_ingest,
            &mut consumer_stopped,
            &mut |raw, _records| {
                forwarded.push(raw.to_vec());
                Ok(())
            },
            &mut |_records| {
                rejected_frames += 1;
                Ok(())
            },
        );
        assert!(rejected_result.is_err());
        assert!(rejected_by_ingest);
        assert!(!consumer_stopped);
        assert_eq!(rejected_frames, 1);
        assert!(forwarded.is_empty());
        assert_eq!(report.frames_received, 1);
        assert_eq!(report.locally_validated_frames, 0);
        assert_eq!(report.rejected_frames, 1);

        let accepted = serde_json::to_vec(&serde_json::json!({
            "protocol_version": 2,
            "message_type": "traceweaver.diagnostic",
            "payload": {"message": "bounded collector report"}
        }))
        .unwrap();
        let accepted_result = ingest_and_forward_product_frame(
            &mut ingestor,
            &mut report,
            &accepted,
            &mut rejected_by_ingest,
            &mut consumer_stopped,
            &mut |raw, records| {
                assert!(matches!(
                    records.first(),
                    Some(TraceRecord::Diagnostic(value)) if value.code == "collector_reported"
                ));
                forwarded.push(raw.to_vec());
                Ok(())
            },
            &mut |_records| {
                rejected_frames += 1;
                Ok(())
            },
        );
        assert!(accepted_result.is_ok());
        assert_eq!(forwarded, vec![accepted]);
        assert_eq!(report.frames_received, 2);
        assert_eq!(report.locally_validated_frames, 1);
        assert_eq!(report.rejected_frames, 1);
    }

    #[test]
    fn product_plan_id_and_abi_are_fixed() {
        let configuration = ProductCallConfiguration {
            export_name: "consume_value".into(),
            abi: ProductTargetAbi::Sysv64U64U32,
            plan_id: PRODUCT_CALL_PLAN_ID,
        };
        assert_eq!(configuration.plan_id, "selected-calls-v1-sysv64-u64-u32-v1");
        assert_eq!(configuration.abi, ProductTargetAbi::Sysv64U64U32);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn static_export_proof_reads_only_bounded_pie_and_exec_dynamic_tables() {
        let directory = FixtureDirectory::new();
        for executable_type in ["pie", "exec"] {
            let path = compile_smoke_target(&directory, executable_type);
            let prepared = prepared_target(&path, "traceweaver_smoke_selected", Vec::new());
            assert!(
                verify_selected_export(&prepared).is_ok(),
                "{executable_type}"
            );
            let missing = prepared_target(&path, "traceweaver_not_present", Vec::new());
            assert_eq!(
                verify_selected_export(&missing),
                Err(StaticExportError::Missing)
            );
            let data = prepared_target(&path, "traceweaver_smoke_data", Vec::new());
            assert_eq!(
                verify_selected_export(&data),
                Err(StaticExportError::UnsupportedType)
            );
            #[cfg(target_env = "gnu")]
            {
                let ifunc = prepared_target(&path, "traceweaver_smoke_ifunc", Vec::new());
                assert_eq!(
                    verify_selected_export(&ifunc),
                    Err(StaticExportError::UnsupportedType)
                );
            }

            let synthetic_ifunc_path = directory
                .path()
                .join(format!("{executable_type}-synthetic-ifunc"));
            fs::copy(&path, &synthetic_ifunc_path).unwrap();
            fs::set_permissions(&synthetic_ifunc_path, fs::Permissions::from_mode(0o700)).unwrap();
            // musl toolchains do not support compiling GNU IFUNC declarations.
            // Mutate a copied ordinary export's ELF dynsym type instead, then
            // prepare it so the descriptor hash covers the mutated bytes.
            set_selected_dynsym_type(
                &synthetic_ifunc_path,
                "traceweaver_smoke_selected",
                10, // STT_GNU_IFUNC
            );
            let synthetic_ifunc = prepared_target(
                &synthetic_ifunc_path,
                "traceweaver_smoke_selected",
                Vec::new(),
            );
            assert_eq!(
                verify_selected_export(&synthetic_ifunc),
                Err(StaticExportError::UnsupportedType)
            );
        }
        let ambiguous_path = compile_smoke_target(&directory, "ambiguous");
        duplicate_selected_dynsym(&ambiguous_path, "traceweaver_smoke_selected");
        let ambiguous = prepared_target(&ambiguous_path, "traceweaver_smoke_selected", Vec::new());
        assert_eq!(
            verify_selected_export(&ambiguous),
            Err(StaticExportError::Ambiguous)
        );
        let versioned_path = compile_versioned_smoke_target(&directory);
        let versioned = prepared_target(&versioned_path, "traceweaver_smoke_selected", Vec::new());
        assert_eq!(
            verify_selected_export(&versioned),
            Err(StaticExportError::UnsupportedVersion)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn elf_hash_table_bounds_reject_oversized_sysv_and_memoize_shared_gnu_chains() {
        use std::io::Write;

        let directory = FixtureDirectory::new();
        let sysv_path = directory.path().join("sysv-hash");
        let mut sysv = std::fs::File::create(&sysv_path).unwrap();
        let mut header = [0u8; 8];
        header[..4].copy_from_slice(&(MAX_DYNAMIC_SYMBOLS + 1).to_le_bytes());
        header[4..].copy_from_slice(&1u32.to_le_bytes());
        sysv.write_all(&header).unwrap();
        sysv.sync_all().unwrap();
        drop(sysv);
        let sysv = std::fs::File::open(&sysv_path).unwrap();
        let load = LoadSegment {
            offset: 0,
            virtual_address: 0,
            file_size: 8,
            memory_size: 8,
            flags: 5,
        };
        assert_eq!(
            sysv_symbol_count(&sysv, &[load], 0, 8),
            Err(StaticExportError::InvalidElf)
        );

        let bucket_count = 100_000u32;
        let chain_count = 10_000u32;
        let mut gnu =
            Vec::with_capacity(16 + 8 + bucket_count as usize * 4 + chain_count as usize * 4);
        gnu.extend_from_slice(&bucket_count.to_le_bytes());
        gnu.extend_from_slice(&1u32.to_le_bytes());
        gnu.extend_from_slice(&1u32.to_le_bytes());
        gnu.extend_from_slice(&0u32.to_le_bytes());
        gnu.extend_from_slice(&0u64.to_le_bytes());
        for _ in 0..bucket_count {
            gnu.extend_from_slice(&1u32.to_le_bytes());
        }
        for index in 0..chain_count {
            let chain_word: u32 = if index + 1 == chain_count { 1 } else { 2 };
            gnu.extend_from_slice(&chain_word.to_le_bytes());
        }
        let gnu_path = directory.path().join("gnu-hash");
        let mut gnu_file = std::fs::File::create(&gnu_path).unwrap();
        gnu_file.write_all(&gnu).unwrap();
        gnu_file.sync_all().unwrap();
        drop(gnu_file);
        let gnu_file = std::fs::File::open(&gnu_path).unwrap();
        let load = LoadSegment {
            offset: 0,
            virtual_address: 0,
            file_size: gnu.len() as u64,
            memory_size: gnu.len() as u64,
            flags: 5,
        };
        let chain_address = 16 + 8 + u64::from(bucket_count) * 4;
        assert_eq!(
            virtual_file_region(&[load], chain_address, gnu.len() as u64),
            Some((chain_address, u64::from(chain_count) * 4))
        );
        assert_eq!(
            gnu_symbol_count(&gnu_file, &[load], 0, gnu.len() as u64),
            Ok(chain_count + 1)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn product_admission_rejects_unavailable_capability_and_changed_target_before_spawn() {
        let directory = FixtureDirectory::new();
        let executable = compile_smoke_target(&directory, "pie");
        let profile = SelectedCallsProfile::builtin();
        let prepared = prepared_target(&executable, "traceweaver_smoke_selected", Vec::new());
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let bridge_path = root.join("integrations/frida/bridge.py");
        let sensor_path = root.join("integrations/frida/agent/traceweaver-agent.js");
        let bridge_pin = packaged_asset_pin(&bridge_path);
        let sensor_pin = packaged_asset_pin(&sensor_path);
        let no_spawn_adapter = FridaAdapter {
            backend: crate::PythonBridgeBackend {
                python: "/this/path/is/not/launched/by-preflight".into(),
                bridge: bridge_path,
            },
        };

        let mut unavailable_node = local_node();
        unavailable_node
            .capture_capabilities
            .iter_mut()
            .find(|capability| capability.name == "calls.selected")
            .unwrap()
            .status = CapabilityStatus::Unavailable;
        let unavailable_plan = crate::capture_plan::test_product_capture_plan(
            &profile,
            &prepared,
            &unavailable_node,
            &bridge_pin,
            &sensor_pin,
        )
        .expect("deterministic test plan should preserve unavailable capability truth");
        assert_eq!(
            unavailable_plan.enabled_capabilities,
            vec!["modules.lifecycle".to_owned()]
        );
        assert_eq!(
            capture_selected_calls(
                &no_spawn_adapter,
                &sensor_path,
                &bridge_pin,
                &sensor_pin,
                &profile,
                &prepared,
                &unavailable_plan,
                "unavailable-capability",
                &CaptureCancellation::default(),
                |_| Ok(()),
            ),
            Err(ProductCaptureAdmissionError::InvalidPlan)
        );

        let plan = crate::capture_plan::test_product_capture_plan(
            &profile,
            &prepared,
            &local_node(),
            &bridge_pin,
            &sensor_pin,
        )
        .expect("valid deterministic product plan");
        use std::io::Write;
        let mut changed = std::fs::OpenOptions::new()
            .append(true)
            .open(&executable)
            .unwrap();
        changed.write_all(b"changed after prepare").unwrap();
        changed.sync_all().unwrap();
        assert_eq!(
            capture_selected_calls(
                &no_spawn_adapter,
                &sensor_path,
                &bridge_pin,
                &sensor_pin,
                &profile,
                &prepared,
                &plan,
                "changed-target",
                &CaptureCancellation::default(),
                |_| Ok(()),
            ),
            Err(ProductCaptureAdmissionError::StaticExport(
                StaticExportError::TargetChanged
            ))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "opt-in local Frida smoke; builds and runs only the benign checked-in C fixture"]
    fn real_frida_product_smoke_first_call_large_scalar_module_lifecycle_and_zero_call() {
        assert_eq!(
            std::env::var("TRACEWEAVER_RUN_FRIDA_PRODUCT_SMOKE")
                .ok()
                .as_deref(),
            Some("1"),
            "set TRACEWEAVER_RUN_FRIDA_PRODUCT_SMOKE=1 to explicitly run the benign local Frida smoke"
        );
        let directory = FixtureDirectory::new();
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let source = root.join("integrations/frida/product_smoke_target.c");
        let plugin_source = root.join("integrations/frida/product_smoke_plugin.c");
        let executable = directory.path().join("product-smoke-pie");
        let plugin = directory.path().join("libproduct-smoke.so");
        assert!(Command::new("cc")
            .args(["-rdynamic", "-Wl,--hash-style=both", "-fPIE", "-pie"])
            .arg(&source)
            .arg("-ldl")
            .arg("-o")
            .arg(&executable)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("cc")
            .args(["-fPIC", "-shared"])
            .arg(&plugin_source)
            .arg("-o")
            .arg(&plugin)
            .status()
            .unwrap()
            .success());

        let bridge_path = root.join("integrations/frida/bridge.py");
        let sensor_path = root.join("integrations/frida/agent/traceweaver-agent.js");
        let bridge_pin = packaged_asset_pin(&bridge_path);
        let sensor_pin = packaged_asset_pin(&sensor_path);
        let python = std::env::var("TRACEWEAVER_FRIDA_PYTHON")
            .unwrap_or_else(|_| root.join(".venv/bin/python").to_string_lossy().into_owned());
        let adapter = FridaAdapter {
            backend: crate::PythonBridgeBackend {
                python,
                bridge: bridge_path,
            },
        };
        let profile = SelectedCallsProfile::builtin();
        let node = local_node();
        let literal = "space ' \" ; $PIPE| newline\n".to_owned();
        for (mode, should_call) in [("call", true), ("zero-call", false)] {
            let arguments = vec![
                mode.into(),
                plugin.to_string_lossy().into_owned(),
                literal.clone(),
            ];
            let prepared = prepared_target(&executable, "traceweaver_smoke_selected", arguments);
            let plan = query_product_capture_plan(
                &adapter,
                &sensor_path,
                &bridge_pin,
                &sensor_pin,
                &profile,
                &prepared,
                &node,
            )
            .expect("M8 product plan query must use real node and prepared-target facts");
            let cancellation = CaptureCancellation::default();
            let mut streamed_records = Vec::new();
            let result = capture_selected_calls(
                &adapter,
                &sensor_path,
                &bridge_pin,
                &sensor_pin,
                &profile,
                &prepared,
                &plan,
                &format!("product-smoke-{mode}"),
                &cancellation,
                |records| {
                    streamed_records.extend_from_slice(records);
                    Ok(())
                },
            )
            .expect("prepared product capture admission must succeed");
            assert!(result.identity_and_hook_ready);
            assert!(result.capture_report.is_ok(), "{:?}", result.root_failure);
            assert_eq!(result.cleanup_confirmed, Some(true));
            assert_eq!(result.ingestion.rejected_frames, 0);
            assert_eq!(result.ingestion.diagnostics_retained, 0);
            let report = result.capture_report.as_ref().unwrap();
            eprintln!(
                "product-smoke mode={mode} frames={} bytes={} locally_validated_frames={} streamed_records={} diagnostics={}",
                report.frame_count,
                report.collector_bytes,
                result.ingestion.locally_validated_frames,
                result.ingestion.records_streamed,
                result.ingestion.diagnostics_retained,
            );
            let call_records: Vec<_> = streamed_records
                .iter()
                .filter_map(|record| match record {
                    TraceRecord::CallObservation(observation) => Some(observation.as_ref()),
                    _ => None,
                })
                .collect();
            assert_eq!(call_records.len(), if should_call { 2 } else { 0 });
            if should_call {
                use tw_core::calls::{CallPhase, ScalarCapture};
                let CallPhase::Enter { arguments, .. } = call_records[0].data.as_ref() else {
                    panic!("first selected-call phase must be entry")
                };
                assert_eq!(arguments.selected.len(), 1);
                assert!(matches!(
                    arguments.selected[0].scalar.capture,
                    ScalarCapture::Captured { value } if value.0 == 0x20000000000001
                ));
                let CallPhase::Return { value, .. } = call_records[1].data.as_ref() else {
                    panic!("second selected-call phase must be return")
                };
                assert!(matches!(
                    value.capture,
                    ScalarCapture::Captured { value } if value.0 == 0x200001
                ));
            }
            let mut saw_main = false;
            let mut saw_plugin = false;
            for record in &streamed_records {
                if let TraceRecord::Lifecycle(observation) = record {
                    if let tw_core::LifecycleData::ModuleLoaded { module, .. } =
                        observation.data.as_ref()
                    {
                        saw_main |=
                            module.sha256.as_deref() == Some(prepared.descriptor().target_sha256());
                        saw_plugin |= module.path == plugin.to_string_lossy();
                    }
                }
            }
            assert!(
                saw_main,
                "main-module SHA-tagged lifecycle fact must be present"
            );
            assert!(saw_plugin, "dlopen plugin lifecycle fact must be present");
        }

        for (mode, duration_seconds, should_cancel) in [("cancel", 10, true), ("timeout", 1, false)]
        {
            let arguments = vec![
                mode.into(),
                plugin.to_string_lossy().into_owned(),
                literal.clone(),
            ];
            let target = ProductTargetSpec::new(
                executable.to_string_lossy().into_owned(),
                "traceweaver_smoke_selected".into(),
                arguments,
                Some(duration_seconds),
            )
            .unwrap();
            let prepared = crate::target_preparation::prepare_target(&profile, &target).unwrap();
            let plan = query_product_capture_plan(
                &adapter,
                &sensor_path,
                &bridge_pin,
                &sensor_pin,
                &profile,
                &prepared,
                &node,
            )
            .expect("bounded timeout/cancellation smoke plan must be valid");
            let cancellation = CaptureCancellation::default();
            let cancellation_from_stream = cancellation.clone();
            let cancellation_triggered = std::sync::atomic::AtomicBool::new(false);
            let result = capture_selected_calls(
                &adapter,
                &sensor_path,
                &bridge_pin,
                &sensor_pin,
                &profile,
                &prepared,
                &plan,
                &format!("product-smoke-{mode}"),
                &cancellation,
                |records| {
                    if should_cancel && !records.is_empty() {
                        cancellation_triggered.store(true, Ordering::SeqCst);
                        cancellation_from_stream.cancel();
                    }
                    Ok(())
                },
            )
            .expect("bounded timeout/cancellation capture admission must succeed");
            assert!(
                result.identity_and_hook_ready,
                "{mode} readiness must persist"
            );
            assert_eq!(result.cleanup_confirmed, Some(true), "{mode} cleanup");
            assert_eq!(result.ingestion.rejected_frames, 0, "{mode} ingestion");
            assert_eq!(
                result.ingestion.diagnostics_retained, 0,
                "{mode} diagnostics"
            );
            if should_cancel {
                assert!(cancellation_triggered.load(Ordering::SeqCst));
            }
            let expected = if should_cancel {
                CaptureFailureCode::Cancelled
            } else {
                CaptureFailureCode::CaptureTimeout
            };
            assert_eq!(
                result.capture_report.as_ref().unwrap_err().code,
                expected,
                "{mode} root failure: {:?}",
                result.root_failure
            );
            eprintln!(
                "product-smoke mode={mode} ready={} locally_validated_frames={} streamed_records={} diagnostics={} cleanup={:?}",
                result.identity_and_hook_ready,
                result.ingestion.locally_validated_frames,
                result.ingestion.records_streamed,
                result.ingestion.diagnostics_retained,
                result.cleanup_confirmed,
            );
        }
    }
}
