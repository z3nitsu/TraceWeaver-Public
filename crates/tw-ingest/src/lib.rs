//! Validation boundary between backend transport messages and core evidence.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use tw_core::calls::{
    CallArguments, CallContext, CallObservation, CallPhase, CallScalar, CallTracker,
};
use tw_core::{
    sha256_hex, AddressMapping, AddressNormalizer, CallStack, CallStackFrame, CaptureMetadata,
    DataAvailability, Diagnostic, DiagnosticId, DiagnosticSeverity, DynamicResolutionObservation,
    EventId, EvidenceId, FileActivityObservation, FileOperation, FileTarget, FileWriteResult,
    HexAddress, LifecycleData, LifecycleObservation, MemoryObservation, MemoryProtection,
    ModuleInfo, NetworkActivityObservation, NetworkConnectResult, NetworkEndpoint,
    NetworkOperation, ObservationKind, ObservationSource, PermissionTransitionObservation,
    ProcessActivityObservation, ProcessOperation, ProcessSpawnInput, ProcessSpawnResult, Redaction,
    RegistryOperation, RegistryRootHive, RegistryTarget, RegistryWriteObservation,
    RegistryWriteResult, RequestedLength, ResolutionResult, ResolverCall, RuntimeObservation,
    StringTransformation, TraceRecord, COLLECTOR_PROTOCOL_VERSION, MAX_FILE_ACTIVITY_PATH_BYTES,
    MAX_FILE_ACTIVITY_REASON_BYTES, MAX_NETWORK_ENDPOINT_BYTES, MAX_NETWORK_REASON_BYTES,
    MAX_PROCESS_SPAWN_REASON_BYTES, MAX_PROCESS_SPAWN_REQUESTED_COMMAND_LINE_BYTES,
    MAX_PROCESS_SPAWN_REQUESTED_IMAGE_BYTES, MAX_PROCESS_SPAWN_REQUESTED_WORKING_DIRECTORY_BYTES,
    MAX_REGISTRY_KEY_PATH_BYTES, MAX_REGISTRY_REASON_BYTES, MAX_REGISTRY_VALUE_NAME_BYTES,
    STRING_TRANSFORMED_METADATA_ONLY_REDACTION_POLICY, TRACE_SCHEMA_VERSION,
};

pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 16 * 1024;
pub const DEFAULT_MAX_STRING_BYTES: usize = 4 * 1024;
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 1024;
pub const DEFAULT_MAX_CALL_STACK_FRAMES: usize = 16;
const RAW_EXCERPT_BYTES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorEnvelope {
    pub protocol_version: u32,
    pub message_type: String,
    pub payload: serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct EventHeader {
    event_type: String,
    sequence: u64,
    observed_at: String,
    agent_version: String,
    process_id: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectorDiagnosticPayload {
    message: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StringPayload {
    event_type: String,
    sequence: u64,
    observed_at: String,
    agent_version: String,
    runtime_address: HexAddress,
    process_id: u64,
    thread_id: u64,
    transformed_string: String,
    truncated: bool,
    requested_length: RequestedLength,
    captured_length: u64,
    redaction: Redaction,
    availability: DataAvailability,
    #[serde(default)]
    call_stack: Option<CollectorCallStack>,
    module: CollectorModule,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoryChangedPayload {
    event_type: String,
    sequence: u64,
    observed_at: String,
    agent_version: String,
    runtime_address: HexAddress,
    process_id: u64,
    thread_id: u64,
    memory_address: HexAddress,
    before_hex: String,
    after_hex: String,
    requested_length: RequestedLength,
    captured_length: u64,
    truncated: bool,
    redaction: Redaction,
    availability: DataAvailability,
    #[serde(default)]
    call_stack: Option<CollectorCallStack>,
    module: CollectorModule,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DynamicResolutionPayload {
    event_type: String,
    sequence: u64,
    observed_at: String,
    agent_version: String,
    process_id: u64,
    thread_id: u64,
    resolver_name: String,
    resolver_runtime_address: HexAddress,
    resolver_module: CollectorModule,
    requested_module: String,
    requested_symbol: String,
    result: CollectorResolutionResult,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PermissionTransitionPayload {
    event_type: String,
    sequence: u64,
    observed_at: String,
    agent_version: String,
    process_id: u64,
    thread_id: u64,
    runtime_address: HexAddress,
    range_start: HexAddress,
    range_size: u64,
    before_protection: MemoryProtection,
    after_protection: MemoryProtection,
    module: CollectorModule,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileActivityPayload {
    event_type: String,
    sequence: u64,
    observed_at: String,
    agent_version: String,
    process_id: u64,
    thread_id: u64,
    runtime_address: HexAddress,
    module: CollectorModule,
    operation: FileOperation,
    target: CollectorFileTarget,
    requested_bytes: u64,
    result: CollectorFileWriteResult,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectorFileTarget {
    path: String,
    requested_length: RequestedLength,
    captured_length: u64,
    truncated: bool,
    redaction: Redaction,
    availability: DataAvailability,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryWritePayload {
    event_type: String,
    sequence: u64,
    observed_at: String,
    agent_version: String,
    process_id: u64,
    thread_id: u64,
    runtime_address: HexAddress,
    module: CollectorModule,
    root_hive: RegistryRootHive,
    operation: RegistryOperation,
    target: CollectorRegistryTarget,
    result: CollectorRegistryWriteResult,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectorRegistryTarget {
    key_path: String,
    value_name: String,
    key_capture: CollectorRegistryCapture,
    value_capture: CollectorRegistryCapture,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectorRegistryCapture {
    requested_length: RequestedLength,
    captured_length: u64,
    truncated: bool,
    redaction: Redaction,
    availability: DataAvailability,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkActivityPayload {
    event_type: String,
    sequence: u64,
    observed_at: String,
    agent_version: String,
    process_id: u64,
    thread_id: u64,
    runtime_address: HexAddress,
    module: CollectorModule,
    operation: NetworkOperation,
    target: CollectorNetworkEndpoint,
    result: CollectorNetworkConnectResult,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectorNetworkEndpoint {
    address: String,
    capture: CollectorRegistryCapture,
    port: u16,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum CollectorNetworkConnectResult {
    Success,
    Failed { reason: String },
    Unavailable { reason: String },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProcessActivityPayload {
    event_type: String,
    sequence: u64,
    observed_at: String,
    agent_version: String,
    process_id: u64,
    thread_id: u64,
    runtime_address: HexAddress,
    module: CollectorModule,
    #[serde(default)]
    call_stack: Option<CollectorCallStack>,
    operation: ProcessOperation,
    #[serde(default)]
    requested_image: Option<CollectorProcessSpawnInput>,
    #[serde(default)]
    requested_command_line: Option<CollectorProcessSpawnInput>,
    #[serde(default)]
    requested_working_directory: Option<CollectorProcessSpawnInput>,
    #[serde(default)]
    creation_flags: Option<u32>,
    result: CollectorProcessSpawnResult,
    #[serde(default)]
    child_process_id: Option<u64>,
    #[serde(default)]
    child_thread_id: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectorProcessSpawnInput {
    value: String,
    requested_length: RequestedLength,
    captured_length: u64,
    truncated: bool,
    redaction: Redaction,
    availability: DataAvailability,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum CollectorProcessSpawnResult {
    Success,
    Failed { reason: String },
    Unavailable { reason: String },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum CollectorRegistryWriteResult {
    Success,
    Failed { reason: String },
    Unavailable { reason: String },
}
#[derive(Debug, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum CollectorFileWriteResult {
    Success { written_bytes: u64 },
    Failed { reason: String },
    Unavailable { reason: String },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum CollectorResolutionResult {
    Resolved {
        module: CollectorModule,
        runtime_address: HexAddress,
    },
    Unresolved {
        reason: String,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CallPayload {
    event_type: String,
    sequence: u64,
    observed_at: String,
    agent_version: String,
    process_id: u64,
    thread_id: u64,
    hook_name: String,
    abi: String,
    pointer_width_bits: u8,
    runtime_address: HexAddress,
    module: CollectorModule,
    data: CollectorCallPhase,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
enum CollectorCallPhase {
    Enter {
        arguments: CallArguments,
        #[serde(default)]
        call_stack: Option<CollectorCallStack>,
    },
    Return {
        entry_sequence: u64,
        value: CallScalar,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectorCallStack {
    availability: DataAvailability,
    truncated: bool,
    frames: Vec<CollectorCallStackFrame>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectorCallStackFrame {
    runtime_address: HexAddress,
    #[serde(default)]
    module: Option<CollectorModule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionStartedPayload {
    event_type: String,
    sequence: u64,
    observed_at: String,
    agent_version: String,
    process_id: u64,
    executable_path: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionEndedPayload {
    event_type: String,
    sequence: u64,
    observed_at: String,
    agent_version: String,
    process_id: u64,
    reason: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModuleLoadedPayload {
    event_type: String,
    sequence: u64,
    observed_at: String,
    agent_version: String,
    process_id: u64,
    module: CollectorModule,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorModule {
    pub name: String,
    pub path: String,
    pub base_address: HexAddress,
    pub size: u64,
    #[serde(default)]
    pub sha256: Option<String>,
}

/// Stateful ingestion validates sequencing and assigns stable evidence identities.
#[derive(Clone)]
pub struct Ingestor {
    calls: CallTracker,
    run_id: String,
    max_message_bytes: usize,
    max_string_bytes: usize,
    seen_sequences: HashSet<u64>,
    last_sequence: Option<u64>,
    diagnostic_sequence: u64,
    active_modules: HashMap<(u64, HexAddress), (String, ModuleInfo)>,
}

impl Ingestor {
    /// Records an oversized frame drained by transport; the retained prefix is not
    /// the complete message, so no full-message digest is claimed.
    pub fn oversized_transport_frame(&mut self, byte_count: u64, prefix: &[u8]) -> TraceRecord {
        let mut record = self.diagnostic(
            "message_too_large",
            format!(
                "transport frame was {byte_count} bytes; limit is {} bytes; body drained, prefix retained",
                self.max_message_bytes
            ),
            prefix,
        );
        if let TraceRecord::Diagnostic(diagnostic) = &mut record {
            diagnostic.raw_sha256 = None;
        }
        record
    }

    pub fn new(run_id: impl Into<String>) -> Self {
        Self::with_limits(run_id, DEFAULT_MAX_MESSAGE_BYTES, DEFAULT_MAX_STRING_BYTES)
    }

    pub fn with_limits(
        run_id: impl Into<String>,
        max_message_bytes: usize,
        max_string_bytes: usize,
    ) -> Self {
        Self {
            calls: CallTracker::default(),
            run_id: run_id.into(),
            max_message_bytes,
            max_string_bytes,
            seen_sequences: HashSet::new(),
            last_sequence: None,
            diagnostic_sequence: 0,
            active_modules: HashMap::new(),
        }
    }

    /// Returns retained evidence or a diagnostic. One rejected message never poisons the run.
    pub fn ingest(&mut self, raw: &[u8]) -> Vec<TraceRecord> {
        if raw.len() > self.max_message_bytes {
            return vec![self.diagnostic(
                "message_too_large",
                format!(
                    "collector message was {} bytes; limit is {} bytes",
                    raw.len(),
                    self.max_message_bytes
                ),
                raw,
            )];
        }
        let value: serde_json::Value = match serde_json::from_slice(raw) {
            Ok(value) => value,
            Err(error) => {
                return vec![self.diagnostic(
                    "malformed_json",
                    format!("collector message was not valid JSON: {error}"),
                    raw,
                )]
            }
        };
        let protocol = value
            .get("protocol_version")
            .and_then(|value| value.as_u64());
        if protocol != Some(u64::from(COLLECTOR_PROTOCOL_VERSION)) {
            let version = protocol
                .map(|value| value.to_string())
                .unwrap_or_else(|| "missing or non-integer".to_owned());
            return vec![self.diagnostic("unsupported_protocol", format!("collector protocol {version} is unsupported; expected {COLLECTOR_PROTOCOL_VERSION}"), raw)];
        }
        if !matches!(
            value.get("message_type").and_then(|value| value.as_str()),
            Some("traceweaver.event" | "traceweaver.diagnostic")
        ) {
            return vec![self.diagnostic(
                "unsupported_message_type",
                "message_type must be traceweaver.event or traceweaver.diagnostic".to_owned(),
                raw,
            )];
        }
        let envelope: CollectorEnvelope = match serde_json::from_value(value) {
            Ok(value) => value,
            Err(error) => return vec![*self.schema_diagnostic(error, raw)],
        };
        if envelope.message_type == "traceweaver.diagnostic" {
            let payload: CollectorDiagnosticPayload = match serde_json::from_value(envelope.payload)
            {
                Ok(value) => value,
                Err(error) => return vec![*self.schema_diagnostic(error, raw)],
            };
            if payload.message.trim().is_empty() || payload.message.len() > self.max_string_bytes {
                return vec![self.diagnostic(
                    "invalid_collector_diagnostic",
                    format!(
                        "collector diagnostic must be non-empty and at most {} UTF-8 bytes",
                        self.max_string_bytes
                    ),
                    raw,
                )];
            }
            // Collector assertions remain untrusted diagnostics, not evidence.
            // Neither accepted nor rejected diagnostics consume event sequences.
            return vec![self.diagnostic("collector_reported", payload.message, raw)];
        }
        let header: EventHeader = match serde_json::from_value(envelope.payload.clone()) {
            Ok(value) => value,
            Err(error) => return vec![*self.schema_diagnostic(error, raw)],
        };
        if header.observed_at.trim().is_empty()
            || header.agent_version.trim().is_empty()
            || header.process_id == 0
        {
            return vec![self.diagnostic(
                "schema_validation_failed",
                "observed_at, agent_version, and non-zero process_id are required".to_owned(),
                raw,
            )];
        }
        if let Some(diagnostic) = self.sequence_diagnostic(header.sequence, raw) {
            return vec![diagnostic];
        }

        let record = match header.event_type.as_str() {
            "call_observed" => self.ingest_call(envelope.payload, envelope.protocol_version, raw),
            "string_transformed" => {
                self.ingest_string(envelope.payload, envelope.protocol_version, raw)
            }
            "memory_changed" => {
                self.ingest_memory_changed(envelope.payload, envelope.protocol_version, raw)
            }
            "dynamic_resolution" => {
                self.ingest_dynamic_resolution(envelope.payload, envelope.protocol_version, raw)
            }
            "permission_transition" => {
                self.ingest_permission_transition(envelope.payload, envelope.protocol_version, raw)
            }
            "file_activity" => {
                self.ingest_file_activity(envelope.payload, envelope.protocol_version, raw)
            }
            "registry_write" => {
                self.ingest_registry_write(envelope.payload, envelope.protocol_version, raw)
            }
            "network_activity" => {
                self.ingest_network_activity(envelope.payload, envelope.protocol_version, raw)
            }
            "process_activity" => {
                self.ingest_process_activity(envelope.payload, envelope.protocol_version, raw)
            }
            "session_started" => {
                self.ingest_session_started(envelope.payload, envelope.protocol_version, raw)
            }
            "session_ended" => {
                self.ingest_session_ended(envelope.payload, envelope.protocol_version, raw)
            }
            "module_loaded" | "module_unloaded" => {
                self.ingest_module_loaded(envelope.payload, envelope.protocol_version, raw)
            }
            other => Err(self.rejection(
                "unsupported_event_type",
                format!("event type {other} is unsupported"),
                raw,
            )),
        };
        match record {
            Ok(record) => {
                if let TraceRecord::Lifecycle(lifecycle) = &record {
                    if let LifecycleData::SessionEnded { process_id, .. } = lifecycle.data.as_ref()
                    {
                        self.calls.end_process(*process_id);
                    }
                }
                self.commit_sequence(header.sequence);
                let unresolved = matches!(
                    &record,
                    TraceRecord::Observation(RuntimeObservation {
                        location: AddressMapping::Unmapped { .. },
                        ..
                    })
                ) || matches!(
                    &record,
                    TraceRecord::MemoryObservation(observation)
                        if matches!(observation.location, AddressMapping::Unmapped { .. })
                ) || matches!(
                    &record,
                    TraceRecord::CallObservation(observation)
                        if matches!(observation.context.location, AddressMapping::Unmapped { .. })
                ) || matches!(
                    &record,
                    TraceRecord::DynamicResolutionObservation(observation)
                        if matches!(observation.resolver.location, AddressMapping::Unmapped { .. })
                            || matches!(&observation.result, ResolutionResult::Resolved { location: AddressMapping::Unmapped { .. }, .. })
                ) || matches!(
                    &record,
                    TraceRecord::PermissionTransitionObservation(observation)
                        if matches!(observation.location, AddressMapping::Unmapped { .. })
                ) || matches!(
                    &record,
                    TraceRecord::RegistryWriteObservation(observation)
                        if matches!(observation.location, AddressMapping::Unmapped { .. })
                ) || matches!(
                    &record,
                    TraceRecord::FileActivityObservation(observation)
                        if matches!(observation.location, AddressMapping::Unmapped { .. })
                );
                let mut records = vec![record];
                if unresolved {
                    records.push(self.diagnostic(
                        "address_not_in_module",
                        "runtime address was outside the reported module range; mapping remains unresolved".to_owned(),
                        raw,
                    ));
                }
                records
            }
            Err(diagnostic) => vec![*diagnostic],
        }
    }

    /// Stage a collector frame and commit validator state only when it yields
    /// runtime/lifecycle evidence or a valid collector-reported diagnostic.
    /// Rejected diagnostic-only frames do not advance sequencing/call/module
    /// state. Legitimate evidence accompanied by mapping diagnostics remains
    /// accepted.
    pub fn ingest_evidence_frame(
        &mut self,
        raw: &[u8],
    ) -> Result<Vec<TraceRecord>, Vec<TraceRecord>> {
        let mut staged = self.clone();
        let records = staged.ingest(raw);
        let evidence = records
            .iter()
            .any(|record| !matches!(record, TraceRecord::Diagnostic(_)));
        let accepted_collector_diagnostic = records.iter().any(|record| {
            matches!(record, TraceRecord::Diagnostic(diagnostic) if diagnostic.code == "collector_reported")
        });
        if evidence || accepted_collector_diagnostic {
            *self = staged;
            Ok(records)
        } else {
            Err(records)
        }
    }

    fn ingest_call(
        &mut self,
        value: serde_json::Value,
        protocol: u32,
        raw: &[u8],
    ) -> Result<TraceRecord, Box<TraceRecord>> {
        let payload: CallPayload =
            serde_json::from_value(value).map_err(|error| self.schema_diagnostic(error, raw))?;
        if payload.event_type != "call_observed" {
            return Err(self.rejection(
                "schema_validation_failed",
                "invalid call event type".into(),
                raw,
            ));
        }
        let module = self.module(payload.module, raw)?;
        let location = AddressNormalizer::normalize_in_module(&module, payload.runtime_address);
        let (suffix, data) = match payload.data {
            CollectorCallPhase::Enter {
                arguments,
                call_stack,
            } => (
                "call-enter",
                CallPhase::Enter {
                    arguments,
                    call_stack: self.call_stack(call_stack, raw)?,
                },
            ),
            CollectorCallPhase::Return {
                entry_sequence,
                value,
            } => (
                "call-return",
                CallPhase::Return {
                    entry_evidence_id: self.evidence_id(entry_sequence, "call-enter"),
                    value,
                },
            ),
        };
        let observation = CallObservation {
            schema_version: TRACE_SCHEMA_VERSION,
            event_id: self.event_id(payload.sequence),
            evidence_id: self.evidence_id(payload.sequence, suffix),
            run_id: self.run_id.clone(),
            sequence: payload.sequence,
            observed_at: payload.observed_at,
            source: self.source(payload.agent_version, protocol),
            context: CallContext {
                process_id: payload.process_id,
                thread_id: payload.thread_id,
                hook_name: payload.hook_name,
                abi: payload.abi,
                pointer_width_bits: payload.pointer_width_bits,
                runtime_address: payload.runtime_address,
                module,
                location,
            },
            data: Box::new(data),
        };
        self.calls
            .accept(&observation)
            .map_err(|error| self.rejection("call_validation_failed", error.to_string(), raw))?;
        Ok(TraceRecord::CallObservation(Box::new(observation)))
    }

    fn ingest_string(
        &mut self,
        value: serde_json::Value,
        protocol: u32,
        raw: &[u8],
    ) -> Result<TraceRecord, Box<TraceRecord>> {
        let payload: StringPayload =
            serde_json::from_value(value).map_err(|error| self.schema_diagnostic(error, raw))?;
        if payload.event_type != "string_transformed" {
            return Err(self.rejection(
                "schema_validation_failed",
                "event type changed during validation".to_owned(),
                raw,
            ));
        }
        if payload.transformed_string.len() > self.max_string_bytes {
            return Err(self.rejection(
                "payload_too_large",
                format!(
                    "transformed string was {} bytes; limit is {} bytes",
                    payload.transformed_string.len(),
                    self.max_string_bytes
                ),
                raw,
            ));
        }
        let metadata_only_redaction = matches!(payload.redaction, Redaction::Applied { .. });
        let actual = payload.transformed_string.len() as u64;
        if payload.captured_length != actual
            || !matches!(payload.availability, DataAvailability::Captured)
        {
            return Err(self.rejection(
                "capture_metadata_mismatch",
                "captured length or availability did not match stored string".to_owned(),
                raw,
            ));
        }
        if metadata_only_redaction
            && (!payload.transformed_string.is_empty()
                || payload.captured_length != 0
                || payload.truncated
                || !matches!(
                    &payload.redaction,
                    Redaction::Applied {
                        policy,
                        removed_bytes: None,
                    } if policy == STRING_TRANSFORMED_METADATA_ONLY_REDACTION_POLICY
                ))
        {
            return Err(self.rejection(
                "capture_metadata_mismatch",
                "redacted string transformation must use the metadata-only v1 representation"
                    .to_owned(),
                raw,
            ));
        }
        match &payload.requested_length {
            RequestedLength::Known { bytes } if *bytes < payload.captured_length => {
                return Err(self.rejection(
                    "capture_metadata_mismatch",
                    "requested length was smaller than captured length".to_owned(),
                    raw,
                ))
            }
            RequestedLength::Known { bytes }
                if matches!(payload.redaction, Redaction::None)
                    && payload.truncated != (*bytes > payload.captured_length) =>
            {
                return Err(self.rejection(
                    "capture_metadata_mismatch",
                    "truncation flag did not match requested and captured lengths".to_owned(),
                    raw,
                ))
            }
            RequestedLength::Unavailable { reason } if reason.trim().is_empty() => {
                return Err(self.rejection(
                    "capture_metadata_mismatch",
                    "unavailable requested length requires a reason".to_owned(),
                    raw,
                ))
            }
            _ => {}
        }
        if let Redaction::Applied { policy, .. } = &payload.redaction {
            if policy.trim().is_empty() {
                return Err(self.rejection(
                    "capture_metadata_mismatch",
                    "applied redaction requires a policy identifier".to_owned(),
                    raw,
                ));
            }
        }
        let module = self.module(payload.module, raw)?;
        let location = AddressNormalizer::normalize_in_module(&module, payload.runtime_address);
        let call_stack = self.call_stack(payload.call_stack, raw)?;
        let observation = RuntimeObservation {
            schema_version: TRACE_SCHEMA_VERSION,
            event_id: self.event_id(payload.sequence),
            evidence_id: self.evidence_id(payload.sequence, "string-transformed"),
            run_id: self.run_id.clone(),
            sequence: payload.sequence,
            observed_at: payload.observed_at,
            source: self.source(payload.agent_version, protocol),
            kind: ObservationKind::StringTransformed,
            module,
            location: location.clone(),
            process_id: Some(payload.process_id),
            thread_id: payload.thread_id,
            call_stack,
            data: Box::new(StringTransformation {
                transformed_string: payload.transformed_string,
                truncated: payload.truncated,
                capture: Some(CaptureMetadata {
                    requested_length: payload.requested_length,
                    captured_length: payload.captured_length,
                    truncated: payload.truncated,
                    redaction: payload.redaction,
                    availability: payload.availability,
                }),
            }),
        };
        if matches!(location, AddressMapping::Unmapped { .. }) {
            // The evidence remains valid; address quality is visible in the observation itself.
        }
        Ok(TraceRecord::Observation(observation))
    }

    fn ingest_memory_changed(
        &mut self,
        value: serde_json::Value,
        protocol: u32,
        raw: &[u8],
    ) -> Result<TraceRecord, Box<TraceRecord>> {
        let payload: MemoryChangedPayload =
            serde_json::from_value(value).map_err(|error| self.schema_diagnostic(error, raw))?;
        if payload.event_type != "memory_changed" {
            return Err(self.rejection(
                "schema_validation_failed",
                "event type changed during validation".to_owned(),
                raw,
            ));
        }
        let captured = usize::try_from(payload.captured_length).map_err(|_| {
            self.rejection(
                "payload_too_large",
                "captured memory length cannot be represented".to_owned(),
                raw,
            )
        })?;
        if captured == 0 || captured > DEFAULT_MAX_MEMORY_BYTES {
            return Err(self.rejection(
                "payload_too_large",
                format!(
                    "captured memory was {captured} bytes; limit is {DEFAULT_MAX_MEMORY_BYTES} bytes"
                ),
                raw,
            ));
        }
        let expected_hex_length = captured.checked_mul(2).ok_or_else(|| {
            self.rejection(
                "payload_too_large",
                "captured memory hex length overflowed".to_owned(),
                raw,
            )
        })?;
        if payload.before_hex.len() != expected_hex_length
            || payload.after_hex.len() != expected_hex_length
            || !payload
                .before_hex
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || !payload
                .after_hex
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || payload.before_hex.eq_ignore_ascii_case(&payload.after_hex)
        {
            return Err(self.rejection(
                "memory_snapshot_mismatch",
                "before/after snapshots must be distinct hexadecimal data matching captured_length"
                    .to_owned(),
                raw,
            ));
        }
        if payload.memory_address.0 == 0
            || !matches!(payload.availability, DataAvailability::Captured)
        {
            return Err(self.rejection(
                "capture_metadata_mismatch",
                "memory address must be non-zero and availability must be captured".to_owned(),
                raw,
            ));
        }
        match &payload.requested_length {
            RequestedLength::Known { bytes }
                if *bytes < payload.captured_length
                    || (matches!(payload.redaction, Redaction::None)
                        && payload.truncated != (*bytes > payload.captured_length)) =>
            {
                return Err(self.rejection(
                    "capture_metadata_mismatch",
                    "requested, captured, and truncation lengths are inconsistent".to_owned(),
                    raw,
                ));
            }
            RequestedLength::Unavailable { reason } if reason.trim().is_empty() => {
                return Err(self.rejection(
                    "capture_metadata_mismatch",
                    "unavailable requested length requires a reason".to_owned(),
                    raw,
                ));
            }
            _ => {}
        }
        if matches!(&payload.redaction, Redaction::Applied { policy, .. } if policy.trim().is_empty())
        {
            return Err(self.rejection(
                "capture_metadata_mismatch",
                "applied redaction requires a policy identifier".to_owned(),
                raw,
            ));
        }
        let module = self.module(payload.module, raw)?;
        let location = AddressNormalizer::normalize_in_module(&module, payload.runtime_address);
        let call_stack = self.call_stack(payload.call_stack, raw)?;
        Ok(TraceRecord::MemoryObservation(Box::new(
            MemoryObservation {
                schema_version: TRACE_SCHEMA_VERSION,
                event_id: self.event_id(payload.sequence),
                evidence_id: self.evidence_id(payload.sequence, "memory-changed"),
                run_id: self.run_id.clone(),
                sequence: payload.sequence,
                observed_at: payload.observed_at,
                source: self.source(payload.agent_version, protocol),
                module,
                location,
                process_id: payload.process_id,
                thread_id: payload.thread_id,
                memory_address: payload.memory_address,
                call_stack,
                before_hex: payload.before_hex.to_ascii_lowercase(),
                after_hex: payload.after_hex.to_ascii_lowercase(),
                capture: CaptureMetadata {
                    requested_length: payload.requested_length,
                    captured_length: payload.captured_length,
                    truncated: payload.truncated,
                    redaction: payload.redaction,
                    availability: payload.availability,
                },
            },
        )))
    }

    fn ingest_dynamic_resolution(
        &mut self,
        value: serde_json::Value,
        protocol: u32,
        raw: &[u8],
    ) -> Result<TraceRecord, Box<TraceRecord>> {
        let payload: DynamicResolutionPayload =
            serde_json::from_value(value).map_err(|error| self.schema_diagnostic(error, raw))?;
        if payload.event_type != "dynamic_resolution"
            || payload.thread_id == 0
            || payload.resolver_name.trim().is_empty()
            || payload.resolver_runtime_address.0 == 0
            || payload.requested_module.trim().is_empty()
            || payload.requested_symbol.trim().is_empty()
        {
            return Err(self.rejection(
                "schema_validation_failed",
                "dynamic_resolution requires non-zero thread/resolver address and named resolver, module, and symbol".to_owned(),
                raw,
            ));
        }
        for (label, value) in [
            ("resolver_name", &payload.resolver_name),
            ("requested_module", &payload.requested_module),
            ("requested_symbol", &payload.requested_symbol),
        ] {
            if value.len() > self.max_string_bytes {
                return Err(self.rejection(
                    "payload_too_large",
                    format!(
                        "dynamic resolution {label} exceeded {} UTF-8 bytes",
                        self.max_string_bytes
                    ),
                    raw,
                ));
            }
        }
        let resolver_module = self.module(payload.resolver_module, raw)?;
        let resolver = ResolverCall {
            name: payload.resolver_name,
            location: AddressNormalizer::normalize_in_module(
                &resolver_module,
                payload.resolver_runtime_address,
            ),
            module: resolver_module,
            runtime_address: payload.resolver_runtime_address,
        };
        let result = match payload.result {
            CollectorResolutionResult::Resolved {
                module,
                runtime_address,
            } => {
                if runtime_address.0 == 0 {
                    return Err(self.rejection(
                        "schema_validation_failed",
                        "resolved dynamic address must be non-zero".to_owned(),
                        raw,
                    ));
                }
                let module = self.module(module, raw)?;
                let location = AddressNormalizer::normalize_in_module(&module, runtime_address);
                ResolutionResult::Resolved {
                    module,
                    runtime_address,
                    location,
                }
            }
            CollectorResolutionResult::Unresolved { reason } => {
                if reason.trim().is_empty() || reason.len() > self.max_string_bytes {
                    return Err(self.rejection(
                        "schema_validation_failed",
                        "unresolved dynamic resolution requires a bounded non-empty reason"
                            .to_owned(),
                        raw,
                    ));
                }
                ResolutionResult::Unresolved { reason }
            }
        };
        Ok(TraceRecord::DynamicResolutionObservation(Box::new(
            DynamicResolutionObservation {
                schema_version: TRACE_SCHEMA_VERSION,
                event_id: self.event_id(payload.sequence),
                evidence_id: self.evidence_id(payload.sequence, "dynamic-resolution"),
                run_id: self.run_id.clone(),
                sequence: payload.sequence,
                observed_at: payload.observed_at,
                source: self.source(payload.agent_version, protocol),
                process_id: payload.process_id,
                thread_id: payload.thread_id,
                resolver,
                requested_module: payload.requested_module,
                requested_symbol: payload.requested_symbol,
                result,
            },
        )))
    }

    fn ingest_permission_transition(
        &mut self,
        value: serde_json::Value,
        protocol: u32,
        raw: &[u8],
    ) -> Result<TraceRecord, Box<TraceRecord>> {
        let payload: PermissionTransitionPayload =
            serde_json::from_value(value).map_err(|error| self.schema_diagnostic(error, raw))?;
        if payload.event_type != "permission_transition"
            || payload.thread_id == 0
            || payload.runtime_address.0 == 0
            || payload.range_start.0 == 0
            || payload.range_size == 0
            || payload.range_size > 4096
            || payload.before_protection == payload.after_protection
        {
            return Err(self.rejection(
                "schema_validation_failed",
                "permission_transition requires non-zero thread and bounded range with distinct protections"
                    .to_owned(),
                raw,
            ));
        }
        let module = self.module(payload.module, raw)?;
        let location = AddressNormalizer::normalize_in_module(&module, payload.runtime_address);
        Ok(TraceRecord::PermissionTransitionObservation(Box::new(
            PermissionTransitionObservation {
                schema_version: TRACE_SCHEMA_VERSION,
                event_id: self.event_id(payload.sequence),
                evidence_id: self.evidence_id(payload.sequence, "permission-transition"),
                run_id: self.run_id.clone(),
                sequence: payload.sequence,
                observed_at: payload.observed_at,
                source: self.source(payload.agent_version, protocol),
                process_id: payload.process_id,
                thread_id: payload.thread_id,
                module,
                runtime_address: payload.runtime_address,
                location,
                range_start: payload.range_start,
                range_size: payload.range_size,
                before_protection: payload.before_protection,
                after_protection: payload.after_protection,
            },
        )))
    }
    fn ingest_file_activity(
        &mut self,
        value: serde_json::Value,
        protocol: u32,
        raw: &[u8],
    ) -> Result<TraceRecord, Box<TraceRecord>> {
        let payload: FileActivityPayload =
            serde_json::from_value(value).map_err(|error| self.schema_diagnostic(error, raw))?;
        if payload.event_type != "file_activity"
            || payload.thread_id == 0
            || payload.runtime_address.0 == 0
        {
            return Err(self.rejection(
                "schema_validation_failed",
                "file_activity requires non-zero thread and runtime address".to_owned(),
                raw,
            ));
        }
        let target = payload.target;
        if target.path.trim().is_empty() {
            return Err(self.rejection(
                "schema_validation_failed",
                "file_activity requires a non-blank target path".to_owned(),
                raw,
            ));
        }
        if target.path.len() > self.max_string_bytes
            || target.path.len() > MAX_FILE_ACTIVITY_PATH_BYTES
        {
            return Err(self.rejection(
                "payload_too_large",
                format!(
                    "file target path was {} bytes; limit is {} bytes",
                    target.path.len(),
                    self.max_string_bytes.min(MAX_FILE_ACTIVITY_PATH_BYTES)
                ),
                raw,
            ));
        }
        if target.captured_length != target.path.len() as u64
            || !matches!(target.availability, DataAvailability::Captured)
        {
            return Err(self.rejection(
                "capture_metadata_mismatch",
                "file target capture must retain the bounded path exactly".to_owned(),
                raw,
            ));
        }
        match &target.requested_length {
            RequestedLength::Known { bytes }
                if *bytes < target.captured_length
                    || (matches!(target.redaction, Redaction::None)
                        && target.truncated != (*bytes > target.captured_length)) =>
            {
                return Err(self.rejection(
                    "capture_metadata_mismatch",
                    "file target requested, captured, and truncation lengths are inconsistent"
                        .to_owned(),
                    raw,
                ));
            }
            RequestedLength::Unavailable { reason } if reason.trim().is_empty() => {
                return Err(self.rejection(
                    "capture_metadata_mismatch",
                    "unavailable file target length requires a reason".to_owned(),
                    raw,
                ));
            }
            _ => {}
        }
        if matches!(&target.redaction, Redaction::Applied { policy, .. } if policy.trim().is_empty())
        {
            return Err(self.rejection(
                "capture_metadata_mismatch",
                "file target redaction requires a policy identifier".to_owned(),
                raw,
            ));
        }
        let result = match payload.result {
            CollectorFileWriteResult::Success { written_bytes }
                if written_bytes > payload.requested_bytes =>
            {
                return Err(self.rejection(
                    "schema_validation_failed",
                    "written bytes cannot exceed requested bytes".to_owned(),
                    raw,
                ));
            }
            CollectorFileWriteResult::Success { written_bytes } => {
                FileWriteResult::Success { written_bytes }
            }
            CollectorFileWriteResult::Failed { reason } => {
                if reason.trim().is_empty()
                    || reason.len() > self.max_string_bytes
                    || reason.len() > MAX_FILE_ACTIVITY_REASON_BYTES
                {
                    return Err(self.rejection(
                        "schema_validation_failed",
                        "file failure result requires a bounded non-empty reason".to_owned(),
                        raw,
                    ));
                }
                FileWriteResult::Failed { reason }
            }
            CollectorFileWriteResult::Unavailable { reason } => {
                if reason.trim().is_empty()
                    || reason.len() > self.max_string_bytes
                    || reason.len() > MAX_FILE_ACTIVITY_REASON_BYTES
                {
                    return Err(self.rejection(
                        "schema_validation_failed",
                        "unavailable file result requires a bounded non-empty reason".to_owned(),
                        raw,
                    ));
                }
                FileWriteResult::Unavailable { reason }
            }
        };
        let module = self.module(payload.module, raw)?;
        let location = AddressNormalizer::normalize_in_module(&module, payload.runtime_address);
        Ok(TraceRecord::FileActivityObservation(Box::new(
            FileActivityObservation {
                schema_version: TRACE_SCHEMA_VERSION,
                event_id: self.event_id(payload.sequence),
                evidence_id: self.evidence_id(payload.sequence, "file-activity"),
                run_id: self.run_id.clone(),
                sequence: payload.sequence,
                observed_at: payload.observed_at,
                source: self.source(payload.agent_version, protocol),
                process_id: payload.process_id,
                thread_id: payload.thread_id,
                module,
                runtime_address: payload.runtime_address,
                location,
                operation: payload.operation,
                target: FileTarget {
                    path: target.path,
                    capture: CaptureMetadata {
                        requested_length: target.requested_length,
                        captured_length: target.captured_length,
                        truncated: target.truncated,
                        redaction: target.redaction,
                        availability: target.availability,
                    },
                },
                requested_bytes: payload.requested_bytes,
                result,
            },
        )))
    }

    fn ingest_registry_write(
        &mut self,
        value: serde_json::Value,
        protocol: u32,
        raw: &[u8],
    ) -> Result<TraceRecord, Box<TraceRecord>> {
        let payload: RegistryWritePayload =
            serde_json::from_value(value).map_err(|error| self.schema_diagnostic(error, raw))?;
        if payload.event_type != "registry_write"
            || payload.thread_id == 0
            || payload.runtime_address.0 == 0
        {
            return Err(self.rejection(
                "schema_validation_failed",
                "registry_write requires non-zero thread and runtime address".to_owned(),
                raw,
            ));
        }
        if !matches!(payload.operation, RegistryOperation::SetValue) {
            return Err(self.rejection(
                "schema_validation_failed",
                "registry_write accepts only set_value".to_owned(),
                raw,
            ));
        }
        let target = payload.target;
        self.validate_registry_capture(
            "key path",
            &target.key_path,
            &target.key_capture,
            MAX_REGISTRY_KEY_PATH_BYTES,
            true,
            raw,
        )?;
        self.validate_registry_capture(
            "value name",
            &target.value_name,
            &target.value_capture,
            MAX_REGISTRY_VALUE_NAME_BYTES,
            false,
            raw,
        )?;
        let result = match payload.result {
            CollectorRegistryWriteResult::Success => RegistryWriteResult::Success,
            CollectorRegistryWriteResult::Failed { reason } => {
                self.validate_registry_reason("failed", &reason, raw)?;
                RegistryWriteResult::Failed { reason }
            }
            CollectorRegistryWriteResult::Unavailable { reason } => {
                self.validate_registry_reason("unavailable", &reason, raw)?;
                RegistryWriteResult::Unavailable { reason }
            }
        };
        let module = self.module(payload.module, raw)?;
        let location = AddressNormalizer::normalize_in_module(&module, payload.runtime_address);
        Ok(TraceRecord::RegistryWriteObservation(Box::new(
            RegistryWriteObservation {
                schema_version: TRACE_SCHEMA_VERSION,
                event_id: self.event_id(payload.sequence),
                evidence_id: self.evidence_id(payload.sequence, "registry-write"),
                run_id: self.run_id.clone(),
                sequence: payload.sequence,
                observed_at: payload.observed_at,
                source: self.source(payload.agent_version, protocol),
                process_id: payload.process_id,
                thread_id: payload.thread_id,
                module,
                runtime_address: payload.runtime_address,
                location,
                root_hive: payload.root_hive,
                operation: payload.operation,
                target: RegistryTarget {
                    key_path: target.key_path,
                    value_name: target.value_name,
                    key_capture: CaptureMetadata {
                        requested_length: target.key_capture.requested_length,
                        captured_length: target.key_capture.captured_length,
                        truncated: target.key_capture.truncated,
                        redaction: target.key_capture.redaction,
                        availability: target.key_capture.availability,
                    },
                    value_capture: CaptureMetadata {
                        requested_length: target.value_capture.requested_length,
                        captured_length: target.value_capture.captured_length,
                        truncated: target.value_capture.truncated,
                        redaction: target.value_capture.redaction,
                        availability: target.value_capture.availability,
                    },
                },
                result,
            },
        )))
    }

    fn ingest_network_activity(
        &mut self,
        value: serde_json::Value,
        protocol: u32,
        raw: &[u8],
    ) -> Result<TraceRecord, Box<TraceRecord>> {
        self.validate_network_result_shape(&value, raw)?;
        let payload: NetworkActivityPayload =
            serde_json::from_value(value).map_err(|error| self.schema_diagnostic(error, raw))?;
        if payload.event_type != "network_activity"
            || payload.thread_id == 0
            || payload.runtime_address.0 == 0
        {
            return Err(self.rejection(
                "schema_validation_failed",
                "network_activity requires non-zero thread and runtime address".to_owned(),
                raw,
            ));
        }
        if !matches!(payload.operation, NetworkOperation::TcpConnect) {
            return Err(self.rejection(
                "schema_validation_failed",
                "network_activity accepts only tcp_connect".to_owned(),
                raw,
            ));
        }
        let target = payload.target;
        if target.port == 0 {
            return Err(self.rejection(
                "schema_validation_failed",
                "network_activity requires a non-zero endpoint port".to_owned(),
                raw,
            ));
        }
        self.validate_network_endpoint(&target.address, &target.capture, raw)?;
        let result = match payload.result {
            CollectorNetworkConnectResult::Success => NetworkConnectResult::Success,
            CollectorNetworkConnectResult::Failed { reason } => {
                self.validate_network_reason("failed", &reason, raw)?;
                NetworkConnectResult::Failed { reason }
            }
            CollectorNetworkConnectResult::Unavailable { reason } => {
                self.validate_network_reason("unavailable", &reason, raw)?;
                NetworkConnectResult::Unavailable { reason }
            }
        };
        let module = self.module(payload.module, raw)?;
        let location = AddressNormalizer::normalize_in_module(&module, payload.runtime_address);
        Ok(TraceRecord::NetworkActivityObservation(Box::new(
            NetworkActivityObservation {
                schema_version: TRACE_SCHEMA_VERSION,
                event_id: self.event_id(payload.sequence),
                evidence_id: self.evidence_id(payload.sequence, "network-activity"),
                run_id: self.run_id.clone(),
                sequence: payload.sequence,
                observed_at: payload.observed_at,
                source: self.source(payload.agent_version, protocol),
                process_id: payload.process_id,
                thread_id: payload.thread_id,
                module,
                runtime_address: payload.runtime_address,
                location,
                operation: payload.operation,
                target: NetworkEndpoint {
                    address: target.address,
                    capture: CaptureMetadata {
                        requested_length: target.capture.requested_length,
                        captured_length: target.capture.captured_length,
                        truncated: target.capture.truncated,
                        redaction: target.capture.redaction,
                        availability: target.capture.availability,
                    },
                    port: target.port,
                },
                result,
            },
        )))
    }

    fn validate_network_result_shape(
        &mut self,
        value: &serde_json::Value,
        raw: &[u8],
    ) -> Result<(), Box<TraceRecord>> {
        let Some(result) = value.get("result").and_then(serde_json::Value::as_object) else {
            return Err(self.rejection(
                "schema_validation_failed",
                "network_activity result must be an object".to_owned(),
                raw,
            ));
        };
        let valid = match result.get("status").and_then(serde_json::Value::as_str) {
            Some("success") => result.len() == 1,
            Some("failed" | "unavailable") => {
                result.len() == 2
                    && result
                        .get("reason")
                        .is_some_and(serde_json::Value::is_string)
            }
            _ => false,
        };
        if !valid {
            return Err(self.rejection(
                "schema_validation_failed",
                "network_activity result has an unsupported status or fields".to_owned(),
                raw,
            ));
        }
        Ok(())
    }

    fn validate_network_endpoint(
        &mut self,
        address: &str,
        capture: &CollectorRegistryCapture,
        raw: &[u8],
    ) -> Result<(), Box<TraceRecord>> {
        if address.trim().is_empty() {
            return Err(self.rejection(
                "schema_validation_failed",
                "network_activity requires a non-blank endpoint address".to_owned(),
                raw,
            ));
        }
        if address.len() > MAX_NETWORK_ENDPOINT_BYTES || address.len() > self.max_string_bytes {
            return Err(self.rejection(
                "payload_too_large",
                format!(
                    "network endpoint address was {} bytes; limit is {} bytes",
                    address.len(),
                    self.max_string_bytes.min(MAX_NETWORK_ENDPOINT_BYTES)
                ),
                raw,
            ));
        }
        if capture.captured_length != address.len() as u64
            || !matches!(capture.availability, DataAvailability::Captured)
        {
            return Err(self.rejection(
                "capture_metadata_mismatch",
                "network endpoint capture must retain the bounded address exactly".to_owned(),
                raw,
            ));
        }
        match &capture.requested_length {
            RequestedLength::Known { bytes }
                if *bytes < capture.captured_length
                    || (matches!(capture.redaction, Redaction::None)
                        && capture.truncated != (*bytes > capture.captured_length)) =>
            {
                return Err(self.rejection(
                    "capture_metadata_mismatch",
                    "network endpoint requested, captured, and truncation lengths are inconsistent"
                        .to_owned(),
                    raw,
                ));
            }
            RequestedLength::Unavailable { reason } if reason.trim().is_empty() => {
                return Err(self.rejection(
                    "capture_metadata_mismatch",
                    "unavailable network endpoint length requires a reason".to_owned(),
                    raw,
                ));
            }
            _ => {}
        }
        if matches!(&capture.redaction, Redaction::Applied { policy, .. } if policy.trim().is_empty())
        {
            return Err(self.rejection(
                "capture_metadata_mismatch",
                "network endpoint redaction requires a policy identifier".to_owned(),
                raw,
            ));
        }
        Ok(())
    }

    fn validate_network_reason(
        &mut self,
        label: &str,
        reason: &str,
        raw: &[u8],
    ) -> Result<(), Box<TraceRecord>> {
        if reason.trim().is_empty()
            || reason.len() > self.max_string_bytes
            || reason.len() > MAX_NETWORK_REASON_BYTES
        {
            return Err(self.rejection(
                "schema_validation_failed",
                format!("network {label} result requires a bounded non-empty reason"),
                raw,
            ));
        }
        Ok(())
    }

    fn validate_registry_capture(
        &mut self,
        label: &str,
        value: &str,
        capture: &CollectorRegistryCapture,
        max_bytes: usize,
        require_non_blank: bool,
        raw: &[u8],
    ) -> Result<(), Box<TraceRecord>> {
        if value.len() > max_bytes || value.len() > self.max_string_bytes {
            return Err(self.rejection(
                "payload_too_large",
                format!(
                    "registry {label} was {} bytes; limit is {} bytes",
                    value.len(),
                    self.max_string_bytes.min(max_bytes)
                ),
                raw,
            ));
        }
        match &capture.availability {
            DataAvailability::Captured => {
                if (require_non_blank && value.trim().is_empty())
                    || capture.captured_length != value.len() as u64
                {
                    return Err(self.rejection(
                        "capture_metadata_mismatch",
                        format!("captured registry {label} must match its capture metadata"),
                        raw,
                    ));
                }
            }
            DataAvailability::Unavailable { reason } => {
                if reason.trim().is_empty()
                    || !value.is_empty()
                    || capture.captured_length != 0
                    || capture.truncated
                {
                    return Err(self.rejection(
                        "capture_metadata_mismatch",
                        format!(
                            "unavailable registry {label} requires a reason and no captured value"
                        ),
                        raw,
                    ));
                }
            }
        }
        match &capture.requested_length {
            RequestedLength::Known { bytes }
                if *bytes < capture.captured_length
                    || (matches!(capture.redaction, Redaction::None)
                        && capture.truncated != (*bytes > capture.captured_length)) =>
            {
                return Err(self.rejection(
                    "capture_metadata_mismatch",
                    format!("registry {label} requested, captured, and truncation lengths are inconsistent"),
                    raw,
                ));
            }
            RequestedLength::Unavailable { reason } if reason.trim().is_empty() => {
                return Err(self.rejection(
                    "capture_metadata_mismatch",
                    format!("unavailable registry {label} length requires a reason"),
                    raw,
                ));
            }
            _ => {}
        }
        if matches!(&capture.redaction, Redaction::Applied { policy, .. } if policy.trim().is_empty())
        {
            return Err(self.rejection(
                "capture_metadata_mismatch",
                format!("registry {label} redaction requires a policy identifier"),
                raw,
            ));
        }
        Ok(())
    }

    fn validate_registry_reason(
        &mut self,
        label: &str,
        reason: &str,
        raw: &[u8],
    ) -> Result<(), Box<TraceRecord>> {
        if reason.trim().is_empty()
            || reason.len() > self.max_string_bytes
            || reason.len() > MAX_REGISTRY_REASON_BYTES
        {
            return Err(self.rejection(
                "schema_validation_failed",
                format!("registry {label} result requires a bounded non-empty reason"),
                raw,
            ));
        }
        Ok(())
    }

    fn ingest_process_activity(
        &mut self,
        value: serde_json::Value,
        protocol: u32,
        raw: &[u8],
    ) -> Result<TraceRecord, Box<TraceRecord>> {
        self.validate_process_spawn_result_shape(&value, raw)?;
        let payload: ProcessActivityPayload =
            serde_json::from_value(value).map_err(|error| self.schema_diagnostic(error, raw))?;
        if payload.event_type != "process_activity"
            || payload.thread_id == 0
            || payload.runtime_address.0 == 0
        {
            return Err(self.rejection(
                "schema_validation_failed",
                "process_activity requires non-zero thread and runtime address".to_owned(),
                raw,
            ));
        }
        if !matches!(payload.operation, ProcessOperation::ProcessSpawn) {
            return Err(self.rejection(
                "schema_validation_failed",
                "process_activity accepts only process_spawn".to_owned(),
                raw,
            ));
        }
        let requested_image = self.process_spawn_input(
            "requested image",
            payload.requested_image,
            MAX_PROCESS_SPAWN_REQUESTED_IMAGE_BYTES,
            raw,
        )?;
        let requested_command_line = self.process_spawn_input(
            "requested command line",
            payload.requested_command_line,
            MAX_PROCESS_SPAWN_REQUESTED_COMMAND_LINE_BYTES,
            raw,
        )?;
        let requested_working_directory = self.process_spawn_input(
            "requested working directory",
            payload.requested_working_directory,
            MAX_PROCESS_SPAWN_REQUESTED_WORKING_DIRECTORY_BYTES,
            raw,
        )?;
        let result = match payload.result {
            CollectorProcessSpawnResult::Success => ProcessSpawnResult::Success,
            CollectorProcessSpawnResult::Failed { reason } => {
                self.validate_process_spawn_reason("failed", &reason, raw)?;
                ProcessSpawnResult::Failed { reason }
            }
            CollectorProcessSpawnResult::Unavailable { reason } => {
                self.validate_process_spawn_reason("unavailable", &reason, raw)?;
                ProcessSpawnResult::Unavailable { reason }
            }
        };
        if payload.child_process_id == Some(0) || payload.child_thread_id == Some(0) {
            return Err(self.rejection(
                "schema_validation_failed",
                "successful child process and thread identifiers must be non-zero".to_owned(),
                raw,
            ));
        }
        if !matches!(result, ProcessSpawnResult::Success)
            && (payload.child_process_id.is_some() || payload.child_thread_id.is_some())
        {
            return Err(self.rejection(
                "schema_validation_failed",
                "failed or unavailable process_spawn must not contain child identity".to_owned(),
                raw,
            ));
        }
        let module = self.module(payload.module, raw)?;
        let location = AddressNormalizer::normalize_in_module(&module, payload.runtime_address);
        let call_stack = self.call_stack(payload.call_stack, raw)?;
        Ok(TraceRecord::ProcessActivityObservation(Box::new(
            ProcessActivityObservation {
                schema_version: TRACE_SCHEMA_VERSION,
                event_id: self.event_id(payload.sequence),
                evidence_id: self.evidence_id(payload.sequence, "process-spawn"),
                run_id: self.run_id.clone(),
                sequence: payload.sequence,
                observed_at: payload.observed_at,
                source: self.source(payload.agent_version, protocol),
                process_id: payload.process_id,
                thread_id: payload.thread_id,
                module,
                runtime_address: payload.runtime_address,
                location,
                call_stack,
                operation: payload.operation,
                requested_image,
                requested_command_line,
                requested_working_directory,
                creation_flags: payload.creation_flags,
                result,
                child_process_id: payload.child_process_id,
                child_thread_id: payload.child_thread_id,
            },
        )))
    }

    fn process_spawn_input(
        &mut self,
        label: &str,
        input: Option<CollectorProcessSpawnInput>,
        max_bytes: usize,
        raw: &[u8],
    ) -> Result<Option<ProcessSpawnInput>, Box<TraceRecord>> {
        let Some(input) = input else {
            return Ok(None);
        };
        if input.value.len() > max_bytes || input.value.len() > self.max_string_bytes {
            return Err(self.rejection(
                "payload_too_large",
                format!(
                    "process_spawn {label} was {} bytes; limit is {} bytes",
                    input.value.len(),
                    self.max_string_bytes.min(max_bytes)
                ),
                raw,
            ));
        }
        match &input.availability {
            DataAvailability::Captured => {
                if input.captured_length != input.value.len() as u64 {
                    return Err(self.rejection(
                        "capture_metadata_mismatch",
                        format!("captured process_spawn {label} must match capture metadata"),
                        raw,
                    ));
                }
            }
            DataAvailability::Unavailable { reason } => {
                if reason.trim().is_empty()
                    || !input.value.is_empty()
                    || input.captured_length != 0
                    || input.truncated
                {
                    return Err(self.rejection(
                        "capture_metadata_mismatch",
                        format!("unavailable process_spawn {label} requires a reason and no captured value"),
                        raw,
                    ));
                }
            }
        }
        match &input.requested_length {
            RequestedLength::Known { bytes }
                if *bytes < input.captured_length
                    || (matches!(input.redaction, Redaction::None)
                        && input.truncated != (*bytes > input.captured_length)) =>
            {
                return Err(self.rejection(
                    "capture_metadata_mismatch",
                    format!("process_spawn {label} requested, captured, and truncation lengths are inconsistent"),
                    raw,
                ));
            }
            RequestedLength::Unavailable { reason } if reason.trim().is_empty() => {
                return Err(self.rejection(
                    "capture_metadata_mismatch",
                    format!("unavailable process_spawn {label} length requires a reason"),
                    raw,
                ));
            }
            _ => {}
        }
        if matches!(&input.redaction, Redaction::Applied { policy, .. } if policy.trim().is_empty())
        {
            return Err(self.rejection(
                "capture_metadata_mismatch",
                format!("process_spawn {label} redaction requires a policy identifier"),
                raw,
            ));
        }
        Ok(Some(ProcessSpawnInput {
            value: input.value,
            capture: CaptureMetadata {
                requested_length: input.requested_length,
                captured_length: input.captured_length,
                truncated: input.truncated,
                redaction: input.redaction,
                availability: input.availability,
            },
        }))
    }

    fn validate_process_spawn_result_shape(
        &mut self,
        value: &serde_json::Value,
        raw: &[u8],
    ) -> Result<(), Box<TraceRecord>> {
        let Some(result) = value.get("result").and_then(serde_json::Value::as_object) else {
            return Err(self.rejection(
                "schema_validation_failed",
                "process_activity result must be an object".to_owned(),
                raw,
            ));
        };
        let valid = match result.get("status").and_then(serde_json::Value::as_str) {
            Some("success") => result.len() == 1,
            Some("failed" | "unavailable") => {
                result.len() == 2
                    && result
                        .get("reason")
                        .is_some_and(serde_json::Value::is_string)
            }
            _ => false,
        };
        if !valid {
            return Err(self.rejection(
                "schema_validation_failed",
                "process_activity result has an unsupported status or fields".to_owned(),
                raw,
            ));
        }
        Ok(())
    }

    fn validate_process_spawn_reason(
        &mut self,
        label: &str,
        reason: &str,
        raw: &[u8],
    ) -> Result<(), Box<TraceRecord>> {
        if reason.trim().is_empty()
            || reason.len() > self.max_string_bytes
            || reason.len() > MAX_PROCESS_SPAWN_REASON_BYTES
        {
            return Err(self.rejection(
                "schema_validation_failed",
                format!("process_spawn {label} result requires a bounded non-empty reason"),
                raw,
            ));
        }
        Ok(())
    }

    fn ingest_session_started(
        &mut self,
        value: serde_json::Value,
        protocol: u32,
        raw: &[u8],
    ) -> Result<TraceRecord, Box<TraceRecord>> {
        let p: SessionStartedPayload =
            serde_json::from_value(value).map_err(|error| self.schema_diagnostic(error, raw))?;
        if p.event_type != "session_started" || p.executable_path.trim().is_empty() {
            return Err(self.rejection(
                "schema_validation_failed",
                "session_started requires executable_path".to_owned(),
                raw,
            ));
        }
        Ok(self.lifecycle(
            p.sequence,
            p.observed_at,
            p.agent_version,
            protocol,
            "session-started",
            LifecycleData::SessionStarted {
                process_id: p.process_id,
                executable_path: p.executable_path,
            },
        ))
    }

    fn ingest_session_ended(
        &mut self,
        value: serde_json::Value,
        protocol: u32,
        raw: &[u8],
    ) -> Result<TraceRecord, Box<TraceRecord>> {
        let p: SessionEndedPayload =
            serde_json::from_value(value).map_err(|error| self.schema_diagnostic(error, raw))?;
        if p.event_type != "session_ended" || p.reason.trim().is_empty() {
            return Err(self.rejection(
                "schema_validation_failed",
                "session_ended requires reason".to_owned(),
                raw,
            ));
        }
        self.active_modules
            .retain(|(pid, _), _| *pid != p.process_id);
        Ok(self.lifecycle(
            p.sequence,
            p.observed_at,
            p.agent_version,
            protocol,
            "session-ended",
            LifecycleData::SessionEnded {
                process_id: p.process_id,
                reason: p.reason,
            },
        ))
    }

    fn ingest_module_loaded(
        &mut self,
        value: serde_json::Value,
        protocol: u32,
        raw: &[u8],
    ) -> Result<TraceRecord, Box<TraceRecord>> {
        let p: ModuleLoadedPayload =
            serde_json::from_value(value).map_err(|error| self.schema_diagnostic(error, raw))?;
        if p.event_type != "module_loaded" && p.event_type != "module_unloaded" {
            return Err(self.rejection(
                "schema_validation_failed",
                "event type changed during validation".to_owned(),
                raw,
            ));
        }
        let module = self.module(p.module, raw)?;
        let key = (p.process_id, module.base_address);
        if p.event_type == "module_unloaded" {
            let Some((instance, loaded)) = self.active_modules.get(&key) else {
                return Err(self.rejection(
                    "unmatched_module_unload",
                    "module unload has no preceding active load in this process".to_owned(),
                    raw,
                ));
            };
            if loaded != &module {
                return Err(self.rejection(
                    "module_snapshot_mismatch",
                    "unload snapshot differs from the active load".to_owned(),
                    raw,
                ));
            }
            let instance = instance.clone();
            self.active_modules.remove(&key);
            return Ok(self.lifecycle(
                p.sequence,
                p.observed_at,
                p.agent_version,
                protocol,
                "module-unloaded",
                LifecycleData::ModuleUnloaded {
                    process_id: p.process_id,
                    module_instance_id: instance,
                    module,
                },
            ));
        }
        if self.active_modules.contains_key(&key) {
            return Err(self.rejection(
                "duplicate_module_load",
                "process already has an active module at this base".to_owned(),
                raw,
            ));
        }
        if self.active_modules.len() >= 4096 {
            return Err(self.rejection(
                "module_tracking_limit",
                "active module tracking limit of 4096 reached".to_owned(),
                raw,
            ));
        }
        let instance = format!("module-instance:{}:{}", self.run_id, p.sequence);
        self.active_modules
            .insert(key, (instance.clone(), module.clone()));
        Ok(self.lifecycle(
            p.sequence,
            p.observed_at,
            p.agent_version,
            protocol,
            "module-loaded",
            LifecycleData::ModuleLoaded {
                process_id: p.process_id,
                module_instance_id: instance,
                module,
            },
        ))
    }

    fn lifecycle(
        &self,
        sequence: u64,
        observed_at: String,
        agent: String,
        protocol: u32,
        kind: &str,
        data: LifecycleData,
    ) -> TraceRecord {
        TraceRecord::Lifecycle(LifecycleObservation {
            schema_version: TRACE_SCHEMA_VERSION,
            event_id: self.event_id(sequence),
            evidence_id: self.evidence_id(sequence, kind),
            run_id: self.run_id.clone(),
            sequence,
            observed_at,
            source: self.source(agent, protocol),
            data: Box::new(data),
        })
    }

    fn module(
        &mut self,
        payload: CollectorModule,
        raw: &[u8],
    ) -> Result<ModuleInfo, Box<TraceRecord>> {
        if payload.name.trim().is_empty() || payload.path.trim().is_empty() || payload.size == 0 {
            return Err(self.rejection(
                "schema_validation_failed",
                "module name, path, and non-zero size are required".to_owned(),
                raw,
            ));
        }
        if let Some(hash) = &payload.sha256 {
            if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(self.rejection(
                    "schema_validation_failed",
                    "module sha256 must contain exactly 64 hexadecimal characters".to_owned(),
                    raw,
                ));
            }
        }
        let module_id = payload
            .sha256
            .as_ref()
            .map(|hash| format!("sha256:{}", hash.to_ascii_lowercase()))
            .unwrap_or_else(|| {
                format!(
                    "runtime:{}:{}",
                    payload.name.to_ascii_lowercase(),
                    payload.base_address
                )
            });
        Ok(ModuleInfo {
            module_id,
            name: payload.name,
            path: payload.path,
            base_address: payload.base_address,
            size: payload.size,
            sha256: payload.sha256.map(|hash| hash.to_ascii_lowercase()),
        })
    }

    fn call_stack(
        &mut self,
        payload: Option<CollectorCallStack>,
        raw: &[u8],
    ) -> Result<Option<CallStack>, Box<TraceRecord>> {
        let Some(payload) = payload else {
            return Ok(None);
        };
        match &payload.availability {
            DataAvailability::Captured
                if payload.frames.is_empty()
                    || payload.frames.len() > DEFAULT_MAX_CALL_STACK_FRAMES =>
            {
                return Err(self.rejection(
                    "call_stack_invalid",
                    format!(
                        "captured call stack must contain 1..={DEFAULT_MAX_CALL_STACK_FRAMES} frames"
                    ),
                    raw,
                ));
            }
            DataAvailability::Unavailable { reason }
                if reason.trim().is_empty() || !payload.frames.is_empty() || payload.truncated =>
            {
                return Err(self.rejection(
                    "call_stack_invalid",
                    "unavailable call stack requires a reason, no frames, and no truncation"
                        .to_owned(),
                    raw,
                ));
            }
            _ => {}
        }
        let mut frames = Vec::with_capacity(payload.frames.len());
        for (position, frame) in payload.frames.into_iter().enumerate() {
            if frame.runtime_address.0 == 0 {
                return Err(self.rejection(
                    "call_stack_invalid",
                    "call-stack frame address must be non-zero".to_owned(),
                    raw,
                ));
            }
            let (module, location) = match frame.module {
                Some(module) => {
                    let module = self.module(module, raw)?;
                    let location =
                        AddressNormalizer::normalize_in_module(&module, frame.runtime_address);
                    (Some(module), location)
                }
                None => (
                    None,
                    AddressMapping::Unmapped {
                        runtime_address: frame.runtime_address,
                        reason: tw_core::UnmappedReason::NoContainingModule,
                    },
                ),
            };
            frames.push(CallStackFrame {
                position: position as u32,
                runtime_address: frame.runtime_address,
                module,
                location,
            });
        }
        Ok(Some(CallStack {
            availability: payload.availability,
            truncated: payload.truncated,
            frames,
        }))
    }

    fn sequence_diagnostic(&mut self, sequence: u64, raw: &[u8]) -> Option<TraceRecord> {
        if self.seen_sequences.contains(&sequence) {
            return Some(self.diagnostic(
                "duplicate_sequence",
                format!("collector sequence {sequence} was already ingested"),
                raw,
            ));
        }
        if self.last_sequence.is_some_and(|last| sequence < last) {
            return Some(self.diagnostic(
                "out_of_order_sequence",
                format!(
                    "collector sequence {sequence} followed {}",
                    self.last_sequence.unwrap_or_default()
                ),
                raw,
            ));
        }
        None
    }

    fn commit_sequence(&mut self, sequence: u64) {
        self.seen_sequences.insert(sequence);
        self.last_sequence = Some(sequence);
    }

    fn event_id(&self, sequence: u64) -> EventId {
        EventId(format!("event:{}:{sequence}", self.run_id))
    }
    fn evidence_id(&self, sequence: u64, kind: &str) -> EvidenceId {
        EvidenceId(format!("evidence:{}:{sequence}:{kind}", self.run_id))
    }
    fn source(&self, agent_version: String, protocol_version: u32) -> ObservationSource {
        ObservationSource {
            backend: "frida".to_owned(),
            agent_version,
            protocol_version,
        }
    }
    fn rejection(&mut self, code: &str, message: String, raw: &[u8]) -> Box<TraceRecord> {
        Box::new(self.diagnostic(code, message, raw))
    }

    fn schema_diagnostic(&mut self, error: serde_json::Error, raw: &[u8]) -> Box<TraceRecord> {
        self.rejection(
            "schema_validation_failed",
            format!("collector event did not match protocol schema: {error}"),
            raw,
        )
    }
    fn diagnostic(&mut self, code: &str, message: String, raw: &[u8]) -> TraceRecord {
        self.diagnostic_sequence += 1;
        let excerpt_len = raw.len().min(RAW_EXCERPT_BYTES);
        TraceRecord::Diagnostic(Diagnostic {
            schema_version: TRACE_SCHEMA_VERSION,
            diagnostic_id: DiagnosticId(format!(
                "diagnostic:{}:{}",
                self.run_id, self.diagnostic_sequence
            )),
            run_id: self.run_id.clone(),
            severity: DiagnosticSeverity::Warning,
            code: code.to_owned(),
            message,
            raw_sha256: Some(sha256_hex(raw)),
            raw_excerpt: Some(String::from_utf8_lossy(&raw[..excerpt_len]).into_owned()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collector_diagnostics_preserve_message_without_consuming_sequence() {
        let mut ingestor = Ingestor::new("run");
        let raw = serde_json::to_vec(&serde_json::json!({
            "protocol_version": 2, "message_type": "traceweaver.diagnostic",
            "payload": {"message": "untrusted collector: hook unavailable"}
        }))
        .unwrap();
        let records = ingestor.ingest(&raw);
        assert!(matches!(&records[0], TraceRecord::Diagnostic(d)
            if d.code == "collector_reported" && d.message == "untrusted collector: hook unavailable"
            && d.raw_sha256 == Some(sha256_hex(&raw))));
        assert!(ingestor.last_sequence.is_none());
        assert!(matches!(
            ingestor.ingest(&valid_message())[0],
            TraceRecord::Observation(_)
        ));
    }

    #[test]
    fn evidence_frame_outcome_accepts_collector_diagnostics_and_discards_rejections() {
        let mut ingestor = Ingestor::new("managed-run");
        let malformed = b"{not-json";
        assert!(matches!(
            ingestor.ingest_evidence_frame(malformed),
            Err(records) if matches!(&records[0], TraceRecord::Diagnostic(d) if d.code == "malformed_json")
        ));

        let diagnostic = serde_json::to_vec(&serde_json::json!({
            "protocol_version": 2,
            "message_type": "traceweaver.diagnostic",
            "payload": {"message": "hook unavailable"}
        }))
        .unwrap();
        assert!(matches!(
            ingestor.ingest_evidence_frame(&diagnostic),
            Ok(records) if matches!(&records[0], TraceRecord::Diagnostic(d) if d.code == "collector_reported")
        ));

        let first = valid_message();
        assert!(matches!(
            ingestor.ingest_evidence_frame(&first),
            Ok(records) if records.iter().any(|record| matches!(record, TraceRecord::Observation(_)))
        ));
        assert!(matches!(
            ingestor.ingest_evidence_frame(&first),
            Err(records) if matches!(&records[0], TraceRecord::Diagnostic(d) if d.code == "duplicate_sequence")
        ));
        let mut older = serde_json::from_slice::<serde_json::Value>(&first).unwrap();
        older["payload"]["sequence"] = 0.into();
        let older = serde_json::to_vec(&older).unwrap();
        assert!(matches!(
            ingestor.ingest_evidence_frame(&older),
            Err(records) if matches!(&records[0], TraceRecord::Diagnostic(d) if d.code == "out_of_order_sequence")
        ));
        let mut next = serde_json::from_slice::<serde_json::Value>(&valid_message()).unwrap();
        next["payload"]["sequence"] = 8.into();
        let next = serde_json::to_vec(&next).unwrap();
        assert!(matches!(
            ingestor.ingest_evidence_frame(&next),
            Ok(records) if records.iter().any(|record| matches!(record, TraceRecord::Observation(_)))
        ));
    }

    #[test]
    fn malformed_collector_diagnostics_are_isolated() {
        for payload in [
            serde_json::json!({"message": ""}),
            serde_json::json!({"message": "é".repeat(2049)}),
            serde_json::json!({"message": 42}),
            serde_json::json!({"message": "hello", "sequence": 999}),
        ] {
            let mut ingestor = Ingestor::new("run");
            let raw = serde_json::to_vec(&serde_json::json!({
                "protocol_version": 2, "message_type": "traceweaver.diagnostic", "payload": payload
            }))
            .unwrap();
            assert!(
                matches!(&ingestor.ingest(&raw)[0], TraceRecord::Diagnostic(d)
                if d.code != "collector_reported")
            );
            assert!(ingestor.last_sequence.is_none());
            assert!(matches!(
                ingestor.ingest(&valid_message())[0],
                TraceRecord::Observation(_)
            ));
        }
    }

    #[test]
    fn unload_matches_load_instance_and_reload_gets_new_identity() {
        let mut value: serde_json::Value = serde_json::from_slice(&valid_message()).unwrap();
        let module = value["payload"]["module"].clone();
        value["payload"] = serde_json::json!({
            "event_type": "module_loaded", "sequence": 1,
            "observed_at": "2026-09-05T00:00:00Z", "agent_version": "test",
            "process_id": 42, "module": module
        });
        let mut ingestor = Ingestor::new("run");
        let loaded = ingestor.ingest(&serde_json::to_vec(&value).unwrap());
        assert!(matches!(&loaded[0], TraceRecord::Lifecycle(_)));
        value["payload"]["sequence"] = 2.into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&value).unwrap())),
            "duplicate_module_load"
        );
        value["payload"]["event_type"] = "module_unloaded".into();
        value["payload"]["module"]["size"] = 9999.into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&value).unwrap())),
            "module_snapshot_mismatch"
        );
        value["payload"]["module"] = module;
        let unloaded = ingestor.ingest(&serde_json::to_vec(&value).unwrap());
        let TraceRecord::Lifecycle(unloaded) = &unloaded[0] else {
            panic!("unload rejected")
        };
        assert!(
            matches!(unloaded.data.as_ref(), LifecycleData::ModuleUnloaded {
            module_instance_id, ..
        } if module_instance_id == "module-instance:run:1")
        );
        value["payload"]["sequence"] = 3.into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&value).unwrap())),
            "unmatched_module_unload"
        );
        value["payload"]["event_type"] = "module_loaded".into();
        let reloaded = ingestor.ingest(&serde_json::to_vec(&value).unwrap());
        let TraceRecord::Lifecycle(reloaded) = &reloaded[0] else {
            panic!("reload rejected")
        };
        assert!(
            matches!(reloaded.data.as_ref(), LifecycleData::ModuleLoaded {
            module_instance_id, ..
        } if module_instance_id == "module-instance:run:3")
        );
    }

    #[test]
    fn ingests_dynamic_resolution_without_claiming_invocation() {
        let message = serde_json::to_vec(&serde_json::json!({
            "protocol_version": 2, "message_type": "traceweaver.event",
            "payload": {
                "event_type": "dynamic_resolution", "sequence": 8,
                "observed_at": "2026-09-09T00:00:00Z", "agent_version": "fixture",
                "process_id": 42, "thread_id": 7, "resolver_name": "fixture_resolve",
                "resolver_runtime_address": "0x1010",
                "resolver_module": {"name":"resolver","path":"resolver","base_address":"0x1000","size":4096},
                "requested_module": "target", "requested_symbol": "fixture_target",
                "result": {"status":"resolved","runtime_address":"0x2010",
                    "module":{"name":"target","path":"target","base_address":"0x2000","size":4096}}
            }
        })).unwrap();
        let mut ingestor = Ingestor::new("run");
        let records = ingestor.ingest(&message);
        let TraceRecord::DynamicResolutionObservation(observation) = &records[0] else {
            panic!("expected dynamic resolution evidence")
        };
        assert_eq!(
            observation.evidence_id.0,
            "evidence:run:8:dynamic-resolution"
        );
        assert_eq!(observation.requested_symbol, "fixture_target");
        assert!(matches!(
            &observation.result,
            ResolutionResult::Resolved {
                runtime_address: HexAddress(0x2010),
                location: AddressMapping::Mapped {
                    rva: HexAddress(0x10),
                    ..
                },
                ..
            }
        ));

        let mut unresolved: serde_json::Value = serde_json::from_slice(&message).unwrap();
        unresolved["payload"]["sequence"] = 9.into();
        unresolved["payload"]["result"] =
            serde_json::json!({"status":"unresolved","reason":"target absent"});
        assert!(
            matches!(&ingestor.ingest(&serde_json::to_vec(&unresolved).unwrap())[0],
            TraceRecord::DynamicResolutionObservation(observation)
                if matches!(&observation.result, ResolutionResult::Unresolved { reason } if reason == "target absent"))
        );

        let mut malformed = unresolved.clone();
        malformed["payload"]["sequence"] = 10.into();
        malformed["payload"]["requested_symbol"] = "".into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&malformed).unwrap())),
            "schema_validation_failed"
        );
        assert_eq!(ingestor.last_sequence, Some(9));

        let mut unmapped: serde_json::Value = serde_json::from_slice(&message).unwrap();
        unmapped["payload"]["sequence"] = 10.into();
        unmapped["payload"]["result"]["runtime_address"] = "0x9000".into();
        let records = ingestor.ingest(&serde_json::to_vec(&unmapped).unwrap());
        assert_eq!(records.len(), 2);
        assert!(
            matches!(&records[0], TraceRecord::DynamicResolutionObservation(observation)
            if matches!(&observation.result, ResolutionResult::Resolved { location: AddressMapping::Unmapped { .. }, .. }))
        );
        assert_eq!(diagnostic_code(&records[1..]), "address_not_in_module");
    }

    fn file_activity_message(sequence: u64, result: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "protocol_version": 2, "message_type": "traceweaver.event",
            "payload": {
                "event_type": "file_activity", "sequence": sequence,
                "observed_at": "2026-09-10T00:00:00Z", "agent_version": "fixture",
                "process_id": 42, "thread_id": 7, "runtime_address": "0x1010",
                "module": {"name":"fixture","path":"fixture","base_address":"0x1000","size":4096},
                "operation": "write",
                "target": {"path":"C:\\temp\\fixture.bin", "requested_length":{"status":"known","bytes":19}, "captured_length":19, "truncated":false, "redaction":{"status":"none"}, "availability":{"status":"captured"}},
                "requested_bytes": 4, "result": result
            }
        })).unwrap()
    }

    fn registry_write_message(sequence: u64, result: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "protocol_version": 2, "message_type": "traceweaver.event",
            "payload": {
                "event_type": "registry_write", "sequence": sequence,
                "observed_at": "2026-09-10T00:00:00Z", "agent_version": "fixture",
                "process_id": 42, "thread_id": 7, "runtime_address": "0x1010",
                "module": {"name":"fixture","path":"fixture","base_address":"0x1000","size":4096},
                "root_hive": "current_user", "operation": "set_value",
                "target": {
                    "key_path": "Software\\TraceWeaver",
                    "value_name": "Run",
                    "key_capture": {"requested_length":{"status":"known","bytes":20}, "captured_length":20, "truncated":false, "redaction":{"status":"none"}, "availability":{"status":"captured"}},
                    "value_capture": {"requested_length":{"status":"known","bytes":3}, "captured_length":3, "truncated":false, "redaction":{"status":"none"}, "availability":{"status":"captured"}}
                },
                "result": result
            }
        })).unwrap()
    }

    fn network_activity_message(sequence: u64, result: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "protocol_version": 2, "message_type": "traceweaver.event",
            "payload": {
                "event_type": "network_activity", "sequence": sequence,
                "observed_at": "2026-09-12T00:00:00Z", "agent_version": "fixture",
                "process_id": 42, "thread_id": 7, "runtime_address": "0x1010",
                "module": {"name":"fixture","path":"fixture","base_address":"0x1000","size":4096},
                "operation": "tcp_connect",
                "target": {
                    "address": "198.51.100.7", "port": 443,
                    "capture": {"requested_length":{"status":"known","bytes":12}, "captured_length":12, "truncated":false, "redaction":{"status":"none"}, "availability":{"status":"captured"}}
                },
                "result": result
            }
        })).unwrap()
    }

    fn process_spawn_input(value: &str) -> serde_json::Value {
        serde_json::json!({
            "value": value,
            "requested_length": {"status": "known", "bytes": value.len()},
            "captured_length": value.len(),
            "truncated": false,
            "redaction": {"status": "none"},
            "availability": {"status": "captured"}
        })
    }

    fn process_activity_message(sequence: u64, result: serde_json::Value) -> Vec<u8> {
        let image = "C:\\fixture\\tw-process-child-fixture.exe";
        let command_line = "\"C:\\fixture\\tw-process-child-fixture.exe\" --benign";
        let working_directory = "C:\\fixture";
        serde_json::to_vec(&serde_json::json!({
            "protocol_version": 2, "message_type": "traceweaver.event",
            "payload": {
                "event_type": "process_activity", "sequence": sequence,
                "observed_at": "2026-09-13T00:00:00Z", "agent_version": "fixture",
                "process_id": 42, "thread_id": 7, "runtime_address": "0x1010",
                "module": {"name":"fixture","path":"fixture","base_address":"0x1000","size":4096},
                "call_stack": {"availability":{"status":"captured"}, "truncated":false, "frames":[{
                    "runtime_address":"0x1010",
                    "module":{"name":"fixture","path":"fixture","base_address":"0x1000","size":4096}
                }]},
                "operation": "process_spawn",
                "requested_image": process_spawn_input(image),
                "requested_command_line": process_spawn_input(command_line),
                "requested_working_directory": process_spawn_input(working_directory),
                "creation_flags": 16,
                "result": result,
                "child_process_id": 100,
                "child_thread_id": 101
            }
        }))
        .unwrap()
    }

    #[test]
    fn ingests_process_spawn_with_bounded_inputs_and_child_identity() {
        let mut ingestor = Ingestor::new("run");
        let records = ingestor.ingest(&process_activity_message(
            20,
            serde_json::json!({"status":"success"}),
        ));
        assert!(
            matches!(&records[0], TraceRecord::ProcessActivityObservation(observation)
            if observation.evidence_id.0 == "evidence:run:20:process-spawn"
            && observation.operation == ProcessOperation::ProcessSpawn
            && observation.requested_image.as_ref().is_some_and(|input| input.value == "C:\\fixture\\tw-process-child-fixture.exe")
            && observation.requested_command_line.as_ref().is_some_and(|input| input.value.ends_with("--benign"))
            && observation.requested_working_directory.as_ref().is_some_and(|input| input.value == "C:\\fixture")
            && observation.creation_flags == Some(16)
            && observation.child_process_id == Some(100)
            && observation.child_thread_id == Some(101)
            && observation.call_stack.is_some()
            && matches!(observation.result, ProcessSpawnResult::Success))
        );
    }

    #[test]
    fn process_spawn_failure_allows_missing_application_name_but_no_child_identity() {
        let mut value: serde_json::Value = serde_json::from_slice(&process_activity_message(
            21,
            serde_json::json!({
                "status":"failed", "reason":"access denied"
            }),
        ))
        .unwrap();
        value["payload"]
            .as_object_mut()
            .unwrap()
            .remove("requested_image");
        value["payload"]
            .as_object_mut()
            .unwrap()
            .remove("child_process_id");
        value["payload"]
            .as_object_mut()
            .unwrap()
            .remove("child_thread_id");
        let mut ingestor = Ingestor::new("run");
        let records = ingestor.ingest(&serde_json::to_vec(&value).unwrap());
        assert!(
            matches!(&records[0], TraceRecord::ProcessActivityObservation(observation)
            if observation.requested_image.is_none()
            && observation.child_process_id.is_none()
            && observation.child_thread_id.is_none()
            && matches!(&observation.result, ProcessSpawnResult::Failed { reason } if reason == "access denied"))
        );
        value["payload"]["sequence"] = 22.into();
        value["payload"]["result"] = serde_json::json!({
            "status": "unavailable", "reason": "return was not observed"
        });
        let unavailable = ingestor.ingest(&serde_json::to_vec(&value).unwrap());
        assert!(
            matches!(&unavailable[0], TraceRecord::ProcessActivityObservation(observation)
            if observation.child_process_id.is_none()
            && observation.child_thread_id.is_none()
            && matches!(&observation.result, ProcessSpawnResult::Unavailable { reason } if reason == "return was not observed"))
        );
    }

    #[test]
    fn malformed_process_spawn_does_not_consume_neighbor_sequence() {
        let mut ingestor = Ingestor::new("run");
        assert!(matches!(
            ingestor.ingest(&process_activity_message(
                30,
                serde_json::json!({"status":"success"})
            ))[0],
            TraceRecord::ProcessActivityObservation(_)
        ));
        let mut malformed: serde_json::Value = serde_json::from_slice(&process_activity_message(
            31,
            serde_json::json!({
                "status":"failed", "reason":"access denied"
            }),
        ))
        .unwrap();
        malformed["payload"]["child_process_id"] = 100.into();
        malformed["payload"]
            .as_object_mut()
            .unwrap()
            .remove("child_thread_id");
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&malformed).unwrap())),
            "schema_validation_failed"
        );
        assert_eq!(ingestor.last_sequence, Some(30));
        assert!(matches!(
            ingestor.ingest(&process_activity_message(
                31,
                serde_json::json!({"status":"success"})
            ))[0],
            TraceRecord::ProcessActivityObservation(_)
        ));
    }

    #[test]
    fn rejects_malformed_process_spawn_fields_without_sequence_commit() {
        let mut ingestor = Ingestor::new("run");
        let mut oversized: serde_json::Value = serde_json::from_slice(&process_activity_message(
            40,
            serde_json::json!({"status":"success"}),
        ))
        .unwrap();
        oversized["payload"]["requested_command_line"] =
            process_spawn_input(&"x".repeat(MAX_PROCESS_SPAWN_REQUESTED_COMMAND_LINE_BYTES + 1));
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&oversized).unwrap())),
            "payload_too_large"
        );
        let mut zero_child: serde_json::Value = serde_json::from_slice(&process_activity_message(
            40,
            serde_json::json!({"status":"success"}),
        ))
        .unwrap();
        zero_child["payload"]["child_process_id"] = 0.into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&zero_child).unwrap())),
            "schema_validation_failed"
        );
        let mut unknown_field: serde_json::Value = serde_json::from_slice(
            &process_activity_message(40, serde_json::json!({"status":"success"})),
        )
        .unwrap();
        unknown_field["payload"]["unexpected"] = true.into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&unknown_field).unwrap())),
            "schema_validation_failed"
        );
        assert_eq!(ingestor.last_sequence, None);
    }

    #[test]
    fn ingests_registry_write_and_preserves_result_states() {
        let mut ingestor = Ingestor::new("run");
        let success = ingestor.ingest(&registry_write_message(
            20,
            serde_json::json!({"status":"success"}),
        ));
        assert!(
            matches!(&success[0], TraceRecord::RegistryWriteObservation(observation)
            if observation.evidence_id.0 == "evidence:run:20:registry-write"
            && observation.root_hive == RegistryRootHive::CurrentUser
            && matches!(observation.result, RegistryWriteResult::Success)
            && observation.target.key_path == "Software\\TraceWeaver")
        );
        let failed = ingestor.ingest(&registry_write_message(
            21,
            serde_json::json!({"status":"failed","reason":"access denied"}),
        ));
        assert!(
            matches!(&failed[0], TraceRecord::RegistryWriteObservation(observation)
            if matches!(&observation.result, RegistryWriteResult::Failed { reason } if reason == "access denied"))
        );
        let unavailable = ingestor.ingest(&registry_write_message(
            22,
            serde_json::json!({"status":"unavailable","reason":"api did not report completion"}),
        ));
        assert!(
            matches!(&unavailable[0], TraceRecord::RegistryWriteObservation(observation)
            if matches!(&observation.result, RegistryWriteResult::Unavailable { reason } if reason == "api did not report completion"))
        );
    }

    #[test]
    fn malformed_registry_write_does_not_consume_neighbor_sequence() {
        let mut ingestor = Ingestor::new("run");
        assert!(matches!(
            ingestor.ingest(&registry_write_message(
                30,
                serde_json::json!({"status":"success"})
            ))[0],
            TraceRecord::RegistryWriteObservation(_)
        ));
        let mut malformed: serde_json::Value = serde_json::from_slice(&registry_write_message(
            31,
            serde_json::json!({"status":"success"}),
        ))
        .unwrap();
        malformed["payload"]["target"]["key_path"] = "".into();
        malformed["payload"]["target"]["key_capture"]["requested_length"]["bytes"] = 0.into();
        malformed["payload"]["target"]["key_capture"]["captured_length"] = 0.into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&malformed).unwrap())),
            "capture_metadata_mismatch"
        );
        assert_eq!(ingestor.last_sequence, Some(30));
        assert!(matches!(
            ingestor.ingest(&registry_write_message(
                31,
                serde_json::json!({"status":"success"})
            ))[0],
            TraceRecord::RegistryWriteObservation(_)
        ));
    }

    #[test]
    fn rejects_malformed_registry_fields_without_sequence_commit() {
        let mut ingestor = Ingestor::new("run");
        let mut oversized: serde_json::Value = serde_json::from_slice(&registry_write_message(
            40,
            serde_json::json!({"status":"success"}),
        ))
        .unwrap();
        oversized["payload"]["target"]["key_path"] =
            "x".repeat(MAX_REGISTRY_KEY_PATH_BYTES + 1).into();
        oversized["payload"]["target"]["key_capture"]["requested_length"]["bytes"] =
            (MAX_REGISTRY_KEY_PATH_BYTES + 1).into();
        oversized["payload"]["target"]["key_capture"]["captured_length"] =
            (MAX_REGISTRY_KEY_PATH_BYTES + 1).into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&oversized).unwrap())),
            "payload_too_large"
        );
        let mut unknown_operation: serde_json::Value = serde_json::from_slice(
            &registry_write_message(40, serde_json::json!({"status":"success"})),
        )
        .unwrap();
        unknown_operation["payload"]["operation"] = "delete".into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&unknown_operation).unwrap())),
            "schema_validation_failed"
        );
        let mut unknown_field: serde_json::Value = serde_json::from_slice(&registry_write_message(
            40,
            serde_json::json!({"status":"success"}),
        ))
        .unwrap();
        unknown_field["payload"]["target"]["unexpected"] = true.into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&unknown_field).unwrap())),
            "schema_validation_failed"
        );
        assert_eq!(ingestor.last_sequence, None);
    }

    #[test]
    fn ingests_network_activity_and_preserves_result_states() {
        let mut ingestor = Ingestor::new("run");
        let success = ingestor.ingest(&network_activity_message(
            20,
            serde_json::json!({"status":"success"}),
        ));
        assert!(
            matches!(&success[0], TraceRecord::NetworkActivityObservation(observation)
            if observation.evidence_id.0 == "evidence:run:20:network-activity"
            && observation.operation == NetworkOperation::TcpConnect
            && observation.target.address == "198.51.100.7"
            && observation.target.port == 443
            && matches!(observation.result, NetworkConnectResult::Success))
        );
        let failed = ingestor.ingest(&network_activity_message(
            21,
            serde_json::json!({"status":"failed","reason":"connection refused"}),
        ));
        assert!(
            matches!(&failed[0], TraceRecord::NetworkActivityObservation(observation)
            if matches!(&observation.result, NetworkConnectResult::Failed { reason } if reason == "connection refused"))
        );
        let unavailable = ingestor.ingest(&network_activity_message(
            22,
            serde_json::json!({"status":"unavailable","reason":"completion was not observed"}),
        ));
        assert!(
            matches!(&unavailable[0], TraceRecord::NetworkActivityObservation(observation)
            if matches!(&observation.result, NetworkConnectResult::Unavailable { reason } if reason == "completion was not observed"))
        );
    }

    #[test]
    fn malformed_network_activity_does_not_consume_neighbor_sequence() {
        let mut ingestor = Ingestor::new("run");
        assert!(matches!(
            ingestor.ingest(&network_activity_message(
                30,
                serde_json::json!({"status":"success"})
            ))[0],
            TraceRecord::NetworkActivityObservation(_)
        ));
        let mut malformed: serde_json::Value = serde_json::from_slice(&network_activity_message(
            31,
            serde_json::json!({"status":"success"}),
        ))
        .unwrap();
        malformed["payload"]["target"]["address"] = " ".into();
        malformed["payload"]["target"]["capture"]["requested_length"]["bytes"] = 0.into();
        malformed["payload"]["target"]["capture"]["captured_length"] = 0.into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&malformed).unwrap())),
            "schema_validation_failed"
        );
        assert_eq!(ingestor.last_sequence, Some(30));
        assert!(matches!(
            ingestor.ingest(&network_activity_message(
                31,
                serde_json::json!({"status":"success"})
            ))[0],
            TraceRecord::NetworkActivityObservation(_)
        ));
    }

    #[test]
    fn rejects_malformed_network_activity_fields_without_sequence_commit() {
        let mut ingestor = Ingestor::new("run");
        let mut oversized: serde_json::Value = serde_json::from_slice(&network_activity_message(
            40,
            serde_json::json!({"status":"success"}),
        ))
        .unwrap();
        oversized["payload"]["target"]["address"] =
            "x".repeat(MAX_NETWORK_ENDPOINT_BYTES + 1).into();
        oversized["payload"]["target"]["capture"]["requested_length"]["bytes"] =
            (MAX_NETWORK_ENDPOINT_BYTES + 1).into();
        oversized["payload"]["target"]["capture"]["captured_length"] =
            (MAX_NETWORK_ENDPOINT_BYTES + 1).into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&oversized).unwrap())),
            "payload_too_large"
        );
        let mut unknown_operation: serde_json::Value = serde_json::from_slice(
            &network_activity_message(40, serde_json::json!({"status":"success"})),
        )
        .unwrap();
        unknown_operation["payload"]["operation"] = "udp_send".into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&unknown_operation).unwrap())),
            "schema_validation_failed"
        );
        let mut invalid_result: serde_json::Value = serde_json::from_slice(
            &network_activity_message(40, serde_json::json!({"status":"success"})),
        )
        .unwrap();
        invalid_result["payload"]["result"]["reason"] = "unexpected".into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&invalid_result).unwrap())),
            "schema_validation_failed"
        );
        let mut invalid_module: serde_json::Value = serde_json::from_slice(
            &network_activity_message(40, serde_json::json!({"status":"success"})),
        )
        .unwrap();
        invalid_module["payload"]["module"]["size"] = 0.into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&invalid_module).unwrap())),
            "schema_validation_failed"
        );
        let mut unknown_field: serde_json::Value = serde_json::from_slice(
            &network_activity_message(40, serde_json::json!({"status":"success"})),
        )
        .unwrap();
        unknown_field["payload"]["target"]["unexpected"] = true.into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&unknown_field).unwrap())),
            "schema_validation_failed"
        );
        assert_eq!(ingestor.last_sequence, None);
    }

    #[test]
    fn ingests_file_activity_and_preserves_result_states() {
        let mut ingestor = Ingestor::new("run");
        let success = ingestor.ingest(&file_activity_message(
            20,
            serde_json::json!({"status":"success","written_bytes":4}),
        ));
        assert!(
            matches!(&success[0], TraceRecord::FileActivityObservation(observation)
            if observation.evidence_id.0 == "evidence:run:20:file-activity"
            && matches!(observation.result, FileWriteResult::Success { written_bytes: 4 })
            && observation.target.path == "C:\\temp\\fixture.bin")
        );
        let failed = ingestor.ingest(&file_activity_message(
            21,
            serde_json::json!({"status":"failed","reason":"access denied"}),
        ));
        assert!(
            matches!(&failed[0], TraceRecord::FileActivityObservation(observation)
            if matches!(&observation.result, FileWriteResult::Failed { reason } if reason == "access denied"))
        );
        let unavailable = ingestor.ingest(&file_activity_message(
            22,
            serde_json::json!({"status":"unavailable","reason":"api did not report completion"}),
        ));
        assert!(
            matches!(&unavailable[0], TraceRecord::FileActivityObservation(observation)
            if matches!(&observation.result, FileWriteResult::Unavailable { reason } if reason == "api did not report completion"))
        );
    }

    #[test]
    fn malformed_file_activity_does_not_consume_neighbor_sequence() {
        let mut ingestor = Ingestor::new("run");
        assert!(matches!(
            ingestor.ingest(&file_activity_message(
                30,
                serde_json::json!({"status":"success","written_bytes":4})
            ))[0],
            TraceRecord::FileActivityObservation(_)
        ));
        let mut malformed: serde_json::Value = serde_json::from_slice(&file_activity_message(
            31,
            serde_json::json!({"status":"success","written_bytes":4}),
        ))
        .unwrap();
        malformed["payload"]["target"]["path"] = "".into();
        malformed["payload"]["target"]["requested_length"]["bytes"] = 0.into();
        malformed["payload"]["target"]["captured_length"] = 0.into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&malformed).unwrap())),
            "schema_validation_failed"
        );
        assert_eq!(ingestor.last_sequence, Some(30));
        assert!(matches!(
            ingestor.ingest(&file_activity_message(
                31,
                serde_json::json!({"status":"success","written_bytes":4})
            ))[0],
            TraceRecord::FileActivityObservation(_)
        ));
    }

    #[test]
    fn rejects_malformed_file_activity_fields_without_sequence_commit() {
        let mut ingestor = Ingestor::new("run");
        let mut oversized: serde_json::Value = serde_json::from_slice(&file_activity_message(
            40,
            serde_json::json!({"status":"success","written_bytes":4}),
        ))
        .unwrap();
        oversized["payload"]["target"]["path"] = "x".repeat(DEFAULT_MAX_STRING_BYTES + 1).into();
        oversized["payload"]["target"]["requested_length"]["bytes"] =
            (DEFAULT_MAX_STRING_BYTES + 1).into();
        oversized["payload"]["target"]["captured_length"] = (DEFAULT_MAX_STRING_BYTES + 1).into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&oversized).unwrap())),
            "payload_too_large"
        );
        let mut unknown_operation: serde_json::Value =
            serde_json::from_slice(&file_activity_message(
                40,
                serde_json::json!({"status":"success","written_bytes":4}),
            ))
            .unwrap();
        unknown_operation["payload"]["operation"] = "rename".into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&unknown_operation).unwrap())),
            "schema_validation_failed"
        );
        let mut invalid_result: serde_json::Value = serde_json::from_slice(&file_activity_message(
            40,
            serde_json::json!({"status":"success","written_bytes":4}),
        ))
        .unwrap();
        invalid_result["payload"]["result"]["written_bytes"] = 5.into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&invalid_result).unwrap())),
            "schema_validation_failed"
        );
        let mut unknown_field: serde_json::Value = serde_json::from_slice(&file_activity_message(
            40,
            serde_json::json!({"status":"success","written_bytes":4}),
        ))
        .unwrap();
        unknown_field["payload"]["unexpected"] = true.into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&unknown_field).unwrap())),
            "schema_validation_failed"
        );
        assert_eq!(ingestor.last_sequence, None);
    }

    #[test]
    fn ingests_bounded_permission_transition_as_evidence() {
        let message = serde_json::to_vec(&serde_json::json!({
            "protocol_version": 2, "message_type": "traceweaver.event",
            "payload": {
                "event_type": "permission_transition", "sequence": 11,
                "runtime_address": "0x1010",
                "observed_at": "2026-09-09T00:00:00Z", "agent_version": "fixture",
                "process_id": 42, "thread_id": 7,
                "range_start": "0x1040", "range_size": 64,
                "before_protection": "read_write", "after_protection": "read",
                "module": {"name":"fixture","path":"fixture","base_address":"0x1000","size":4096}
            }
        }))
        .unwrap();
        let mut ingestor = Ingestor::new("run");
        let records = ingestor.ingest(&message);
        let TraceRecord::PermissionTransitionObservation(observation) = &records[0] else {
            panic!("expected permission transition evidence");
        };
        assert_eq!(
            observation.evidence_id.0,
            "evidence:run:11:permission-transition"
        );
        assert_eq!(observation.range_start, HexAddress(0x1040));
        assert_eq!(observation.range_size, 64);
        assert_eq!(observation.before_protection, MemoryProtection::ReadWrite);
        assert_eq!(observation.after_protection, MemoryProtection::Read);
        assert!(matches!(
            observation.location,
            AddressMapping::Mapped {
                rva: HexAddress(0x10),
                ..
            }
        ));

        let mut malformed: serde_json::Value = serde_json::from_slice(&message).unwrap();
        malformed["payload"]["sequence"] = 12.into();
        malformed["payload"]["after_protection"] = "read_write".into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&malformed).unwrap())),
            "schema_validation_failed"
        );
        assert_eq!(ingestor.last_sequence, Some(11));

        malformed["payload"]["range_size"] = 4097.into();
        malformed["payload"]["after_protection"] = "read".into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&malformed).unwrap())),
            "schema_validation_failed"
        );

        let mut unmapped: serde_json::Value = serde_json::from_slice(&message).unwrap();
        unmapped["payload"]["sequence"] = 12.into();
        unmapped["payload"]["runtime_address"] = "0x9000".into();
        let records = ingestor.ingest(&serde_json::to_vec(&unmapped).unwrap());
        assert_eq!(records.len(), 2);
        assert!(
            matches!(&records[0], TraceRecord::PermissionTransitionObservation(observation)
            if matches!(observation.location, AddressMapping::Unmapped { .. }))
        );
        assert_eq!(diagnostic_code(&records[1..]), "address_not_in_module");
    }

    fn valid_message() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "protocol_version": 2,
            "message_type": "traceweaver.event",
            "payload": {
                "event_type": "string_transformed",
                "sequence": 7,
                "observed_at": "2026-09-03T12:00:00.000Z",
                "agent_version": "0.1.0",
                "runtime_address": "0x140001234",
                "process_id": 42,
                "thread_id": 99,
                "transformed_string": "TRACEWEAVER_M1_OK",
                "truncated": false,
                "requested_length": {"status": "known", "bytes": 17},
                "captured_length": 17,
                "redaction": {"status": "none"},
                "availability": {"status": "captured"},
                "call_stack": {
                    "availability": {"status": "captured"},
                    "truncated": false,
                    "frames": [{
                        "runtime_address": "0x140001900",
                        "module": {
                            "name": "tw-test-string-transform.exe",
                            "path": "C:\\demo\\tw-test-string-transform.exe",
                            "base_address": "0x140000000",
                            "size": 8192,
                            "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        }
                    }]
                },
                "module": {
                    "name": "tw-test-string-transform.exe",
                    "path": "C:\\demo\\tw-test-string-transform.exe",
                    "base_address": "0x140000000",
                    "size": 8192,
                    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                }
            }
        }))
        .unwrap()
    }

    #[test]
    fn call_ingestion_preserves_linkage_and_rejected_sequence() {
        let mut ingestor = Ingestor::new("run");
        let mut message = serde_json::json!({
            "protocol_version": 2, "message_type": "traceweaver.event",
            "payload": {
                "event_type": "call_observed", "sequence": 1,
                "observed_at": "now", "agent_version": "1",
                "process_id": 42, "thread_id": 7, "hook_name": "consume",
                "abi": "sysv64", "pointer_width_bits": 64,
                "runtime_address": "0x1010",
                "module": {"name": "fixture", "path": "/fixture", "base_address": "0x1000", "size": 4096},
                "data": {"phase": "enter", "arguments": {
                    "plan_id": "consume-v1", "pointer_width_bits": 64, "selected": []
                }}
            }
        });
        let entered = ingestor.ingest(&serde_json::to_vec(&message).unwrap());
        let TraceRecord::CallObservation(entry) = &entered[0] else {
            panic!("expected entry")
        };
        assert_eq!(entry.evidence_id.0, "evidence:run:1:call-enter");
        let entry_message = message.clone();
        let mut unresolved_message = message.clone();
        unresolved_message["payload"]["runtime_address"] = "0x9000".into();
        let mut unresolved_ingestor = Ingestor::new("unresolved");
        let unresolved =
            unresolved_ingestor.ingest(&serde_json::to_vec(&unresolved_message).unwrap());
        assert_eq!(unresolved.len(), 2);
        assert!(matches!(&unresolved[0], TraceRecord::CallObservation(value)
            if value.context.runtime_address == HexAddress(0x9000)
            && matches!(value.context.location, AddressMapping::Unmapped { .. })));
        assert_eq!(diagnostic_code(&unresolved[1..]), "address_not_in_module");
        assert_eq!(unresolved_ingestor.last_sequence, Some(1));
        for invalid in [b"{".to_vec(), vec![b'x'; DEFAULT_MAX_MESSAGE_BYTES + 1]] {
            assert!(matches!(
                ingestor.ingest(&invalid)[0],
                TraceRecord::Diagnostic(_)
            ));
            assert_eq!(ingestor.last_sequence, Some(1));
            assert_eq!(ingestor.calls.pending_count(), 1);
        }
        let mut unsupported = message.clone();
        unsupported["protocol_version"] = 999.into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&unsupported).unwrap())),
            "unsupported_protocol"
        );
        message["payload"]["sequence"] = 2.into();
        message["payload"]["data"] = serde_json::json!({
            "phase": "return", "entry_sequence": 1,
            "value": {"kind": "unsigned", "width_bits": 32,
                "capture": {"status": "captured", "value": "0x2a"}}
        });
        message["payload"]["thread_id"] = 8.into();
        assert!(matches!(
            ingestor.ingest(&serde_json::to_vec(&message).unwrap())[0],
            TraceRecord::Diagnostic(_)
        ));
        assert_eq!(ingestor.last_sequence, Some(1));
        message["payload"]["thread_id"] = 7.into();
        let returned = ingestor.ingest(&serde_json::to_vec(&message).unwrap());
        let TraceRecord::CallObservation(returned) = &returned[0] else {
            panic!("expected return")
        };
        returned.validate_return_for(entry).unwrap();
        message["payload"]["sequence"] = 3.into();
        assert!(matches!(
            ingestor.ingest(&serde_json::to_vec(&message).unwrap())[0],
            TraceRecord::Diagnostic(_)
        ));
        assert_eq!(ingestor.last_sequence, Some(2));
        let mut next_entry = entry_message;
        next_entry["payload"]["sequence"] = 3.into();
        assert!(matches!(
            ingestor.ingest(&serde_json::to_vec(&next_entry).unwrap())[0],
            TraceRecord::CallObservation(_)
        ));
        let ended = serde_json::json!({
            "protocol_version": 2, "message_type": "traceweaver.event",
            "payload": {"event_type": "session_ended", "sequence": 4,
                "observed_at": "now", "agent_version": "1", "process_id": 42,
                "reason": "fixture ended"}
        });
        assert!(matches!(
            ingestor.ingest(&serde_json::to_vec(&ended).unwrap())[0],
            TraceRecord::Lifecycle(_)
        ));
        assert_eq!(ingestor.calls.pending_count(), 0);
        message["payload"]["sequence"] = 5.into();
        message["payload"]["data"]["entry_sequence"] = 3.into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&message).unwrap())),
            "call_validation_failed"
        );
        assert_eq!(ingestor.last_sequence, Some(4));
    }

    #[test]
    fn redacted_call_buffer_is_preserved_and_malformed_neighbor_does_not_consume_sequence() {
        let mut message = serde_json::json!({
            "protocol_version": 2, "message_type": "traceweaver.event",
            "payload": {
                "event_type": "call_observed", "sequence": 1,
                "observed_at": "now", "agent_version": "1",
                "process_id": 42, "thread_id": 7, "hook_name": "traceweaver_consume",
                "abi": "sysv64", "pointer_width_bits": 64,
                "runtime_address": "0x1010",
                "module": {"name": "fixture", "path": "/fixture", "base_address": "0x1000", "size": 4096},
                "data": {"phase": "enter", "arguments": {
                    "plan_id": "consume-v1", "pointer_width_bits": 64, "selected": [{
                        "index": 0,
                        "scalar": {"kind": "pointer", "width_bits": 64,
                            "capture": {"status": "captured", "value": "0x2000"}},
                        "buffer": {"status": "redacted", "requested_length": "0x4",
                            "policy": "selected-call-input-buffer-v1"}
                    }]
                }}
            }
        });
        let mut ingestor = Ingestor::new("run");
        let mut malformed = message.clone();
        malformed["payload"]["data"]["arguments"]["selected"][0]["buffer"]["bytes_hex"] =
            "00000000".into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&malformed).unwrap())),
            "schema_validation_failed"
        );
        assert_eq!(ingestor.last_sequence, None);

        let accepted = ingestor.ingest(&serde_json::to_vec(&message).unwrap());
        let TraceRecord::CallObservation(observation) = &accepted[0] else {
            panic!("expected redacted call entry");
        };
        let CallPhase::Enter { arguments, .. } = observation.data.as_ref() else {
            panic!("expected call entry");
        };
        assert!(matches!(
            arguments.selected[0].buffer,
            Some(tw_core::calls::ArgumentBuffer::Redacted { .. })
        ));
        assert_eq!(observation.sequence, 1);

        message["payload"]["sequence"] = 2.into();
        message["payload"]["data"] = serde_json::json!({
            "phase": "return", "entry_sequence": 1,
            "value": {"kind": "unsigned", "width_bits": 32,
                "capture": {"status": "captured", "value": "0x1"}}
        });
        assert!(matches!(
            ingestor.ingest(&serde_json::to_vec(&message).unwrap())[0],
            TraceRecord::CallObservation(_)
        ));
    }

    fn valid_memory_message() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "protocol_version": 2,
            "message_type": "traceweaver.event",
            "payload": {
                "event_type": "memory_changed",
                "sequence": 6,
                "observed_at": "2026-09-03T12:00:00.000Z",
                "agent_version": "0.1.0",
                "runtime_address": "0x140001234",
                "process_id": 42,
                "thread_id": 99,
                "memory_address": "0x7ff600001000",
                "before_hex": "00010203",
                "after_hex": "54524143",
                "requested_length": {"status": "known", "bytes": 4},
                "captured_length": 4,
                "truncated": false,
                "redaction": {"status": "none"},
                "availability": {"status": "captured"},
                "call_stack": {
                    "availability": {"status": "captured"},
                    "truncated": false,
                    "frames": [{
                        "runtime_address": "0x140001900",
                        "module": {
                            "name": "tw-test-string-transform.exe",
                            "path": "C:\\demo\\tw-test-string-transform.exe",
                            "base_address": "0x140000000",
                            "size": 8192,
                            "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        }
                    }]
                },
                "module": {
                    "name": "tw-test-string-transform.exe",
                    "path": "C:\\demo\\tw-test-string-transform.exe",
                    "base_address": "0x140000000",
                    "size": 8192,
                    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                }
            }
        }))
        .unwrap()
    }

    fn diagnostic_code(records: &[TraceRecord]) -> &str {
        match &records[0] {
            TraceRecord::Diagnostic(diagnostic) => &diagnostic.code,
            _ => panic!("expected diagnostic"),
        }
    }

    #[test]
    fn ingests_a_valid_event_and_assigns_stable_evidence_ids() {
        let mut ingestor = Ingestor::new("run-1");
        let records = ingestor.ingest(&valid_message());
        assert_eq!(records.len(), 1);
        let TraceRecord::Observation(observation) = &records[0] else {
            panic!("expected observation");
        };
        assert_eq!(observation.event_id.0, "event:run-1:7");
        assert_eq!(observation.process_id, Some(42));
        assert_eq!(
            observation.data.capture.as_ref().unwrap().captured_length,
            17
        );
        assert_eq!(
            observation.evidence_id.0,
            "evidence:run-1:7:string-transformed"
        );
        assert_eq!(
            observation.call_stack.as_ref().unwrap().frames[0].position,
            0
        );
        assert!(matches!(
            observation.location,
            AddressMapping::Mapped {
                rva: HexAddress(0x1234),
                ..
            }
        ));
    }

    #[test]
    fn ingests_bounded_memory_change_at_the_function_boundary() {
        let mut ingestor = Ingestor::new("run-1");
        let records = ingestor.ingest(&valid_memory_message());
        let TraceRecord::MemoryObservation(observation) = &records[0] else {
            panic!("expected memory observation");
        };
        assert_eq!(observation.evidence_id.0, "evidence:run-1:6:memory-changed");
        assert_eq!(observation.memory_address, HexAddress(0x7ff6_0000_1000));
        assert_eq!(observation.capture.captured_length, 4);
        let frame = &observation.call_stack.as_ref().unwrap().frames[0];
        assert_eq!(frame.position, 0);
        assert!(matches!(
            frame.location,
            AddressMapping::Mapped {
                rva: HexAddress(0x1900),
                ..
            }
        ));
        assert!(matches!(
            observation.location,
            AddressMapping::Mapped {
                rva: HexAddress(0x1234),
                ..
            }
        ));
    }

    #[test]
    fn rejects_malformed_or_oversized_memory_changes() {
        let mut value: serde_json::Value = serde_json::from_slice(&valid_memory_message()).unwrap();
        value["payload"]["after_hex"] = "00010203".into();
        let mut ingestor = Ingestor::new("run-1");
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&value).unwrap())),
            "memory_snapshot_mismatch"
        );

        value = serde_json::from_slice(&valid_memory_message()).unwrap();
        value["payload"]["captured_length"] = (DEFAULT_MAX_MEMORY_BYTES as u64 + 1).into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&value).unwrap())),
            "payload_too_large"
        );

        value = serde_json::from_slice(&valid_memory_message()).unwrap();
        value["payload"]["truncated"] = true.into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&value).unwrap())),
            "capture_metadata_mismatch"
        );
    }

    #[test]
    fn rejects_unbounded_or_inconsistent_call_stacks() {
        let mut value: serde_json::Value = serde_json::from_slice(&valid_memory_message()).unwrap();
        let frame = value["payload"]["call_stack"]["frames"][0].clone();
        value["payload"]["call_stack"]["frames"] =
            serde_json::Value::Array(vec![frame; DEFAULT_MAX_CALL_STACK_FRAMES + 1]);
        let mut ingestor = Ingestor::new("run-1");
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&value).unwrap())),
            "call_stack_invalid"
        );

        value = serde_json::from_slice(&valid_memory_message()).unwrap();
        value["payload"]["call_stack"]["availability"] =
            serde_json::json!({"status": "unavailable", "reason": "unwinder failed"});
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&value).unwrap())),
            "call_stack_invalid"
        );
    }

    #[test]
    fn malformed_json_becomes_a_diagnostic() {
        let mut ingestor = Ingestor::new("run-1");
        let records = ingestor.ingest(b"{not-json");
        assert_eq!(diagnostic_code(&records), "malformed_json");
    }

    #[test]
    fn unsupported_protocol_becomes_a_diagnostic() {
        let mut value: serde_json::Value = serde_json::from_slice(&valid_message()).unwrap();
        value["protocol_version"] = 1.into();
        let mut ingestor = Ingestor::new("run-1");
        let records = ingestor.ingest(&serde_json::to_vec(&value).unwrap());
        assert_eq!(diagnostic_code(&records), "unsupported_protocol");
    }

    #[test]
    fn protocol_one_collector_messages_do_not_consume_sequence_or_state() {
        let mut value: serde_json::Value = serde_json::from_slice(&valid_message()).unwrap();
        value["payload"]["sequence"] = 1.into();
        value["protocol_version"] = 1.into();
        let mut ingestor = Ingestor::new("run-1");

        // A live protocol-1 frame is rejected before payload parsing. It must
        // not create evidence, advance sequencing, or mutate state that would
        // affect a later protocol-2 frame.
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&value).unwrap())),
            "unsupported_protocol"
        );
        assert!(ingestor.last_sequence.is_none());
        assert!(ingestor.seen_sequences.is_empty());
        assert!(ingestor.active_modules.is_empty());
        assert_eq!(ingestor.calls.pending_count(), 0);

        value["protocol_version"] = 2.into();
        assert!(matches!(
            ingestor.ingest(&serde_json::to_vec(&value).unwrap())[0],
            TraceRecord::Observation(_)
        ));
        assert_eq!(ingestor.last_sequence, Some(1));
        assert!(ingestor.seen_sequences.contains(&1));

        // Rejection after accepted evidence is equally isolated: sequence 2
        // remains available to a valid protocol-2 message.
        value["payload"]["sequence"] = 2.into();
        value["protocol_version"] = 1.into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&value).unwrap())),
            "unsupported_protocol"
        );
        assert_eq!(ingestor.last_sequence, Some(1));
        assert!(!ingestor.seen_sequences.contains(&2));

        value["protocol_version"] = 2.into();
        assert!(matches!(
            ingestor.ingest(&serde_json::to_vec(&value).unwrap())[0],
            TraceRecord::Observation(_)
        ));
        assert_eq!(ingestor.last_sequence, Some(2));
    }

    #[test]
    fn message_and_payload_limits_are_enforced() {
        let mut message_limited = Ingestor::with_limits("run-1", 8, 4096);
        assert_eq!(
            diagnostic_code(&message_limited.ingest(&valid_message())),
            "message_too_large"
        );

        let mut value: serde_json::Value = serde_json::from_slice(&valid_message()).unwrap();
        value["payload"]["transformed_string"] = "too long".into();
        let mut payload_limited = Ingestor::with_limits("run-1", 16 * 1024, 4);
        assert_eq!(
            diagnostic_code(&payload_limited.ingest(&serde_json::to_vec(&value).unwrap())),
            "payload_too_large"
        );
    }

    #[test]
    fn invalid_address_is_preserved_unmapped_and_diagnosed() {
        let mut value: serde_json::Value = serde_json::from_slice(&valid_message()).unwrap();
        value["payload"]["runtime_address"] = "0x150000000".into();
        let mut ingestor = Ingestor::new("run-1");
        let records = ingestor.ingest(&serde_json::to_vec(&value).unwrap());
        assert_eq!(records.len(), 2);
        assert!(matches!(
            records[0],
            TraceRecord::Observation(RuntimeObservation {
                location: AddressMapping::Unmapped { .. },
                ..
            })
        ));
        assert_eq!(diagnostic_code(&records[1..]), "address_not_in_module");
    }

    #[test]
    fn duplicate_sequences_are_not_silently_accepted() {
        let mut ingestor = Ingestor::new("run-1");
        assert!(matches!(
            ingestor.ingest(&valid_message())[0],
            TraceRecord::Observation(_)
        ));
        let duplicate = ingestor.ingest(&valid_message());
        assert_eq!(diagnostic_code(&duplicate), "duplicate_sequence");
    }
    #[test]
    fn out_of_order_sequences_are_diagnosed_without_stopping_ingestion() {
        let mut ingestor = Ingestor::new("run-1");
        let mut first: serde_json::Value = serde_json::from_slice(&valid_message()).unwrap();
        first["payload"]["sequence"] = 8.into();
        assert!(matches!(
            ingestor.ingest(&serde_json::to_vec(&first).unwrap())[0],
            TraceRecord::Observation(_)
        ));

        let out_of_order = ingestor.ingest(&valid_message());
        assert_eq!(diagnostic_code(&out_of_order), "out_of_order_sequence");

        let mut next: serde_json::Value = serde_json::from_slice(&valid_message()).unwrap();
        next["payload"]["sequence"] = 9.into();
        assert!(matches!(
            ingestor.ingest(&serde_json::to_vec(&next).unwrap())[0],
            TraceRecord::Observation(_)
        ));
    }

    #[test]
    fn ingests_metadata_only_redacted_string_and_isolates_malformed_neighbor() {
        let mut ingestor = Ingestor::new("run-1");
        let redacted = |sequence: u64| {
            let mut value: serde_json::Value = serde_json::from_slice(&valid_message()).unwrap();
            value["payload"]["sequence"] = sequence.into();
            value["payload"]["transformed_string"] = "".into();
            value["payload"]["captured_length"] = 0.into();
            value["payload"]["truncated"] = false.into();
            value["payload"]["redaction"] = serde_json::json!({
                "status": "applied",
                "policy": STRING_TRANSFORMED_METADATA_ONLY_REDACTION_POLICY
            });
            value
        };

        let first = redacted(7);
        let accepted = ingestor.ingest(&serde_json::to_vec(&first).unwrap());
        assert!(matches!(
            &accepted[0],
            TraceRecord::Observation(observation)
                if observation.data.transformed_string.is_empty()
                    && matches!(observation.data.capture.as_ref().map(|capture| &capture.redaction),
                        Some(Redaction::Applied { policy, removed_bytes: None })
                            if policy == STRING_TRANSFORMED_METADATA_ONLY_REDACTION_POLICY)
        ));
        assert_eq!(ingestor.last_sequence, Some(7));

        let mut malformed = redacted(8);
        malformed["payload"]["transformed_string"] = "must not persist".into();
        malformed["payload"]["captured_length"] = 19.into();
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&malformed).unwrap())),
            "capture_metadata_mismatch"
        );
        assert_eq!(ingestor.last_sequence, Some(7));
        assert!(!ingestor.seen_sequences.contains(&8));

        let next = redacted(8);
        assert!(matches!(
            ingestor.ingest(&serde_json::to_vec(&next).unwrap())[0],
            TraceRecord::Observation(_)
        ));
        assert_eq!(ingestor.last_sequence, Some(8));
    }

    #[test]
    fn inconsistent_capture_metadata_is_rejected() {
        let mut value: serde_json::Value = serde_json::from_slice(&valid_message()).unwrap();
        value["payload"]["captured_length"] = 16.into();
        let mut ingestor = Ingestor::new("run-1");
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&value).unwrap())),
            "capture_metadata_mismatch"
        );

        value = serde_json::from_slice(&valid_message()).unwrap();
        value["payload"]["availability"] =
            serde_json::json!({"status": "unavailable", "reason": "read failed"});
        assert_eq!(
            diagnostic_code(&ingestor.ingest(&serde_json::to_vec(&value).unwrap())),
            "capture_metadata_mismatch"
        );
    }
    #[test]
    fn ingests_session_and_module_lifecycle_as_evidence() {
        let envelope = |payload: serde_json::Value| {
            serde_json::to_vec(&serde_json::json!({
                "protocol_version": 2,
                "message_type": "traceweaver.event",
                "payload": payload
            }))
            .unwrap()
        };
        let mut ingestor = Ingestor::new("run-life");
        let started = ingestor.ingest(&envelope(serde_json::json!({
            "event_type": "session_started", "sequence": 1,
            "observed_at": "2026-09-03T12:00:00Z", "agent_version": "0.1.0",
            "process_id": 42, "executable_path": "C:\\fixture.exe"
        })));
        assert!(matches!(
            &started[0],
            TraceRecord::Lifecycle(LifecycleObservation {
                data,
                ..
            }) if matches!(data.as_ref(), LifecycleData::SessionStarted { process_id: 42, .. })
        ));

        let loaded = ingestor.ingest(&envelope(serde_json::json!({
            "event_type": "module_loaded", "sequence": 2,
            "observed_at": "2026-09-03T12:00:01Z", "agent_version": "0.1.0",
            "process_id": 42,
            "module": {"name": "fixture.exe", "path": "C:\\fixture.exe",
                "base_address": "0x140000000", "size": 8192,
                "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
        })));
        let TraceRecord::Lifecycle(loaded) = &loaded[0] else {
            panic!("expected lifecycle")
        };
        assert_eq!(loaded.evidence_id.0, "evidence:run-life:2:module-loaded");
        assert!(matches!(loaded.data.as_ref(), LifecycleData::ModuleLoaded {
            module_instance_id, ..
        } if module_instance_id == "module-instance:run-life:2"));

        let ended = ingestor.ingest(&envelope(serde_json::json!({
            "event_type": "session_ended", "sequence": 3,
            "observed_at": "2026-09-03T12:00:02Z", "agent_version": "bridge-0.1.0",
            "process_id": 42, "reason": "process-terminated"
        })));
        assert!(matches!(&ended[0], TraceRecord::Lifecycle(value)
            if matches!(value.data.as_ref(), LifecycleData::SessionEnded { process_id: 42, .. })));
    }

    #[test]
    fn rejected_lifecycle_event_does_not_consume_sequence() {
        let mut value = serde_json::json!({
            "protocol_version": 2, "message_type": "traceweaver.event",
            "payload": {"event_type": "session_started", "sequence": 1,
                "observed_at": "2026-09-03T12:00:00Z", "agent_version": "0.1.0",
                "process_id": 42, "executable_path": ""}
        });
        let mut ingestor = Ingestor::new("run-life");
        let rejected = ingestor.ingest(&serde_json::to_vec(&value).unwrap());
        assert_eq!(diagnostic_code(&rejected), "schema_validation_failed");
        value["payload"]["executable_path"] = "C:\\fixture.exe".into();
        assert!(matches!(
            ingestor.ingest(&serde_json::to_vec(&value).unwrap())[0],
            TraceRecord::Lifecycle(_)
        ));
    }
}
