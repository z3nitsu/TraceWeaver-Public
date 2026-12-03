//! Integration-independent evidence types and replayable trace storage.

pub mod calls;
pub mod capture_profile;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const TRACE_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_MAX_MANIFEST_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_RECORD_BYTES: usize = 64 * 1024;
pub const DEFAULT_MAX_EVENTS_BYTES: usize = 128 * 1024 * 1024;
pub const DEFAULT_MAX_RECORDS: usize = 100_000;
pub const COLLECTOR_PROTOCOL_VERSION: u32 = 2;
pub const MANIFEST_FILE: &str = "manifest.json";
pub const EVENTS_FILE: &str = "events.jsonl";
pub const MAX_PERMISSION_TRANSITION_RANGE_BYTES: u64 = 4096;
pub const MAX_FILE_ACTIVITY_PATH_BYTES: usize = 4096;
pub const MAX_FILE_ACTIVITY_REASON_BYTES: usize = 4096;
pub const MAX_REGISTRY_KEY_PATH_BYTES: usize = 4096;
pub const MAX_REGISTRY_VALUE_NAME_BYTES: usize = 4096;
pub const MAX_REGISTRY_REASON_BYTES: usize = 4096;
pub const MAX_NETWORK_ENDPOINT_BYTES: usize = 1024;
pub const MAX_NETWORK_REASON_BYTES: usize = 4096;
pub const MAX_PROCESS_SPAWN_REQUESTED_IMAGE_BYTES: usize = 4096;
pub const MAX_PROCESS_SPAWN_REQUESTED_COMMAND_LINE_BYTES: usize = 4096;
pub const MAX_PROCESS_SPAWN_REQUESTED_WORKING_DIRECTORY_BYTES: usize = 4096;
pub const MAX_PROCESS_SPAWN_REASON_BYTES: usize = 4096;

/// A 64-bit address serialized as a string so JavaScript never loses precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HexAddress(pub u64);

impl fmt::Display for HexAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "0x{:x}", self.0)
    }
}

impl Serialize for HexAddress {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for HexAddress {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct AddressVisitor;

        impl<'de> Visitor<'de> for AddressVisitor {
            type Value = HexAddress;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a hexadecimal address string or unsigned integer")
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(HexAddress(value))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let digits = value
                    .strip_prefix("0x")
                    .or_else(|| value.strip_prefix("0X"))
                    .ok_or_else(|| E::custom("address must start with 0x"))?;
                u64::from_str_radix(digits, 16)
                    .map(HexAddress)
                    .map_err(|_| E::custom("address is not valid 64-bit hexadecimal"))
            }
        }

        deserializer.deserialize_any(AddressVisitor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EventId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EvidenceId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DiagnosticId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FindingId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HypothesisId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CorrelationId(pub String);

/// Identity and load range captured for one runtime module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleInfo {
    pub module_id: String,
    pub name: String,
    pub path: String,
    pub base_address: HexAddress,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl ModuleInfo {
    pub fn contains(&self, address: HexAddress) -> bool {
        address
            .0
            .checked_sub(self.base_address.0)
            .is_some_and(|offset| offset < self.size)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleRange {
    pub module_id: String,
    pub base_address: u64,
    pub size: u64,
}

impl ModuleRange {
    pub fn contains(&self, address: u64) -> bool {
        address
            .checked_sub(self.base_address)
            .is_some_and(|offset| offset < self.size)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AddressMapping {
    Mapped {
        module_id: String,
        runtime_address: HexAddress,
        rva: HexAddress,
    },
    Unmapped {
        runtime_address: HexAddress,
        reason: UnmappedReason,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnmappedReason {
    NoContainingModule,
    InvalidModuleRange,
}

#[derive(Debug, Default)]
pub struct AddressNormalizer {
    modules: Vec<ModuleRange>,
}

impl AddressNormalizer {
    pub fn new(modules: Vec<ModuleRange>) -> Self {
        Self { modules }
    }

    pub fn normalize(&self, address: u64) -> AddressMapping {
        match self.modules.iter().find(|module| module.contains(address)) {
            Some(module) => AddressMapping::Mapped {
                module_id: module.module_id.clone(),
                runtime_address: HexAddress(address),
                rva: HexAddress(address - module.base_address),
            },
            None => AddressMapping::Unmapped {
                runtime_address: HexAddress(address),
                reason: UnmappedReason::NoContainingModule,
            },
        }
    }

    pub fn normalize_in_module(module: &ModuleInfo, address: HexAddress) -> AddressMapping {
        if module.size == 0 || !module.contains(address) {
            return AddressMapping::Unmapped {
                runtime_address: address,
                reason: UnmappedReason::InvalidModuleRange,
            };
        }
        AddressMapping::Mapped {
            module_id: module.module_id.clone(),
            runtime_address: address,
            rva: HexAddress(address.0 - module.base_address.0),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationSource {
    pub backend: String,
    pub agent_version: String,
    pub protocol_version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationKind {
    StringTransformed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RequestedLength {
    Known { bytes: u64 },
    Unavailable { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Redaction {
    None,
    Applied {
        policy: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        removed_bytes: Option<u64>,
    },
}

/// The only supported metadata-only redaction policy for `string_transformed`
/// evidence. The redacted representation retains provenance and requested
/// length, but never the transformed text or a content-derived byte count.
pub const STRING_TRANSFORMED_METADATA_ONLY_REDACTION_POLICY: &str =
    "string-transformed-metadata-only-v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DataAvailability {
    Captured,
    Unavailable { reason: String },
}

/// Describes exactly how much data collection attempted and retained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureMetadata {
    pub requested_length: RequestedLength,
    pub captured_length: u64,
    pub truncated: bool,
    pub redaction: Redaction,
    pub availability: DataAvailability,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallStackFrame {
    pub position: u32,
    pub runtime_address: HexAddress,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<ModuleInfo>,
    pub location: AddressMapping,
}

/// A bounded runtime call stack. Unavailable stacks retain a reason and no frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallStack {
    pub availability: DataAvailability,
    pub truncated: bool,
    pub frames: Vec<CallStackFrame>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringTransformation {
    pub transformed_string: String,
    pub truncated: bool,
    /// Absent only when replaying a legacy version-1 observation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<CaptureMetadata>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeObservation {
    pub schema_version: u32,
    pub event_id: EventId,
    pub evidence_id: EvidenceId,
    pub run_id: String,
    pub sequence: u64,
    pub observed_at: String,
    pub source: ObservationSource,
    pub kind: ObservationKind,
    pub module: ModuleInfo,
    pub location: AddressMapping,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_id: Option<u64>,
    pub thread_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_stack: Option<CallStack>,
    pub data: Box<StringTransformation>,
}

/// Facts describing the lifetime of an observed process session and its loaded modules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LifecycleData {
    SessionStarted {
        process_id: u64,
        executable_path: String,
    },
    SessionEnded {
        process_id: u64,
        reason: String,
    },
    ModuleLoaded {
        process_id: u64,
        module_instance_id: String,
        module: ModuleInfo,
    },
    ModuleUnloaded {
        process_id: u64,
        module_instance_id: String,
        module: ModuleInfo,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleObservation {
    pub schema_version: u32,
    pub event_id: EventId,
    pub evidence_id: EvidenceId,
    pub run_id: String,
    pub sequence: u64,
    pub observed_at: String,
    pub source: ObservationSource,
    pub data: Box<LifecycleData>,
}

/// A bounded before/after snapshot proving that bytes changed during an observed function call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryObservation {
    pub schema_version: u32,
    pub event_id: EventId,
    pub evidence_id: EvidenceId,
    pub run_id: String,
    pub sequence: u64,
    pub observed_at: String,
    pub source: ObservationSource,
    pub module: ModuleInfo,
    /// Location of the hooked function boundary, not a claim about the exact write instruction.
    pub location: AddressMapping,
    pub process_id: u64,
    pub thread_id: u64,
    pub memory_address: HexAddress,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_stack: Option<CallStack>,
    pub before_hex: String,
    pub after_hex: String,
    pub capture: CaptureMetadata,
}

/// The runtime resolver boundary that was observed. This records the resolver
/// itself, not an assertion that the resolved target was subsequently invoked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolverCall {
    pub name: String,
    pub module: ModuleInfo,
    pub runtime_address: HexAddress,
    pub location: AddressMapping,
}

/// The observed outcome of one bounded API-resolution attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ResolutionResult {
    Resolved {
        module: ModuleInfo,
        runtime_address: HexAddress,
        location: AddressMapping,
    },
    Unresolved {
        reason: String,
    },
}

/// Immutable evidence that a named API was resolved (or explicitly was not)
/// through an observed resolver boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicResolutionObservation {
    pub schema_version: u32,
    pub event_id: EventId,
    pub evidence_id: EvidenceId,
    pub run_id: String,
    pub sequence: u64,
    pub observed_at: String,
    pub source: ObservationSource,
    pub process_id: u64,
    pub thread_id: u64,
    pub resolver: ResolverCall,
    pub requested_module: String,
    pub requested_symbol: String,
    pub result: ResolutionResult,
}

/// Explicit permissions observed at a bounded fixture memory range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryProtection {
    None,
    Read,
    ReadWrite,
    ReadExecute,
    ReadWriteExecute,
}

/// Evidence of an observed protection change; it does not establish code execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionTransitionObservation {
    pub schema_version: u32,
    pub event_id: EventId,
    pub evidence_id: EvidenceId,
    pub run_id: String,
    pub sequence: u64,
    pub observed_at: String,
    pub source: ObservationSource,
    pub process_id: u64,
    pub thread_id: u64,
    pub module: ModuleInfo,
    pub location: AddressMapping,
    pub runtime_address: HexAddress,
    pub range_start: HexAddress,
    pub range_size: u64,
    pub before_protection: MemoryProtection,
    pub after_protection: MemoryProtection,
}

/// The narrow file operation represented by the first file-activity contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOperation {
    Write,
}

/// Untrusted captured file target metadata. No file content is retained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTarget {
    pub path: String,
    pub capture: CaptureMetadata,
}

/// Explicit observed result of a file-write operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FileWriteResult {
    Success { written_bytes: u64 },
    Failed { reason: String },
    Unavailable { reason: String },
}

/// Bounded evidence of one explicitly observed file write at a runtime boundary.
/// It does not establish persistence, execution, exfiltration, or other behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileActivityObservation {
    pub schema_version: u32,
    pub event_id: EventId,
    pub evidence_id: EvidenceId,
    pub run_id: String,
    pub sequence: u64,
    pub observed_at: String,
    pub source: ObservationSource,
    pub process_id: u64,
    pub thread_id: u64,
    pub module: ModuleInfo,
    pub runtime_address: HexAddress,
    pub location: AddressMapping,
    pub operation: FileOperation,
    pub target: FileTarget,
    pub requested_bytes: u64,
    pub result: FileWriteResult,
}

/// Closed set of predefined Windows registry root hives accepted by the
/// bounded registry-write contract. The enum intentionally excludes arbitrary
/// handles or caller-supplied root strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryRootHive {
    Classes,
    CurrentUser,
    LocalMachine,
    Users,
    CurrentConfig,
    PerformanceData,
}

/// Compatibility alias for callers that refer to the root-hive type as a
/// registry hive. The serialized representation remains `RegistryRootHive`'s
/// closed enum.
pub type RegistryHive = RegistryRootHive;

/// The only registry operation represented by this bounded contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryOperation {
    SetValue,
}

/// Untrusted bounded registry key/value target metadata. No registry value
/// contents are retained; the capture fields describe only the key path and
/// value-name strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryTarget {
    pub key_path: String,
    pub value_name: String,
    pub key_capture: CaptureMetadata,
    pub value_capture: CaptureMetadata,
}

/// Explicit observed result of a registry value-write operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RegistryWriteResult {
    Success,
    Failed { reason: String },
    Unavailable { reason: String },
}

/// Bounded evidence of one explicitly observed registry value write at a
/// runtime boundary. It records target metadata and outcome only; it does not
/// capture value data or infer persistence or other behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryWriteObservation {
    pub schema_version: u32,
    pub event_id: EventId,
    pub evidence_id: EvidenceId,
    pub run_id: String,
    pub sequence: u64,
    pub observed_at: String,
    pub source: ObservationSource,
    pub process_id: u64,
    pub thread_id: u64,
    pub module: ModuleInfo,
    pub runtime_address: HexAddress,
    pub location: AddressMapping,
    pub root_hive: RegistryRootHive,
    pub operation: RegistryOperation,
    pub target: RegistryTarget,
    pub result: RegistryWriteResult,
}

/// The only network operation represented by this bounded contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkOperation {
    TcpConnect,
}

/// Untrusted, literal endpoint metadata. The address is not DNS-normalized or
/// otherwise interpreted, and no network payload is retained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkEndpoint {
    pub address: String,
    pub capture: CaptureMetadata,
    pub port: u16,
}

/// Explicit observed result of a TCP connection attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum NetworkConnectResult {
    Success,
    Failed { reason: String },
    Unavailable { reason: String },
}

/// Bounded evidence of one explicitly observed TCP connection attempt at a
/// runtime boundary. It does not establish DNS resolution, communication,
/// payload transfer, or other network behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkActivityObservation {
    pub schema_version: u32,
    pub event_id: EventId,
    pub evidence_id: EvidenceId,
    pub run_id: String,
    pub sequence: u64,
    pub observed_at: String,
    pub source: ObservationSource,
    pub process_id: u64,
    pub thread_id: u64,
    pub module: ModuleInfo,
    pub runtime_address: HexAddress,
    pub location: AddressMapping,
    pub operation: NetworkOperation,
    pub target: NetworkEndpoint,
    pub result: NetworkConnectResult,
}

/// The only child-process operation represented by the first process-activity
/// contract. This records a creation attempt, not a TraceWeaver session
/// lifecycle event or generic process discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessOperation {
    ProcessSpawn,
}

/// One bounded, untrusted input supplied to a process-creation API. A missing
/// optional input is represented by `None`; an unavailable supplied input is
/// represented by unavailable capture metadata and an empty value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessSpawnInput {
    pub value: String,
    pub capture: CaptureMetadata,
}

/// Explicit observed result of a child-process creation attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ProcessSpawnResult {
    Success,
    Failed { reason: String },
    Unavailable { reason: String },
}

/// Bounded evidence that the observed parent process attempted to create a
/// child OS process. It is distinct from TraceWeaver session lifecycle
/// evidence, and does not claim a child identity on failed creation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessActivityObservation {
    pub schema_version: u32,
    pub event_id: EventId,
    pub evidence_id: EvidenceId,
    pub run_id: String,
    pub sequence: u64,
    pub observed_at: String,
    pub source: ObservationSource,
    pub process_id: u64,
    pub thread_id: u64,
    pub module: ModuleInfo,
    pub runtime_address: HexAddress,
    pub location: AddressMapping,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_stack: Option<CallStack>,
    pub operation: ProcessOperation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_image: Option<ProcessSpawnInput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_command_line: Option<ProcessSpawnInput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_working_directory: Option<ProcessSpawnInput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub creation_flags: Option<u32>,
    pub result: ProcessSpawnResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_process_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_thread_id: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub schema_version: u32,
    pub diagnostic_id: DiagnosticId,
    pub run_id: String,
    pub severity: DiagnosticSeverity,
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_excerpt: Option<String>,
}

/// Identifies who or what authored an interpretation. Captured runtime data is never an author.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DerivationSource {
    Analyst {
        identifier: String,
    },
    DeterministicRule {
        rule_id: String,
        rule_version: String,
    },
    Heuristic {
        heuristic_id: String,
        heuristic_version: String,
    },
    Ai {
        provider: String,
        model: String,
    },
}

/// An explicit analyst-supplied label, never an observed or computed risk fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    #[default]
    Unspecified,
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

/// A conclusion supported by immutable evidence records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub schema_version: u32,
    pub finding_id: FindingId,
    pub run_id: String,
    pub claim: String,
    #[serde(default)]
    pub severity: FindingSeverity,
    pub created_at: String,
    pub source: DerivationSource,
    pub evidence_ids: Vec<EvidenceId>,
}

/// An interpretation that has not been established as a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hypothesis {
    pub schema_version: u32,
    pub hypothesis_id: HypothesisId,
    pub run_id: String,
    pub claim: String,
    pub created_at: String,
    pub source: DerivationSource,
    pub evidence_ids: Vec<EvidenceId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NodeId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodePlatform {
    Windows,
    Linux,
    Macos,
    Android,
    Ios,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureAdapterKind {
    Frida,
    Local,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityStatus {
    Available,
    Unavailable,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCapability {
    pub name: String,
    pub status: CapabilityStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCapabilityModel {
    pub node_id: NodeId,
    pub platform: NodePlatform,
    pub architecture: String,
    pub adapters: Vec<CaptureAdapterKind>,
    pub capture_capabilities: Vec<NodeCapability>,
    pub environment_capabilities: Vec<NodeCapability>,
}

impl NodeCapabilityModel {
    pub fn validate(&self) -> Result<(), TraceError> {
        if self.node_id.0.trim().is_empty()
            || self.architecture.trim().is_empty()
            || self
                .capture_capabilities
                .iter()
                .chain(&self.environment_capabilities)
                .any(|c| c.name.trim().is_empty())
        {
            Err(TraceError::Integrity(
                "invalid node capability model".into(),
            ))
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisRecipe {
    pub target: String,
    pub requested_capabilities: Vec<String>,
    pub string_bytes: u32,
    pub memory_bytes: u32,
    pub stack_frames: u32,
    pub timeout_seconds: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveCapturePlan {
    pub requested_capabilities: Vec<String>,
    pub enabled_capabilities: Vec<String>,
    pub unavailable_capabilities: Vec<String>,
    pub string_bytes: u32,
    pub memory_bytes: u32,
    pub stack_frames: u32,
    pub timeout_seconds: u32,
    /// Optional detail added by capability-truth planning. Older plans
    /// deserialize unchanged and legacy negotiation continues to omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_truth: Option<CapturePlanTruth>,
}

pub const CAPTURE_PLAN_TRUTH_VERSION: u32 = 1;
/// Product prerequisite, distinct from an observation capability. Its name
/// describes behavior rather than a Linux implementation API.
pub const NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS: &str =
    "target.terminal_status.authoritative";
pub const MAX_CAPTURE_PLAN_FEATURES: usize = 32;
pub const MAX_CAPTURE_PLAN_LAYERS: usize = 8;
pub const MAX_CAPTURE_PLAN_NAME_BYTES: usize = 64;
pub const MAX_CAPTURE_PLAN_STRING_BYTES: u32 = 1024 * 1024;
pub const MAX_CAPTURE_PLAN_MEMORY_BYTES: u32 = 16 * 1024 * 1024;
pub const MAX_CAPTURE_PLAN_STACK_FRAMES: u32 = 256;
pub const MAX_CAPTURE_PLAN_TIMEOUT_SECONDS: u32 = 24 * 60 * 60;
const MAX_LEGACY_PLAN_FEATURES: usize = 64;
const MAX_LEGACY_PLAN_NAME_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapturePlanLayer {
    Node,
    Adapter,
    Interpreter,
    Runtime,
    AdapterAsset,
    CollectorAsset,
    Target,
    Sensor,
}

const CAPTURE_PLAN_LAYERS_V1: [CapturePlanLayer; 8] = [
    CapturePlanLayer::Node,
    CapturePlanLayer::Adapter,
    CapturePlanLayer::Interpreter,
    CapturePlanLayer::Runtime,
    CapturePlanLayer::AdapterAsset,
    CapturePlanLayer::CollectorAsset,
    CapturePlanLayer::Target,
    CapturePlanLayer::Sensor,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureTargetMode {
    Spawn,
    Attach,
}

/// Stable reasons for explaining why a capability cannot be used as requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapturePlanReason {
    AdapterUnavailable,
    UnsupportedPlatform,
    UnsupportedArchitecture,
    NodeTargetMismatch,
    UnsupportedTargetMode,
    InterpreterUnavailable,
    RuntimeDependencyUnavailable,
    RuntimeUnavailable,
    AdapterAssetUntrusted,
    CollectorAssetUntrusted,
    TargetFactsMissing,
    TargetIdentityMismatch,
    TargetFeatureMissing,
    MissingCapabilityDeclaration,
    UnknownFeature,
    SensorActivationUnavailable,
    RuntimeHookReadinessUnproven,
    RequestedFeatureUnavailable,
    LimitReduced,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureLayerTruth {
    pub layer: CapturePlanLayer,
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<CapturePlanReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureFeatureTruth {
    pub name: String,
    pub requested: bool,
    /// The packaged collector implements this feature, independent of the
    /// target platform and runtime availability reported below.
    pub sensor_supported: bool,
    /// All known planning prerequisites are present; this is still not hook readiness.
    pub available: bool,
    /// Means requested intent is supported; it does not attest to hook
    /// installation, runtime readiness, or an observed event.
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<CapturePlanReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturePlanLimits {
    pub string_bytes: u32,
    pub memory_bytes: u32,
    pub stack_frames: u32,
    pub timeout_seconds: u32,
}

/// Immutable generic product budget. The profile name is serialized instead
/// of caller-supplied ceilings, so a plan cannot raise its own hard limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureBudgetProfile {
    BoundedObservationV1,
}

impl CaptureBudgetProfile {
    pub const fn limits(self) -> CapturePlanLimits {
        match self {
            Self::BoundedObservationV1 => CapturePlanLimits {
                string_bytes: 4096,
                memory_bytes: 1024,
                stack_frames: 16,
                timeout_seconds: 600,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturePlanTruth {
    pub schema_version: u32,
    pub adapter_kind: CaptureAdapterKind,
    pub adapter_version: String,
    pub collector_version: String,
    pub collector_sha256: String,
    pub node_platform: NodePlatform,
    pub node_architecture: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_platform: Option<NodePlatform>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_version: Option<String>,
    pub target_mode: CaptureTargetMode,
    pub budget_profile: CaptureBudgetProfile,
    pub requested_limits: CapturePlanLimits,
    pub effective_limits: CapturePlanLimits,
    pub features: Vec<CaptureFeatureTruth>,
    pub layers: Vec<CaptureLayerTruth>,
    /// Product-specific Node capability requirements are carried separately
    /// from capture features. Empty on legacy and generic capture plans.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub node_capability_requirements: Vec<CaptureNodeCapabilityTruth>,
    pub sensor_activation_configurable: bool,
    pub runtime_hook_readiness_established: bool,
    /// Passive planning cannot establish actual runtime hook readiness.
    pub execution_ready: bool,
    pub reasons: Vec<CapturePlanReason>,
}

/// Truth for a Node capability that is a prerequisite for a particular
/// product capture, rather than an observation producer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureNodeCapabilityTruth {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_status: Option<CapabilityStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_status: Option<CapabilityStatus>,
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<CapturePlanReason>,
}

impl CapturePlanTruth {
    pub fn validate(&self) -> Result<(), TraceError> {
        let profile_limits = self.budget_profile.limits();
        let limits_reduced = self.requested_limits != self.effective_limits;
        let target_metadata_consistent = self.target_platform.is_some()
            == self.target_architecture.is_some()
            && self.target_platform.is_some() == self.target_sha256.is_some();
        if self.schema_version != CAPTURE_PLAN_TRUTH_VERSION
            || self.adapter_version.trim().is_empty()
            || self.adapter_version.len() > MAX_CAPTURE_PLAN_NAME_BYTES
            || self.collector_version.trim().is_empty()
            || self.collector_version.len() > MAX_CAPTURE_PLAN_NAME_BYTES
            || self.collector_sha256.len() != 64
            || !self
                .collector_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || self.node_architecture.trim().is_empty()
            || self.node_architecture.len() > MAX_CAPTURE_PLAN_NAME_BYTES
            || self
                .target_architecture
                .as_ref()
                .is_some_and(|architecture| {
                    architecture.trim().is_empty()
                        || architecture.len() > MAX_CAPTURE_PLAN_NAME_BYTES
                })
            || self.target_sha256.as_ref().is_some_and(|hash| {
                hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
            || self.runtime_version.as_ref().is_some_and(|version| {
                version.trim().is_empty() || version.len() > MAX_CAPTURE_PLAN_NAME_BYTES
            })
            || self.features.is_empty()
            || self.features.len() > MAX_CAPTURE_PLAN_FEATURES
            || self.layers.is_empty()
            || self.layers.len() > MAX_CAPTURE_PLAN_LAYERS
            || self.layers.len() != CAPTURE_PLAN_LAYERS_V1.len()
            || self
                .layers
                .iter()
                .zip(CAPTURE_PLAN_LAYERS_V1)
                .any(|(layer, expected)| layer.layer != expected)
            || self.reasons.len() > MAX_CAPTURE_PLAN_LAYERS
            || self.node_capability_requirements.len() > 1
            || self.node_capability_requirements.iter().any(|requirement| {
                let expected_reason =
                    match (requirement.declared_status, requirement.observed_status) {
                        (None, _) => Some(CapturePlanReason::MissingCapabilityDeclaration),
                        (Some(CapabilityStatus::Available), Some(CapabilityStatus::Available)) => {
                            None
                        }
                        (
                            Some(CapabilityStatus::Available),
                            Some(CapabilityStatus::Unsupported),
                        ) => Some(CapturePlanReason::RequestedFeatureUnavailable),
                        (Some(CapabilityStatus::Available), _) => {
                            Some(CapturePlanReason::RuntimeUnavailable)
                        }
                        (Some(_), _) => Some(CapturePlanReason::RequestedFeatureUnavailable),
                    };
                requirement.name != NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS
                    || requirement.name.len() > MAX_CAPTURE_PLAN_NAME_BYTES
                    || requirement.observed_status.is_none()
                    || requirement.available != expected_reason.is_none()
                    || requirement.reason != expected_reason
            })
            || self
                .node_capability_requirements
                .windows(2)
                .any(|pair| pair[0].name >= pair[1].name)
            || !target_metadata_consistent
            || self.features.iter().any(|feature| {
                feature.name.trim().is_empty()
                    || feature.name.len() > MAX_CAPTURE_PLAN_NAME_BYTES
                    || (!feature.sensor_supported && feature.available)
                    || feature.enabled != (feature.requested && feature.available)
                    || (!feature.available && feature.reason.is_none())
                    || (feature.available && feature.reason.is_some())
            })
            || self
                .features
                .windows(2)
                .any(|pair| pair[0].name >= pair[1].name)
            || self
                .layers
                .windows(2)
                .any(|pair| pair[0].layer >= pair[1].layer)
            || self
                .layers
                .iter()
                .any(|layer| layer.available == layer.reason.is_some())
            || (self.features.iter().any(|feature| feature.available)
                && self.layers.iter().any(|layer| !layer.available))
            || self.reasons.windows(2).any(|pair| pair[0] >= pair[1])
            || self.reasons.contains(&CapturePlanReason::LimitReduced) != limits_reduced
            || self.requested_limits.string_bytes == 0
            || self.requested_limits.memory_bytes == 0
            || self.requested_limits.stack_frames == 0
            || self.requested_limits.timeout_seconds == 0
            || self.effective_limits.string_bytes == 0
            || self.effective_limits.memory_bytes == 0
            || self.effective_limits.stack_frames == 0
            || self.effective_limits.timeout_seconds == 0
            || self.effective_limits.string_bytes > self.requested_limits.string_bytes
            || self.effective_limits.memory_bytes > self.requested_limits.memory_bytes
            || self.effective_limits.stack_frames > self.requested_limits.stack_frames
            || self.effective_limits.timeout_seconds > self.requested_limits.timeout_seconds
            || self.requested_limits.string_bytes < profile_limits.string_bytes
            || self.requested_limits.memory_bytes < profile_limits.memory_bytes
            || self.requested_limits.stack_frames < profile_limits.stack_frames
            || self.effective_limits.string_bytes
                != self
                    .requested_limits
                    .string_bytes
                    .min(profile_limits.string_bytes)
            || self.effective_limits.memory_bytes
                != self
                    .requested_limits
                    .memory_bytes
                    .min(profile_limits.memory_bytes)
            || self.effective_limits.stack_frames
                != self
                    .requested_limits
                    .stack_frames
                    .min(profile_limits.stack_frames)
            || self.effective_limits.timeout_seconds
                != self
                    .requested_limits
                    .timeout_seconds
                    .min(profile_limits.timeout_seconds)
            || self.requested_limits.string_bytes > MAX_CAPTURE_PLAN_STRING_BYTES
            || self.requested_limits.memory_bytes > MAX_CAPTURE_PLAN_MEMORY_BYTES
            || self.requested_limits.stack_frames > MAX_CAPTURE_PLAN_STACK_FRAMES
            || self.requested_limits.timeout_seconds > MAX_CAPTURE_PLAN_TIMEOUT_SECONDS
            || (self.execution_ready
                && (!self.runtime_hook_readiness_established
                    || !self.sensor_activation_configurable
                    || self.target_mode != CaptureTargetMode::Spawn
                    || self.layers.iter().any(|layer| !layer.available)
                    || self.features.iter().any(|feature| {
                        feature.requested && (!feature.available || !feature.enabled)
                    })
                    || !self.reasons.is_empty()))
        {
            return Err(TraceError::Integrity(
                "invalid bounded capture-plan truth".into(),
            ));
        }
        Ok(())
    }
}

impl EffectiveCapturePlan {
    /// Validate the canonical capability vectors and any optional detailed truth.
    pub fn validate(&self) -> Result<(), TraceError> {
        let max_feature_count = if self.capture_truth.is_some() {
            MAX_CAPTURE_PLAN_FEATURES
        } else {
            MAX_LEGACY_PLAN_FEATURES
        };
        let max_name_bytes = if self.capture_truth.is_some() {
            MAX_CAPTURE_PLAN_NAME_BYTES
        } else {
            MAX_LEGACY_PLAN_NAME_BYTES
        };
        let valid_names = |values: &[String]| {
            values.len() <= max_feature_count
                && values
                    .iter()
                    .all(|value| !value.trim().is_empty() && value.len() <= max_name_bytes)
                && values.windows(2).all(|pair| pair[0] < pair[1])
        };
        if !valid_names(&self.requested_capabilities)
            || !valid_names(&self.enabled_capabilities)
            || !valid_names(&self.unavailable_capabilities)
            || self.enabled_capabilities.iter().any(|name| {
                !self.requested_capabilities.contains(name)
                    || self.unavailable_capabilities.contains(name)
            })
            || self
                .unavailable_capabilities
                .iter()
                .any(|name| !self.requested_capabilities.contains(name))
            || (self.string_bytes > MAX_CAPTURE_PLAN_STRING_BYTES)
            || (self.memory_bytes > MAX_CAPTURE_PLAN_MEMORY_BYTES)
            || (self.stack_frames > MAX_CAPTURE_PLAN_STACK_FRAMES)
            || (self.timeout_seconds > MAX_CAPTURE_PLAN_TIMEOUT_SECONDS)
        {
            return Err(TraceError::Integrity(
                "invalid bounded effective capture plan".into(),
            ));
        }
        if let Some(truth) = &self.capture_truth {
            truth.validate()?;
            let enabled: Vec<_> = truth
                .features
                .iter()
                .filter(|feature| feature.enabled)
                .map(|feature| feature.name.clone())
                .collect();
            let unavailable: Vec<_> = truth
                .features
                .iter()
                .filter(|feature| feature.requested && !feature.available)
                .map(|feature| feature.name.clone())
                .collect();
            if self.requested_capabilities
                != truth
                    .features
                    .iter()
                    .filter(|feature| feature.requested)
                    .map(|feature| feature.name.clone())
                    .collect::<Vec<_>>()
                || self.enabled_capabilities != enabled
                || self.unavailable_capabilities != unavailable
                || self.string_bytes != truth.effective_limits.string_bytes
                || self.memory_bytes != truth.effective_limits.memory_bytes
                || self.stack_frames != truth.effective_limits.stack_frames
                || self.timeout_seconds != truth.effective_limits.timeout_seconds
            {
                return Err(TraceError::Integrity(
                    "effective plan disagrees with its capture truth".into(),
                ));
            }
        }
        Ok(())
    }
}

impl AnalysisRecipe {
    pub fn negotiate(
        &self,
        node: &NodeCapabilityModel,
    ) -> Result<EffectiveCapturePlan, TraceError> {
        if self.target.trim().is_empty()
            || self
                .requested_capabilities
                .iter()
                .any(|c| c.trim().is_empty())
        {
            return Err(TraceError::Integrity("invalid analysis recipe".into()));
        }
        let mut requested = self.requested_capabilities.clone();
        requested.sort();
        requested.dedup();
        let mut enabled = Vec::new();
        let mut unavailable = Vec::new();
        for capability in &requested {
            match node
                .capture_capabilities
                .iter()
                .find(|known| known.name == *capability)
                .map(|known| known.status)
            {
                Some(CapabilityStatus::Available) => enabled.push(capability.clone()),
                _ => unavailable.push(capability.clone()),
            }
        }
        Ok(EffectiveCapturePlan {
            requested_capabilities: requested,
            enabled_capabilities: enabled,
            unavailable_capabilities: unavailable,
            string_bytes: self.string_bytes,
            memory_bytes: self.memory_bytes,
            stack_frames: self.stack_frames,
            timeout_seconds: self.timeout_seconds,
            capture_truth: None,
        })
    }
}

pub const MAX_HYPOTHESIS_LIFECYCLE_NOTE_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisStatus {
    Open,
    UnderReview,
    Supported,
    Rejected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisLifecycleAction {
    UnderReview,
    Supported,
    Rejected,
}

impl From<HypothesisLifecycleAction> for HypothesisStatus {
    fn from(value: HypothesisLifecycleAction) -> Self {
        match value {
            HypothesisLifecycleAction::UnderReview => Self::UnderReview,
            HypothesisLifecycleAction::Supported => Self::Supported,
            HypothesisLifecycleAction::Rejected => Self::Rejected,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HypothesisLifecycleEvent {
    pub lifecycle_event_id: String,
    pub run_id: String,
    pub hypothesis_id: HypothesisId,
    pub action: HypothesisLifecycleAction,
    pub source: DerivationSource,
    pub created_at: String,
    pub evidence_ids: Vec<EvidenceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl HypothesisLifecycleEvent {
    pub fn validate_intrinsic(&self) -> Result<(), TraceError> {
        if self.lifecycle_event_id.trim().is_empty()
            || self.run_id.trim().is_empty()
            || self.hypothesis_id.0.trim().is_empty()
            || self.created_at.trim().is_empty()
            || !matches!(&self.source, DerivationSource::Analyst { identifier } if !identifier.trim().is_empty())
        {
            return Err(TraceError::Integrity(
                "invalid hypothesis lifecycle event identity or analyst source".into(),
            ));
        }
        if self.note.as_ref().is_some_and(|note| {
            note.trim().is_empty() || note.len() > MAX_HYPOTHESIS_LIFECYCLE_NOTE_BYTES
        }) {
            return Err(TraceError::Integrity(
                "invalid hypothesis lifecycle note".into(),
            ));
        }
        Ok(())
    }
}

pub fn validate_hypothesis_transition(
    current: HypothesisStatus,
    action: HypothesisLifecycleAction,
) -> Result<(), TraceError> {
    let next = HypothesisStatus::from(action);
    let allowed = matches!(
        (current, next),
        (HypothesisStatus::Open, _)
            | (
                HypothesisStatus::UnderReview,
                HypothesisStatus::Supported | HypothesisStatus::Rejected
            )
            | (
                HypothesisStatus::Supported | HypothesisStatus::Rejected,
                HypothesisStatus::UnderReview
            )
    );
    if allowed {
        Ok(())
    } else {
        Err(TraceError::Integrity(
            "invalid or duplicate hypothesis lifecycle transition".into(),
        ))
    }
}

pub fn derive_hypothesis_status(
    events: &[HypothesisLifecycleEvent],
) -> Result<HypothesisStatus, TraceError> {
    let mut status = HypothesisStatus::Open;
    for event in events {
        event.validate_intrinsic()?;
        validate_hypothesis_transition(status, event.action)?;
        status = event.action.into();
    }
    Ok(status)
}

/// Stable references used by the evidence graph without embedding mutable objects.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum GraphNodeRef {
    Evidence(EvidenceId),
    Module(String),
    Instruction(String),
    Function(String),
    Session(String),
    Process(String),
    Thread(String),
    StackFrame(String),
    MemoryRegion(String),
    ApiCall(String),
    Buffer(String),
    String(String),
    File(String),
    RegistryOperation(String),
    NetworkOperation(String),
    Finding(FindingId),
    Hypothesis(HypothesisId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationMethod {
    Deterministic,
    Heuristic,
    AnalystAsserted,
}

/// One directed evidence-graph edge. Every edge cites the observations that support it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Correlation {
    pub schema_version: u32,
    pub correlation_id: CorrelationId,
    pub run_id: String,
    pub relationship: String,
    pub from: GraphNodeRef,
    pub to: GraphNodeRef,
    pub method: CorrelationMethod,
    pub source: DerivationSource,
    pub evidence_ids: Vec<EvidenceId>,
}

/// A static-analysis result verified against one runtime evidence record.
/// It is deliberately integration-neutral: the mapper name and verification
/// basis are retained, while core neither loads binaries nor invokes Ghidra.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedStaticMapping {
    pub schema_version: u32,
    pub mapping_id: String,
    pub run_id: String,
    pub evidence_id: EvidenceId,
    pub mapping_evidence_id: EvidenceId,
    pub module_id: String,
    pub rva: HexAddress,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_position: Option<u32>,
    pub function_id: String,
    pub mapper_backend: String,
    pub mapper_version: String,
    pub verification_basis: String,
}

impl VerifiedStaticMapping {
    pub fn validate(&self) -> Result<(), TraceError> {
        if self.schema_version != TRACE_SCHEMA_VERSION
            || self.mapping_id.trim().is_empty()
            || self.run_id.trim().is_empty()
            || self.evidence_id.0.trim().is_empty()
            || self.mapping_evidence_id.0.trim().is_empty()
            || self.mapping_evidence_id == self.evidence_id
            || self.module_id.trim().is_empty()
            || self.function_id.trim().is_empty()
            || self.mapper_backend.trim().is_empty()
            || self.mapper_version.trim().is_empty()
            || self.verification_basis.trim().is_empty()
        {
            return Err(TraceError::Integrity(
                "invalid verified static mapping identity or provenance".into(),
            ));
        }
        Ok(())
    }
}

const DETERMINISTIC_GRAPH_RULE_VERSION: &str = "1";

/// Derives conservative graph edges solely from facts already present in immutable evidence.
///
/// Runtime hook locations become function-boundary nodes, never exact instruction nodes.
pub fn derive_deterministic_correlations(records: &[TraceRecord]) -> Vec<Correlation> {
    let mut output = Vec::new();
    let _ = visit_deterministic_correlations(records, |correlation| {
        output.push(correlation);
        Ok::<_, std::convert::Infallible>(())
    });
    output
}

/// Visit deterministic correlations incrementally, stopping when the visitor fails.
/// The collecting convenience API remains available for existing callers.
pub fn visit_deterministic_correlations<E>(
    records: &[TraceRecord],
    mut visitor: impl FnMut(Correlation) -> Result<(), E>,
) -> Result<(), E> {
    let mut calls = calls::CallTracker::default();
    let mut preceding_memory: Vec<&MemoryObservation> = Vec::new();
    for record in records {
        if let TraceRecord::Lifecycle(value) = record {
            if let LifecycleData::SessionEnded { process_id, .. } = value.data.as_ref() {
                calls.end_process(*process_id);
                preceding_memory.retain(|memory| memory.process_id != *process_id);
            }
        }
        match record {
            TraceRecord::CallObservation(observation) => {
                // Public callers may supply unvalidated records. Never derive a
                // link from an orphan, mismatched, duplicate or ended invocation.
                if calls.accept(observation).is_err() {
                    continue;
                }
                if let Some(memory) = fixture_buffer_consumer_match(&preceding_memory, observation)
                {
                    let (id_suffix, relationship, rule_id) =
                        if observation.context.hook_name == "traceweaver_consume" {
                            (
                                "fixture-buffer-consumer-v1",
                                "fixture_buffer_consumed_by_selected_call",
                                "fixture-buffer-consumer",
                            )
                        } else {
                            (
                                "captured-buffer-consumer-v1",
                                "captured_buffer_consumed_by_selected_call",
                                "captured-buffer-consumer",
                            )
                        };
                    visitor(Correlation {
                        schema_version: TRACE_SCHEMA_VERSION,
                        correlation_id: CorrelationId(format!(
                            "correlation:{}:{}:{id_suffix}",
                            observation.run_id, observation.sequence
                        )),
                        run_id: observation.run_id.clone(),
                        relationship: relationship.into(),
                        from: GraphNodeRef::Buffer(format!(
                            "buffer:{}:{}:{}",
                            memory.run_id, memory.process_id, memory.memory_address
                        )),
                        to: GraphNodeRef::Evidence(observation.evidence_id.clone()),
                        method: CorrelationMethod::Deterministic,
                        source: DerivationSource::DeterministicRule {
                            rule_id: rule_id.into(),
                            rule_version: "1".into(),
                        },
                        evidence_ids: vec![
                            memory.evidence_id.clone(),
                            observation.evidence_id.clone(),
                        ],
                    })?;
                }
                if let calls::CallPhase::Return {
                    entry_evidence_id, ..
                } = observation.data.as_ref()
                {
                    visitor(Correlation {
                        schema_version: TRACE_SCHEMA_VERSION,
                        correlation_id: CorrelationId(format!(
                            "correlation:{}:{}:call-return-v1",
                            observation.run_id, observation.sequence
                        )),
                        run_id: observation.run_id.clone(),
                        relationship: "returned_from_call".into(),
                        from: GraphNodeRef::Evidence(observation.evidence_id.clone()),
                        to: GraphNodeRef::Evidence(entry_evidence_id.clone()),
                        method: CorrelationMethod::Deterministic,
                        source: DerivationSource::DeterministicRule {
                            rule_id: "selected-call-linkage".into(),
                            rule_version: "1".into(),
                        },
                        evidence_ids: vec![
                            entry_evidence_id.clone(),
                            observation.evidence_id.clone(),
                        ],
                    })?;
                }
            }
            TraceRecord::Observation(observation) => {
                let evidence = GraphNodeRef::Evidence(observation.evidence_id.clone());
                push_correlation(
                    &mut visitor,
                    observation,
                    "module",
                    "observed_in_module",
                    evidence.clone(),
                    GraphNodeRef::Module(observation.module.module_id.clone()),
                )?;
                if let Some(process_id) = observation.process_id {
                    push_correlation(
                        &mut visitor,
                        observation,
                        "process",
                        "observed_in_process",
                        evidence.clone(),
                        process_node(&observation.run_id, process_id),
                    )?;
                    push_correlation(
                        &mut visitor,
                        observation,
                        "thread",
                        "observed_on_thread",
                        evidence.clone(),
                        thread_node(&observation.run_id, process_id, observation.thread_id),
                    )?;
                }
                if let Some(function) = function_boundary_node(&observation.location) {
                    push_correlation(
                        &mut visitor,
                        observation,
                        "function-boundary",
                        "observed_at_function_boundary",
                        evidence.clone(),
                        function,
                    )?;
                }
                derive_call_stack_correlations(
                    &mut visitor,
                    observation,
                    observation.call_stack.as_ref(),
                )?;
                if !matches!(
                    observation
                        .data
                        .capture
                        .as_ref()
                        .map(|capture| &capture.redaction),
                    Some(Redaction::Applied { .. })
                ) {
                    push_correlation(
                        &mut visitor,
                        observation,
                        "captured-string",
                        "captured_string",
                        evidence,
                        GraphNodeRef::String(format!(
                            "string:sha256:{}",
                            sha256_hex(observation.data.transformed_string.as_bytes())
                        )),
                    )?;
                }
            }
            TraceRecord::MemoryObservation(observation) => {
                let evidence = GraphNodeRef::Evidence(observation.evidence_id.clone());
                push_memory_correlation(
                    &mut visitor,
                    observation,
                    "module",
                    "observed_in_module",
                    evidence.clone(),
                    GraphNodeRef::Module(observation.module.module_id.clone()),
                )?;
                push_memory_correlation(
                    &mut visitor,
                    observation,
                    "process",
                    "observed_in_process",
                    evidence.clone(),
                    process_node(&observation.run_id, observation.process_id),
                )?;
                push_memory_correlation(
                    &mut visitor,
                    observation,
                    "thread",
                    "observed_on_thread",
                    evidence.clone(),
                    thread_node(
                        &observation.run_id,
                        observation.process_id,
                        observation.thread_id,
                    ),
                )?;
                let buffer = GraphNodeRef::Buffer(format!(
                    "buffer:{}:{}:{}",
                    observation.run_id, observation.process_id, observation.memory_address
                ));
                push_memory_correlation(
                    &mut visitor,
                    observation,
                    "changed-buffer",
                    "changed_buffer",
                    evidence,
                    buffer.clone(),
                )?;
                if let Some(function) = function_boundary_node(&observation.location) {
                    push_memory_correlation(
                        &mut visitor,
                        observation,
                        "changed-during-call",
                        "changed_during_call_to",
                        buffer,
                        function,
                    )?;
                }
                derive_call_stack_correlations(
                    &mut visitor,
                    observation.as_ref(),
                    observation.call_stack.as_ref(),
                )?;
                preceding_memory.push(observation.as_ref());
            }
            TraceRecord::DynamicResolutionObservation(observation) => {
                let evidence = GraphNodeRef::Evidence(observation.evidence_id.clone());
                push_correlation(
                    &mut visitor,
                    observation,
                    "resolver-module",
                    "resolved_by_module",
                    evidence.clone(),
                    GraphNodeRef::Module(observation.resolver.module.module_id.clone()),
                )?;
                push_correlation(
                    &mut visitor,
                    observation,
                    "process",
                    "observed_in_process",
                    evidence.clone(),
                    process_node(&observation.run_id, observation.process_id),
                )?;
                push_correlation(
                    &mut visitor,
                    observation,
                    "thread",
                    "observed_on_thread",
                    evidence.clone(),
                    thread_node(
                        &observation.run_id,
                        observation.process_id,
                        observation.thread_id,
                    ),
                )?;
                if let ResolutionResult::Resolved { module, .. } = &observation.result {
                    push_correlation(
                        &mut visitor,
                        observation,
                        "target-module",
                        "resolved_to_module",
                        evidence,
                        GraphNodeRef::Module(module.module_id.clone()),
                    )?;
                }
            }
            TraceRecord::Lifecycle(lifecycle) => match lifecycle.data.as_ref() {
                LifecycleData::SessionStarted { process_id, .. }
                | LifecycleData::SessionEnded { process_id, .. } => {
                    push_lifecycle_correlation(
                        &mut visitor,
                        lifecycle,
                        "session-process",
                        "process_in_session",
                        process_node(&lifecycle.run_id, *process_id),
                        GraphNodeRef::Session(format!("session:{}", lifecycle.run_id)),
                    )?;
                }
                LifecycleData::ModuleLoaded {
                    process_id, module, ..
                }
                | LifecycleData::ModuleUnloaded {
                    process_id, module, ..
                } => {
                    push_lifecycle_correlation(
                        &mut visitor,
                        lifecycle,
                        "module-process",
                        "module_observed_in_process",
                        GraphNodeRef::Module(module.module_id.clone()),
                        process_node(&lifecycle.run_id, *process_id),
                    )?;
                }
            },
            _ => {}
        }
    }
    derive_verified_static_mapping_correlations(records, &mut visitor)?;
    Ok(())
}

fn derive_verified_static_mapping_correlations<E>(
    records: &[TraceRecord],
    visitor: &mut impl FnMut(Correlation) -> Result<(), E>,
) -> Result<(), E> {
    let mut evidence: HashMap<&EvidenceId, Option<&TraceRecord>> = HashMap::new();
    for record in records {
        let evidence_id = match record {
            TraceRecord::CallObservation(value) => Some(&value.evidence_id),
            TraceRecord::Observation(value) => Some(&value.evidence_id),
            TraceRecord::MemoryObservation(value) => Some(&value.evidence_id),
            TraceRecord::DynamicResolutionObservation(value) => Some(&value.evidence_id),
            _ => None,
        };
        if let Some(evidence_id) = evidence_id {
            evidence
                .entry(evidence_id)
                .and_modify(|candidate| *candidate = None)
                .or_insert(Some(record));
        }
    }
    let mut mapping_counts: HashMap<(EvidenceId, Option<u32>), usize> = HashMap::new();
    for record in records {
        if let TraceRecord::VerifiedStaticMapping(mapping) = record {
            *mapping_counts
                .entry((mapping.evidence_id.clone(), mapping.frame_position))
                .or_default() += 1;
        }
    }
    for record in records {
        let TraceRecord::VerifiedStaticMapping(mapping) = record else {
            continue;
        };
        if mapping.validate().is_err()
            || mapping_counts.get(&(mapping.evidence_id.clone(), mapping.frame_position))
                != Some(&1)
        {
            continue;
        }
        let Some(Some(runtime_record)) = evidence.get(&mapping.evidence_id) else {
            continue;
        };
        if !mapping_matches_runtime_evidence(mapping, runtime_record) {
            continue;
        }
        let from = mapping_source_node(mapping, runtime_record);
        visitor(Correlation {
            schema_version: TRACE_SCHEMA_VERSION,
            correlation_id: CorrelationId(format!(
                "correlation:{}:{}:verified-static-function-v1",
                mapping.run_id, mapping.mapping_id
            )),
            run_id: mapping.run_id.clone(),
            relationship: "verified_static_function".into(),
            from,
            to: GraphNodeRef::Function(mapping.function_id.clone()),
            method: CorrelationMethod::Deterministic,
            source: DerivationSource::DeterministicRule {
                rule_id: "verified-static-mapping".into(),
                rule_version: "1".into(),
            },
            evidence_ids: vec![
                mapping.evidence_id.clone(),
                mapping.mapping_evidence_id.clone(),
            ],
        })?;
    }
    Ok(())
}

fn mapping_matches_runtime_evidence(mapping: &VerifiedStaticMapping, record: &TraceRecord) -> bool {
    let (run_id, module, location, call_stack) = match record {
        TraceRecord::CallObservation(value) => (
            &value.run_id,
            &value.context.module,
            &value.context.location,
            match value.data.as_ref() {
                calls::CallPhase::Enter { call_stack, .. } => call_stack.as_ref(),
                calls::CallPhase::Return { .. } => None,
            },
        ),
        TraceRecord::Observation(value) => (
            &value.run_id,
            &value.module,
            &value.location,
            value.call_stack.as_ref(),
        ),
        TraceRecord::MemoryObservation(value) => (
            &value.run_id,
            &value.module,
            &value.location,
            value.call_stack.as_ref(),
        ),
        TraceRecord::DynamicResolutionObservation(value) => {
            let ResolutionResult::Resolved {
                module,
                runtime_address,
                location,
            } = &value.result
            else {
                return false;
            };
            if runtime_address.0 == 0
                || validate_resolution_module(module, *runtime_address, location).is_err()
            {
                return false;
            }
            (&value.run_id, module, location, None)
        }
        _ => return false,
    };
    let matching_location = |module: &ModuleInfo, location: &AddressMapping| {
        module.module_id == mapping.module_id
            && matches!(location, AddressMapping::Mapped { module_id, rva, .. } if module_id == &mapping.module_id && rva == &mapping.rva)
    };
    if run_id != &mapping.run_id {
        return false;
    }
    match mapping.frame_position {
        None => matching_location(module, location),
        Some(position) => call_stack
            .filter(|stack| matches!(stack.availability, DataAvailability::Captured))
            .and_then(|stack| stack.frames.iter().find(|frame| frame.position == position))
            .is_some_and(|frame| {
                frame
                    .module
                    .as_ref()
                    .is_some_and(|frame_module| matching_location(frame_module, &frame.location))
            }),
    }
}

fn mapping_source_node(mapping: &VerifiedStaticMapping, record: &TraceRecord) -> GraphNodeRef {
    let (run_id, sequence, evidence_id, call_stack) = match record {
        TraceRecord::CallObservation(value) => (
            &value.run_id,
            value.sequence,
            &value.evidence_id,
            match value.data.as_ref() {
                calls::CallPhase::Enter { call_stack, .. } => call_stack.as_ref(),
                calls::CallPhase::Return { .. } => None,
            },
        ),
        TraceRecord::Observation(value) => (
            &value.run_id,
            value.sequence,
            &value.evidence_id,
            value.call_stack.as_ref(),
        ),
        TraceRecord::MemoryObservation(value) => (
            &value.run_id,
            value.sequence,
            &value.evidence_id,
            value.call_stack.as_ref(),
        ),
        _ => return GraphNodeRef::Evidence(mapping.evidence_id.clone()),
    };
    mapping
        .frame_position
        .and_then(|position| {
            call_stack
                .and_then(|stack| stack.frames.iter().find(|frame| frame.position == position))
                .map(|frame| stack_frame_node(run_id, sequence, frame))
        })
        .unwrap_or_else(|| GraphNodeRef::Evidence(evidence_id.clone()))
}

fn fixture_buffer_consumer_match<'a>(
    memories: &[&'a MemoryObservation],
    call: &calls::CallObservation,
) -> Option<&'a MemoryObservation> {
    let calls::CallPhase::Enter { arguments, .. } = call.data.as_ref() else {
        return None;
    };
    if call.context.pointer_width_bits != 64
        || arguments.plan_id != "consume-v1"
        || arguments.pointer_width_bits != 64
    {
        return None;
    }
    let pointer = arguments
        .selected
        .iter()
        .find(|argument| argument.index == 0)?;
    let length = arguments
        .selected
        .iter()
        .find(|argument| argument.index == 1)?;
    let (
        calls::ScalarKind::Pointer,
        calls::ScalarCapture::Captured {
            value: pointer_value,
        },
        Some(calls::ArgumentBuffer::Captured {
            requested_length,
            captured_length,
            bytes_hex,
            truncated: false,
        }),
    ) = (
        &pointer.scalar.kind,
        &pointer.scalar.capture,
        &pointer.buffer,
    )
    else {
        return None;
    };
    let (
        calls::ScalarKind::Unsigned,
        calls::ScalarCapture::Captured {
            value: length_value,
        },
    ) = (&length.scalar.kind, &length.scalar.capture)
    else {
        return None;
    };
    if pointer_value.0 == 0
        || requested_length != length_value
        || u64::from(*captured_length) != requested_length.0
        || *captured_length == 0
    {
        return None;
    }
    let mut matches = memories.iter().copied().filter(|memory| {
        memory.run_id == call.run_id
            && memory.sequence < call.sequence
            && memory.process_id == call.context.process_id
            && memory.thread_id == call.context.thread_id
            && memory.source == call.source
            && memory.module == call.context.module
            && memory.memory_address == *pointer_value
            && !memory.capture.truncated
            && matches!(memory.capture.availability, DataAvailability::Captured)
            && matches!(memory.capture.redaction, Redaction::None)
            && memory.capture.captured_length > 0
            && memory.after_hex.len() == memory.capture.captured_length as usize * 2
            && bytes_hex
                .get(..memory.after_hex.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(&memory.after_hex))
    });
    let matched = matches.next()?;
    if matches.next().is_some() {
        None
    } else {
        Some(matched)
    }
}

trait CorrelationEvidence {
    fn run_id(&self) -> &str;
    fn sequence(&self) -> u64;
    fn evidence_id(&self) -> &EvidenceId;
}

impl CorrelationEvidence for RuntimeObservation {
    fn run_id(&self) -> &str {
        &self.run_id
    }
    fn sequence(&self) -> u64 {
        self.sequence
    }
    fn evidence_id(&self) -> &EvidenceId {
        &self.evidence_id
    }
}

impl CorrelationEvidence for MemoryObservation {
    fn run_id(&self) -> &str {
        &self.run_id
    }
    fn sequence(&self) -> u64 {
        self.sequence
    }
    fn evidence_id(&self) -> &EvidenceId {
        &self.evidence_id
    }
}

impl CorrelationEvidence for DynamicResolutionObservation {
    fn run_id(&self) -> &str {
        &self.run_id
    }
    fn sequence(&self) -> u64 {
        self.sequence
    }
    fn evidence_id(&self) -> &EvidenceId {
        &self.evidence_id
    }
}

impl CorrelationEvidence for Box<DynamicResolutionObservation> {
    fn run_id(&self) -> &str {
        &self.run_id
    }
    fn sequence(&self) -> u64 {
        self.sequence
    }
    fn evidence_id(&self) -> &EvidenceId {
        &self.evidence_id
    }
}

impl CorrelationEvidence for LifecycleObservation {
    fn run_id(&self) -> &str {
        &self.run_id
    }
    fn sequence(&self) -> u64 {
        self.sequence
    }
    fn evidence_id(&self) -> &EvidenceId {
        &self.evidence_id
    }
}

fn push_correlation<E: CorrelationEvidence, Error>(
    visitor: &mut impl FnMut(Correlation) -> Result<(), Error>,
    evidence: &E,
    id_suffix: &str,
    relationship: &str,
    from: GraphNodeRef,
    to: GraphNodeRef,
) -> Result<(), Error> {
    visitor(Correlation {
        schema_version: TRACE_SCHEMA_VERSION,
        correlation_id: CorrelationId(format!(
            "correlation:{}:{}:{}",
            evidence.run_id(),
            evidence.sequence(),
            id_suffix
        )),
        run_id: evidence.run_id().to_owned(),
        relationship: relationship.to_owned(),
        from,
        to,
        method: CorrelationMethod::Deterministic,
        source: DerivationSource::DeterministicRule {
            rule_id: "evidence-graph-foundations".to_owned(),
            rule_version: DETERMINISTIC_GRAPH_RULE_VERSION.to_owned(),
        },
        evidence_ids: vec![evidence.evidence_id().clone()],
    })
}

fn push_memory_correlation<Error>(
    visitor: &mut impl FnMut(Correlation) -> Result<(), Error>,
    evidence: &MemoryObservation,
    id_suffix: &str,
    relationship: &str,
    from: GraphNodeRef,
    to: GraphNodeRef,
) -> Result<(), Error> {
    push_correlation(visitor, evidence, id_suffix, relationship, from, to)
}

fn push_lifecycle_correlation<Error>(
    visitor: &mut impl FnMut(Correlation) -> Result<(), Error>,
    evidence: &LifecycleObservation,
    id_suffix: &str,
    relationship: &str,
    from: GraphNodeRef,
    to: GraphNodeRef,
) -> Result<(), Error> {
    push_correlation(visitor, evidence, id_suffix, relationship, from, to)
}

fn process_node(run_id: &str, process_id: u64) -> GraphNodeRef {
    GraphNodeRef::Process(format!("process:{run_id}:{process_id}"))
}

fn thread_node(run_id: &str, process_id: u64, thread_id: u64) -> GraphNodeRef {
    GraphNodeRef::Thread(format!("thread:{run_id}:{process_id}:{thread_id}"))
}

fn function_boundary_node(location: &AddressMapping) -> Option<GraphNodeRef> {
    match location {
        AddressMapping::Mapped { module_id, rva, .. } => Some(GraphNodeRef::Function(format!(
            "runtime-function-boundary:{module_id}+rva:{rva}"
        ))),
        AddressMapping::Unmapped { .. } => None,
    }
}

fn stack_frame_node(run_id: &str, sequence: u64, frame: &CallStackFrame) -> GraphNodeRef {
    let location = match &frame.location {
        AddressMapping::Mapped { module_id, rva, .. } => format!("{module_id}+rva:{rva}"),
        AddressMapping::Unmapped {
            runtime_address, ..
        } => format!("runtime:{runtime_address}:unmapped"),
    };
    GraphNodeRef::StackFrame(format!(
        "stack-frame:{run_id}:{sequence}:{}:{location}",
        frame.position
    ))
}

fn derive_call_stack_correlations<E: CorrelationEvidence, Error>(
    visitor: &mut impl FnMut(Correlation) -> Result<(), Error>,
    evidence: &E,
    call_stack: Option<&CallStack>,
) -> Result<(), Error> {
    let Some(CallStack {
        availability: DataAvailability::Captured,
        frames,
        ..
    }) = call_stack
    else {
        return Ok(());
    };
    let nodes: Vec<_> = frames
        .iter()
        .map(|frame| stack_frame_node(evidence.run_id(), evidence.sequence(), frame))
        .collect();
    for (position, node) in nodes.iter().enumerate() {
        push_correlation(
            visitor,
            evidence,
            &format!("stack-frame-{position}"),
            "has_stack_frame",
            GraphNodeRef::Evidence(evidence.evidence_id().clone()),
            node.clone(),
        )?;
    }
    for (position, pair) in nodes.windows(2).enumerate() {
        push_correlation(
            visitor,
            evidence,
            &format!("stack-edge-{position}"),
            "called_by_frame",
            pair[0].clone(),
            pair[1].clone(),
        )?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "record_type", rename_all = "snake_case")]
pub enum TraceRecord {
    CallObservation(Box<calls::CallObservation>),
    Observation(RuntimeObservation),
    MemoryObservation(Box<MemoryObservation>),
    Lifecycle(LifecycleObservation),
    Diagnostic(Diagnostic),
    Finding(Finding),
    Hypothesis(Hypothesis),
    Correlation(Correlation),
    VerifiedStaticMapping(VerifiedStaticMapping),
    DynamicResolutionObservation(Box<DynamicResolutionObservation>),
    PermissionTransitionObservation(Box<PermissionTransitionObservation>),
    FileActivityObservation(Box<FileActivityObservation>),
    RegistryWriteObservation(Box<RegistryWriteObservation>),
    NetworkActivityObservation(Box<NetworkActivityObservation>),
    ProcessActivityObservation(Box<ProcessActivityObservation>),
}

pub const MANAGED_CAPTURE_PROVENANCE_VERSION: u32 = 2;
pub const LEGACY_MANAGED_CAPTURE_PROVENANCE_VERSION: u32 = 1;
pub const MAX_MANAGED_CAPTURE_PROVENANCE_BYTES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedCaptureOutcome {
    Succeeded,
    Failed,
    Cancelled,
    Interrupted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedCaptureFailureClass {
    None,
    Startup,
    Readiness,
    Runtime,
    Protocol,
    TargetCrash,
    Cleanup,
    Timeout,
    Cancellation,
    Delivery,
    Spool,
    Evidence,
    Ingestion,
    Interruption,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedCaptureFailureSource {
    NodeAdapter,
    SensorControl,
    Target,
    HubDelivery,
    HubIngestion,
    NodeSpool,
    HubEvidence,
    Cancellation,
    Recovery,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedCaptureTerminal {
    pub outcome: ManagedCaptureOutcome,
    pub classification: ManagedCaptureFailureClass,
    pub source: ManagedCaptureFailureSource,
    pub reported_at_unix: i64,
    pub accepted_evidence: bool,
    pub backend_ready: bool,
    pub final_sequence: Option<u64>,
    pub delivery_drained: bool,
    pub cleanup_confirmed: bool,
    /// Present for product captures once target binding was accepted. Generic
    /// and pre-binding legacy outcomes omit this bounded versioned proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_capture_proof: Option<ManagedProductCaptureProof>,
    pub diagnostics: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedProductTerminalStatusUnavailableReason {
    ProofNotReceived,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedProductObservationEpochUnavailableReason {
    NotAccepted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedProductTargetOwner {
    BridgeSpawnedTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedLinuxPidfdStatusState {
    Known,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedLinuxPidfdStatusProvenance {
    ObservedBeforeCleanupIntent,
    ObservedAfterCleanupIntent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedLinuxPidfdAuthority {
    PidfdGetInfo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedLinuxPidfdBinding {
    ExactTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedLinuxPidfdQueryCategory {
    Ok,
    AbiUnsupported,
    Unsupported,
    InvalidRequest,
    Permission,
    IoctlError,
    InvalidResponse,
    MissingExit,
    InvalidWaitStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedLinuxPidfdStatusKind {
    Exited,
    Signaled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedLinuxPidfdUnavailableReason {
    AbiUnsupported,
    Unsupported,
    InvalidRequest,
    Permission,
    IoctlError,
    InvalidResponse,
    MissingExit,
    InvalidWaitStatus,
    UnstableStatus,
    PidfdMissingPollin,
    PidfdMissingHup,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedProductTargetBindingProof {
    pub pid: u32,
    pub ppid: u32,
    pub start_time: u64,
    pub target_sha256: String,
    pub binding_token_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedProductObservationEpochProof {
    pub binding_token_sha256: String,
    pub epoch_token_sha256: String,
    pub sensor_ack_sha256: String,
    /// Records whether the epoch ACK was accepted before the Bridge explicitly resumed the target.
    pub accepted_before_resume: bool,
}

/// Durable checkpoint recorded atomically with product backend readiness.
/// It contains only facts accepted by the Supervisor before target resume;
/// terminal status and cleanup are intentionally absent until completion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedProductReadinessProof {
    pub schema_version: u32,
    pub target_binding: ManagedProductTargetBindingProof,
    pub observation_epoch: ManagedProductObservationEpochProof,
}

impl ManagedProductReadinessProof {
    pub const VERSION: u32 = 1;

    pub fn validate(&self) -> Result<(), String> {
        let valid_digest =
            |value: &str| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit());
        if self.schema_version != Self::VERSION
            || self.target_binding.pid == 0
            || self.target_binding.ppid == 0
            || self.target_binding.start_time == 0
            || !valid_digest(&self.target_binding.target_sha256)
            || !valid_digest(&self.target_binding.binding_token_sha256)
            || self.observation_epoch.binding_token_sha256
                != self.target_binding.binding_token_sha256
            || !valid_digest(&self.observation_epoch.epoch_token_sha256)
            || !valid_digest(&self.observation_epoch.sensor_ack_sha256)
            || !self.observation_epoch.accepted_before_resume
        {
            return Err("invalid bounded product readiness proof".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedProductCleanupProvenance {
    pub target_owner: ManagedProductTargetOwner,
    pub target_exit_confirmed: bool,
    pub cleanup_confirmed: bool,
}

/// Linux-only bounded proof details. Linux pidfd ABI fields stay contained in
/// this platform-specific subrecord, not in common capture semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedLinuxPidfdStatusProof {
    pub schema_version: u32,
    pub state: ManagedLinuxPidfdStatusState,
    pub provenance: ManagedLinuxPidfdStatusProvenance,
    pub authority: ManagedLinuxPidfdAuthority,
    pub pidfd_binding: ManagedLinuxPidfdBinding,
    pub pid: u32,
    pub ppid: u32,
    pub start_time: u64,
    pub pollin_observed: bool,
    pub pollhup_observed: bool,
    pub query_count: usize,
    pub queries_stable: bool,
    pub requested_mask: u64,
    pub query_categories: Vec<ManagedLinuxPidfdQueryCategory>,
    pub returned_masks: Vec<Option<u64>>,
    pub raw_statuses: Vec<Option<i32>>,
    pub kind: Option<ManagedLinuxPidfdStatusKind>,
    pub exit_code: Option<u8>,
    pub signal: Option<u8>,
    pub core_dumped: Option<bool>,
    pub unavailable_reason: Option<ManagedLinuxPidfdUnavailableReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedProductCaptureProof {
    pub schema_version: u32,
    pub target_binding: ManagedProductTargetBindingProof,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_epoch: Option<ManagedProductObservationEpochProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_epoch_unavailable_reason:
        Option<ManagedProductObservationEpochUnavailableReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_status: Option<ManagedLinuxPidfdStatusProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_status_unavailable_reason: Option<ManagedProductTerminalStatusUnavailableReason>,
    pub cleanup: ManagedProductCleanupProvenance,
}

impl ManagedProductCaptureProof {
    pub const VERSION: u32 = 1;

    pub fn validate(&self) -> Result<(), String> {
        let valid_digest =
            |value: &str| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit());
        let binding = &self.target_binding;
        if self.schema_version != Self::VERSION
            || binding.pid == 0
            || binding.ppid == 0
            || binding.start_time == 0
            || !valid_digest(&binding.target_sha256)
            || !valid_digest(&binding.binding_token_sha256)
            || self.observation_epoch.is_some()
                == self.observation_epoch_unavailable_reason.is_some()
            || self.terminal_status.is_some() == self.terminal_status_unavailable_reason.is_some()
        {
            return Err("invalid bounded managed product binding or epoch proof".into());
        }
        if let Some(epoch) = &self.observation_epoch {
            if epoch.binding_token_sha256 != binding.binding_token_sha256
                || !valid_digest(&epoch.epoch_token_sha256)
                || !valid_digest(&epoch.sensor_ack_sha256)
                || !epoch.accepted_before_resume
            {
                return Err("invalid managed product observation-epoch acceptance proof".into());
            }
        }
        if let Some(status) = &self.terminal_status {
            status.validate(binding)?;
        }
        if self.cleanup.target_owner != ManagedProductTargetOwner::BridgeSpawnedTarget
            || (self.cleanup.cleanup_confirmed && !self.cleanup.target_exit_confirmed)
            || self.terminal_status.as_ref().is_some_and(|status| {
                status.state == ManagedLinuxPidfdStatusState::Known
                    && !self.cleanup.target_exit_confirmed
            })
        {
            return Err("inconsistent managed product target cleanup proof".into());
        }
        Ok(())
    }
}

impl ManagedLinuxPidfdStatusProof {
    fn validate(&self, binding: &ManagedProductTargetBindingProof) -> Result<(), String> {
        const EXIT_MASK: u64 = 1 << 3;
        let arrays_match = self.query_count <= 2
            && self.query_categories.len() == self.query_count
            && self.returned_masks.len() == self.query_count
            && self.raw_statuses.len() == self.query_count;
        if self.schema_version != 1
            || self.authority != ManagedLinuxPidfdAuthority::PidfdGetInfo
            || self.pidfd_binding != ManagedLinuxPidfdBinding::ExactTarget
            || (self.pid, self.ppid, self.start_time)
                != (binding.pid, binding.ppid, binding.start_time)
            || self.requested_mask != EXIT_MASK
            || !arrays_match
        {
            return Err("invalid bounded Linux pidfd terminal-status proof".into());
        }
        if self.state == ManagedLinuxPidfdStatusState::Unavailable {
            let reason = self
                .unavailable_reason
                .ok_or("unavailable pidfd status proof has no bounded reason")?;
            let reason_category = pidfd_unavailable_category(reason);
            let queries_stable = self.query_count == 2
                && self.query_categories[0] == self.query_categories[1]
                && self.returned_masks[0] == self.returned_masks[1]
                && self.raw_statuses[0] == self.raw_statuses[1];
            let queries_well_formed = (0..self.query_count).all(|index| {
                let category = self.query_categories[index];
                let mask = self.returned_masks[index];
                let raw = self.raw_statuses[index];
                match category {
                    ManagedLinuxPidfdQueryCategory::Ok => {
                        mask.is_some_and(|value| value & EXIT_MASK != 0)
                            && raw.is_some_and(valid_linux_wait_status)
                    }
                    ManagedLinuxPidfdQueryCategory::MissingExit => {
                        mask.is_some_and(|value| value & EXIT_MASK == 0) && raw.is_some()
                    }
                    ManagedLinuxPidfdQueryCategory::InvalidWaitStatus => {
                        mask.is_some_and(|value| value & EXIT_MASK != 0)
                            && raw.is_some_and(|value| !valid_linux_wait_status(value))
                    }
                    ManagedLinuxPidfdQueryCategory::AbiUnsupported
                    | ManagedLinuxPidfdQueryCategory::Unsupported
                    | ManagedLinuxPidfdQueryCategory::InvalidRequest
                    | ManagedLinuxPidfdQueryCategory::Permission
                    | ManagedLinuxPidfdQueryCategory::IoctlError
                    | ManagedLinuxPidfdQueryCategory::InvalidResponse => {
                        mask.is_none() && raw.is_none()
                    }
                }
            });
            let queries_valid = match self.query_count {
                0 => {
                    self.query_categories.is_empty()
                        && self.returned_masks.is_empty()
                        && self.raw_statuses.is_empty()
                        && !self.queries_stable
                        && match reason {
                            ManagedLinuxPidfdUnavailableReason::PidfdMissingPollin => {
                                !self.pollin_observed
                            }
                            ManagedLinuxPidfdUnavailableReason::PidfdMissingHup => {
                                self.pollin_observed && !self.pollhup_observed
                            }
                            _ => false,
                        }
                }
                2 => {
                    self.pollin_observed
                        && self.pollhup_observed
                        && queries_well_formed
                        && self.queries_stable == queries_stable
                        && if queries_stable {
                            reason_category == Some(self.query_categories[0])
                        } else {
                            reason == ManagedLinuxPidfdUnavailableReason::UnstableStatus
                        }
                }
                _ => false,
            };
            if !queries_valid
                || self.kind.is_some()
                || self.exit_code.is_some()
                || self.signal.is_some()
                || self.core_dumped.is_some()
            {
                return Err("inconsistent unavailable Linux pidfd status proof".into());
            }
            return Ok(());
        }
        if self.state != ManagedLinuxPidfdStatusState::Known
            || !self.pollin_observed
            || !self.pollhup_observed
            || self.query_count != 2
            || !self.queries_stable
            || self.query_categories
                != [
                    ManagedLinuxPidfdQueryCategory::Ok,
                    ManagedLinuxPidfdQueryCategory::Ok,
                ]
            || self
                .returned_masks
                .iter()
                .any(|mask| mask.is_none_or(|value| value & EXIT_MASK == 0))
            || self.returned_masks[0] != self.returned_masks[1]
            || self.raw_statuses[0].is_none()
            || self.raw_statuses[0] != self.raw_statuses[1]
            || self.unavailable_reason.is_some()
        {
            return Err("inconsistent known Linux pidfd status proof".into());
        }
        let status = self.raw_statuses[0].unwrap_or_default();
        let decoded = decode_linux_wait_status(status);
        if decoded.is_none()
            || self.kind != decoded.map(|value| value.kind)
            || self.exit_code != decoded.and_then(|value| value.exit_code)
            || self.signal != decoded.and_then(|value| value.signal)
            || self.core_dumped != decoded.and_then(|value| value.core_dumped)
        {
            return Err("Linux pidfd wait status does not match decoded terminal facts".into());
        }
        Ok(())
    }
}

fn pidfd_unavailable_category(
    reason: ManagedLinuxPidfdUnavailableReason,
) -> Option<ManagedLinuxPidfdQueryCategory> {
    Some(match reason {
        ManagedLinuxPidfdUnavailableReason::AbiUnsupported => {
            ManagedLinuxPidfdQueryCategory::AbiUnsupported
        }
        ManagedLinuxPidfdUnavailableReason::Unsupported => {
            ManagedLinuxPidfdQueryCategory::Unsupported
        }
        ManagedLinuxPidfdUnavailableReason::InvalidRequest => {
            ManagedLinuxPidfdQueryCategory::InvalidRequest
        }
        ManagedLinuxPidfdUnavailableReason::Permission => {
            ManagedLinuxPidfdQueryCategory::Permission
        }
        ManagedLinuxPidfdUnavailableReason::IoctlError => {
            ManagedLinuxPidfdQueryCategory::IoctlError
        }
        ManagedLinuxPidfdUnavailableReason::InvalidResponse => {
            ManagedLinuxPidfdQueryCategory::InvalidResponse
        }
        ManagedLinuxPidfdUnavailableReason::MissingExit => {
            ManagedLinuxPidfdQueryCategory::MissingExit
        }
        ManagedLinuxPidfdUnavailableReason::InvalidWaitStatus => {
            ManagedLinuxPidfdQueryCategory::InvalidWaitStatus
        }
        ManagedLinuxPidfdUnavailableReason::UnstableStatus
        | ManagedLinuxPidfdUnavailableReason::PidfdMissingPollin
        | ManagedLinuxPidfdUnavailableReason::PidfdMissingHup => return None,
    })
}

fn valid_linux_wait_status(status: i32) -> bool {
    (0..=0xffff).contains(&status) && decode_linux_wait_status(status).is_some()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DecodedLinuxWaitStatus {
    kind: ManagedLinuxPidfdStatusKind,
    exit_code: Option<u8>,
    signal: Option<u8>,
    core_dumped: Option<bool>,
}

fn decode_linux_wait_status(status: i32) -> Option<DecodedLinuxWaitStatus> {
    if !(0..=0xffff).contains(&status) {
        return None;
    }
    if status & 0x7f == 0 {
        if status & 0x80 != 0 {
            return None;
        }
        return Some(DecodedLinuxWaitStatus {
            kind: ManagedLinuxPidfdStatusKind::Exited,
            exit_code: Some(((status >> 8) & 0xff) as u8),
            signal: None,
            core_dumped: None,
        });
    }
    let signal = status & 0x7f;
    if signal == 0x7f || signal >= 65 || status & 0xff00 != 0 {
        return None;
    }
    Some(DecodedLinuxWaitStatus {
        kind: ManagedLinuxPidfdStatusKind::Signaled,
        exit_code: None,
        signal: Some(signal as u8),
        core_dumped: Some(status & 0x80 != 0),
    })
}

/// Portable, non-secret identity facts for a managed selected-calls Run.
/// Literal argv and Node-local paths are deliberately omitted; their immutable
/// request is bound by `request_sha256` and the Run assignment fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedProductCaptureIdentity {
    pub schema_version: u32,
    pub profile_name: String,
    pub profile_version: u32,
    pub profile_definition_sha256: String,
    pub export_name: String,
    pub abi: capture_profile::ProductTargetAbi,
    pub request_sha256: String,
    pub descriptor_sha256: String,
}

impl ManagedProductCaptureIdentity {
    pub const VERSION: u32 = 1;

    pub fn validate(&self) -> Result<(), String> {
        let profile = capture_profile::SelectedCallsProfile::builtin();
        let selector = capture_profile::MainExportSelector::new(self.export_name.clone());
        let valid_digest =
            |value: &str| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit());
        if self.schema_version != Self::VERSION
            || self.profile_name != profile.name()
            || self.profile_version != profile.version()
            || self.profile_definition_sha256 != profile.definition_sha256()
            || selector.is_err()
            || self.abi != capture_profile::ProductTargetAbi::Sysv64U64U32
            || !valid_digest(&self.request_sha256)
            || !valid_digest(&self.descriptor_sha256)
        {
            return Err("invalid bounded managed product identity".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedCaptureProvenance {
    pub schema_version: u32,
    pub node_id: String,
    pub run_id: String,
    pub assignment_fingerprint: String,
    pub plan_sha256: String,
    pub requested_target: String,
    pub requested_capabilities: Vec<String>,
    pub enabled_capabilities: Vec<String>,
    pub unavailable_capabilities: Vec<String>,
    pub requested_limits: CapturePlanLimits,
    pub effective_limits: CapturePlanLimits,
    pub capture_truth: CapturePlanTruth,
    pub adapter_kind: CaptureAdapterKind,
    pub adapter_version: String,
    pub collector_version: String,
    pub collector_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_version: Option<String>,
    pub node_platform: NodePlatform,
    pub node_architecture: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_platform: Option<NodePlatform>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_identity: Option<ManagedProductCaptureIdentity>,
    pub accepted_through_sequence: u64,
    pub terminal_outcome: ManagedCaptureTerminal,
}

impl ManagedCaptureProvenance {
    pub fn validate(&self) -> Result<(), String> {
        let valid_digest =
            |value: &str| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit());
        let valid_names = |values: &[String]| {
            values.len() <= MAX_CAPTURE_PLAN_FEATURES
                && values.iter().all(|value| {
                    !value.trim().is_empty() && value.len() <= MAX_CAPTURE_PLAN_NAME_BYTES
                })
                && values.windows(2).all(|pair| pair[0] < pair[1])
        };
        let valid_limits = |limits: &CapturePlanLimits| {
            limits.string_bytes > 0
                && limits.string_bytes <= MAX_CAPTURE_PLAN_STRING_BYTES
                && limits.memory_bytes > 0
                && limits.memory_bytes <= MAX_CAPTURE_PLAN_MEMORY_BYTES
                && limits.stack_frames > 0
                && limits.stack_frames <= MAX_CAPTURE_PLAN_STACK_FRAMES
                && limits.timeout_seconds > 0
                && limits.timeout_seconds <= MAX_CAPTURE_PLAN_TIMEOUT_SECONDS
        };
        let terminal = &self.terminal_outcome;
        if !matches!(
            self.schema_version,
            MANAGED_CAPTURE_PROVENANCE_VERSION | LEGACY_MANAGED_CAPTURE_PROVENANCE_VERSION
        ) || self.node_id.trim().is_empty()
            || self.node_id.len() > 256
            || self.run_id.trim().is_empty()
            || self.run_id.len() > 256
            || !valid_digest(&self.assignment_fingerprint)
            || !valid_digest(&self.plan_sha256)
            || self.requested_target.trim().is_empty()
            || self.requested_target.len() > MAX_CAPTURE_PLAN_NAME_BYTES
            || !valid_names(&self.requested_capabilities)
            || !valid_names(&self.enabled_capabilities)
            || !valid_names(&self.unavailable_capabilities)
            || self
                .enabled_capabilities
                .iter()
                .any(|name| !self.requested_capabilities.contains(name))
            || self
                .unavailable_capabilities
                .iter()
                .any(|name| !self.requested_capabilities.contains(name))
            || self
                .enabled_capabilities
                .iter()
                .any(|name| self.unavailable_capabilities.contains(name))
            || !valid_limits(&self.requested_limits)
            || !valid_limits(&self.effective_limits)
            || self.capture_truth.validate().is_err()
            || self.capture_truth.requested_limits != self.requested_limits
            || self.capture_truth.effective_limits != self.effective_limits
            || self.capture_truth.adapter_kind != self.adapter_kind
            || self.capture_truth.adapter_version != self.adapter_version
            || self.capture_truth.collector_version != self.collector_version
            || self.capture_truth.collector_sha256 != self.collector_sha256
            || self.capture_truth.runtime_version != self.runtime_version
            || self.capture_truth.node_platform != self.node_platform
            || self.capture_truth.node_architecture != self.node_architecture
            || self.capture_truth.target_platform != self.target_platform
            || self.capture_truth.target_architecture != self.target_architecture
            || self.capture_truth.target_sha256 != self.target_sha256
            || self.requested_capabilities
                != self
                    .capture_truth
                    .features
                    .iter()
                    .filter(|feature| feature.requested)
                    .map(|feature| feature.name.clone())
                    .collect::<Vec<_>>()
            || self.enabled_capabilities
                != self
                    .capture_truth
                    .features
                    .iter()
                    .filter(|feature| feature.enabled)
                    .map(|feature| feature.name.clone())
                    .collect::<Vec<_>>()
            || self.unavailable_capabilities
                != self
                    .capture_truth
                    .features
                    .iter()
                    .filter(|feature| feature.requested && !feature.available)
                    .map(|feature| feature.name.clone())
                    .collect::<Vec<_>>()
            || self.effective_limits.string_bytes > self.requested_limits.string_bytes
            || self.effective_limits.memory_bytes > self.requested_limits.memory_bytes
            || self.effective_limits.stack_frames > self.requested_limits.stack_frames
            || self.effective_limits.timeout_seconds > self.requested_limits.timeout_seconds
            || self.adapter_version.trim().is_empty()
            || self.adapter_version.len() > MAX_CAPTURE_PLAN_NAME_BYTES
            || self.collector_version.trim().is_empty()
            || self.collector_version.len() > MAX_CAPTURE_PLAN_NAME_BYTES
            || !valid_digest(&self.collector_sha256)
            || self.runtime_version.as_ref().is_some_and(|value| {
                value.trim().is_empty() || value.len() > MAX_CAPTURE_PLAN_NAME_BYTES
            })
            || self.node_architecture.trim().is_empty()
            || self.node_architecture.len() > MAX_CAPTURE_PLAN_NAME_BYTES
            || self.target_architecture.as_ref().is_some_and(|value| {
                value.trim().is_empty() || value.len() > MAX_CAPTURE_PLAN_NAME_BYTES
            })
            || self
                .target_sha256
                .as_ref()
                .is_some_and(|value| !valid_digest(value))
            || self
                .product_identity
                .as_ref()
                .is_some_and(|identity| identity.validate().is_err())
            || (self.product_identity.is_none() && terminal.product_capture_proof.is_some())
            || (terminal.product_capture_proof.is_some()
                && self.schema_version < MANAGED_CAPTURE_PROVENANCE_VERSION)
            || (self.target_platform.is_some() != self.target_architecture.is_some())
            || (self.target_platform.is_some() != self.target_sha256.is_some())
            || terminal.reported_at_unix <= 0
            || terminal.diagnostics.len() > MAX_MANAGED_CAPTURE_PROVENANCE_BYTES
            || terminal
                .diagnostics
                .chars()
                .any(|character| character == '\0')
            || terminal.final_sequence.is_some_and(|value| value == 0)
            || (terminal.delivery_drained && terminal.final_sequence.is_none())
            || (terminal.delivery_drained
                && terminal.final_sequence != Some(self.accepted_through_sequence))
        {
            return Err("invalid bounded managed capture provenance".into());
        }
        if self.product_identity.is_some() {
            let required = ["calls.selected", "modules.lifecycle"];
            if self.requested_target != capture_profile::SELECTED_CALLS_PROFILE_NAME
                || !self
                    .requested_capabilities
                    .iter()
                    .map(String::as_str)
                    .eq(required)
                || !self
                    .enabled_capabilities
                    .iter()
                    .map(String::as_str)
                    .eq(required)
                || !self.unavailable_capabilities.is_empty()
                || self.target_platform != Some(NodePlatform::Linux)
                || self.target_architecture.as_deref() != Some("x86_64")
                || self.target_sha256.is_none()
                || self.capture_truth.target_mode != CaptureTargetMode::Spawn
                || self.capture_truth.adapter_kind != CaptureAdapterKind::Frida
                || (self.schema_version >= MANAGED_CAPTURE_PROVENANCE_VERSION
                    && !self
                        .capture_truth
                        .node_capability_requirements
                        .iter()
                        .any(|requirement| {
                            requirement.name == NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS
                                && requirement.available
                        }))
            {
                return Err(
                    "managed product provenance conflicts with selected-calls truth".into(),
                );
            }
        }
        let reconstructed_plan = EffectiveCapturePlan {
            requested_capabilities: self.requested_capabilities.clone(),
            enabled_capabilities: self.enabled_capabilities.clone(),
            unavailable_capabilities: self.unavailable_capabilities.clone(),
            string_bytes: self.effective_limits.string_bytes,
            memory_bytes: self.effective_limits.memory_bytes,
            stack_frames: self.effective_limits.stack_frames,
            timeout_seconds: self.effective_limits.timeout_seconds,
            capture_truth: Some(self.capture_truth.clone()),
        };
        let reconstructed_plan_sha256 = serde_json::to_vec(&reconstructed_plan)
            .map(|encoded| sha256_hex(&encoded))
            .map_err(|_| "cannot encode managed capture plan identity")?;
        if reconstructed_plan_sha256 != self.plan_sha256 {
            return Err("managed capture provenance plan identity is inconsistent".into());
        }
        let success = terminal.outcome == ManagedCaptureOutcome::Succeeded;
        if success
            && (terminal.classification != ManagedCaptureFailureClass::None
                || !terminal.accepted_evidence
                || !terminal.backend_ready
                || terminal.final_sequence.is_none()
                || !terminal.delivery_drained
                || !terminal.cleanup_confirmed)
        {
            return Err("managed capture provenance success lacks terminal proof".into());
        }
        if self.product_identity.is_some()
            && self.schema_version >= MANAGED_CAPTURE_PROVENANCE_VERSION
        {
            if let Some(proof) = &terminal.product_capture_proof {
                proof.validate()?;
                if self.target_sha256.as_deref()
                    != Some(proof.target_binding.target_sha256.as_str())
                {
                    return Err(
                        "managed product binding target digest conflicts with provenance".into(),
                    );
                }
            }
            if success || terminal.backend_ready {
                let Some(proof) = &terminal.product_capture_proof else {
                    return Err("managed product terminal lacks durable target status proof".into());
                };
                if proof.observation_epoch.is_none() {
                    return Err(
                        "managed product backend readiness lacks accepted observation epoch proof"
                            .into(),
                    );
                }
            }
            if let Some(proof) = &terminal.product_capture_proof {
                if terminal.cleanup_confirmed != proof.cleanup.cleanup_confirmed {
                    return Err(
                        "managed product cleanup fact conflicts with terminal provenance".into(),
                    );
                }
            }
            if success {
                let Some(proof) = &terminal.product_capture_proof else {
                    return Err("managed product success lacks durable target status proof".into());
                };
                let status = proof
                    .terminal_status
                    .as_ref()
                    .ok_or("managed product success lacks Linux terminal status proof")?;
                if status.state != ManagedLinuxPidfdStatusState::Known
                    || status.kind != Some(ManagedLinuxPidfdStatusKind::Exited)
                    || status.exit_code.is_none()
                    || !proof.cleanup.target_exit_confirmed
                    || !proof.cleanup.cleanup_confirmed
                {
                    return Err("managed product success lacks a clean exact target exit".into());
                }
            }
        }
        if !success && terminal.classification == ManagedCaptureFailureClass::None {
            return Err("managed capture provenance failure lacks a classification".into());
        }
        if terminal.outcome == ManagedCaptureOutcome::Cancelled
            && (terminal.classification != ManagedCaptureFailureClass::Cancellation
                || terminal.source != ManagedCaptureFailureSource::Cancellation
                || !terminal.cleanup_confirmed)
        {
            return Err("managed capture provenance cancellation is inconsistent".into());
        }
        if terminal.outcome == ManagedCaptureOutcome::Interrupted
            && (terminal.classification != ManagedCaptureFailureClass::Interruption
                || !matches!(
                    terminal.source,
                    ManagedCaptureFailureSource::NodeAdapter
                        | ManagedCaptureFailureSource::Recovery
                        | ManagedCaptureFailureSource::HubEvidence
                ))
        {
            return Err("managed capture provenance interruption is inconsistent".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunManifest {
    pub schema_version: u32,
    pub protocol_version: u32,
    pub run_id: String,
    pub created_at: String,
    pub completed: bool,
    pub target_path: String,
    pub target_sha256: String,
    pub collector: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_capture: Option<ManagedCaptureProvenance>,
    pub modules: Vec<ModuleInfo>,
    pub observation_count: u64,
    pub diagnostic_count: u64,
    #[serde(default)]
    pub lifecycle_count: u64,
    #[serde(default)]
    pub finding_count: u64,
    #[serde(default)]
    pub hypothesis_count: u64,
    #[serde(default)]
    pub correlation_count: u64,
    #[serde(default)]
    pub static_mapping_count: u64,
    #[serde(default)]
    pub dynamic_resolution_count: u64,
    #[serde(default)]
    pub permission_transition_count: u64,
    #[serde(default)]
    pub file_activity_count: u64,
    #[serde(default)]
    pub registry_write_count: u64,
    #[serde(default)]
    pub network_activity_count: u64,
    #[serde(default)]
    pub process_activity_count: u64,
}

impl RunManifest {
    pub fn new(
        run_id: String,
        created_at: String,
        target_path: String,
        target_sha256: String,
    ) -> Self {
        Self {
            schema_version: TRACE_SCHEMA_VERSION,
            protocol_version: COLLECTOR_PROTOCOL_VERSION,
            run_id,
            created_at,
            completed: false,
            target_path,
            target_sha256,
            collector: "frida".to_owned(),
            managed_capture: None,
            modules: Vec::new(),
            observation_count: 0,
            diagnostic_count: 0,
            lifecycle_count: 0,
            finding_count: 0,
            hypothesis_count: 0,
            correlation_count: 0,
            static_mapping_count: 0,
            dynamic_resolution_count: 0,
            permission_transition_count: 0,
            file_activity_count: 0,
            registry_write_count: 0,
            network_activity_count: 0,
            process_activity_count: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhidraExport {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call_observations: Vec<calls::CallObservation>,
    pub export_version: u32,
    pub manifest: RunManifest,
    pub observations: Vec<RuntimeObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memory_observations: Vec<MemoryObservation>,
    pub diagnostics: Vec<Diagnostic>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lifecycle: Vec<LifecycleObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hypotheses: Vec<Hypothesis>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub correlations: Vec<Correlation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_mappings: Vec<VerifiedStaticMapping>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_resolutions: Vec<DynamicResolutionObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permission_transitions: Vec<PermissionTransitionObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_activities: Vec<FileActivityObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registry_writes: Vec<RegistryWriteObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_activities: Vec<NetworkActivityObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_activities: Vec<ProcessActivityObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticModuleIdentity {
    pub name: String,
    pub size: u64,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleMatch {
    ExactSha256,
    WeakNameAndSize,
    Mismatch,
}

pub fn match_module(recorded: &ModuleInfo, candidate: &StaticModuleIdentity) -> ModuleMatch {
    match (&recorded.sha256, &candidate.sha256) {
        (Some(expected), Some(actual)) if expected.eq_ignore_ascii_case(actual) => {
            ModuleMatch::ExactSha256
        }
        (Some(_), Some(_)) => ModuleMatch::Mismatch,
        _ if recorded.name.eq_ignore_ascii_case(&candidate.name)
            && recorded.size == candidate.size =>
        {
            ModuleMatch::WeakNameAndSize
        }
        _ => ModuleMatch::Mismatch,
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// Hash a reader in bounded memory, refusing input after `max_bytes`.
pub fn sha256_reader_hex(reader: &mut impl Read, max_bytes: u64) -> io::Result<(String, u64)> {
    let mut digest = Sha256::new();
    let mut total = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total = total.checked_add(count as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "SHA-256 input size overflow")
        })?;
        if total > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SHA-256 input exceeded its size limit",
            ));
        }
        digest.update(&buffer[..count]);
    }
    let mut output = String::with_capacity(64);
    for byte in digest.finalize() {
        use fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    Ok((output, total))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceLoadLimits {
    pub max_manifest_bytes: usize,
    pub max_record_bytes: usize,
    pub max_events_bytes: usize,
    pub max_records: usize,
}

impl Default for TraceLoadLimits {
    fn default() -> Self {
        Self {
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
            max_record_bytes: DEFAULT_MAX_RECORD_BYTES,
            max_events_bytes: DEFAULT_MAX_EVENTS_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
        }
    }
}

struct LimitedBuffer {
    bytes: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl LimitedBuffer {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(limit.min(8192)),
            limit,
            exceeded: false,
        }
    }
}

impl Write for LimitedBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let remaining = self.limit.saturating_sub(self.bytes.len());
        if bytes.len() > remaining {
            self.exceeded = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "serialized trace input exceeds its configured limit",
            ));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceLoadResource {
    ManifestBytes,
    RecordBytes,
    EventsBytes,
    RecordCount,
}

impl fmt::Display for TraceLoadResource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ManifestBytes => "manifest bytes",
            Self::RecordBytes => "JSONL record bytes",
            Self::EventsBytes => "events input bytes",
            Self::RecordCount => "decoded record count",
        })
    }
}

#[derive(Debug, Error)]
pub enum TraceError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("JSON error at {path}: {source}")]
    Json {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("invalid JSONL record {line} at {path}: {source}")]
    JsonLine {
        path: PathBuf,
        line: usize,
        #[source]
        source: serde_json::Error,
    },
    #[error("trace load limit exceeded for {resource} at {path}{line}: limit {limit}")]
    LoadLimit {
        path: PathBuf,
        line: String,
        resource: TraceLoadResource,
        limit: usize,
    },
    #[error("invalid UTF-8 JSONL record {line} at {path}: {source}")]
    Utf8Line {
        path: PathBuf,
        line: usize,
        #[source]
        source: std::str::Utf8Error,
    },
    #[error("trace bundle already exists: {0}")]
    AlreadyExists(PathBuf),
    #[error("trace integrity error: {0}")]
    Integrity(String),
}

fn io_error(path: &Path, source: io::Error) -> TraceError {
    TraceError::Io {
        path: path.to_owned(),
        source,
    }
}

fn read_bounded_file(
    path: &Path,
    limit: usize,
    resource: TraceLoadResource,
) -> Result<Vec<u8>, TraceError> {
    let file = File::open(path).map_err(|error| io_error(path, error))?;
    read_bounded_file_from(file, path, limit, resource).map(|(bytes, _)| bytes)
}

fn read_bounded_file_from(
    mut file: File,
    path: &Path,
    limit: usize,
    resource: TraceLoadResource,
) -> Result<(Vec<u8>, [u8; 32]), TraceError> {
    let metadata = file.metadata().map_err(|error| io_error(path, error))?;
    if !metadata.is_file() {
        return Err(io_error(
            path,
            io::Error::new(io::ErrorKind::InvalidData, "input is not a regular file"),
        ));
    }
    if metadata.len() > limit as u64 {
        return Err(TraceError::LoadLimit {
            path: path.to_owned(),
            line: String::new(),
            resource,
            limit,
        });
    }
    let mut bytes = Vec::with_capacity(limit.saturating_add(1));
    Read::by_ref(&mut file)
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| io_error(path, error))?;
    if bytes.len() > limit {
        return Err(TraceError::LoadLimit {
            path: path.to_owned(),
            line: String::new(),
            resource,
            limit,
        });
    }
    let digest = Sha256::digest(&bytes).into();
    Ok((bytes, digest))
}

fn read_bounded_records(
    file: File,
    path: &Path,
    limits: TraceLoadLimits,
) -> Result<Vec<TraceRecord>, TraceError> {
    read_bounded_records_with_digest(file, path, limits).map(|(records, _)| records)
}

fn read_bounded_records_with_digest(
    file: File,
    path: &Path,
    limits: TraceLoadLimits,
) -> Result<(Vec<TraceRecord>, [u8; 32]), TraceError> {
    let metadata = file.metadata().map_err(|error| io_error(path, error))?;
    if !metadata.is_file() {
        return Err(io_error(
            path,
            io::Error::new(io::ErrorKind::InvalidData, "input is not a regular file"),
        ));
    }
    let mut reader = io::BufReader::new(file);
    let mut chunk = [0u8; 8192];
    let mut line = Vec::new();
    let mut line_number = 1usize;
    let mut total = 0usize;
    let mut records = Vec::new();
    let mut hash = Sha256::new();
    loop {
        let read = reader
            .read(&mut chunk)
            .map_err(|error| io_error(path, error))?;
        if read == 0 {
            break;
        }
        hash.update(&chunk[..read]);
        for byte in &chunk[..read] {
            total = total.saturating_add(1);
            if total > limits.max_events_bytes {
                return Err(TraceError::LoadLimit {
                    path: path.to_owned(),
                    line: format!(" at line {line_number}"),
                    resource: TraceLoadResource::EventsBytes,
                    limit: limits.max_events_bytes,
                });
            }
            if *byte == b'\n' {
                decode_record_line(path, line_number, &mut line, &mut records, limits)?;
                line_number += 1;
            } else {
                if line.len() == limits.max_record_bytes {
                    return Err(TraceError::LoadLimit {
                        path: path.to_owned(),
                        line: format!(" at line {line_number}"),
                        resource: TraceLoadResource::RecordBytes,
                        limit: limits.max_record_bytes,
                    });
                }
                line.push(*byte);
            }
        }
    }
    if !line.is_empty() {
        decode_record_line(path, line_number, &mut line, &mut records, limits)?;
    }
    Ok((records, hash.finalize().into()))
}

fn decode_record_line(
    path: &Path,
    line_number: usize,
    line: &mut Vec<u8>,
    records: &mut Vec<TraceRecord>,
    limits: TraceLoadLimits,
) -> Result<(), TraceError> {
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if !line.iter().all(u8::is_ascii_whitespace) {
        if records.len() == limits.max_records {
            return Err(TraceError::LoadLimit {
                path: path.to_owned(),
                line: format!(" at line {line_number}"),
                resource: TraceLoadResource::RecordCount,
                limit: limits.max_records,
            });
        }
        let text = std::str::from_utf8(line).map_err(|source| TraceError::Utf8Line {
            path: path.to_owned(),
            line: line_number,
            source,
        })?;
        let record = serde_json::from_str(text).map_err(|source| TraceError::JsonLine {
            path: path.to_owned(),
            line: line_number,
            source,
        })?;
        records.push(record);
    }
    line.clear();
    Ok(())
}

#[derive(Clone, Copy)]
enum ModuleDedupe {
    Exact,
    ModuleId,
    ModuleIdAndBase,
}

#[derive(Default)]
struct ModuleInventoryProjection {
    modules: Vec<ModuleInfo>,
    exact_keys: HashSet<(String, String, String, u64, u64, Option<String>)>,
    module_ids: HashSet<String>,
    module_bases: HashSet<(String, u64)>,
}

impl ModuleInventoryProjection {
    fn is_present(&self, module: &ModuleInfo, dedupe: ModuleDedupe) -> bool {
        match dedupe {
            ModuleDedupe::Exact => self.exact_keys.contains(&module_exact_key(module)),
            ModuleDedupe::ModuleId => self.module_ids.contains(&module.module_id),
            ModuleDedupe::ModuleIdAndBase => self
                .module_bases
                .contains(&(module.module_id.clone(), module.base_address.0)),
        }
    }

    fn add(&mut self, module: &ModuleInfo, dedupe: ModuleDedupe) {
        if !self.is_present(module, dedupe) {
            self.modules.push(module.clone());
            self.exact_keys.insert(module_exact_key(module));
            self.module_ids.insert(module.module_id.clone());
            self.module_bases
                .insert((module.module_id.clone(), module.base_address.0));
        }
    }

    fn prospective_additions(&self, record: &TraceRecord) -> Vec<ModuleInfo> {
        let mut additions = Vec::new();
        for (module, dedupe) in module_candidates(record) {
            let present = self.is_present(module, dedupe)
                || additions.iter().any(|known| match dedupe {
                    ModuleDedupe::Exact => module_exact_key(known) == module_exact_key(module),
                    ModuleDedupe::ModuleId => known.module_id == module.module_id,
                    ModuleDedupe::ModuleIdAndBase => {
                        known.module_id == module.module_id
                            && known.base_address == module.base_address
                    }
                });
            if !present {
                additions.push(module.clone());
            }
        }
        additions
    }

    fn observe(&mut self, record: &TraceRecord) {
        for (module, dedupe) in module_candidates(record) {
            self.add(module, dedupe);
        }
    }

    fn into_modules(self) -> Vec<ModuleInfo> {
        self.modules
    }
}

fn module_exact_key(module: &ModuleInfo) -> (String, String, String, u64, u64, Option<String>) {
    (
        module.module_id.clone(),
        module.name.clone(),
        module.path.clone(),
        module.base_address.0,
        module.size,
        module.sha256.clone(),
    )
}

fn module_candidates(record: &TraceRecord) -> Vec<(&ModuleInfo, ModuleDedupe)> {
    match record {
        TraceRecord::CallObservation(value) => vec![(&value.context.module, ModuleDedupe::Exact)],
        TraceRecord::Observation(value) => vec![(&value.module, ModuleDedupe::ModuleId)],
        TraceRecord::MemoryObservation(value) => vec![(&value.module, ModuleDedupe::ModuleId)],
        TraceRecord::Lifecycle(value) => match value.data.as_ref() {
            LifecycleData::ModuleLoaded { module, .. } => {
                vec![(module, ModuleDedupe::ModuleIdAndBase)]
            }
            _ => Vec::new(),
        },
        TraceRecord::DynamicResolutionObservation(value) => {
            let mut candidates = vec![(&value.resolver.module, ModuleDedupe::ModuleIdAndBase)];
            if let ResolutionResult::Resolved { module, .. } = &value.result {
                candidates.push((module, ModuleDedupe::ModuleIdAndBase));
            }
            candidates
        }
        TraceRecord::PermissionTransitionObservation(value) => {
            vec![(&value.module, ModuleDedupe::ModuleIdAndBase)]
        }
        TraceRecord::FileActivityObservation(value) => {
            vec![(&value.module, ModuleDedupe::ModuleIdAndBase)]
        }
        TraceRecord::RegistryWriteObservation(value) => {
            vec![(&value.module, ModuleDedupe::ModuleIdAndBase)]
        }
        TraceRecord::NetworkActivityObservation(value) => {
            vec![(&value.module, ModuleDedupe::ModuleIdAndBase)]
        }
        TraceRecord::ProcessActivityObservation(value) => {
            vec![(&value.module, ModuleDedupe::ModuleIdAndBase)]
        }
        TraceRecord::Diagnostic(_)
        | TraceRecord::Finding(_)
        | TraceRecord::Hypothesis(_)
        | TraceRecord::Correlation(_)
        | TraceRecord::VerifiedStaticMapping(_) => Vec::new(),
    }
}

fn manifest_count_values_mut(manifest: &mut RunManifest) -> [&mut u64; 13] {
    [
        &mut manifest.observation_count,
        &mut manifest.lifecycle_count,
        &mut manifest.diagnostic_count,
        &mut manifest.finding_count,
        &mut manifest.hypothesis_count,
        &mut manifest.correlation_count,
        &mut manifest.static_mapping_count,
        &mut manifest.dynamic_resolution_count,
        &mut manifest.permission_transition_count,
        &mut manifest.file_activity_count,
        &mut manifest.registry_write_count,
        &mut manifest.network_activity_count,
        &mut manifest.process_activity_count,
    ]
}

fn manifest_static_fields_match(left: &RunManifest, right: &RunManifest) -> bool {
    left.schema_version == right.schema_version
        && left.protocol_version == right.protocol_version
        && left.run_id == right.run_id
        && left.created_at == right.created_at
        && left.target_path == right.target_path
        && left.target_sha256 == right.target_sha256
        && left.collector == right.collector
        && left.managed_capture == right.managed_capture
}

fn manifest_count_index(record: &TraceRecord) -> Option<usize> {
    Some(match record {
        TraceRecord::CallObservation(_)
        | TraceRecord::Observation(_)
        | TraceRecord::MemoryObservation(_) => 0,
        TraceRecord::Lifecycle(_) => 1,
        TraceRecord::Diagnostic(_) => 2,
        TraceRecord::Finding(_) => 3,
        TraceRecord::Hypothesis(_) => 4,
        TraceRecord::Correlation(_) => 5,
        TraceRecord::VerifiedStaticMapping(_) => 6,
        TraceRecord::DynamicResolutionObservation(_) => 7,
        TraceRecord::PermissionTransitionObservation(_) => 8,
        TraceRecord::FileActivityObservation(_) => 9,
        TraceRecord::RegistryWriteObservation(_) => 10,
        TraceRecord::NetworkActivityObservation(_) => 11,
        TraceRecord::ProcessActivityObservation(_) => 12,
    })
}

fn decimal_digits(value: u64) -> usize {
    if value == 0 {
        1
    } else {
        value.ilog10() as usize + 1
    }
}

fn pretty_module_entry_len(
    module: &ModuleInfo,
    limit: usize,
    line_number: usize,
    path: &Path,
) -> Result<usize, TraceError> {
    let mut serialized = LimitedBuffer::new(limit);
    let serialize_result = serde_json::to_writer_pretty(&mut serialized, module);
    if serialized.exceeded {
        return Err(TraceError::LoadLimit {
            path: path.to_owned(),
            line: format!(" at line {line_number}"),
            resource: TraceLoadResource::ManifestBytes,
            limit,
        });
    }
    serialize_result.map_err(|source| TraceError::Json {
        path: path.to_owned(),
        source,
    })?;
    let lines = serialized
        .bytes
        .iter()
        .filter(|byte| **byte == b'\n')
        .count()
        + 1;
    Ok(serialized
        .bytes
        .len()
        .saturating_add(lines.saturating_mul(4)))
}

fn pretty_module_array_len(count: usize, item_bytes: usize) -> usize {
    if count == 0 {
        2
    } else {
        6usize
            .saturating_add(item_bytes)
            .saturating_add(count.saturating_sub(1).saturating_mul(2))
    }
}

/// Rebuild the manifest module list from records using the writer's
/// variant-specific, first-seen projection rules.
pub fn project_module_inventory(records: &[TraceRecord]) -> Vec<ModuleInfo> {
    let mut projection = ModuleInventoryProjection::default();
    for record in records {
        projection.observe(record);
    }
    projection.into_modules()
}

pub struct TraceBundleWriter {
    calls: calls::CallTracker,
    directory: PathBuf,
    events: BufWriter<File>,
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
    mapping_ids: HashSet<String>,
    finding_ids: HashSet<FindingId>,
    hypothesis_ids: HashSet<HypothesisId>,
    correlation_ids: HashSet<CorrelationId>,
    modules: ModuleInventoryProjection,
    evidence_ids: HashSet<EvidenceId>,
    run_id: Option<String>,
    replay_limits: Option<TraceLoadLimits>,
    events_bytes: usize,
    record_count: usize,
    manifest_base_bytes: Option<usize>,
    manifest_template: Option<RunManifest>,
    module_item_bytes: usize,
}

impl TraceBundleWriter {
    pub fn create(directory: impl AsRef<Path>) -> Result<Self, TraceError> {
        Self::create_inner(directory.as_ref(), None)
    }

    /// Create a writer that rejects records the default replay loader cannot
    /// accept, while leaving `create` compatible for existing callers.
    pub fn create_with_replay_limits(
        directory: impl AsRef<Path>,
        limits: TraceLoadLimits,
    ) -> Result<Self, TraceError> {
        Self::create_inner(directory.as_ref(), Some(limits))
    }

    fn create_inner(
        directory: &Path,
        replay_limits: Option<TraceLoadLimits>,
    ) -> Result<Self, TraceError> {
        let directory = directory.to_owned();
        if directory.exists() {
            return Err(TraceError::AlreadyExists(directory));
        }
        if let Some(parent) = directory
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;
        }
        fs::create_dir(&directory).map_err(|error| io_error(&directory, error))?;
        let events_path = directory.join(EVENTS_FILE);
        let events = File::create(&events_path).map_err(|error| io_error(&events_path, error))?;
        Ok(Self {
            directory,
            calls: calls::CallTracker::default(),
            events: BufWriter::new(events),
            observations: 0,
            diagnostics: 0,
            lifecycle: 0,
            findings: 0,
            hypotheses: 0,
            correlations: 0,
            static_mappings: 0,
            dynamic_resolutions: 0,
            permission_transitions: 0,
            file_activities: 0,
            registry_writes: 0,
            network_activities: 0,
            process_activities: 0,
            mapping_ids: HashSet::new(),
            finding_ids: HashSet::new(),
            hypothesis_ids: HashSet::new(),
            correlation_ids: HashSet::new(),
            modules: ModuleInventoryProjection::default(),
            evidence_ids: HashSet::new(),
            run_id: None,
            replay_limits,
            events_bytes: 0,
            record_count: 0,
            manifest_base_bytes: None,
            manifest_template: None,
            module_item_bytes: 0,
        })
    }

    /// Bind static manifest fields before capture so replay manifest growth is
    /// included in each record's admission decision.
    pub fn set_manifest_template(&mut self, manifest: &RunManifest) -> Result<(), TraceError> {
        let limits = self.replay_limits.ok_or_else(|| {
            TraceError::Integrity("a manifest template requires replay-limited writer mode".into())
        })?;
        if self.record_count != 0 || !self.modules.modules.is_empty() {
            return Err(TraceError::Integrity(
                "manifest template must be set before appending records".into(),
            ));
        }
        let mut base = manifest.clone();
        base.completed = false;
        base.modules.clear();
        for count in manifest_count_values_mut(&mut base) {
            *count = 0;
        }
        let mut serialized = LimitedBuffer::new(limits.max_manifest_bytes.saturating_sub(1));
        let serialize_result = serde_json::to_writer_pretty(&mut serialized, &base);
        if serialized.exceeded {
            return Err(TraceError::LoadLimit {
                path: self.directory.join(MANIFEST_FILE),
                line: String::new(),
                resource: TraceLoadResource::ManifestBytes,
                limit: limits.max_manifest_bytes,
            });
        }
        serialize_result.map_err(|source| TraceError::Json {
            path: self.directory.join(MANIFEST_FILE),
            source,
        })?;
        let size = serialized.bytes.len().saturating_add(1);
        if size > limits.max_manifest_bytes {
            return Err(TraceError::LoadLimit {
                path: self.directory.join(MANIFEST_FILE),
                line: String::new(),
                resource: TraceLoadResource::ManifestBytes,
                limit: limits.max_manifest_bytes,
            });
        }
        self.manifest_base_bytes = Some(size);
        self.manifest_template = Some(manifest.clone());
        Ok(())
    }

    pub fn append(&mut self, record: &TraceRecord) -> Result<(), TraceError> {
        validate_record_schema(record)?;
        validate_record_evidence(record, &self.evidence_ids)?;
        let record_run = record_run_id(record);
        if let Some(expected) = &self.run_id {
            if expected != record_run {
                return Err(TraceError::Integrity(format!(
                    "record belongs to run {record_run}, expected {expected}"
                )));
            }
        }
        let evidence_id = match record {
            TraceRecord::CallObservation(value) => Some(&value.evidence_id),
            TraceRecord::Observation(value) => Some(&value.evidence_id),
            TraceRecord::MemoryObservation(value) => Some(&value.evidence_id),
            TraceRecord::Lifecycle(value) => Some(&value.evidence_id),
            TraceRecord::DynamicResolutionObservation(value) => Some(&value.evidence_id),
            TraceRecord::PermissionTransitionObservation(value) => Some(&value.evidence_id),
            TraceRecord::FileActivityObservation(value) => Some(&value.evidence_id),
            TraceRecord::RegistryWriteObservation(value) => Some(&value.evidence_id),
            TraceRecord::NetworkActivityObservation(value) => Some(&value.evidence_id),
            TraceRecord::ProcessActivityObservation(value) => Some(&value.evidence_id),
            TraceRecord::VerifiedStaticMapping(value) => Some(&value.mapping_evidence_id),
            _ => None,
        };
        if let Some(evidence_id) = evidence_id {
            if self.evidence_ids.contains(evidence_id) {
                return Err(TraceError::Integrity(format!(
                    "duplicate evidence ID {}",
                    evidence_id.0
                )));
            }
        }
        if let TraceRecord::Finding(value) = record {
            if self.finding_ids.contains(&value.finding_id) {
                return Err(TraceError::Integrity(format!(
                    "duplicate finding ID {}",
                    value.finding_id.0
                )));
            }
        }
        if let TraceRecord::Hypothesis(value) = record {
            if self.hypothesis_ids.contains(&value.hypothesis_id) {
                return Err(TraceError::Integrity(format!(
                    "duplicate hypothesis ID {}",
                    value.hypothesis_id.0
                )));
            }
        }
        if let TraceRecord::Correlation(value) = record {
            if self.correlation_ids.contains(&value.correlation_id) {
                return Err(TraceError::Integrity(format!(
                    "duplicate correlation ID {}",
                    value.correlation_id.0
                )));
            }
        }
        if let TraceRecord::VerifiedStaticMapping(value) = record {
            if self.mapping_ids.contains(&value.mapping_id) {
                return Err(TraceError::Integrity(format!(
                    "duplicate static mapping ID {}",
                    value.mapping_id
                )));
            }
        }
        if let TraceRecord::CallObservation(value) = record {
            self.calls.validate_next(value)?;
        }
        let events_path = self.directory.join(EVENTS_FILE);
        if let Some(limits) = self.replay_limits {
            let line_number = self.record_count.saturating_add(1);
            if self.record_count >= limits.max_records {
                return Err(TraceError::LoadLimit {
                    path: events_path,
                    line: format!(" at line {line_number}"),
                    resource: TraceLoadResource::RecordCount,
                    limit: limits.max_records,
                });
            }
            let prospective_modules = if self.manifest_base_bytes.is_some() {
                self.modules.prospective_additions(record)
            } else {
                Vec::new()
            };
            let added_module_bytes = prospective_modules
                .iter()
                .map(|module| {
                    pretty_module_entry_len(
                        module,
                        limits.max_manifest_bytes,
                        line_number,
                        &self.directory.join(MANIFEST_FILE),
                    )
                })
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .try_fold(0usize, |sum, bytes| sum.checked_add(bytes));
            let Some(added_module_bytes) = added_module_bytes else {
                return Err(TraceError::LoadLimit {
                    path: self.directory.join(MANIFEST_FILE),
                    line: format!(" at line {line_number}"),
                    resource: TraceLoadResource::ManifestBytes,
                    limit: limits.max_manifest_bytes,
                });
            };
            self.ensure_projected_manifest_fits(
                record,
                prospective_modules.len(),
                added_module_bytes,
                line_number,
            )?;
            let mut serialized = LimitedBuffer::new(limits.max_record_bytes);
            let serialize_result = serde_json::to_writer(&mut serialized, record);
            if serialized.exceeded {
                return Err(TraceError::LoadLimit {
                    path: events_path,
                    line: format!(" at line {line_number}"),
                    resource: TraceLoadResource::RecordBytes,
                    limit: limits.max_record_bytes,
                });
            }
            serialize_result.map_err(|source| TraceError::Json {
                path: events_path.clone(),
                source,
            })?;
            let next_events_bytes = self
                .events_bytes
                .checked_add(serialized.bytes.len())
                .and_then(|total| total.checked_add(1))
                .ok_or_else(|| TraceError::LoadLimit {
                    path: events_path.clone(),
                    line: format!(" at line {line_number}"),
                    resource: TraceLoadResource::EventsBytes,
                    limit: limits.max_events_bytes,
                })?;
            if next_events_bytes > limits.max_events_bytes {
                return Err(TraceError::LoadLimit {
                    path: events_path,
                    line: format!(" at line {line_number}"),
                    resource: TraceLoadResource::EventsBytes,
                    limit: limits.max_events_bytes,
                });
            }
            self.events
                .write_all(&serialized.bytes)
                .map_err(|error| io_error(&events_path, error))?;
            self.events
                .write_all(b"\n")
                .map_err(|error| io_error(&events_path, error))?;
            self.events_bytes = next_events_bytes;
            self.record_count += 1;
            self.module_item_bytes = self.module_item_bytes.saturating_add(added_module_bytes);
        } else {
            serde_json::to_writer(&mut self.events, record).map_err(|error| TraceError::Json {
                path: events_path.clone(),
                source: error,
            })?;
            self.events
                .write_all(b"\n")
                .map_err(|error| io_error(&events_path, error))?;
        }

        if self.run_id.is_none() {
            self.run_id = Some(record_run.to_owned());
        }
        match record {
            TraceRecord::CallObservation(value) => {
                self.calls.accept(value)?;
                self.observations += 1;
                self.evidence_ids.insert(value.evidence_id.clone());
            }
            TraceRecord::Observation(observation) => {
                self.observations += 1;
                self.evidence_ids.insert(observation.evidence_id.clone());
            }
            TraceRecord::MemoryObservation(observation) => {
                self.observations += 1;
                self.evidence_ids.insert(observation.evidence_id.clone());
            }
            TraceRecord::Lifecycle(lifecycle) => {
                self.lifecycle += 1;
                if let LifecycleData::SessionEnded { process_id, .. } = lifecycle.data.as_ref() {
                    self.calls.end_process(*process_id);
                }
                self.evidence_ids.insert(lifecycle.evidence_id.clone());
            }
            TraceRecord::Diagnostic(_) => self.diagnostics += 1,
            TraceRecord::Finding(value) => {
                self.findings += 1;
                self.finding_ids.insert(value.finding_id.clone());
            }
            TraceRecord::Hypothesis(value) => {
                self.hypotheses += 1;
                self.hypothesis_ids.insert(value.hypothesis_id.clone());
            }
            TraceRecord::Correlation(value) => {
                self.correlations += 1;
                self.correlation_ids.insert(value.correlation_id.clone());
            }
            TraceRecord::DynamicResolutionObservation(value) => {
                self.dynamic_resolutions += 1;
                self.evidence_ids.insert(value.evidence_id.clone());
            }

            TraceRecord::PermissionTransitionObservation(value) => {
                self.permission_transitions += 1;
                self.evidence_ids.insert(value.evidence_id.clone());
            }
            TraceRecord::FileActivityObservation(value) => {
                self.file_activities += 1;
                self.evidence_ids.insert(value.evidence_id.clone());
            }
            TraceRecord::RegistryWriteObservation(value) => {
                self.registry_writes += 1;
                self.evidence_ids.insert(value.evidence_id.clone());
            }
            TraceRecord::NetworkActivityObservation(value) => {
                self.network_activities += 1;
                self.evidence_ids.insert(value.evidence_id.clone());
            }
            TraceRecord::ProcessActivityObservation(value) => {
                self.process_activities += 1;
                self.evidence_ids.insert(value.evidence_id.clone());
            }
            TraceRecord::VerifiedStaticMapping(value) => {
                self.static_mappings += 1;
                self.mapping_ids.insert(value.mapping_id.clone());
                self.evidence_ids.insert(value.mapping_evidence_id.clone());
            }
        }
        self.modules.observe(record);
        Ok(())
    }

    fn ensure_projected_manifest_fits(
        &self,
        record: &TraceRecord,
        added_modules: usize,
        added_module_bytes: usize,
        line_number: usize,
    ) -> Result<(), TraceError> {
        let (Some(limits), Some(base_bytes)) = (self.replay_limits, self.manifest_base_bytes)
        else {
            return Ok(());
        };
        let module_count = self.modules.modules.len().saturating_add(added_modules);
        let module_item_bytes = self.module_item_bytes.saturating_add(added_module_bytes);
        let modules_bytes = pretty_module_array_len(module_count, module_item_bytes);
        let mut projected = base_bytes.saturating_sub(2).saturating_add(modules_bytes);
        let mut counts = self.manifest_count_values();
        if let Some(index) = manifest_count_index(record) {
            counts[index] = counts[index].saturating_add(1);
        }
        for count in counts {
            projected = projected.saturating_add(decimal_digits(count).saturating_sub(1));
        }
        if projected > limits.max_manifest_bytes {
            return Err(TraceError::LoadLimit {
                path: self.directory.join(MANIFEST_FILE),
                line: format!(" at line {line_number}"),
                resource: TraceLoadResource::ManifestBytes,
                limit: limits.max_manifest_bytes,
            });
        }
        Ok(())
    }

    fn manifest_count_values(&self) -> [u64; 13] {
        [
            self.observations,
            self.lifecycle,
            self.diagnostics,
            self.findings,
            self.hypotheses,
            self.correlations,
            self.static_mappings,
            self.dynamic_resolutions,
            self.permission_transitions,
            self.file_activities,
            self.registry_writes,
            self.network_activities,
            self.process_activities,
        ]
    }

    /// Persist a successfully completed run with final record counts.
    pub fn finish(self, manifest: RunManifest) -> Result<RunManifest, TraceError> {
        self.finish_with_completion(manifest, true)
    }

    /// Persist retained evidence, including partial runs after collector failure.
    /// Completion describes the capture, not whether storage was flushed successfully.
    pub fn finish_with_completion(
        mut self,
        mut manifest: RunManifest,
        completed: bool,
    ) -> Result<RunManifest, TraceError> {
        if self
            .manifest_template
            .as_ref()
            .is_some_and(|template| !manifest_static_fields_match(template, &manifest))
        {
            return Err(TraceError::Integrity(
                "finished manifest differs from replay budget template".into(),
            ));
        }
        if let Some(record_run) = &self.run_id {
            if record_run != &manifest.run_id {
                return Err(TraceError::Integrity(format!(
                    "records belong to run {record_run}, manifest belongs to {}",
                    manifest.run_id
                )));
            }
        }
        manifest.completed = completed;
        manifest.modules = self.modules.into_modules();
        manifest.observation_count = self.observations;
        manifest.diagnostic_count = self.diagnostics;
        manifest.lifecycle_count = self.lifecycle;
        manifest.finding_count = self.findings;
        manifest.hypothesis_count = self.hypotheses;
        manifest.correlation_count = self.correlations;
        manifest.static_mapping_count = self.static_mappings;
        manifest.dynamic_resolution_count = self.dynamic_resolutions;
        manifest.permission_transition_count = self.permission_transitions;
        manifest.file_activity_count = self.file_activities;
        manifest.registry_write_count = self.registry_writes;
        manifest.network_activity_count = self.network_activities;
        manifest.process_activity_count = self.process_activities;

        let manifest_path = self.directory.join(MANIFEST_FILE);
        let bounded_manifest = if let Some(limits) = self.replay_limits {
            let mut serialized = LimitedBuffer::new(limits.max_manifest_bytes.saturating_sub(1));
            let serialize_result = serde_json::to_writer_pretty(&mut serialized, &manifest);
            if serialized.exceeded {
                return Err(TraceError::LoadLimit {
                    path: manifest_path.clone(),
                    line: String::new(),
                    resource: TraceLoadResource::ManifestBytes,
                    limit: limits.max_manifest_bytes,
                });
            }
            serialize_result.map_err(|source| TraceError::Json {
                path: manifest_path.clone(),
                source,
            })?;
            if serialized.bytes.len().saturating_add(1) > limits.max_manifest_bytes {
                return Err(TraceError::LoadLimit {
                    path: manifest_path.clone(),
                    line: String::new(),
                    resource: TraceLoadResource::ManifestBytes,
                    limit: limits.max_manifest_bytes,
                });
            }
            serialized.bytes.push(b'\n');
            Some(serialized.bytes)
        } else {
            None
        };
        let events_path = self.directory.join(EVENTS_FILE);
        self.events
            .flush()
            .map_err(|error| io_error(&events_path, error))?;
        let file = File::create(&manifest_path).map_err(|error| io_error(&manifest_path, error))?;
        let mut writer = BufWriter::new(file);
        if let Some(bytes) = bounded_manifest {
            writer
                .write_all(&bytes)
                .map_err(|error| io_error(&manifest_path, error))?;
        } else {
            serde_json::to_writer_pretty(&mut writer, &manifest).map_err(|error| {
                TraceError::Json {
                    path: manifest_path.clone(),
                    source: error,
                }
            })?;
            writer
                .write_all(b"\n")
                .map_err(|error| io_error(&manifest_path, error))?;
        }
        writer
            .flush()
            .map_err(|error| io_error(&manifest_path, error))?;
        Ok(manifest)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleInventory {
    pub run_id: String,
    pub target_path: String,
    pub target_sha256: String,
    pub completed: bool,
    pub record_counts: BundleRecordCounts,
    pub modules: Vec<InventoryModule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleRecordCounts {
    pub observations: u64,
    pub lifecycle: u64,
    pub diagnostics: u64,
    pub findings: u64,
    pub hypotheses: u64,
    pub correlations: u64,
    pub static_mappings: u64,
    pub dynamic_resolutions: u64,
    pub permission_transitions: u64,
    pub file_activities: u64,
    pub registry_writes: u64,
    pub network_activities: u64,
    pub process_activities: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryModule {
    pub name: String,
    pub size: u64,
    #[serde(flatten)]
    pub identity: InventoryModuleIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "identity_kind", rename_all = "snake_case")]
pub enum InventoryModuleIdentity {
    Sha256 { sha256: String },
    Runtime { module_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiRunInventory {
    pub comparison_version: u32,
    pub left: BundleInventory,
    pub right: BundleInventory,
    pub shared_module_sha256: Vec<String>,
}

impl TraceBundle {
    pub fn analysis_report(&self) -> DeterministicAnalysisReport {
        let mut inventory = ReportInventory {
            runtime_observations: 0,
            memory_observations: 0,
            call_observations: 0,
            lifecycle_records: 0,
            diagnostics: 0,
            dynamic_resolutions: 0,
            permission_transitions: 0,
            file_activity: 0,
            registry_writes: 0,
            network_activity: 0,
            process_activity: 0,
        };
        let mut diagnostics = Vec::new();
        let mut findings = Vec::new();
        let mut hypotheses = Vec::new();
        let mut deterministic_correlations = Vec::new();
        let mut analyst_correlations = Vec::new();
        let mut mapped_runtime_locations = 0;
        let mut unresolved_runtime_locations = 0;
        let mut verified_mappings = 0;
        let mut functions = HashSet::new();
        for record in &self.records {
            match record {
                TraceRecord::Observation(value) => {
                    inventory.runtime_observations += 1;
                    match value.location {
                        AddressMapping::Mapped { .. } => mapped_runtime_locations += 1,
                        AddressMapping::Unmapped { .. } => unresolved_runtime_locations += 1,
                    }
                }
                TraceRecord::MemoryObservation(value) => {
                    inventory.memory_observations += 1;
                    match value.location {
                        AddressMapping::Mapped { .. } => mapped_runtime_locations += 1,
                        AddressMapping::Unmapped { .. } => unresolved_runtime_locations += 1,
                    }
                }
                TraceRecord::CallObservation(_) => inventory.call_observations += 1,
                TraceRecord::Lifecycle(_) => inventory.lifecycle_records += 1,
                TraceRecord::Diagnostic(value) => {
                    inventory.diagnostics += 1;
                    diagnostics.push(value.clone());
                }
                TraceRecord::Finding(value) => findings.push(value.clone()),
                TraceRecord::Hypothesis(value) => hypotheses.push(value.clone()),
                TraceRecord::Correlation(value) => match value.method {
                    CorrelationMethod::Deterministic => {
                        deterministic_correlations.push(value.clone())
                    }
                    CorrelationMethod::AnalystAsserted => analyst_correlations.push(value.clone()),
                    CorrelationMethod::Heuristic => {}
                },
                TraceRecord::VerifiedStaticMapping(value) => {
                    verified_mappings += 1;
                    functions.insert(value.function_id.clone());
                }
                TraceRecord::DynamicResolutionObservation(_) => inventory.dynamic_resolutions += 1,
                TraceRecord::PermissionTransitionObservation(_) => {
                    inventory.permission_transitions += 1
                }
                TraceRecord::FileActivityObservation(_) => inventory.file_activity += 1,
                TraceRecord::RegistryWriteObservation(_) => inventory.registry_writes += 1,
                TraceRecord::NetworkActivityObservation(_) => inventory.network_activity += 1,
                TraceRecord::ProcessActivityObservation(_) => inventory.process_activity += 1,
            }
        }
        let mut modules = self.manifest.modules.clone();
        modules.sort_by(|a, b| a.module_id.cmp(&b.module_id));
        diagnostics.sort_by(|a, b| a.diagnostic_id.0.cmp(&b.diagnostic_id.0));
        findings.sort_by(|a, b| a.finding_id.0.cmp(&b.finding_id.0));
        hypotheses.sort_by(|a, b| a.hypothesis_id.0.cmp(&b.hypothesis_id.0));
        deterministic_correlations.sort_by(|a, b| a.correlation_id.0.cmp(&b.correlation_id.0));
        analyst_correlations.sort_by(|a, b| a.correlation_id.0.cmp(&b.correlation_id.0));
        DeterministicAnalysisReport {
            manifest: self.manifest.clone(),
            record_count: self.records.len(),
            inventory,
            modules,
            diagnostics,
            static_mapping_coverage: ReportStaticMappingCoverage {
                mapped_runtime_locations,
                unresolved_runtime_locations,
                verified_mappings,
                mapped_functions: functions.len(),
            },
            deterministic_correlations,
            analyst_correlations,
            findings,
            hypotheses,
        }
    }
    pub fn inventory(&self) -> BundleInventory {
        let manifest = &self.manifest;
        let mut modules: Vec<_> = manifest
            .modules
            .iter()
            .map(|module| InventoryModule {
                name: module.name.clone(),
                size: module.size,
                identity: match &module.sha256 {
                    Some(sha256) => InventoryModuleIdentity::Sha256 {
                        sha256: sha256.clone(),
                    },
                    None => InventoryModuleIdentity::Runtime {
                        module_id: module.module_id.clone(),
                    },
                },
            })
            .collect();
        modules.sort_by(|left, right| {
            (&left.name, left.size, &left.identity).cmp(&(&right.name, right.size, &right.identity))
        });
        BundleInventory {
            run_id: manifest.run_id.clone(),
            target_path: manifest.target_path.clone(),
            target_sha256: manifest.target_sha256.clone(),
            completed: manifest.completed,
            record_counts: BundleRecordCounts {
                observations: manifest.observation_count,
                lifecycle: manifest.lifecycle_count,
                diagnostics: manifest.diagnostic_count,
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
            },
            modules,
        }
    }

    pub fn multi_run_inventory(left: &Self, right: &Self) -> MultiRunInventory {
        let left_inventory = left.inventory();
        let right_inventory = right.inventory();
        let left_hashes: HashSet<_> = left_inventory
            .modules
            .iter()
            .filter_map(|module| match &module.identity {
                InventoryModuleIdentity::Sha256 { sha256 } => Some(sha256.clone()),
                InventoryModuleIdentity::Runtime { .. } => None,
            })
            .collect();
        let mut shared_module_sha256: Vec<_> = right_inventory
            .modules
            .iter()
            .filter_map(|module| match &module.identity {
                InventoryModuleIdentity::Sha256 { sha256 } if left_hashes.contains(sha256) => {
                    Some(sha256.clone())
                }
                _ => None,
            })
            .collect();
        shared_module_sha256.sort();
        shared_module_sha256.dedup();
        MultiRunInventory {
            comparison_version: 1,
            left: left_inventory,
            right: right_inventory,
            shared_module_sha256,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleContentIdentity {
    pub algorithm: String,
    pub digest: String,
}

impl BundleContentIdentity {
    pub fn display(&self) -> String {
        format!("{}:{}", self.algorithm, self.digest)
    }
}

fn bundle_content_identity_from_digests(
    manifest: [u8; 32],
    events: [u8; 32],
) -> BundleContentIdentity {
    let mut hash = Sha256::new();
    hash.update(b"TraceWeaver.BundleContentIdentity.v1\\0");
    for (name, digest) in [
        (b"manifest.json".as_slice(), manifest),
        (b"events.jsonl".as_slice(), events),
    ] {
        hash.update((name.len() as u32).to_be_bytes());
        hash.update(name);
        hash.update(digest);
    }
    BundleContentIdentity {
        algorithm: "sha256".into(),
        digest: sha256_hex(&hash.finalize()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeterministicAnalysisReport {
    pub manifest: RunManifest,
    pub record_count: usize,
    pub inventory: ReportInventory,
    pub modules: Vec<ModuleInfo>,
    pub diagnostics: Vec<Diagnostic>,
    pub static_mapping_coverage: ReportStaticMappingCoverage,
    pub deterministic_correlations: Vec<Correlation>,
    pub analyst_correlations: Vec<Correlation>,
    pub findings: Vec<Finding>,
    pub hypotheses: Vec<Hypothesis>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReportInventory {
    pub runtime_observations: usize,
    pub memory_observations: usize,
    pub call_observations: usize,
    pub lifecycle_records: usize,
    pub diagnostics: usize,
    pub dynamic_resolutions: usize,
    pub permission_transitions: usize,
    pub file_activity: usize,
    pub registry_writes: usize,
    pub network_activity: usize,
    pub process_activity: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReportStaticMappingCoverage {
    pub mapped_runtime_locations: usize,
    pub unresolved_runtime_locations: usize,
    pub verified_mappings: usize,
    pub mapped_functions: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceBundle {
    pub manifest: RunManifest,
    pub records: Vec<TraceRecord>,
}

impl TraceBundle {
    /// Load and validate a bundle while hashing the exact bytes consumed by that validation.
    pub fn load_with_content_identity(
        directory: impl AsRef<Path>,
    ) -> Result<(Self, BundleContentIdentity), TraceError> {
        let directory = directory.as_ref();
        let limits = TraceLoadLimits::default();
        let manifest_path = directory.join(MANIFEST_FILE);
        let events_path = directory.join(EVENTS_FILE);
        let manifest_file =
            File::open(&manifest_path).map_err(|error| io_error(&manifest_path, error))?;
        let (manifest, manifest_digest) =
            read_manifest_with_digest(manifest_file, &manifest_path, limits.max_manifest_bytes)?;
        let events_file =
            File::open(&events_path).map_err(|error| io_error(&events_path, error))?;
        load_records_with_content_identity(
            manifest,
            manifest_digest,
            events_file,
            &events_path,
            limits,
        )
    }

    /// Load from already-open bundle files and compute content identity from the
    /// exact bytes consumed by validation. Both files must be fresh, unread
    /// descriptors positioned at offset zero. Callers that resolve untrusted
    /// paths should open without following links and reject special files.
    pub fn load_from_files_with_content_identity(
        manifest_file: File,
        events_file: File,
        limits: TraceLoadLimits,
    ) -> Result<(Self, BundleContentIdentity), TraceError> {
        let manifest_path = Path::new(MANIFEST_FILE);
        let events_path = Path::new(EVENTS_FILE);
        let (manifest, manifest_digest) =
            read_manifest_with_digest(manifest_file, manifest_path, limits.max_manifest_bytes)?;
        load_records_with_content_identity(
            manifest,
            manifest_digest,
            events_file,
            events_path,
            limits,
        )
    }

    pub fn load(directory: impl AsRef<Path>) -> Result<Self, TraceError> {
        Self::load_with_limits(directory, TraceLoadLimits::default())
    }

    pub fn load_with_limits(
        directory: impl AsRef<Path>,
        limits: TraceLoadLimits,
    ) -> Result<Self, TraceError> {
        let directory = directory.as_ref();
        let manifest_path = directory.join(MANIFEST_FILE);
        let manifest_bytes = read_bounded_file(
            &manifest_path,
            limits.max_manifest_bytes,
            TraceLoadResource::ManifestBytes,
        )?;
        let manifest =
            serde_json::from_slice(&manifest_bytes).map_err(|source| TraceError::Json {
                path: manifest_path,
                source,
            })?;

        let events_path = directory.join(EVENTS_FILE);
        let events_file =
            File::open(&events_path).map_err(|error| io_error(&events_path, error))?;
        let records = read_bounded_records(events_file, &events_path, limits)?;
        validate_bundle_integrity(&manifest, &records)?;
        Ok(Self { manifest, records })
    }

    pub fn ghidra_export(&self) -> GhidraExport {
        let mut call_observations = Vec::new();
        let mut observations = Vec::new();
        let mut memory_observations = Vec::new();
        let mut diagnostics = Vec::new();
        let mut lifecycle = Vec::new();
        let mut findings = Vec::new();
        let mut hypotheses = Vec::new();
        let mut correlations = Vec::new();
        let mut static_mappings = Vec::new();
        let mut dynamic_resolutions = Vec::new();
        let mut permission_transitions = Vec::new();
        let mut file_activities = Vec::new();
        let mut registry_writes = Vec::new();
        let mut network_activities = Vec::new();
        let mut process_activities = Vec::new();
        for record in &self.records {
            match record {
                TraceRecord::CallObservation(value) => call_observations.push((**value).clone()),
                TraceRecord::Observation(observation) => observations.push(observation.clone()),
                TraceRecord::MemoryObservation(observation) => {
                    memory_observations.push((**observation).clone())
                }
                TraceRecord::Lifecycle(value) => lifecycle.push(value.clone()),
                TraceRecord::Diagnostic(diagnostic) => diagnostics.push(diagnostic.clone()),
                TraceRecord::Finding(finding) => findings.push(finding.clone()),
                TraceRecord::Hypothesis(hypothesis) => hypotheses.push(hypothesis.clone()),
                TraceRecord::Correlation(correlation) => correlations.push(correlation.clone()),
                TraceRecord::VerifiedStaticMapping(mapping) => {
                    static_mappings.push(mapping.clone())
                }
                TraceRecord::DynamicResolutionObservation(value) => {
                    dynamic_resolutions.push((**value).clone())
                }
                TraceRecord::PermissionTransitionObservation(value) => {
                    permission_transitions.push((**value).clone())
                }
                TraceRecord::FileActivityObservation(value) => {
                    file_activities.push((**value).clone())
                }
                TraceRecord::RegistryWriteObservation(value) => {
                    registry_writes.push((**value).clone())
                }
                TraceRecord::NetworkActivityObservation(value) => {
                    network_activities.push((**value).clone())
                }
                TraceRecord::ProcessActivityObservation(value) => {
                    process_activities.push((**value).clone())
                }
            }
        }
        GhidraExport {
            call_observations,
            export_version: 1,
            manifest: self.manifest.clone(),
            observations,
            memory_observations,
            diagnostics,
            lifecycle,
            findings,
            hypotheses,
            correlations,
            static_mappings,
            dynamic_resolutions,
            permission_transitions,
            file_activities,
            registry_writes,
            network_activities,
            process_activities,
        }
    }
}

fn read_manifest_with_digest(
    manifest_file: File,
    manifest_path: &Path,
    limit: usize,
) -> Result<(RunManifest, [u8; 32]), TraceError> {
    let (manifest_bytes, manifest_digest) = read_bounded_file_from(
        manifest_file,
        manifest_path,
        limit,
        TraceLoadResource::ManifestBytes,
    )?;
    let manifest = serde_json::from_slice(&manifest_bytes).map_err(|source| TraceError::Json {
        path: manifest_path.to_owned(),
        source,
    })?;
    Ok((manifest, manifest_digest))
}

fn load_records_with_content_identity(
    manifest: RunManifest,
    manifest_digest: [u8; 32],
    events_file: File,
    events_path: &Path,
    limits: TraceLoadLimits,
) -> Result<(TraceBundle, BundleContentIdentity), TraceError> {
    let (records, events_digest) =
        read_bounded_records_with_digest(events_file, events_path, limits)?;
    validate_bundle_integrity(&manifest, &records)?;
    let identity = bundle_content_identity_from_digests(manifest_digest, events_digest);
    Ok((TraceBundle { manifest, records }, identity))
}

fn referenced_evidence(record: &TraceRecord) -> Option<(&str, &str, &[EvidenceId])> {
    match record {
        TraceRecord::Finding(value) => Some(("finding", &value.finding_id.0, &value.evidence_ids)),
        TraceRecord::Hypothesis(value) => {
            Some(("hypothesis", &value.hypothesis_id.0, &value.evidence_ids))
        }
        TraceRecord::Correlation(value) => {
            Some(("correlation", &value.correlation_id.0, &value.evidence_ids))
        }
        _ => None,
    }
}

fn record_run_id(record: &TraceRecord) -> &str {
    match record {
        TraceRecord::CallObservation(value) => &value.run_id,
        TraceRecord::Observation(value) => &value.run_id,
        TraceRecord::MemoryObservation(value) => &value.run_id,
        TraceRecord::Lifecycle(value) => &value.run_id,
        TraceRecord::Diagnostic(value) => &value.run_id,
        TraceRecord::Finding(value) => &value.run_id,
        TraceRecord::Hypothesis(value) => &value.run_id,
        TraceRecord::Correlation(value) => &value.run_id,
        TraceRecord::VerifiedStaticMapping(value) => &value.run_id,
        TraceRecord::DynamicResolutionObservation(value) => &value.run_id,
        TraceRecord::PermissionTransitionObservation(value) => &value.run_id,
        TraceRecord::FileActivityObservation(value) => &value.run_id,
        TraceRecord::RegistryWriteObservation(value) => &value.run_id,
        TraceRecord::NetworkActivityObservation(value) => &value.run_id,
        TraceRecord::ProcessActivityObservation(value) => &value.run_id,
    }
}

fn record_schema_version(record: &TraceRecord) -> u32 {
    match record {
        TraceRecord::CallObservation(value) => value.schema_version,
        TraceRecord::Observation(value) => value.schema_version,
        TraceRecord::MemoryObservation(value) => value.schema_version,
        TraceRecord::Lifecycle(value) => value.schema_version,
        TraceRecord::Diagnostic(value) => value.schema_version,
        TraceRecord::Finding(value) => value.schema_version,
        TraceRecord::Hypothesis(value) => value.schema_version,
        TraceRecord::Correlation(value) => value.schema_version,
        TraceRecord::VerifiedStaticMapping(value) => value.schema_version,
        TraceRecord::DynamicResolutionObservation(value) => value.schema_version,
        TraceRecord::PermissionTransitionObservation(value) => value.schema_version,
        TraceRecord::FileActivityObservation(value) => value.schema_version,
        TraceRecord::RegistryWriteObservation(value) => value.schema_version,
        TraceRecord::NetworkActivityObservation(value) => value.schema_version,
        TraceRecord::ProcessActivityObservation(value) => value.schema_version,
    }
}

fn validate_record_schema(record: &TraceRecord) -> Result<(), TraceError> {
    if let TraceRecord::CallObservation(value) = record {
        value.validate()?;
    }
    if let TraceRecord::VerifiedStaticMapping(value) = record {
        value.validate()?;
    }
    if let TraceRecord::Finding(value) = record {
        if value.finding_id.0.trim().is_empty()
            || value.run_id.trim().is_empty()
            || value.claim.trim().is_empty()
            || value.created_at.trim().is_empty()
            || matches!(&value.source, DerivationSource::Analyst { identifier } if identifier.trim().is_empty())
        {
            return Err(TraceError::Integrity(
                "finding requires nonblank ID, run, claim, timestamp, and analyst identifier"
                    .into(),
            ));
        }
        let mut references = HashSet::new();
        if value.evidence_ids.iter().any(|id| !references.insert(id)) {
            return Err(TraceError::Integrity(
                "finding has duplicate supporting evidence".into(),
            ));
        }
    }
    if let TraceRecord::Hypothesis(value) = record {
        if value.hypothesis_id.0.trim().is_empty()
            || value.run_id.trim().is_empty()
            || value.claim.trim().is_empty()
            || value.created_at.trim().is_empty()
            || matches!(&value.source, DerivationSource::Analyst { identifier } if identifier.trim().is_empty())
        {
            return Err(TraceError::Integrity(
                "hypothesis requires nonblank ID, run, claim, timestamp, and analyst identifier"
                    .into(),
            ));
        }
        let mut references = HashSet::new();
        if value.evidence_ids.iter().any(|id| !references.insert(id)) {
            return Err(TraceError::Integrity(
                "hypothesis has duplicate supporting evidence".into(),
            ));
        }
    }
    if let TraceRecord::Correlation(value) = record {
        if value.correlation_id.0.trim().is_empty()
            || value.run_id.trim().is_empty()
            || value.relationship.trim().is_empty()
            || value.from == value.to
        {
            return Err(TraceError::Integrity(
                "correlation requires nonblank ID, run, relationship, and distinct endpoints"
                    .into(),
            ));
        }
        if matches!(&value.source, DerivationSource::Analyst { identifier } if identifier.trim().is_empty())
        {
            return Err(TraceError::Integrity(
                "analyst correlation requires a nonblank identifier".into(),
            ));
        }
        let mut references = HashSet::new();
        if value.evidence_ids.iter().any(|id| !references.insert(id)) {
            return Err(TraceError::Integrity(
                "correlation has duplicate supporting evidence".into(),
            ));
        }
    }
    let actual = record_schema_version(record);
    if actual != TRACE_SCHEMA_VERSION {
        return Err(TraceError::Integrity(format!(
            "record schema version {actual} is unsupported; expected {TRACE_SCHEMA_VERSION}"
        )));
    }
    if let TraceRecord::Lifecycle(lifecycle) = record {
        match lifecycle.data.as_ref() {
            LifecycleData::SessionStarted {
                process_id,
                executable_path,
            } => {
                if *process_id == 0 || executable_path.trim().is_empty() {
                    return Err(TraceError::Integrity(
                        "session start requires a process ID and executable path".to_owned(),
                    ));
                }
            }
            LifecycleData::SessionEnded { process_id, reason } => {
                if *process_id == 0 || reason.trim().is_empty() {
                    return Err(TraceError::Integrity(
                        "session end requires a process ID and reason".to_owned(),
                    ));
                }
            }
            LifecycleData::ModuleLoaded {
                process_id,
                module_instance_id,
                module,
            }
            | LifecycleData::ModuleUnloaded {
                process_id,
                module_instance_id,
                module,
            } => {
                if *process_id == 0
                    || module_instance_id.trim().is_empty()
                    || module.name.trim().is_empty()
                    || module.path.trim().is_empty()
                    || module.size == 0
                {
                    return Err(TraceError::Integrity(
                        "module lifecycle record is missing required identity".to_owned(),
                    ));
                }
            }
        }
    }
    if let TraceRecord::MemoryObservation(observation) = record {
        if observation.process_id == 0
            || observation.memory_address.0 == 0
            || observation.module.name.trim().is_empty()
            || observation.module.path.trim().is_empty()
            || observation.module.size == 0
        {
            return Err(TraceError::Integrity(
                "memory observation is missing required process, address, or module identity"
                    .to_owned(),
            ));
        }
        validate_primary_mapping(&observation.module, &observation.location)?;
        if !matches!(observation.capture.availability, DataAvailability::Captured)
            || observation.capture.captured_length == 0
        {
            return Err(TraceError::Integrity(
                "memory observation must contain captured bytes".to_owned(),
            ));
        }
        let expected_hex_length = observation
            .capture
            .captured_length
            .checked_mul(2)
            .and_then(|length| usize::try_from(length).ok())
            .ok_or_else(|| TraceError::Integrity("memory capture length overflowed".to_owned()))?;
        for (label, value) in [
            ("before", &observation.before_hex),
            ("after", &observation.after_hex),
        ] {
            if value.len() != expected_hex_length
                || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(TraceError::Integrity(format!(
                    "memory {label} snapshot does not match captured length"
                )));
            }
        }
        if observation
            .before_hex
            .eq_ignore_ascii_case(&observation.after_hex)
        {
            return Err(TraceError::Integrity(
                "memory-change observation contains identical snapshots".to_owned(),
            ));
        }
        validate_capture_metadata(&observation.capture)?;
        if let Some(call_stack) = &observation.call_stack {
            validate_call_stack(call_stack)?;
        }
    }
    if let TraceRecord::Observation(observation) = record {
        validate_primary_mapping(&observation.module, &observation.location)?;
        if observation.process_id == Some(0) {
            return Err(TraceError::Integrity(
                "observation process ID must be non-zero when present".to_owned(),
            ));
        }
        if observation.source.protocol_version >= 2
            && (observation.process_id.is_none() || observation.data.capture.is_none())
        {
            return Err(TraceError::Integrity(
                "protocol-2 observation is missing process or capture metadata".to_owned(),
            ));
        }
        if let Some(capture) = &observation.data.capture {
            let actual_length = observation.data.transformed_string.len() as u64;
            if capture.captured_length != actual_length {
                return Err(TraceError::Integrity(format!(
                    "captured length {} does not match stored string length {actual_length}",
                    capture.captured_length
                )));
            }
            if capture.truncated != observation.data.truncated {
                return Err(TraceError::Integrity(
                    "capture and observation truncation flags disagree".to_owned(),
                ));
            }
            if !matches!(capture.availability, DataAvailability::Captured) {
                return Err(TraceError::Integrity(
                    "stored string has non-captured availability".to_owned(),
                ));
            }
            validate_capture_metadata(capture)?;
            validate_string_transformation_redaction(observation.data.as_ref(), capture)?;
        }
        if let Some(call_stack) = &observation.call_stack {
            validate_call_stack(call_stack)?;
        }
    }
    if let TraceRecord::DynamicResolutionObservation(observation) = record {
        if observation.process_id == 0
            || observation.thread_id == 0
            || observation.observed_at.trim().is_empty()
            || observation.source.backend.trim().is_empty()
            || observation.source.agent_version.trim().is_empty()
            || observation.resolver.name.trim().is_empty()
            || observation.resolver.runtime_address.0 == 0
            || observation.requested_module.trim().is_empty()
            || observation.requested_symbol.trim().is_empty()
        {
            return Err(TraceError::Integrity(
                "dynamic resolution is missing required provenance or identity".to_owned(),
            ));
        }
        validate_resolution_module(
            &observation.resolver.module,
            observation.resolver.runtime_address,
            &observation.resolver.location,
        )?;
        match &observation.result {
            ResolutionResult::Resolved {
                module,
                runtime_address,
                location,
            } => {
                if runtime_address.0 == 0 {
                    return Err(TraceError::Integrity(
                        "resolved dynamic address must be non-zero".to_owned(),
                    ));
                }
                validate_resolution_module(module, *runtime_address, location)?;
            }
            ResolutionResult::Unresolved { reason } if reason.trim().is_empty() => {
                return Err(TraceError::Integrity(
                    "unresolved dynamic resolution requires a reason".to_owned(),
                ));
            }
            ResolutionResult::Unresolved { .. } => {}
        }
    }
    if let TraceRecord::PermissionTransitionObservation(observation) = record {
        if observation.process_id == 0
            || observation.thread_id == 0
            || observation.observed_at.trim().is_empty()
            || observation.source.backend.trim().is_empty()
            || observation.runtime_address.0 == 0
            || observation.source.agent_version.trim().is_empty()
            || observation.range_start.0 == 0
            || observation.range_size == 0
            || observation.range_size > MAX_PERMISSION_TRANSITION_RANGE_BYTES
            || observation.before_protection == observation.after_protection
        {
            return Err(TraceError::Integrity(
                "permission transition is missing required provenance, range, or state change"
                    .to_owned(),
            ));
        }
        if observation.module.name.trim().is_empty()
            || observation.module.path.trim().is_empty()
            || observation.module.size == 0
            || observation.location
                != AddressNormalizer::normalize_in_module(
                    &observation.module,
                    observation.runtime_address,
                )
        {
            return Err(TraceError::Integrity(
                "permission transition does not match its observed module and range".to_owned(),
            ));
        }
    }
    if let TraceRecord::FileActivityObservation(observation) = record {
        validate_file_activity(observation)?;
    }
    if let TraceRecord::RegistryWriteObservation(observation) = record {
        validate_registry_write(observation)?;
    }
    if let TraceRecord::NetworkActivityObservation(observation) = record {
        validate_network_activity(observation)?;
    }
    if let TraceRecord::ProcessActivityObservation(observation) = record {
        validate_process_activity(observation)?;
    }
    Ok(())
}

fn validate_primary_mapping(
    module: &ModuleInfo,
    location: &AddressMapping,
) -> Result<(), TraceError> {
    if let AddressMapping::Mapped {
        runtime_address, ..
    } = location
    {
        if module.module_id.trim().is_empty()
            || *location != AddressNormalizer::normalize_in_module(module, *runtime_address)
        {
            return Err(TraceError::Integrity(
                "primary mapped location does not match its module and runtime address".into(),
            ));
        }
    }
    Ok(())
}

fn validate_file_activity(observation: &FileActivityObservation) -> Result<(), TraceError> {
    if observation.process_id == 0
        || observation.thread_id == 0
        || observation.observed_at.trim().is_empty()
        || observation.source.backend.trim().is_empty()
        || observation.source.agent_version.trim().is_empty()
        || observation.runtime_address.0 == 0
        || observation.module.name.trim().is_empty()
        || observation.module.path.trim().is_empty()
        || observation.module.size == 0
        || observation.location
            != AddressNormalizer::normalize_in_module(
                &observation.module,
                observation.runtime_address,
            )
    {
        return Err(TraceError::Integrity(
            "file activity is missing required provenance or has an inconsistent module mapping"
                .to_owned(),
        ));
    }
    validate_capture_metadata(&observation.target.capture)?;
    match &observation.target.capture.availability {
        DataAvailability::Captured => {
            if observation.target.path.trim().is_empty()
                || observation.target.path.len() > MAX_FILE_ACTIVITY_PATH_BYTES
                || observation.target.capture.captured_length
                    != observation.target.path.len() as u64
            {
                return Err(TraceError::Integrity(
                    "captured file target must be non-blank, bounded, and match capture metadata"
                        .to_owned(),
                ));
            }
        }
        DataAvailability::Unavailable { reason } => {
            if reason.trim().is_empty()
                || !observation.target.path.is_empty()
                || observation.target.path.len() > MAX_FILE_ACTIVITY_PATH_BYTES
                || observation.target.capture.captured_length != 0
            {
                return Err(TraceError::Integrity(
                    "unavailable file target requires a reason and no captured path".to_owned(),
                ));
            }
        }
    }
    match &observation.result {
        FileWriteResult::Success { written_bytes }
            if *written_bytes > observation.requested_bytes =>
        {
            Err(TraceError::Integrity(
                "written bytes exceed requested bytes".to_owned(),
            ))
        }
        FileWriteResult::Failed { reason } | FileWriteResult::Unavailable { reason }
            if reason.trim().is_empty() || reason.len() > MAX_FILE_ACTIVITY_REASON_BYTES =>
        {
            Err(TraceError::Integrity(
                "file activity result requires a bounded reason".to_owned(),
            ))
        }
        _ => Ok(()),
    }
}

fn validate_registry_write(observation: &RegistryWriteObservation) -> Result<(), TraceError> {
    if observation.process_id == 0
        || observation.thread_id == 0
        || observation.observed_at.trim().is_empty()
        || observation.source.backend.trim().is_empty()
        || observation.source.agent_version.trim().is_empty()
        || observation.runtime_address.0 == 0
        || observation.module.name.trim().is_empty()
        || observation.module.path.trim().is_empty()
        || observation.module.size == 0
        || observation.location
            != AddressNormalizer::normalize_in_module(
                &observation.module,
                observation.runtime_address,
            )
    {
        return Err(TraceError::Integrity(
            "registry write is missing required provenance or has an inconsistent module mapping"
                .to_owned(),
        ));
    }

    validate_registry_target_capture(
        "key path",
        &observation.target.key_path,
        &observation.target.key_capture,
        MAX_REGISTRY_KEY_PATH_BYTES,
        true,
    )?;
    validate_registry_target_capture(
        "value name",
        &observation.target.value_name,
        &observation.target.value_capture,
        MAX_REGISTRY_VALUE_NAME_BYTES,
        false,
    )?;

    match &observation.result {
        RegistryWriteResult::Success => Ok(()),
        RegistryWriteResult::Failed { reason } | RegistryWriteResult::Unavailable { reason } => {
            if reason.trim().is_empty() || reason.len() > MAX_REGISTRY_REASON_BYTES {
                Err(TraceError::Integrity(
                    "registry write result requires a bounded non-empty reason".to_owned(),
                ))
            } else {
                Ok(())
            }
        }
    }
}

fn validate_network_activity(observation: &NetworkActivityObservation) -> Result<(), TraceError> {
    if observation.process_id == 0
        || observation.thread_id == 0
        || observation.target.port == 0
        || observation.observed_at.trim().is_empty()
        || observation.source.backend.trim().is_empty()
        || observation.source.agent_version.trim().is_empty()
        || observation.runtime_address.0 == 0
        || observation.module.name.trim().is_empty()
        || observation.module.path.trim().is_empty()
        || observation.module.size == 0
        || observation.location
            != AddressNormalizer::normalize_in_module(
                &observation.module,
                observation.runtime_address,
            )
    {
        return Err(TraceError::Integrity(
            "network activity is missing required provenance or has an inconsistent module mapping"
                .to_owned(),
        ));
    }
    validate_capture_metadata(&observation.target.capture)?;
    match &observation.target.capture.availability {
        DataAvailability::Captured => {
            if observation.target.address.trim().is_empty()
                || observation.target.address.len() > MAX_NETWORK_ENDPOINT_BYTES
                || observation.target.capture.captured_length
                    != observation.target.address.len() as u64
            {
                return Err(TraceError::Integrity(
                    "captured network endpoint must be non-blank, bounded, and match capture metadata"
                        .to_owned(),
                ));
            }
        }
        DataAvailability::Unavailable { reason } => {
            if reason.trim().is_empty()
                || !observation.target.address.is_empty()
                || observation.target.capture.captured_length != 0
            {
                return Err(TraceError::Integrity(
                    "unavailable network endpoint requires a reason and no captured address"
                        .to_owned(),
                ));
            }
        }
    }
    match &observation.result {
        NetworkConnectResult::Success => Ok(()),
        NetworkConnectResult::Failed { reason } | NetworkConnectResult::Unavailable { reason } => {
            if reason.trim().is_empty() || reason.len() > MAX_NETWORK_REASON_BYTES {
                Err(TraceError::Integrity(
                    "network activity result requires a bounded non-empty reason".to_owned(),
                ))
            } else {
                Ok(())
            }
        }
    }
}

fn validate_process_activity(observation: &ProcessActivityObservation) -> Result<(), TraceError> {
    if observation.process_id == 0
        || observation.thread_id == 0
        || observation.observed_at.trim().is_empty()
        || observation.source.backend.trim().is_empty()
        || observation.source.agent_version.trim().is_empty()
        || observation.runtime_address.0 == 0
        || observation.module.name.trim().is_empty()
        || observation.module.path.trim().is_empty()
        || observation.module.size == 0
        || observation.location
            != AddressNormalizer::normalize_in_module(
                &observation.module,
                observation.runtime_address,
            )
    {
        return Err(TraceError::Integrity(
            "process activity is missing required provenance or has an inconsistent module mapping"
                .to_owned(),
        ));
    }
    if let Some(call_stack) = &observation.call_stack {
        validate_call_stack(call_stack)?;
    }
    validate_process_spawn_input(
        "requested image",
        observation.requested_image.as_ref(),
        MAX_PROCESS_SPAWN_REQUESTED_IMAGE_BYTES,
    )?;
    validate_process_spawn_input(
        "requested command line",
        observation.requested_command_line.as_ref(),
        MAX_PROCESS_SPAWN_REQUESTED_COMMAND_LINE_BYTES,
    )?;
    validate_process_spawn_input(
        "requested working directory",
        observation.requested_working_directory.as_ref(),
        MAX_PROCESS_SPAWN_REQUESTED_WORKING_DIRECTORY_BYTES,
    )?;
    match &observation.result {
        ProcessSpawnResult::Success => {
            if observation.child_process_id == Some(0) || observation.child_thread_id == Some(0) {
                return Err(TraceError::Integrity(
                    "successful process spawn child identifiers must be non-zero".to_owned(),
                ));
            }
        }
        ProcessSpawnResult::Failed { reason } | ProcessSpawnResult::Unavailable { reason } => {
            if reason.trim().is_empty() || reason.len() > MAX_PROCESS_SPAWN_REASON_BYTES {
                return Err(TraceError::Integrity(
                    "process spawn result requires a bounded non-empty reason".to_owned(),
                ));
            }
            if observation.child_process_id.is_some() || observation.child_thread_id.is_some() {
                return Err(TraceError::Integrity(
                    "failed or unavailable process spawn must not report child identity".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_process_spawn_input(
    label: &str,
    input: Option<&ProcessSpawnInput>,
    max_bytes: usize,
) -> Result<(), TraceError> {
    let Some(input) = input else {
        return Ok(());
    };
    validate_capture_metadata(&input.capture)?;
    if input.value.len() > max_bytes {
        return Err(TraceError::Integrity(format!(
            "process spawn {label} exceeded {max_bytes} bytes"
        )));
    }
    match &input.capture.availability {
        DataAvailability::Captured => {
            if input.value.trim().is_empty()
                || input.capture.captured_length != input.value.len() as u64
            {
                return Err(TraceError::Integrity(format!(
                    "captured process spawn {label} must be non-blank and match capture metadata"
                )));
            }
        }
        DataAvailability::Unavailable { reason } => {
            if reason.trim().is_empty()
                || !input.value.is_empty()
                || input.capture.captured_length != 0
            {
                return Err(TraceError::Integrity(format!(
                    "unavailable process spawn {label} requires a reason and no captured value"
                )));
            }
        }
    }
    Ok(())
}

fn validate_registry_target_capture(
    label: &str,
    value: &str,
    capture: &CaptureMetadata,
    max_bytes: usize,
    require_non_blank: bool,
) -> Result<(), TraceError> {
    validate_capture_metadata(capture)?;
    if value.len() > max_bytes {
        return Err(TraceError::Integrity(format!(
            "registry {label} exceeded {max_bytes} bytes"
        )));
    }
    match &capture.availability {
        DataAvailability::Captured => {
            if (require_non_blank && value.trim().is_empty())
                || capture.captured_length != value.len() as u64
            {
                return Err(TraceError::Integrity(format!(
                    "captured registry {label} must match its bounded capture metadata"
                )));
            }
        }
        DataAvailability::Unavailable { reason } => {
            if reason.trim().is_empty() || !value.is_empty() || capture.captured_length != 0 {
                return Err(TraceError::Integrity(format!(
                    "unavailable registry {label} requires a reason and no captured value"
                )));
            }
        }
    }
    Ok(())
}

fn validate_resolution_module(
    module: &ModuleInfo,
    runtime_address: HexAddress,
    location: &AddressMapping,
) -> Result<(), TraceError> {
    if module.name.trim().is_empty() || module.path.trim().is_empty() || module.size == 0 {
        return Err(TraceError::Integrity(
            "dynamic resolution is missing module identity".to_owned(),
        ));
    }
    if *location != AddressNormalizer::normalize_in_module(module, runtime_address) {
        return Err(TraceError::Integrity(
            "dynamic resolution mapping does not match its reported module and address".to_owned(),
        ));
    }
    Ok(())
}

fn validate_capture_metadata(capture: &CaptureMetadata) -> Result<(), TraceError> {
    match &capture.requested_length {
        RequestedLength::Known { bytes } => {
            if *bytes < capture.captured_length {
                return Err(TraceError::Integrity(
                    "requested length is smaller than captured length".to_owned(),
                ));
            }
            if matches!(capture.redaction, Redaction::None)
                && capture.truncated != (*bytes > capture.captured_length)
            {
                return Err(TraceError::Integrity(
                    "truncation flag does not match requested and captured lengths".to_owned(),
                ));
            }
        }
        RequestedLength::Unavailable { reason } if reason.trim().is_empty() => {
            return Err(TraceError::Integrity(
                "unavailable requested length requires a reason".to_owned(),
            ));
        }
        RequestedLength::Unavailable { .. } => {}
    }
    if let Redaction::Applied { policy, .. } = &capture.redaction {
        if policy.trim().is_empty() {
            return Err(TraceError::Integrity(
                "applied redaction requires a policy identifier".to_owned(),
            ));
        }
    }
    Ok(())
}

fn validate_string_transformation_redaction(
    data: &StringTransformation,
    capture: &CaptureMetadata,
) -> Result<(), TraceError> {
    let Redaction::Applied {
        policy,
        removed_bytes,
    } = &capture.redaction
    else {
        return Ok(());
    };

    if policy != STRING_TRANSFORMED_METADATA_ONLY_REDACTION_POLICY
        || removed_bytes.is_some()
        || !data.transformed_string.is_empty()
        || capture.captured_length != 0
        || data.truncated
        || capture.truncated
        || !matches!(capture.availability, DataAvailability::Captured)
    {
        return Err(TraceError::Integrity(
            "redacted string transformation must use the metadata-only v1 representation"
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_call_stack(call_stack: &CallStack) -> Result<(), TraceError> {
    match &call_stack.availability {
        DataAvailability::Captured if call_stack.frames.is_empty() => {
            return Err(TraceError::Integrity(
                "captured call stack must contain at least one frame".to_owned(),
            ));
        }
        DataAvailability::Unavailable { reason } => {
            if reason.trim().is_empty() || !call_stack.frames.is_empty() || call_stack.truncated {
                return Err(TraceError::Integrity(
                    "unavailable call stack requires a reason, no frames, and no truncation"
                        .to_owned(),
                ));
            }
        }
        DataAvailability::Captured => {}
    }
    for (index, frame) in call_stack.frames.iter().enumerate() {
        if frame.position != index as u32 || frame.runtime_address.0 == 0 {
            return Err(TraceError::Integrity(
                "call-stack frame positions must be contiguous and addresses non-zero".to_owned(),
            ));
        }
        match (&frame.module, &frame.location) {
            (Some(module), location)
                if *location
                    == AddressNormalizer::normalize_in_module(module, frame.runtime_address) => {}
            (
                None,
                AddressMapping::Unmapped {
                    runtime_address, ..
                },
            ) if frame.runtime_address == *runtime_address => {}
            _ => {
                return Err(TraceError::Integrity(
                    "call-stack frame module and normalized location disagree".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_record_evidence(
    record: &TraceRecord,
    evidence_ids: &HashSet<EvidenceId>,
) -> Result<(), TraceError> {
    if let TraceRecord::VerifiedStaticMapping(mapping) = record {
        if !evidence_ids.contains(&mapping.evidence_id) {
            return Err(TraceError::Integrity(format!(
                "static mapping {} references missing runtime evidence {}",
                mapping.mapping_id, mapping.evidence_id.0
            )));
        }
        return Ok(());
    }
    let Some((kind, id, references)) = referenced_evidence(record) else {
        return Ok(());
    };
    if references.is_empty() {
        return Err(TraceError::Integrity(format!(
            "{kind} {id} has no supporting evidence"
        )));
    }
    for reference in references {
        if !evidence_ids.contains(reference) {
            return Err(TraceError::Integrity(format!(
                "{kind} {id} references missing evidence {}",
                reference.0
            )));
        }
    }
    Ok(())
}

fn validate_bundle_integrity(
    manifest: &RunManifest,
    records: &[TraceRecord],
) -> Result<(), TraceError> {
    if manifest.schema_version != TRACE_SCHEMA_VERSION {
        return Err(TraceError::Integrity(format!(
            "manifest schema version {} is unsupported; expected {TRACE_SCHEMA_VERSION}",
            manifest.schema_version
        )));
    }
    if let Some(provenance) = &manifest.managed_capture {
        provenance.validate().map_err(TraceError::Integrity)?;
        if provenance.run_id != manifest.run_id {
            return Err(TraceError::Integrity(
                "managed capture provenance run differs from manifest".into(),
            ));
        }
        if provenance.requested_target != manifest.target_path {
            return Err(TraceError::Integrity(
                "managed capture provenance target differs from manifest".into(),
            ));
        }
        match provenance.target_sha256.as_deref() {
            Some(target_sha256) if target_sha256 == manifest.target_sha256 => {}
            None if manifest.target_sha256.is_empty() => {}
            _ => {
                return Err(TraceError::Integrity(
                    "managed capture provenance target hash differs from manifest".into(),
                ));
            }
        }
        let expected_completed =
            provenance.terminal_outcome.outcome == ManagedCaptureOutcome::Succeeded;
        if manifest.completed != expected_completed {
            return Err(TraceError::Integrity(
                "managed capture provenance completion conflicts with manifest".into(),
            ));
        }
        let actual_evidence = records.iter().any(|record| {
            matches!(
                record,
                TraceRecord::CallObservation(_)
                    | TraceRecord::Observation(_)
                    | TraceRecord::MemoryObservation(_)
                    | TraceRecord::Lifecycle(_)
                    | TraceRecord::VerifiedStaticMapping(_)
                    | TraceRecord::DynamicResolutionObservation(_)
                    | TraceRecord::PermissionTransitionObservation(_)
                    | TraceRecord::FileActivityObservation(_)
                    | TraceRecord::RegistryWriteObservation(_)
                    | TraceRecord::NetworkActivityObservation(_)
                    | TraceRecord::ProcessActivityObservation(_)
            )
        });
        if provenance.terminal_outcome.accepted_evidence != actual_evidence {
            return Err(TraceError::Integrity(
                "managed capture evidence claim differs from accepted records".into(),
            ));
        }
    }
    let mut evidence_ids = HashSet::new();
    let mut calls = calls::CallTracker::default();
    for record in records {
        validate_record_schema(record)?;
        validate_record_evidence(record, &evidence_ids)?;
        match record {
            TraceRecord::CallObservation(value) => calls.accept(value)?,
            TraceRecord::Lifecycle(value) => {
                if let LifecycleData::SessionEnded { process_id, .. } = value.data.as_ref() {
                    calls.end_process(*process_id);
                }
            }
            _ => {}
        }
        let evidence_id = match record {
            TraceRecord::CallObservation(value) => Some(&value.evidence_id),
            TraceRecord::Observation(value) => Some(&value.evidence_id),
            TraceRecord::MemoryObservation(value) => Some(&value.evidence_id),
            TraceRecord::Lifecycle(value) => Some(&value.evidence_id),
            TraceRecord::DynamicResolutionObservation(value) => Some(&value.evidence_id),
            TraceRecord::PermissionTransitionObservation(value) => Some(&value.evidence_id),
            TraceRecord::FileActivityObservation(value) => Some(&value.evidence_id),
            TraceRecord::RegistryWriteObservation(value) => Some(&value.evidence_id),
            TraceRecord::NetworkActivityObservation(value) => Some(&value.evidence_id),
            TraceRecord::ProcessActivityObservation(value) => Some(&value.evidence_id),
            TraceRecord::VerifiedStaticMapping(value) => Some(&value.mapping_evidence_id),
            _ => None,
        };
        if let Some(evidence_id) = evidence_id {
            if !evidence_ids.insert(evidence_id.clone()) {
                return Err(TraceError::Integrity(format!(
                    "duplicate evidence ID {}",
                    evidence_id.0
                )));
            }
        }
    }
    let counts = records.iter().fold([0_u64; 13], |mut counts, record| {
        let index = match record {
            TraceRecord::CallObservation(_) => 0,
            TraceRecord::Observation(_) | TraceRecord::MemoryObservation(_) => 0,
            TraceRecord::Lifecycle(_) => 1,
            TraceRecord::Diagnostic(_) => 2,
            TraceRecord::Finding(_) => 3,
            TraceRecord::Hypothesis(_) => 4,
            TraceRecord::Correlation(_) => 5,
            TraceRecord::VerifiedStaticMapping(_) => 6,
            TraceRecord::DynamicResolutionObservation(_) => 7,
            TraceRecord::PermissionTransitionObservation(_) => 8,
            TraceRecord::FileActivityObservation(_) => 9,
            TraceRecord::RegistryWriteObservation(_) => 10,
            TraceRecord::NetworkActivityObservation(_) => 11,
            TraceRecord::ProcessActivityObservation(_) => 12,
        };
        counts[index] += 1;
        counts
    });
    let manifest_counts = [
        manifest.observation_count,
        manifest.lifecycle_count,
        manifest.diagnostic_count,
        manifest.finding_count,
        manifest.hypothesis_count,
        manifest.correlation_count,
        manifest.static_mapping_count,
        manifest.dynamic_resolution_count,
        manifest.permission_transition_count,
        manifest.file_activity_count,
        manifest.registry_write_count,
        manifest.network_activity_count,
        manifest.process_activity_count,
    ];
    if counts != manifest_counts {
        return Err(TraceError::Integrity(format!(
            "manifest record counts {manifest_counts:?} do not match trace counts {counts:?}"
        )));
    }
    if project_module_inventory(records) != manifest.modules {
        return Err(TraceError::Integrity(
            "manifest module inventory does not match trace records".into(),
        ));
    }
    let mut mapping_ids = HashSet::new();
    let mut finding_ids = HashSet::new();
    let mut hypothesis_ids = HashSet::new();
    let mut correlation_ids = HashSet::new();
    for (index, record) in records.iter().enumerate() {
        if record_run_id(record) != manifest.run_id {
            return Err(TraceError::Integrity(format!(
                "record belongs to run {}, expected {}",
                record_run_id(record),
                manifest.run_id
            )));
        }
        validate_record_evidence(record, &evidence_ids)?;
        if let TraceRecord::Correlation(correlation) = record {
            if !correlation_ids.insert(correlation.correlation_id.clone()) {
                return Err(TraceError::Integrity(format!(
                    "duplicate correlation ID {}",
                    correlation.correlation_id.0
                )));
            }
        }
        if let TraceRecord::Hypothesis(hypothesis) = record {
            if !hypothesis_ids.insert(hypothesis.hypothesis_id.clone()) {
                return Err(TraceError::Integrity(format!(
                    "duplicate hypothesis ID {}",
                    hypothesis.hypothesis_id.0
                )));
            }
        }
        if let TraceRecord::Finding(finding) = record {
            if !finding_ids.insert(finding.finding_id.clone()) {
                return Err(TraceError::Integrity(format!(
                    "duplicate finding ID {}",
                    finding.finding_id.0
                )));
            }
        }
        if let TraceRecord::VerifiedStaticMapping(mapping) = record {
            if !mapping_ids.insert(mapping.mapping_id.clone()) {
                return Err(TraceError::Integrity(format!(
                    "duplicate static mapping ID {}",
                    mapping.mapping_id
                )));
            }
            let cited_runtime_evidence =
                records[..index].iter().find(|candidate| match candidate {
                    TraceRecord::CallObservation(value) => value.evidence_id == mapping.evidence_id,
                    TraceRecord::Observation(value) => value.evidence_id == mapping.evidence_id,
                    TraceRecord::MemoryObservation(value) => {
                        value.evidence_id == mapping.evidence_id
                    }
                    TraceRecord::DynamicResolutionObservation(value) => {
                        value.evidence_id == mapping.evidence_id
                    }
                    _ => false,
                });
            if !cited_runtime_evidence
                .is_some_and(|candidate| mapping_matches_runtime_evidence(mapping, candidate))
            {
                return Err(TraceError::Integrity(format!(
                    "static mapping {} does not match its cited runtime module identity and RVA",
                    mapping.mapping_id
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn reader_sha256_is_incremental_and_enforces_its_byte_limit() {
        let content = b"harmless bounded hash input";
        let (digest, bytes) = sha256_reader_hex(&mut &content[..], content.len() as u64).unwrap();
        assert_eq!(digest, sha256_hex(content));
        assert_eq!(bytes, content.len() as u64);
        let error = sha256_reader_hex(&mut &content[..], content.len() as u64 - 1).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    fn inert_diagnostic(sequence: usize) -> TraceRecord {
        TraceRecord::Diagnostic(Diagnostic {
            schema_version: TRACE_SCHEMA_VERSION,
            diagnostic_id: DiagnosticId(format!("diagnostic:{sequence}")),
            run_id: "run-replay-limits".into(),
            severity: DiagnosticSeverity::Warning,
            code: "inert_fixture".into(),
            message: "bounded synthetic record".into(),
            raw_sha256: None,
            raw_excerpt: None,
        })
    }

    fn replay_limit_manifest() -> RunManifest {
        RunManifest::new(
            "run-replay-limits".into(),
            "2026-11-28T00:00:00Z".into(),
            "inert-target".into(),
            "a".repeat(64),
        )
    }

    #[test]
    fn replay_limited_writer_retains_only_an_accepted_replayable_prefix() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-replay-prefix-{unique}"));
        let limits = TraceLoadLimits {
            max_records: 1,
            ..TraceLoadLimits::default()
        };
        let mut writer = TraceBundleWriter::create_with_replay_limits(&directory, limits).unwrap();
        writer
            .set_manifest_template(&replay_limit_manifest())
            .unwrap();
        writer.append(&inert_diagnostic(1)).unwrap();
        assert!(matches!(
            writer.append(&inert_diagnostic(2)),
            Err(TraceError::LoadLimit {
                resource: TraceLoadResource::RecordCount,
                limit: 1,
                ..
            })
        ));
        let manifest = writer
            .finish_with_completion(replay_limit_manifest(), false)
            .unwrap();
        assert!(!manifest.completed);
        let bundle = TraceBundle::load_with_limits(&directory, limits).unwrap();
        assert!(!bundle.manifest.completed);
        assert_eq!(bundle.records, vec![inert_diagnostic(1)]);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn replay_limited_writer_counts_jsonl_newline_and_record_bytes_before_acceptance() {
        let record = inert_diagnostic(1);
        let json_bytes = serde_json::to_vec(&record).unwrap().len();
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("tw-core-replay-byte-limits-{unique}"));
        fs::create_dir(&root).unwrap();

        let record_directory = root.join("record-limit");
        let record_limits = TraceLoadLimits {
            max_record_bytes: json_bytes - 1,
            ..TraceLoadLimits::default()
        };
        let mut writer =
            TraceBundleWriter::create_with_replay_limits(&record_directory, record_limits).unwrap();
        writer
            .set_manifest_template(&replay_limit_manifest())
            .unwrap();
        assert!(matches!(
            writer.append(&record),
            Err(TraceError::LoadLimit {
                resource: TraceLoadResource::RecordBytes,
                ..
            })
        ));
        assert!(fs::read(record_directory.join(EVENTS_FILE))
            .unwrap()
            .is_empty());
        writer
            .finish_with_completion(replay_limit_manifest(), false)
            .unwrap();
        assert!(TraceBundle::load_with_limits(&record_directory, record_limits).is_ok());

        let newline_directory = root.join("newline-limit");
        let newline_limits = TraceLoadLimits {
            max_events_bytes: json_bytes,
            ..TraceLoadLimits::default()
        };
        let mut writer =
            TraceBundleWriter::create_with_replay_limits(&newline_directory, newline_limits)
                .unwrap();
        writer
            .set_manifest_template(&replay_limit_manifest())
            .unwrap();
        assert!(matches!(
            writer.append(&record),
            Err(TraceError::LoadLimit {
                resource: TraceLoadResource::EventsBytes,
                limit,
                ..
            }) if limit == json_bytes
        ));
        assert!(fs::read(newline_directory.join(EVENTS_FILE))
            .unwrap()
            .is_empty());
        writer
            .finish_with_completion(replay_limit_manifest(), false)
            .unwrap();
        assert!(TraceBundle::load_with_limits(&newline_directory, newline_limits).is_ok());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_limited_writer_reserves_manifest_growth_before_new_modules() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-replay-manifest-{unique}"));
        let manifest = replay_limit_manifest();
        let base_size = serde_json::to_vec_pretty(&manifest).unwrap().len() + 1;
        let limits = TraceLoadLimits {
            max_manifest_bytes: base_size + 8,
            ..TraceLoadLimits::default()
        };
        let mut writer = TraceBundleWriter::create_with_replay_limits(&directory, limits).unwrap();
        writer.set_manifest_template(&manifest).unwrap();
        let mut record = observation();
        record.run_id = "run-replay-limits".into();
        record.event_id = EventId("event:run-replay-limits:1".into());
        record.evidence_id = EvidenceId("evidence:run-replay-limits:1".into());
        assert!(matches!(
            writer.append(&TraceRecord::Observation(record)),
            Err(TraceError::LoadLimit {
                resource: TraceLoadResource::ManifestBytes,
                ..
            })
        ));
        assert!(fs::read(directory.join(EVENTS_FILE)).unwrap().is_empty());
        let partial = writer.finish_with_completion(manifest, false).unwrap();
        assert!(!partial.completed);
        assert!(TraceBundle::load_with_limits(&directory, limits).is_ok());
        fs::remove_dir_all(directory).unwrap();
    }

    fn module() -> ModuleInfo {
        ModuleInfo {
            module_id: "sha256:abc".into(),
            name: "fixture.exe".into(),
            path: "C:\\fixture.exe".into(),
            base_address: HexAddress(0x0001_4000_0000),
            size: 0x4000,
            sha256: Some("abc".into()),
        }
    }

    fn observation() -> RuntimeObservation {
        RuntimeObservation {
            schema_version: TRACE_SCHEMA_VERSION,
            event_id: EventId("event:run:1".into()),
            evidence_id: EvidenceId("evidence:run:1".into()),
            run_id: "run".into(),
            sequence: 1,
            observed_at: "2026-09-03T12:00:00.000Z".into(),
            source: ObservationSource {
                backend: "frida".into(),
                agent_version: "0.1.0".into(),
                protocol_version: COLLECTOR_PROTOCOL_VERSION,
            },
            kind: ObservationKind::StringTransformed,
            module: module(),
            location: AddressNormalizer::normalize_in_module(
                &module(),
                HexAddress(0x0001_4000_1829),
            ),
            process_id: Some(42),
            thread_id: 7,
            call_stack: None,
            data: Box::new(StringTransformation {
                transformed_string: "TRACEWEAVER_M1_OK".into(),
                truncated: false,
                capture: Some(CaptureMetadata {
                    requested_length: RequestedLength::Known { bytes: 17 },
                    captured_length: 17,
                    truncated: false,
                    redaction: Redaction::None,
                    availability: DataAvailability::Captured,
                }),
            }),
        }
    }

    fn metadata_only_redacted_observation() -> RuntimeObservation {
        let mut value = observation();
        value.data.transformed_string.clear();
        value.data.truncated = false;
        value.data.capture = Some(CaptureMetadata {
            requested_length: RequestedLength::Known { bytes: 17 },
            captured_length: 0,
            truncated: false,
            redaction: Redaction::Applied {
                policy: STRING_TRANSFORMED_METADATA_ONLY_REDACTION_POLICY.into(),
                removed_bytes: None,
            },
            availability: DataAvailability::Captured,
        });
        value
    }

    fn memory_observation() -> MemoryObservation {
        MemoryObservation {
            schema_version: TRACE_SCHEMA_VERSION,
            event_id: EventId("event:run:2".into()),
            evidence_id: EvidenceId("evidence:run:2:memory-changed".into()),
            run_id: "run".into(),
            sequence: 2,
            observed_at: "2026-09-03T12:00:00.001Z".into(),
            source: ObservationSource {
                backend: "frida".into(),
                agent_version: "0.1.0".into(),
                protocol_version: COLLECTOR_PROTOCOL_VERSION,
            },
            module: module(),
            location: AddressNormalizer::normalize_in_module(
                &module(),
                HexAddress(0x0001_4000_1829),
            ),
            process_id: 42,
            thread_id: 7,
            memory_address: HexAddress(0x0000_0000_1234_5000),
            call_stack: Some(call_stack()),
            before_hex: "00010203".into(),
            after_hex: "54524143".into(),
            capture: CaptureMetadata {
                requested_length: RequestedLength::Known { bytes: 4 },
                captured_length: 4,
                truncated: false,
                redaction: Redaction::None,
                availability: DataAvailability::Captured,
            },
        }
    }

    fn file_activity() -> FileActivityObservation {
        let path = "C:\\temp\\fixture.bin".to_owned();
        FileActivityObservation {
            schema_version: TRACE_SCHEMA_VERSION,
            event_id: EventId("event:run:3".into()),
            evidence_id: EvidenceId("evidence:run:3:file-activity".into()),
            run_id: "run".into(),
            sequence: 3,
            observed_at: "2026-09-03T12:00:00.003Z".into(),
            source: ObservationSource {
                backend: "fixture".into(),
                agent_version: "1".into(),
                protocol_version: COLLECTOR_PROTOCOL_VERSION,
            },
            process_id: 42,
            thread_id: 7,
            module: module(),
            runtime_address: HexAddress(0x0001_4000_1829),
            location: AddressNormalizer::normalize_in_module(
                &module(),
                HexAddress(0x0001_4000_1829),
            ),
            operation: FileOperation::Write,
            target: FileTarget {
                capture: CaptureMetadata {
                    requested_length: RequestedLength::Known {
                        bytes: path.len() as u64,
                    },
                    captured_length: path.len() as u64,
                    truncated: false,
                    redaction: Redaction::None,
                    availability: DataAvailability::Captured,
                },
                path,
            },
            requested_bytes: 4,
            result: FileWriteResult::Success { written_bytes: 4 },
        }
    }

    fn registry_write() -> RegistryWriteObservation {
        let key_path = "Software\\TraceWeaver\\Fixture".to_owned();
        let value_name = "LastRun".to_owned();
        RegistryWriteObservation {
            schema_version: TRACE_SCHEMA_VERSION,
            event_id: EventId("event:run:4".into()),
            evidence_id: EvidenceId("evidence:run:4:registry-write".into()),
            run_id: "run".into(),
            sequence: 4,
            observed_at: "2026-09-03T12:00:00.004Z".into(),
            source: ObservationSource {
                backend: "fixture".into(),
                agent_version: "1".into(),
                protocol_version: COLLECTOR_PROTOCOL_VERSION,
            },
            process_id: 42,
            thread_id: 7,
            module: module(),
            runtime_address: HexAddress(0x0001_4000_1829),
            location: AddressNormalizer::normalize_in_module(
                &module(),
                HexAddress(0x0001_4000_1829),
            ),
            root_hive: RegistryRootHive::CurrentUser,
            operation: RegistryOperation::SetValue,
            target: RegistryTarget {
                key_path: key_path.clone(),
                value_name: value_name.clone(),
                key_capture: CaptureMetadata {
                    requested_length: RequestedLength::Known {
                        bytes: key_path.len() as u64,
                    },
                    captured_length: key_path.len() as u64,
                    truncated: false,
                    redaction: Redaction::None,
                    availability: DataAvailability::Captured,
                },
                value_capture: CaptureMetadata {
                    requested_length: RequestedLength::Known {
                        bytes: value_name.len() as u64,
                    },
                    captured_length: value_name.len() as u64,
                    truncated: false,
                    redaction: Redaction::None,
                    availability: DataAvailability::Captured,
                },
            },
            result: RegistryWriteResult::Success,
        }
    }

    fn network_activity() -> NetworkActivityObservation {
        let address = "192.0.2.42".to_owned();
        NetworkActivityObservation {
            schema_version: TRACE_SCHEMA_VERSION,
            event_id: EventId("event:run:5".into()),
            evidence_id: EvidenceId("evidence:run:5:network-activity".into()),
            run_id: "run".into(),
            sequence: 5,
            observed_at: "2026-09-03T12:00:00.005Z".into(),
            source: ObservationSource {
                backend: "fixture".into(),
                agent_version: "1".into(),
                protocol_version: COLLECTOR_PROTOCOL_VERSION,
            },
            process_id: 42,
            thread_id: 7,
            module: module(),
            runtime_address: HexAddress(0x0001_4000_1829),
            location: AddressNormalizer::normalize_in_module(
                &module(),
                HexAddress(0x0001_4000_1829),
            ),
            operation: NetworkOperation::TcpConnect,
            target: NetworkEndpoint {
                capture: CaptureMetadata {
                    requested_length: RequestedLength::Known {
                        bytes: address.len() as u64,
                    },
                    captured_length: address.len() as u64,
                    truncated: false,
                    redaction: Redaction::None,
                    availability: DataAvailability::Captured,
                },
                address,
                port: 443,
            },
            result: NetworkConnectResult::Success,
        }
    }

    fn process_activity() -> ProcessActivityObservation {
        let image = "C:\\fixtures\\child.exe".to_owned();
        let command_line = "\"C:\\fixtures\\child.exe\" --benign".to_owned();
        let working_directory = "C:\\fixtures".to_owned();
        let captured = |value: String| ProcessSpawnInput {
            capture: CaptureMetadata {
                requested_length: RequestedLength::Known {
                    bytes: value.len() as u64,
                },
                captured_length: value.len() as u64,
                truncated: false,
                redaction: Redaction::None,
                availability: DataAvailability::Captured,
            },
            value,
        };
        ProcessActivityObservation {
            schema_version: TRACE_SCHEMA_VERSION,
            event_id: EventId("event:run:6".into()),
            evidence_id: EvidenceId("evidence:run:6:process-activity".into()),
            run_id: "run".into(),
            sequence: 6,
            observed_at: "2026-09-03T12:00:00.006Z".into(),
            source: ObservationSource {
                backend: "fixture".into(),
                agent_version: "1".into(),
                protocol_version: COLLECTOR_PROTOCOL_VERSION,
            },
            process_id: 42,
            thread_id: 7,
            module: module(),
            runtime_address: HexAddress(0x0001_4000_1829),
            location: AddressNormalizer::normalize_in_module(
                &module(),
                HexAddress(0x0001_4000_1829),
            ),
            call_stack: Some(call_stack()),
            operation: ProcessOperation::ProcessSpawn,
            requested_image: Some(captured(image)),
            requested_command_line: Some(captured(command_line)),
            requested_working_directory: Some(captured(working_directory)),
            creation_flags: Some(0),
            result: ProcessSpawnResult::Success,
            child_process_id: Some(100),
            child_thread_id: Some(101),
        }
    }

    fn fixture_consumer_entry(sequence: u64, pointer: HexAddress) -> calls::CallObservation {
        calls::CallObservation {
            schema_version: TRACE_SCHEMA_VERSION,
            event_id: EventId(format!("event:run:{sequence}")),
            evidence_id: EvidenceId(format!("evidence:run:{sequence}:call-enter")),
            run_id: "run".into(),
            sequence,
            observed_at: "2026-09-03T12:00:00.002Z".into(),
            source: ObservationSource {
                backend: "frida".into(),
                agent_version: "0.1.0".into(),
                protocol_version: COLLECTOR_PROTOCOL_VERSION,
            },
            context: calls::CallContext {
                process_id: 42,
                thread_id: 7,
                hook_name: "traceweaver_consume".into(),
                abi: "sysv64".into(),
                pointer_width_bits: 64,
                runtime_address: HexAddress(0x0001_4000_1900),
                module: module(),
                location: AddressNormalizer::normalize_in_module(
                    &module(),
                    HexAddress(0x0001_4000_1900),
                ),
            },
            data: Box::new(calls::CallPhase::Enter {
                arguments: calls::CallArguments {
                    plan_id: "consume-v1".into(),
                    pointer_width_bits: 64,
                    selected: vec![
                        calls::CallArgument {
                            index: 0,
                            scalar: calls::CallScalar {
                                kind: calls::ScalarKind::Pointer,
                                width_bits: 64,
                                capture: calls::ScalarCapture::Captured { value: pointer },
                            },
                            buffer: Some(calls::ArgumentBuffer::Captured {
                                requested_length: HexAddress(4),
                                captured_length: 4,
                                bytes_hex: "54524143".into(),
                                truncated: false,
                            }),
                        },
                        calls::CallArgument {
                            index: 1,
                            scalar: calls::CallScalar {
                                kind: calls::ScalarKind::Unsigned,
                                width_bits: 64,
                                capture: calls::ScalarCapture::Captured {
                                    value: HexAddress(4),
                                },
                            },
                            buffer: None,
                        },
                    ],
                },
                call_stack: None,
            }),
        }
    }

    #[test]
    fn module_projection_matches_writer_variant_specific_deduplication() {
        let first = module();
        let mut suppressed_observation = module();
        suppressed_observation.name = "same-id-observation".into();
        suppressed_observation.path = "same-id-observation-path".into();
        let mut later_call = fixture_consumer_entry(1, HexAddress(0x1000));
        later_call.context.module = suppressed_observation.clone();

        let mut first_observation = observation();
        first_observation.module = first.clone();
        let mut redundant_observation = observation();
        redundant_observation.module = suppressed_observation.clone();
        let records = vec![
            TraceRecord::Observation(first_observation),
            TraceRecord::Observation(redundant_observation),
            TraceRecord::CallObservation(Box::new(later_call)),
        ];

        assert_eq!(
            project_module_inventory(&records),
            vec![first, suppressed_observation]
        );
    }

    #[test]
    fn module_manifest_budget_matches_two_item_pretty_json_layout() {
        let mut first = module();
        first.sha256 = Some("a".repeat(64));
        let mut second = module();
        second.module_id = "sha256:second".into();
        second.name = "other.dll".into();
        second.path = "/inert/other.dll".into();
        second.base_address = HexAddress(0x7000_0000);
        second.sha256 = Some("b".repeat(64));

        let base = RunManifest::new("run".into(), "now".into(), "fixture".into(), "a".repeat(64));
        let base_bytes = serde_json::to_vec_pretty(&base).unwrap().len();
        let mut with_modules = base;
        with_modules.modules = vec![first.clone(), second.clone()];
        let actual_delta = serde_json::to_vec_pretty(&with_modules).unwrap().len() - base_bytes;
        let entry_bytes = pretty_module_entry_len(&first, 1024 * 1024, 1, Path::new("manifest"))
            .unwrap()
            + pretty_module_entry_len(&second, 1024 * 1024, 1, Path::new("manifest")).unwrap();
        let calculated_delta = pretty_module_array_len(2, entry_bytes) - 2;
        assert_eq!(actual_delta, calculated_delta);
    }

    #[test]
    fn replay_rejects_module_inventory_that_records_do_not_support() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-module-integrity-{unique}"));
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer
            .append(&TraceRecord::Observation(observation()))
            .unwrap();
        writer
            .finish(RunManifest::new(
                "run".into(),
                "2026-09-03T12:00:00Z".into(),
                "fixture.exe".into(),
                "abc".into(),
            ))
            .unwrap();

        let manifest_path = directory.join(MANIFEST_FILE);
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        manifest["modules"] = serde_json::json!([]);
        fs::write(
            &manifest_path,
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            TraceBundle::load(&directory),
            Err(TraceError::Integrity(message))
                if message == "manifest module inventory does not match trace records"
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    fn session_ended(sequence: u64) -> LifecycleObservation {
        LifecycleObservation {
            schema_version: TRACE_SCHEMA_VERSION,
            event_id: EventId(format!("event:run:{sequence}")),
            evidence_id: EvidenceId(format!("evidence:run:{sequence}:session-ended")),
            run_id: "run".into(),
            sequence,
            observed_at: "2026-09-03T12:00:00.003Z".into(),
            source: ObservationSource {
                backend: "frida".into(),
                agent_version: "0.1.0".into(),
                protocol_version: COLLECTOR_PROTOCOL_VERSION,
            },
            data: Box::new(LifecycleData::SessionEnded {
                process_id: 42,
                reason: "process-terminated".into(),
            }),
        }
    }

    fn call_stack() -> CallStack {
        let runtime_address = HexAddress(0x0001_4000_1900);
        let caller_address = HexAddress(0x0001_4000_1a00);
        CallStack {
            availability: DataAvailability::Captured,
            truncated: false,
            frames: vec![
                CallStackFrame {
                    position: 0,
                    runtime_address,
                    module: Some(module()),
                    location: AddressNormalizer::normalize_in_module(&module(), runtime_address),
                },
                CallStackFrame {
                    position: 1,
                    runtime_address: caller_address,
                    module: Some(module()),
                    location: AddressNormalizer::normalize_in_module(&module(), caller_address),
                },
            ],
        }
    }

    fn dynamic_target_module() -> ModuleInfo {
        ModuleInfo {
            module_id: "sha256:def".into(),
            name: "libtarget.so".into(),
            path: "/lib/libtarget.so".into(),
            base_address: HexAddress(0x7f00_0000_0000),
            size: 0x4000,
            sha256: Some("def".into()),
        }
    }

    fn resolved_dynamic_resolution() -> DynamicResolutionObservation {
        let resolver_module = module();
        let resolver_address = HexAddress(resolver_module.base_address.0 + 0x1829);
        let target_module = dynamic_target_module();
        let target_address = HexAddress(target_module.base_address.0 + 0x1829);
        DynamicResolutionObservation {
            schema_version: TRACE_SCHEMA_VERSION,
            event_id: EventId("event:run:dynamic-resolution".into()),
            evidence_id: EvidenceId("evidence:run:dynamic-resolution".into()),
            run_id: "run".into(),
            sequence: 1,
            observed_at: "2026-09-03T12:00:00.001Z".into(),
            source: ObservationSource {
                backend: "frida".into(),
                agent_version: "0.1.0".into(),
                protocol_version: COLLECTOR_PROTOCOL_VERSION,
            },
            process_id: 42,
            thread_id: 7,
            resolver: ResolverCall {
                name: "dlsym".into(),
                module: resolver_module.clone(),
                runtime_address: resolver_address,
                location: AddressNormalizer::normalize_in_module(
                    &resolver_module,
                    resolver_address,
                ),
            },
            requested_module: "libtarget.so".into(),
            requested_symbol: "target_api".into(),
            result: ResolutionResult::Resolved {
                module: target_module.clone(),
                runtime_address: target_address,
                location: AddressNormalizer::normalize_in_module(&target_module, target_address),
            },
        }
    }

    fn dynamic_mapping(
        resolution: &DynamicResolutionObservation,
        mapping_id: &str,
    ) -> VerifiedStaticMapping {
        let ResolutionResult::Resolved {
            module, location, ..
        } = &resolution.result
        else {
            panic!("test requires explicit resolution");
        };
        let AddressMapping::Mapped { rva, .. } = location else {
            panic!("test target must have a mapped location");
        };
        VerifiedStaticMapping {
            schema_version: TRACE_SCHEMA_VERSION,
            mapping_id: mapping_id.into(),
            run_id: resolution.run_id.clone(),
            evidence_id: resolution.evidence_id.clone(),
            mapping_evidence_id: EvidenceId(format!(
                "{}:verified-static-mapping",
                resolution.evidence_id.0
            )),
            module_id: module.module_id.clone(),
            rva: *rva,
            frame_position: None,
            function_id: format!("function:{}+rva:0x1800", module.module_id),
            mapper_backend: "ghidra".into(),
            mapper_version: "12.1.4".into(),
            verification_basis: "exact_sha256".into(),
        }
    }

    fn assert_dynamic_mapping_rejected(
        resolution: DynamicResolutionObservation,
        mapping: VerifiedStaticMapping,
    ) {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("tw-core-dynamic-mapping-reject-{unique}"));
        let source = TraceRecord::DynamicResolutionObservation(Box::new(resolution));
        let map = TraceRecord::VerifiedStaticMapping(mapping);
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer.append(&source).unwrap();
        writer.append(&map).unwrap();
        writer
            .finish(RunManifest::new(
                "run".into(),
                "2026-09-03T12:00:00Z".into(),
                "fixture.exe".into(),
                "abc".into(),
            ))
            .unwrap();
        let result = TraceBundle::load(&directory);
        assert!(matches!(
            result,
            Err(TraceError::Integrity(reason)) if reason.contains("does not match its cited runtime module identity and RVA")
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn addresses_round_trip_as_hex_strings() {
        let encoded = serde_json::to_string(&HexAddress(0x1_0000_0001)).unwrap();
        assert_eq!(encoded, "\"0x100000001\"");
        assert_eq!(
            serde_json::from_str::<HexAddress>(&encoded).unwrap(),
            HexAddress(0x1_0000_0001)
        );
    }

    #[test]
    fn verified_static_mapping_requires_identity_and_mapper_provenance() {
        let mapping = VerifiedStaticMapping {
            schema_version: TRACE_SCHEMA_VERSION,
            mapping_id: "static-mapping:run:1".into(),
            run_id: "run".into(),
            evidence_id: EvidenceId("evidence:run:1".into()),
            mapping_evidence_id: EvidenceId("evidence:run:1:verified-static-mapping".into()),
            module_id: "sha256:abc".into(),
            rva: HexAddress(0x1829),
            frame_position: None,
            function_id: "function:sha256:abc+rva:0x1800".into(),
            mapper_backend: "ghidra".into(),
            mapper_version: "11.0".into(),
            verification_basis: "exact_sha256".into(),
        };
        mapping.validate().unwrap();
        assert!(validate_record_evidence(
            &TraceRecord::VerifiedStaticMapping(mapping.clone()),
            &HashSet::new()
        )
        .is_err());
        let mut invalid = mapping.clone();
        invalid.function_id.clear();
        assert!(invalid.validate().is_err());
        invalid = mapping.clone();
        invalid.mapper_backend.clear();
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn verified_static_mapping_requires_one_exact_runtime_match() {
        let runtime = observation();
        let mapping = VerifiedStaticMapping {
            schema_version: TRACE_SCHEMA_VERSION,
            mapping_id: "static-mapping:run:1".into(),
            run_id: runtime.run_id.clone(),
            evidence_id: runtime.evidence_id.clone(),
            mapping_evidence_id: EvidenceId("evidence:run:1:verified-static-mapping".into()),
            module_id: runtime.module.module_id.clone(),
            rva: HexAddress(0x1829),
            frame_position: None,
            function_id: "function:sha256:abc+rva:0x1800".into(),
            mapper_backend: "ghidra".into(),
            mapper_version: "11.0".into(),
            verification_basis: "exact_sha256".into(),
        };
        let records = vec![
            TraceRecord::Observation(runtime.clone()),
            TraceRecord::VerifiedStaticMapping(mapping.clone()),
        ];
        let edges = derive_deterministic_correlations(&records);
        let mapped: Vec<_> = edges
            .iter()
            .filter(|edge| edge.relationship == "verified_static_function")
            .collect();
        assert_eq!(mapped.len(), 1);
        assert_eq!(
            mapped[0].from,
            GraphNodeRef::Evidence(runtime.evidence_id.clone())
        );
        assert_eq!(
            mapped[0].to,
            GraphNodeRef::Function(mapping.function_id.clone())
        );
        assert_eq!(
            mapped[0].evidence_ids,
            vec![
                runtime.evidence_id.clone(),
                mapping.mapping_evidence_id.clone()
            ]
        );

        let mut framed = observation();
        framed.call_stack = Some(call_stack());
        let mut frame_mapping = mapping.clone();
        frame_mapping.mapping_id = "static-mapping:run:frame-1".into();
        frame_mapping.mapping_evidence_id =
            EvidenceId("evidence:run:1:verified-static-mapping:frame-1".into());
        frame_mapping.rva = HexAddress(0x1a00);
        frame_mapping.frame_position = Some(1);
        let frame_edges: Vec<_> = derive_deterministic_correlations(&[
            TraceRecord::Observation(framed),
            TraceRecord::VerifiedStaticMapping(mapping.clone()),
            TraceRecord::VerifiedStaticMapping(frame_mapping),
        ])
        .into_iter()
        .filter(|edge| edge.relationship == "verified_static_function")
        .collect();
        assert_eq!(frame_edges.len(), 2);
        assert!(frame_edges
            .iter()
            .any(|edge| matches!(edge.from, GraphNodeRef::Evidence(_))));
        assert!(frame_edges
            .iter()
            .any(|edge| matches!(edge.from, GraphNodeRef::StackFrame(_))));

        let mut mismatched = mapping.clone();
        mismatched.module_id = "sha256:other".into();
        assert!(!derive_deterministic_correlations(&[
            TraceRecord::Observation(runtime.clone()),
            TraceRecord::VerifiedStaticMapping(mismatched),
        ])
        .iter()
        .any(|edge| edge.relationship == "verified_static_function"));

        let mut duplicate = mapping.clone();
        duplicate.mapping_id = "static-mapping:run:2".into();
        duplicate.mapping_evidence_id =
            EvidenceId("evidence:run:1:verified-static-mapping:2".into());
        assert!(!derive_deterministic_correlations(&[
            TraceRecord::Observation(runtime),
            TraceRecord::VerifiedStaticMapping(mapping),
            TraceRecord::VerifiedStaticMapping(duplicate),
        ])
        .iter()
        .any(|edge| edge.relationship == "verified_static_function"));
    }

    #[test]
    fn resolved_dynamic_static_mapping_round_trips_and_derives_from_target_evidence() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-dynamic-mapping-{unique}"));
        let resolution = resolved_dynamic_resolution();
        let mapping = dynamic_mapping(&resolution, "static-mapping:dynamic-target");
        let source = TraceRecord::DynamicResolutionObservation(Box::new(resolution.clone()));
        let map = TraceRecord::VerifiedStaticMapping(mapping.clone());
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer.append(&source).unwrap();
        writer.append(&map).unwrap();
        writer
            .finish(RunManifest::new(
                "run".into(),
                "2026-09-03T12:00:00Z".into(),
                "fixture.exe".into(),
                "abc".into(),
            ))
            .unwrap();

        let bundle = TraceBundle::load(&directory).unwrap();
        assert_eq!(bundle.records, vec![source, map]);
        let export = bundle.ghidra_export();
        assert_eq!(export.dynamic_resolutions, vec![resolution.clone()]);
        assert_eq!(export.static_mappings, vec![mapping.clone()]);

        let correlations = derive_deterministic_correlations(&bundle.records);
        let mapped: Vec<_> = correlations
            .iter()
            .filter(|edge| edge.relationship == "verified_static_function")
            .collect();
        assert_eq!(mapped.len(), 1);
        assert_eq!(
            mapped[0].from,
            GraphNodeRef::Evidence(resolution.evidence_id.clone())
        );
        assert_eq!(
            mapped[0].to,
            GraphNodeRef::Function(mapping.function_id.clone())
        );
        assert_eq!(
            mapped[0].evidence_ids,
            vec![
                resolution.evidence_id.clone(),
                mapping.mapping_evidence_id.clone()
            ]
        );
        assert_eq!(
            correlations,
            derive_deterministic_correlations(&bundle.records)
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn dynamic_mapping_requires_a_unique_explicit_target_binding() {
        let resolution = resolved_dynamic_resolution();
        let valid_mapping = dynamic_mapping(&resolution, "static-mapping:dynamic-target");

        let mut unresolved = resolution.clone();
        unresolved.result = ResolutionResult::Unresolved {
            reason: "symbol not found".into(),
        };
        let mut resolver_only = valid_mapping.clone();
        resolver_only.mapping_id = "static-mapping:resolver-only".into();
        resolver_only.module_id = module().module_id;
        resolver_only.rva = HexAddress(0x1829);
        assert_dynamic_mapping_rejected(unresolved, resolver_only);

        let mut mismatched_module = valid_mapping.clone();
        mismatched_module.mapping_id = "static-mapping:wrong-target-module".into();
        mismatched_module.module_id = "sha256:other".into();
        assert_dynamic_mapping_rejected(resolution.clone(), mismatched_module);

        let mut mismatched_rva = valid_mapping.clone();
        mismatched_rva.mapping_id = "static-mapping:wrong-target-rva".into();
        mismatched_rva.rva = HexAddress(0x1830);
        assert_dynamic_mapping_rejected(resolution.clone(), mismatched_rva);

        let mut framed = valid_mapping.clone();
        framed.mapping_id = "static-mapping:dynamic-frame".into();
        framed.frame_position = Some(0);
        assert_dynamic_mapping_rejected(resolution.clone(), framed);

        let mut inconsistent = resolution.clone();
        if let ResolutionResult::Resolved {
            runtime_address, ..
        } = &mut inconsistent.result
        {
            *runtime_address = HexAddress(runtime_address.0 + 1);
        }
        let no_edge = derive_deterministic_correlations(&[
            TraceRecord::DynamicResolutionObservation(Box::new(inconsistent)),
            TraceRecord::VerifiedStaticMapping(valid_mapping.clone()),
        ]);
        assert!(!no_edge
            .iter()
            .any(|edge| edge.relationship == "verified_static_function"));

        let mut collision = observation();
        collision.evidence_id = resolution.evidence_id.clone();
        let resolution_record =
            TraceRecord::DynamicResolutionObservation(Box::new(resolution.clone()));
        let collision_record = TraceRecord::Observation(collision);
        let mapping_record = TraceRecord::VerifiedStaticMapping(valid_mapping);
        for records in [
            vec![
                resolution_record.clone(),
                collision_record.clone(),
                mapping_record.clone(),
            ],
            vec![collision_record, resolution_record, mapping_record],
        ] {
            assert!(!derive_deterministic_correlations(&records)
                .iter()
                .any(|edge| edge.relationship == "verified_static_function"));
        }
    }

    #[test]
    fn observation_serialization_is_deterministic_and_replayable() {
        let record = TraceRecord::Observation(observation());
        let first = serde_json::to_string(&record).unwrap();
        let second = serde_json::to_string(&record).unwrap();
        assert_eq!(first, second);
        assert_eq!(serde_json::from_str::<TraceRecord>(&first).unwrap(), record);
    }

    #[test]
    fn metadata_only_redacted_string_replays_without_content_correlation() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-redacted-string-{unique}"));
        let record = TraceRecord::Observation(metadata_only_redacted_observation());
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer.append(&record).unwrap();
        writer
            .finish(RunManifest::new(
                "run".into(),
                "2026-09-03T12:00:00Z".into(),
                "fixture.exe".into(),
                "abc".into(),
            ))
            .unwrap();

        let bundle = TraceBundle::load(&directory).unwrap();
        assert_eq!(bundle.records, vec![record]);
        assert!(!derive_deterministic_correlations(&bundle.records)
            .iter()
            .any(|edge| edge.relationship == "captured_string"));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn metadata_only_redacted_string_rejects_retained_content_or_invalid_policy() {
        let mut retained_content = metadata_only_redacted_observation();
        retained_content.data.transformed_string = "retained".into();
        retained_content
            .data
            .capture
            .as_mut()
            .unwrap()
            .captured_length = 8;
        assert!(matches!(
            validate_record_schema(&TraceRecord::Observation(retained_content)),
            Err(TraceError::Integrity(_))
        ));

        let mut invalid_policy = metadata_only_redacted_observation();
        invalid_policy.data.capture.as_mut().unwrap().redaction = Redaction::Applied {
            policy: "other-policy".into(),
            removed_bytes: None,
        };
        assert!(matches!(
            validate_record_schema(&TraceRecord::Observation(invalid_policy)),
            Err(TraceError::Integrity(_))
        ));
    }

    #[test]
    fn normalizes_an_address_relative_to_its_loaded_module() {
        assert_eq!(
            AddressNormalizer::normalize_in_module(&module(), HexAddress(0x0001_4000_1829)),
            AddressMapping::Mapped {
                module_id: "sha256:abc".into(),
                runtime_address: HexAddress(0x0001_4000_1829),
                rva: HexAddress(0x1829),
            }
        );
    }

    #[test]
    fn invalid_addresses_are_unmapped_instead_of_guessed() {
        assert!(matches!(
            AddressNormalizer::normalize_in_module(&module(), HexAddress(0x0001_3fff_ffff)),
            AddressMapping::Unmapped { .. }
        ));
        let mut zero_sized = module();
        zero_sized.size = 0;
        assert!(matches!(
            AddressNormalizer::normalize_in_module(&zero_sized, zero_sized.base_address),
            AddressMapping::Unmapped { .. }
        ));
    }

    #[test]
    fn replay_rejects_inconsistent_primary_mappings_but_keeps_legacy_unresolved_records() {
        let module = module();
        let runtime_address = HexAddress(module.base_address.0 + 0x1829);
        let invalid_locations = [
            AddressMapping::Mapped {
                module_id: "another-module".into(),
                runtime_address,
                rva: HexAddress(0x1829),
            },
            AddressMapping::Mapped {
                module_id: module.module_id.clone(),
                runtime_address: HexAddress(runtime_address.0 + 1),
                rva: HexAddress(0x1829),
            },
            AddressMapping::Mapped {
                module_id: module.module_id.clone(),
                runtime_address,
                rva: HexAddress(0x182a),
            },
            AddressMapping::Mapped {
                module_id: module.module_id.clone(),
                runtime_address: HexAddress(module.base_address.0 + module.size),
                rva: HexAddress(module.size),
            },
        ];

        for location in invalid_locations {
            let mut string = observation();
            string.location = location.clone();
            assert!(matches!(
                validate_record_schema(&TraceRecord::Observation(string)),
                Err(TraceError::Integrity(_))
            ));

            let mut memory = memory_observation();
            memory.location = location;
            assert!(matches!(
                validate_record_schema(&TraceRecord::MemoryObservation(Box::new(memory))),
                Err(TraceError::Integrity(_))
            ));
        }

        let mut no_identity = observation();
        no_identity.module.module_id.clear();
        no_identity.location =
            AddressNormalizer::normalize_in_module(&no_identity.module, runtime_address);
        assert!(validate_record_schema(&TraceRecord::Observation(no_identity)).is_err());

        let mut no_identity = memory_observation();
        no_identity.module.module_id.clear();
        no_identity.location =
            AddressNormalizer::normalize_in_module(&no_identity.module, runtime_address);
        assert!(
            validate_record_schema(&TraceRecord::MemoryObservation(Box::new(no_identity))).is_err()
        );

        let mut legacy = observation();
        legacy.source.protocol_version = 1;
        legacy.process_id = None;
        legacy.data.capture = None;
        legacy.location = AddressMapping::Unmapped {
            runtime_address: HexAddress(0x1234),
            reason: UnmappedReason::NoContainingModule,
        };
        assert!(validate_record_schema(&TraceRecord::Observation(legacy)).is_ok());
    }

    #[test]
    fn module_matching_prefers_hash_and_never_weakly_accepts_a_hash_mismatch() {
        let exact = StaticModuleIdentity {
            name: "other.exe".into(),
            size: 1,
            sha256: Some("ABC".into()),
        };
        assert_eq!(match_module(&module(), &exact), ModuleMatch::ExactSha256);
        let mismatch = StaticModuleIdentity {
            name: "fixture.exe".into(),
            size: 0x4000,
            sha256: Some("def".into()),
        };
        assert_eq!(match_module(&module(), &mismatch), ModuleMatch::Mismatch);

        let mut without_hash = module();
        without_hash.sha256 = None;
        let weak = StaticModuleIdentity {
            name: "FIXTURE.EXE".into(),
            size: 0x4000,
            sha256: None,
        };
        assert_eq!(
            match_module(&without_hash, &weak),
            ModuleMatch::WeakNameAndSize
        );
    }

    #[test]
    fn partial_bundle_retains_evidence_and_incomplete_status() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-partial-{unique}"));
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        let record = TraceRecord::Observation(observation());
        writer.append(&record).unwrap();
        let manifest = RunManifest::new(
            "run".into(),
            "2026-09-03T12:00:00Z".into(),
            "fixture.exe".into(),
            "abc".into(),
        );
        let saved = writer.finish_with_completion(manifest, false).unwrap();
        assert!(!saved.completed);
        let bundle = TraceBundle::load(&directory).unwrap();
        assert!(!bundle.manifest.completed);
        assert_eq!(bundle.records, vec![record]);
        assert_eq!(bundle.manifest.observation_count, 1);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn bundle_persistence_replays_all_records() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-test-{unique}"));
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        let record = TraceRecord::Observation(observation());
        writer.append(&record).unwrap();
        let manifest = RunManifest::new(
            "run".into(),
            "2026-09-03T12:00:00Z".into(),
            "fixture.exe".into(),
            "abc".into(),
        );
        writer.finish(manifest).unwrap();

        let bundle = TraceBundle::load(&directory).unwrap();
        assert_eq!(bundle.records, vec![record]);
        assert_eq!(bundle.manifest.observation_count, 1);
        assert_eq!(bundle.manifest.modules, vec![module()]);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn dynamic_resolution_replays_and_exports() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-resolution-{unique}"));
        let record =
            TraceRecord::DynamicResolutionObservation(Box::new(DynamicResolutionObservation {
                schema_version: TRACE_SCHEMA_VERSION,
                event_id: EventId("event:run:1".into()),
                evidence_id: EvidenceId("evidence:run:1:dynamic-resolution".into()),
                run_id: "run".into(),
                sequence: 1,
                observed_at: "now".into(),
                source: ObservationSource {
                    backend: "test".into(),
                    agent_version: "1".into(),
                    protocol_version: COLLECTOR_PROTOCOL_VERSION,
                },
                process_id: 1,
                thread_id: 1,
                resolver: ResolverCall {
                    name: "GetProcAddress".into(),
                    module: module(),
                    runtime_address: HexAddress(0x0001_4000_1829),
                    location: AddressNormalizer::normalize_in_module(
                        &module(),
                        HexAddress(0x0001_4000_1829),
                    ),
                },
                requested_module: "kernel32.dll".into(),
                requested_symbol: "Sleep".into(),
                result: ResolutionResult::Unresolved {
                    reason: "not found".into(),
                },
            }));
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer.append(&record).unwrap();
        writer
            .finish(RunManifest::new(
                "run".into(),
                "now".into(),
                "fixture.exe".into(),
                "abc".into(),
            ))
            .unwrap();
        let bundle = TraceBundle::load(&directory).unwrap();
        assert_eq!(bundle.records, vec![record]);
        assert_eq!(bundle.manifest.dynamic_resolution_count, 1);
        assert_eq!(bundle.ghidra_export().dynamic_resolutions.len(), 1);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn file_activity_replays_and_exports() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-file-activity-{unique}"));
        let record = TraceRecord::FileActivityObservation(Box::new(file_activity()));
        assert_eq!(
            serde_json::from_str::<TraceRecord>(&serde_json::to_string(&record).unwrap()).unwrap(),
            record
        );
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer.append(&record).unwrap();
        writer
            .finish(RunManifest::new(
                "run".into(),
                "now".into(),
                "fixture.exe".into(),
                "abc".into(),
            ))
            .unwrap();
        let bundle = TraceBundle::load(&directory).unwrap();
        assert_eq!(bundle.records, vec![record]);
        assert_eq!(bundle.manifest.file_activity_count, 1);
        assert_eq!(
            bundle.ghidra_export().file_activities,
            vec![file_activity()]
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn file_activity_validation_rejects_invalid_target_result_and_mapping() {
        let mut blank = file_activity();
        blank.target.path.clear();
        blank.target.capture.requested_length = RequestedLength::Known { bytes: 0 };
        blank.target.capture.captured_length = 0;
        assert!(matches!(
            validate_record_schema(&TraceRecord::FileActivityObservation(Box::new(blank))),
            Err(TraceError::Integrity(_))
        ));
        let mut oversized = file_activity();
        oversized.target.path = "x".repeat(MAX_FILE_ACTIVITY_PATH_BYTES + 1);
        oversized.target.capture.requested_length = RequestedLength::Known {
            bytes: oversized.target.path.len() as u64,
        };
        oversized.target.capture.captured_length = oversized.target.path.len() as u64;
        assert!(matches!(
            validate_record_schema(&TraceRecord::FileActivityObservation(Box::new(oversized))),
            Err(TraceError::Integrity(_))
        ));
        let mut unavailable_target = file_activity();
        unavailable_target.target.path.clear();
        unavailable_target.target.capture = CaptureMetadata {
            requested_length: RequestedLength::Unavailable {
                reason: "target unavailable".into(),
            },
            captured_length: 0,
            truncated: false,
            redaction: Redaction::None,
            availability: DataAvailability::Unavailable {
                reason: "target unavailable".into(),
            },
        };
        unavailable_target.target.path = "unexpected".into();
        assert!(matches!(
            validate_record_schema(&TraceRecord::FileActivityObservation(Box::new(
                unavailable_target
            ))),
            Err(TraceError::Integrity(_))
        ));

        let mut too_many_bytes = file_activity();
        too_many_bytes.result = FileWriteResult::Success { written_bytes: 5 };
        assert!(matches!(
            validate_record_schema(&TraceRecord::FileActivityObservation(Box::new(
                too_many_bytes
            ))),
            Err(TraceError::Integrity(_))
        ));
        let mut bad_mapping = file_activity();
        bad_mapping.runtime_address = HexAddress(0x0001_4000_1900);
        assert!(matches!(
            validate_record_schema(&TraceRecord::FileActivityObservation(Box::new(bad_mapping))),
            Err(TraceError::Integrity(_))
        ));
    }

    #[test]
    fn registry_write_replays_and_exports_without_value_contents() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-registry-write-{unique}"));
        let record = TraceRecord::RegistryWriteObservation(Box::new(registry_write()));
        let encoded = serde_json::to_string(&record).unwrap();
        assert!(encoded.contains("registry_write_observation"));
        assert!(!encoded.contains("value_data"));
        assert!(!encoded.contains("contents"));
        assert_eq!(
            serde_json::from_str::<TraceRecord>(&encoded).unwrap(),
            record
        );

        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer.append(&record).unwrap();
        writer
            .finish(RunManifest::new(
                "run".into(),
                "now".into(),
                "fixture.exe".into(),
                "abc".into(),
            ))
            .unwrap();
        let bundle = TraceBundle::load(&directory).unwrap();
        assert_eq!(bundle.records, vec![record]);
        assert_eq!(bundle.manifest.registry_write_count, 1);
        assert_eq!(
            bundle.ghidra_export().registry_writes,
            vec![registry_write()]
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn registry_write_validation_preserves_bounded_capture_and_result_states() {
        let mut blank_key = registry_write();
        blank_key.target.key_path.clear();
        blank_key.target.key_capture.requested_length = RequestedLength::Known { bytes: 0 };
        blank_key.target.key_capture.captured_length = 0;
        assert!(matches!(
            validate_record_schema(&TraceRecord::RegistryWriteObservation(Box::new(blank_key))),
            Err(TraceError::Integrity(_))
        ));

        let mut oversized_key = registry_write();
        oversized_key.target.key_path = "x".repeat(MAX_REGISTRY_KEY_PATH_BYTES + 1);
        oversized_key.target.key_capture.requested_length = RequestedLength::Known {
            bytes: oversized_key.target.key_path.len() as u64,
        };
        oversized_key.target.key_capture.captured_length =
            oversized_key.target.key_path.len() as u64;
        assert!(matches!(
            validate_record_schema(&TraceRecord::RegistryWriteObservation(Box::new(
                oversized_key
            ))),
            Err(TraceError::Integrity(_))
        ));

        let mut bad_value_capture = registry_write();
        bad_value_capture.target.value_capture.captured_length = 1;
        assert!(matches!(
            validate_record_schema(&TraceRecord::RegistryWriteObservation(Box::new(
                bad_value_capture
            ))),
            Err(TraceError::Integrity(_))
        ));

        let mut unavailable_value = registry_write();
        unavailable_value.target.value_name.clear();
        unavailable_value.target.value_capture = CaptureMetadata {
            requested_length: RequestedLength::Unavailable {
                reason: "value name unavailable".into(),
            },
            captured_length: 0,
            truncated: false,
            redaction: Redaction::None,
            availability: DataAvailability::Unavailable {
                reason: "value name unavailable".into(),
            },
        };
        unavailable_value.result = RegistryWriteResult::Unavailable {
            reason: "write result unavailable".into(),
        };
        assert!(
            validate_record_schema(&TraceRecord::RegistryWriteObservation(Box::new(
                unavailable_value
            )))
            .is_ok()
        );

        let mut failed_without_reason = registry_write();
        failed_without_reason.result = RegistryWriteResult::Failed { reason: " ".into() };
        assert!(matches!(
            validate_record_schema(&TraceRecord::RegistryWriteObservation(Box::new(
                failed_without_reason
            ))),
            Err(TraceError::Integrity(_))
        ));

        let mut bad_mapping = registry_write();
        bad_mapping.runtime_address = HexAddress(0x0001_4000_1900);
        assert!(matches!(
            validate_record_schema(&TraceRecord::RegistryWriteObservation(Box::new(
                bad_mapping
            ))),
            Err(TraceError::Integrity(_))
        ));
    }

    #[test]
    fn network_activity_replays_and_exports_without_payload() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-network-activity-{unique}"));
        let record = TraceRecord::NetworkActivityObservation(Box::new(network_activity()));
        let encoded = serde_json::to_string(&record).unwrap();
        assert!(encoded.contains("network_activity_observation"));
        assert!(!encoded.contains("payload"));
        assert_eq!(
            serde_json::from_str::<TraceRecord>(&encoded).unwrap(),
            record
        );
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer.append(&record).unwrap();
        writer
            .finish(RunManifest::new(
                "run".into(),
                "now".into(),
                "fixture.exe".into(),
                "abc".into(),
            ))
            .unwrap();
        let bundle = TraceBundle::load(&directory).unwrap();
        assert_eq!(bundle.records, vec![record]);
        assert_eq!(bundle.manifest.network_activity_count, 1);
        assert_eq!(
            bundle.ghidra_export().network_activities,
            vec![network_activity()]
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn network_activity_validation_preserves_bounded_endpoint_and_result_states() {
        let mut blank = network_activity();
        blank.target.address.clear();
        blank.target.capture.requested_length = RequestedLength::Known { bytes: 0 };
        blank.target.capture.captured_length = 0;
        assert!(matches!(
            validate_record_schema(&TraceRecord::NetworkActivityObservation(Box::new(blank))),
            Err(TraceError::Integrity(_))
        ));

        let mut oversized = network_activity();
        oversized.target.address = "x".repeat(MAX_NETWORK_ENDPOINT_BYTES + 1);
        oversized.target.capture.requested_length = RequestedLength::Known {
            bytes: oversized.target.address.len() as u64,
        };
        oversized.target.capture.captured_length = oversized.target.address.len() as u64;
        assert!(matches!(
            validate_record_schema(&TraceRecord::NetworkActivityObservation(Box::new(
                oversized
            ))),
            Err(TraceError::Integrity(_))
        ));

        let mut unavailable = network_activity();
        unavailable.target.address.clear();
        unavailable.target.capture = CaptureMetadata {
            requested_length: RequestedLength::Unavailable {
                reason: "endpoint unavailable".into(),
            },
            captured_length: 0,
            truncated: false,
            redaction: Redaction::None,
            availability: DataAvailability::Unavailable {
                reason: "endpoint unavailable".into(),
            },
        };
        unavailable.result = NetworkConnectResult::Unavailable {
            reason: "result unavailable".into(),
        };
        assert!(
            validate_record_schema(&TraceRecord::NetworkActivityObservation(Box::new(
                unavailable
            )))
            .is_ok()
        );

        let mut invalid_port = network_activity();
        invalid_port.target.port = 0;
        assert!(matches!(
            validate_record_schema(&TraceRecord::NetworkActivityObservation(Box::new(
                invalid_port
            ))),
            Err(TraceError::Integrity(_))
        ));

        let mut failed_without_reason = network_activity();
        failed_without_reason.result = NetworkConnectResult::Failed { reason: " ".into() };
        assert!(matches!(
            validate_record_schema(&TraceRecord::NetworkActivityObservation(Box::new(
                failed_without_reason
            ))),
            Err(TraceError::Integrity(_))
        ));

        let mut bad_mapping = network_activity();
        bad_mapping.runtime_address = HexAddress(0x0001_4000_1900);
        assert!(matches!(
            validate_record_schema(&TraceRecord::NetworkActivityObservation(Box::new(
                bad_mapping
            ))),
            Err(TraceError::Integrity(_))
        ));
    }

    #[test]
    fn network_activity_rejects_duplicate_evidence_and_cross_run_records() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-network-integrity-{unique}"));
        let record = TraceRecord::NetworkActivityObservation(Box::new(network_activity()));
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer.append(&record).unwrap();
        assert!(matches!(
            writer.append(&record),
            Err(TraceError::Integrity(_))
        ));

        let mut other_run = network_activity();
        other_run.run_id = "other-run".into();
        other_run.event_id = EventId("event:other-run:1".into());
        other_run.evidence_id = EvidenceId("evidence:other-run:1:network-activity".into());
        assert!(matches!(
            writer.append(&TraceRecord::NetworkActivityObservation(Box::new(
                other_run
            ))),
            Err(TraceError::Integrity(_))
        ));
        drop(writer);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn process_activity_replays_and_exports_with_process_spawn_semantics() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-process-activity-{unique}"));
        let record = TraceRecord::ProcessActivityObservation(Box::new(process_activity()));
        let encoded = serde_json::to_string(&record).unwrap();
        assert!(encoded.contains("process_activity_observation"));
        assert!(encoded.contains("process_spawn"));
        assert_eq!(
            serde_json::from_str::<TraceRecord>(&encoded).unwrap(),
            record
        );
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer.append(&record).unwrap();
        writer
            .finish(RunManifest::new(
                "run".into(),
                "now".into(),
                "fixture.exe".into(),
                "abc".into(),
            ))
            .unwrap();
        let bundle = TraceBundle::load(&directory).unwrap();
        assert_eq!(bundle.records, vec![record]);
        assert_eq!(bundle.manifest.process_activity_count, 1);
        assert_eq!(
            bundle.ghidra_export().process_activities,
            vec![process_activity()]
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn process_activity_validation_bounds_inputs_and_never_invents_child_identity() {
        let mut oversized = process_activity();
        let value = "x".repeat(MAX_PROCESS_SPAWN_REQUESTED_COMMAND_LINE_BYTES + 1);
        oversized.requested_command_line = Some(ProcessSpawnInput {
            capture: CaptureMetadata {
                requested_length: RequestedLength::Known {
                    bytes: value.len() as u64,
                },
                captured_length: value.len() as u64,
                truncated: false,
                redaction: Redaction::None,
                availability: DataAvailability::Captured,
            },
            value,
        });
        assert!(matches!(
            validate_record_schema(&TraceRecord::ProcessActivityObservation(Box::new(
                oversized
            ))),
            Err(TraceError::Integrity(_))
        ));

        let mut failure = process_activity();
        failure.requested_image = None;
        failure.result = ProcessSpawnResult::Failed {
            reason: "access denied".into(),
        };
        failure.child_process_id = None;
        failure.child_thread_id = None;
        assert!(
            validate_record_schema(&TraceRecord::ProcessActivityObservation(Box::new(failure)))
                .is_ok()
        );

        let mut invented_child = process_activity();
        invented_child.result = ProcessSpawnResult::Failed {
            reason: "access denied".into(),
        };
        assert!(matches!(
            validate_record_schema(&TraceRecord::ProcessActivityObservation(Box::new(
                invented_child
            ))),
            Err(TraceError::Integrity(_))
        ));

        let mut unavailable = process_activity();
        unavailable.requested_working_directory = Some(ProcessSpawnInput {
            value: String::new(),
            capture: CaptureMetadata {
                requested_length: RequestedLength::Unavailable {
                    reason: "null pointer".into(),
                },
                captured_length: 0,
                truncated: false,
                redaction: Redaction::None,
                availability: DataAvailability::Unavailable {
                    reason: "null pointer".into(),
                },
            },
        });
        unavailable.result = ProcessSpawnResult::Unavailable {
            reason: "return unavailable".into(),
        };
        unavailable.child_process_id = None;
        unavailable.child_thread_id = None;
        assert!(
            validate_record_schema(&TraceRecord::ProcessActivityObservation(Box::new(
                unavailable
            )))
            .is_ok()
        );
    }

    #[test]
    fn process_activity_rejects_duplicate_evidence_and_cross_run_records() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-process-integrity-{unique}"));
        let record = TraceRecord::ProcessActivityObservation(Box::new(process_activity()));
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer.append(&record).unwrap();
        assert!(matches!(
            writer.append(&record),
            Err(TraceError::Integrity(_))
        ));
        let mut foreign = process_activity();
        foreign.run_id = "other-run".into();
        foreign.event_id = EventId("event:other-run:1".into());
        foreign.evidence_id = EvidenceId("evidence:other-run:1:process-activity".into());
        assert!(matches!(
            writer.append(&TraceRecord::ProcessActivityObservation(Box::new(foreign))),
            Err(TraceError::Integrity(_))
        ));
        drop(writer);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn permission_transition_replays_and_exports() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-permission-{unique}"));
        let record = TraceRecord::PermissionTransitionObservation(Box::new(
            PermissionTransitionObservation {
                schema_version: TRACE_SCHEMA_VERSION,
                event_id: EventId("event:run:1".into()),
                evidence_id: EvidenceId("evidence:run:1:permission-transition".into()),
                run_id: "run".into(),
                sequence: 1,
                observed_at: "now".into(),
                source: ObservationSource {
                    backend: "test".into(),
                    agent_version: "1".into(),
                    protocol_version: COLLECTOR_PROTOCOL_VERSION,
                },
                process_id: 1,
                thread_id: 1,
                module: module(),
                location: AddressNormalizer::normalize_in_module(
                    &module(),
                    HexAddress(0x0001_4000_1000),
                ),
                runtime_address: HexAddress(0x0001_4000_1000),
                range_start: HexAddress(0x0001_4000_1829),
                range_size: 0x1000,
                before_protection: MemoryProtection::ReadWrite,
                after_protection: MemoryProtection::ReadExecute,
            },
        ));
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer.append(&record).unwrap();
        writer
            .finish(RunManifest::new(
                "run".into(),
                "now".into(),
                "fixture.exe".into(),
                "abc".into(),
            ))
            .unwrap();
        let bundle = TraceBundle::load(&directory).unwrap();
        assert_eq!(bundle.records, vec![record]);
        assert_eq!(bundle.manifest.permission_transition_count, 1);
        assert_eq!(bundle.ghidra_export().permission_transitions.len(), 1);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn bounded_memory_change_is_validated_persisted_and_exported() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-memory-{unique}"));
        let record = TraceRecord::MemoryObservation(Box::new(memory_observation()));
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer.append(&record).unwrap();
        writer
            .finish(RunManifest::new(
                "run".into(),
                "2026-09-03T12:00:00Z".into(),
                "fixture.exe".into(),
                "abc".into(),
            ))
            .unwrap();

        let bundle = TraceBundle::load(&directory).unwrap();
        assert_eq!(bundle.records, vec![record]);
        assert_eq!(bundle.manifest.observation_count, 1);
        assert_eq!(bundle.ghidra_export().memory_observations.len(), 1);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn invalid_memory_change_snapshots_are_rejected() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-memory-invalid-{unique}"));
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        let mut unchanged = memory_observation();
        unchanged.after_hex = unchanged.before_hex.clone();
        assert!(matches!(
            writer.append(&TraceRecord::MemoryObservation(Box::new(unchanged))),
            Err(TraceError::Integrity(_))
        ));
        let mut malformed = memory_observation();
        malformed.before_hex = "not-hex!".into();
        assert!(matches!(
            writer.append(&TraceRecord::MemoryObservation(Box::new(malformed))),
            Err(TraceError::Integrity(_))
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn invalid_call_stack_metadata_is_rejected() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-stack-invalid-{unique}"));
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        let mut invalid = memory_observation();
        invalid.call_stack.as_mut().unwrap().frames[0].position = 1;
        assert!(matches!(
            writer.append(&TraceRecord::MemoryObservation(Box::new(invalid))),
            Err(TraceError::Integrity(_))
        ));
        let mut unavailable = memory_observation();
        unavailable.call_stack = Some(CallStack {
            availability: DataAvailability::Unavailable {
                reason: "unwinder unavailable".into(),
            },
            truncated: false,
            frames: Vec::new(),
        });
        writer
            .append(&TraceRecord::MemoryObservation(Box::new(unavailable)))
            .unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn deterministic_graph_edges_are_stable_evidence_backed_and_conservative() {
        let records = vec![
            TraceRecord::Observation(observation()),
            TraceRecord::MemoryObservation(Box::new(memory_observation())),
        ];
        let first = derive_deterministic_correlations(&records);
        let second = derive_deterministic_correlations(&records);
        assert_eq!(first, second);
        assert_eq!(first.len(), 13);
        assert!(first.iter().all(|edge| {
            edge.method == CorrelationMethod::Deterministic
                && edge.evidence_ids.len() == 1
                && !matches!(edge.from, GraphNodeRef::Instruction(_))
                && !matches!(edge.to, GraphNodeRef::Instruction(_))
        }));
        assert!(first.iter().any(|edge| {
            edge.relationship == "changed_during_call_to"
                && matches!(edge.from, GraphNodeRef::Buffer(_))
                && matches!(edge.to, GraphNodeRef::Function(_))
        }));
        assert!(first.iter().any(|edge| {
            edge.relationship == "called_by_frame"
                && matches!(edge.from, GraphNodeRef::StackFrame(_))
                && matches!(edge.to, GraphNodeRef::StackFrame(_))
        }));
        let ids: HashSet<_> = first.iter().map(|edge| &edge.correlation_id.0).collect();
        assert_eq!(ids.len(), first.len());
    }

    #[test]
    fn fixture_buffer_consumer_correlation_requires_unique_captured_preceding_memory() {
        let memory = memory_observation();
        let entry = fixture_consumer_entry(3, memory.memory_address);
        let records = vec![
            TraceRecord::MemoryObservation(Box::new(memory.clone())),
            TraceRecord::CallObservation(Box::new(entry.clone())),
        ];
        let first = derive_deterministic_correlations(&records);
        assert_eq!(first, derive_deterministic_correlations(&records));
        let edges: Vec<_> = first
            .iter()
            .filter(|edge| edge.relationship == "fixture_buffer_consumed_by_selected_call")
            .collect();
        assert_eq!(edges.len(), 1);
        assert_eq!(
            edges[0].correlation_id.0,
            "correlation:run:3:fixture-buffer-consumer-v1"
        );
        assert_eq!(
            edges[0].evidence_ids,
            vec![memory.evidence_id.clone(), entry.evidence_id.clone()]
        );
        assert_eq!(
            edges[0].from,
            GraphNodeRef::Buffer("buffer:run:42:0x12345000".into())
        );
        assert_eq!(
            edges[0].to,
            GraphNodeRef::Evidence(entry.evidence_id.clone())
        );

        let mut generalized = entry.clone();
        generalized.context.hook_name = "another_selected_consumer".into();
        let generalized_edges = derive_deterministic_correlations(&[
            TraceRecord::MemoryObservation(Box::new(memory.clone())),
            TraceRecord::CallObservation(Box::new(generalized)),
        ]);
        assert!(generalized_edges.iter().any(|edge| {
            edge.relationship == "captured_buffer_consumed_by_selected_call"
                && edge.source
                    == DerivationSource::DeterministicRule {
                        rule_id: "captured-buffer-consumer".into(),
                        rule_version: "1".into(),
                    }
                && edge.evidence_ids == vec![memory.evidence_id.clone(), entry.evidence_id.clone()]
        }));

        let mismatch = fixture_consumer_entry(3, HexAddress(0x1234_5001));
        let mismatched = derive_deterministic_correlations(&[
            TraceRecord::MemoryObservation(Box::new(memory.clone())),
            TraceRecord::CallObservation(Box::new(mismatch)),
        ]);
        assert!(!mismatched
            .iter()
            .any(|edge| edge.relationship == "fixture_buffer_consumed_by_selected_call"));

        let unordered = derive_deterministic_correlations(&[
            TraceRecord::CallObservation(Box::new(entry.clone())),
            TraceRecord::MemoryObservation(Box::new(memory.clone())),
        ]);
        assert!(!unordered
            .iter()
            .any(|edge| edge.relationship == "fixture_buffer_consumed_by_selected_call"));

        let across_session = derive_deterministic_correlations(&[
            TraceRecord::MemoryObservation(Box::new(memory.clone())),
            TraceRecord::Lifecycle(session_ended(3)),
            TraceRecord::CallObservation(Box::new(fixture_consumer_entry(
                4,
                memory.memory_address,
            ))),
        ]);
        assert!(!across_session
            .iter()
            .any(|edge| edge.relationship == "fixture_buffer_consumed_by_selected_call"));

        let mut unavailable = memory.clone();
        unavailable.capture.availability = DataAvailability::Unavailable {
            reason: "capture unavailable".into(),
        };
        let unavailable = derive_deterministic_correlations(&[
            TraceRecord::MemoryObservation(Box::new(unavailable)),
            TraceRecord::CallObservation(Box::new(entry.clone())),
        ]);
        assert!(!unavailable
            .iter()
            .any(|edge| edge.relationship == "fixture_buffer_consumed_by_selected_call"));

        let mut redacted_entry = entry.clone();
        let calls::CallPhase::Enter { arguments, .. } = redacted_entry.data.as_mut() else {
            panic!("fixture entry must be an enter phase");
        };
        arguments.selected[0].buffer = Some(calls::ArgumentBuffer::Redacted {
            requested_length: HexAddress(4),
            policy: "selected-call-input-buffer-v1".into(),
        });
        let redacted = derive_deterministic_correlations(&[
            TraceRecord::MemoryObservation(Box::new(memory.clone())),
            TraceRecord::CallObservation(Box::new(redacted_entry)),
        ]);
        assert!(!redacted
            .iter()
            .any(|edge| edge.relationship == "fixture_buffer_consumed_by_selected_call"));

        let mut ambiguous = memory.clone();
        ambiguous.sequence = 1;
        ambiguous.event_id = EventId("event:run:1".into());
        ambiguous.evidence_id = EvidenceId("evidence:run:1:memory-changed".into());
        let ambiguous = derive_deterministic_correlations(&[
            TraceRecord::MemoryObservation(Box::new(ambiguous)),
            TraceRecord::MemoryObservation(Box::new(memory)),
            TraceRecord::CallObservation(Box::new(entry)),
        ]);
        assert!(!ambiguous
            .iter()
            .any(|edge| edge.relationship == "fixture_buffer_consumed_by_selected_call"));
    }

    #[test]
    fn unresolved_locations_do_not_create_function_boundary_edges() {
        let mut unresolved = observation();
        unresolved.location = AddressMapping::Unmapped {
            runtime_address: HexAddress(0x1234),
            reason: UnmappedReason::NoContainingModule,
        };
        let correlations =
            derive_deterministic_correlations(&[TraceRecord::Observation(unresolved)]);
        assert!(!correlations
            .iter()
            .any(|edge| edge.relationship == "observed_at_function_boundary"));
    }

    #[test]
    fn evidence_ids_survive_serialization_unchanged() {
        let expected = EvidenceId("evidence:run:42:string-transformed".into());
        let encoded = serde_json::to_string(&expected).unwrap();
        assert_eq!(
            serde_json::from_str::<EvidenceId>(&encoded).unwrap(),
            expected
        );
    }

    #[test]
    fn deterministic_correlation_visitor_stops_on_the_first_visitor_error() {
        let mut visited = 0;
        let result =
            visit_deterministic_correlations(&[TraceRecord::Observation(observation())], |_| {
                visited += 1;
                Err("bounded visitor stopped")
            });
        assert_eq!(result, Err("bounded visitor stopped"));
        assert_eq!(visited, 1);
    }

    #[test]
    fn evidence_linked_derivations_are_replayable() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-derived-test-{unique}"));
        let evidence_id = observation().evidence_id;
        let finding = TraceRecord::Finding(Finding {
            schema_version: TRACE_SCHEMA_VERSION,
            finding_id: FindingId("finding:run:1".into()),
            run_id: "run".into(),
            claim: "the observed function produced the captured string".into(),
            severity: FindingSeverity::Unspecified,
            created_at: "2026-09-03T12:00:01Z".into(),
            source: DerivationSource::Analyst {
                identifier: "analyst@example".into(),
            },
            evidence_ids: vec![evidence_id.clone()],
        });
        let hypothesis = TraceRecord::Hypothesis(Hypothesis {
            schema_version: TRACE_SCHEMA_VERSION,
            hypothesis_id: HypothesisId("hypothesis:run:1".into()),
            run_id: "run".into(),
            claim: "the string may be configuration data".into(),
            created_at: "2026-09-03T12:00:02Z".into(),
            source: DerivationSource::Heuristic {
                heuristic_id: "configuration-shape".into(),
                heuristic_version: "1".into(),
            },
            evidence_ids: vec![evidence_id.clone()],
        });
        let correlation = TraceRecord::Correlation(Correlation {
            schema_version: TRACE_SCHEMA_VERSION,
            correlation_id: CorrelationId("correlation:run:1".into()),
            run_id: "run".into(),
            relationship: "produced_by".into(),
            from: GraphNodeRef::Evidence(evidence_id.clone()),
            to: GraphNodeRef::Instruction("sha256:abc+rva:0x1829".into()),
            method: CorrelationMethod::Deterministic,
            source: DerivationSource::DeterministicRule {
                rule_id: "runtime-location".into(),
                rule_version: "1".into(),
            },
            evidence_ids: vec![evidence_id],
        });

        let static_mapping = TraceRecord::VerifiedStaticMapping(VerifiedStaticMapping {
            schema_version: TRACE_SCHEMA_VERSION,
            mapping_id: "static-mapping:run:replay".into(),
            run_id: "run".into(),
            evidence_id: EvidenceId("evidence:run:1".into()),
            mapping_evidence_id: EvidenceId("evidence:run:1:verified-static-mapping".into()),
            module_id: "sha256:abc".into(),
            rva: HexAddress(0x1829),
            frame_position: None,
            function_id: "function:sha256:abc+rva:0x1800".into(),
            mapper_backend: "ghidra".into(),
            mapper_version: "11.0".into(),
            verification_basis: "exact_sha256".into(),
        });
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer
            .append(&TraceRecord::Observation(observation()))
            .unwrap();
        writer.append(&static_mapping).unwrap();
        writer.append(&finding).unwrap();
        writer.append(&hypothesis).unwrap();
        writer.append(&correlation).unwrap();
        writer
            .finish(RunManifest::new(
                "run".into(),
                "2026-09-03T12:00:00Z".into(),
                "fixture.exe".into(),
                "abc".into(),
            ))
            .unwrap();

        let bundle = TraceBundle::load(&directory).unwrap();
        assert_eq!(bundle.manifest.finding_count, 1);
        assert_eq!(bundle.manifest.hypothesis_count, 1);
        assert_eq!(bundle.manifest.correlation_count, 1);
        assert_eq!(bundle.manifest.static_mapping_count, 1);
        let export = bundle.ghidra_export();
        assert_eq!(export.findings.len(), 1);
        assert_eq!(export.hypotheses.len(), 1);
        assert_eq!(export.correlations.len(), 1);
        assert_eq!(
            export.static_mappings,
            vec![match static_mapping {
                TraceRecord::VerifiedStaticMapping(mapping) => mapping,
                _ => unreachable!(),
            }]
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn hypothesis_validation_rejects_blank_fields_and_duplicate_evidence() {
        let evidence = observation().evidence_id;
        let base = Hypothesis {
            schema_version: TRACE_SCHEMA_VERSION,
            hypothesis_id: HypothesisId("hypothesis:run:1".into()),
            run_id: "run".into(),
            claim: "the analyst has not established this interpretation".into(),
            created_at: "2026-09-14T00:00:00Z".into(),
            source: DerivationSource::Analyst {
                identifier: "analyst@example".into(),
            },
            evidence_ids: vec![evidence.clone()],
        };
        assert!(validate_record_schema(&TraceRecord::Hypothesis(base.clone())).is_ok());
        for invalid in [
            {
                let mut value = base.clone();
                value.hypothesis_id.0.clear();
                value
            },
            {
                let mut value = base.clone();
                value.claim.clear();
                value
            },
            {
                let mut value = base.clone();
                value.created_at.clear();
                value
            },
            {
                let mut value = base.clone();
                value.source = DerivationSource::Analyst {
                    identifier: " ".into(),
                };
                value
            },
            {
                let mut value = base.clone();
                value.evidence_ids.push(evidence.clone());
                value
            },
        ] {
            assert!(validate_record_schema(&TraceRecord::Hypothesis(invalid)).is_err());
        }
    }

    #[test]
    fn legacy_finding_without_severity_defaults_to_unspecified() {
        let finding: Finding = serde_json::from_value(serde_json::json!({
            "schema_version": TRACE_SCHEMA_VERSION,
            "finding_id": "finding:legacy:1",
            "run_id": "run",
            "claim": "legacy analyst conclusion",
            "created_at": "2026-09-14T00:00:00Z",
            "source": {"kind": "analyst", "identifier": "analyst@example"},
            "evidence_ids": ["evidence:run:1"]
        }))
        .unwrap();
        assert_eq!(finding.severity, FindingSeverity::Unspecified);
    }

    #[test]
    fn derived_records_cannot_reference_missing_evidence() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-invalid-test-{unique}"));
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        let unsupported = TraceRecord::Finding(Finding {
            schema_version: TRACE_SCHEMA_VERSION,
            finding_id: FindingId("finding:run:missing".into()),
            run_id: "run".into(),
            claim: "unsupported claim".into(),
            severity: FindingSeverity::Unspecified,
            created_at: "2026-09-03T12:00:00Z".into(),
            source: DerivationSource::Analyst {
                identifier: "analyst@example".into(),
            },
            evidence_ids: vec![EvidenceId("evidence:run:missing".into())],
        });
        let error = writer.append(&unsupported).unwrap_err();
        assert!(matches!(error, TraceError::Integrity(_)));
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn writer_rejects_overwrite_duplicate_evidence_and_cross_run_records() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-immutable-test-{unique}"));
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        assert!(matches!(
            TraceBundleWriter::create(&directory),
            Err(TraceError::AlreadyExists(_))
        ));

        let record = TraceRecord::Observation(observation());
        writer.append(&record).unwrap();
        assert!(matches!(
            writer.append(&record),
            Err(TraceError::Integrity(_))
        ));

        let mut foreign = observation();
        foreign.run_id = "another-run".into();
        foreign.evidence_id = EvidenceId("evidence:another-run:2".into());
        assert!(matches!(
            writer.append(&TraceRecord::Observation(foreign)),
            Err(TraceError::Integrity(_))
        ));

        let mut inconsistent_capture = observation();
        inconsistent_capture.evidence_id = EvidenceId("evidence:run:2".into());
        inconsistent_capture
            .data
            .capture
            .as_mut()
            .unwrap()
            .captured_length = 1;
        assert!(matches!(
            writer.append(&TraceRecord::Observation(inconsistent_capture)),
            Err(TraceError::Integrity(_))
        ));

        let mut wrong_schema = observation();
        wrong_schema.schema_version = TRACE_SCHEMA_VERSION + 1;
        wrong_schema.evidence_id = EvidenceId("evidence:run:2".into());
        assert!(matches!(
            writer.append(&TraceRecord::Observation(wrong_schema)),
            Err(TraceError::Integrity(_))
        ));

        writer
            .finish(RunManifest::new(
                "run".into(),
                "2026-09-03T12:00:00Z".into(),
                "fixture.exe".into(),
                "abc".into(),
            ))
            .unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn writer_rejects_duplicate_correlation_ids() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-correlation-id-{unique}"));
        let observation = observation();
        let correlations =
            derive_deterministic_correlations(&[TraceRecord::Observation(observation.clone())]);
        let correlation = TraceRecord::Correlation(correlations[0].clone());
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer
            .append(&TraceRecord::Observation(observation))
            .unwrap();
        writer.append(&correlation).unwrap();
        assert!(matches!(
            writer.append(&correlation),
            Err(TraceError::Integrity(_))
        ));
        writer
            .finish(RunManifest::new(
                "run".into(),
                "2026-09-03T12:00:00Z".into(),
                "fixture.exe".into(),
                "abc".into(),
            ))
            .unwrap();
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn lifecycle_evidence_is_persisted_and_populates_modules() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-lifecycle-{unique}"));
        let record = TraceRecord::Lifecycle(LifecycleObservation {
            schema_version: TRACE_SCHEMA_VERSION,
            event_id: EventId("event:run:1".into()),
            evidence_id: EvidenceId("evidence:run:1:module-loaded".into()),
            run_id: "run".into(),
            sequence: 1,
            observed_at: "2026-09-03T12:00:00Z".into(),
            source: ObservationSource {
                backend: "frida".into(),
                agent_version: "0.1.0".into(),
                protocol_version: COLLECTOR_PROTOCOL_VERSION,
            },
            data: Box::new(LifecycleData::ModuleLoaded {
                process_id: 42,
                module_instance_id: "module-instance:run:1".into(),
                module: module(),
            }),
        });
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer.append(&record).unwrap();
        writer
            .finish(RunManifest::new(
                "run".into(),
                "2026-09-03T12:00:00Z".into(),
                "fixture.exe".into(),
                "abc".into(),
            ))
            .unwrap();
        let bundle = TraceBundle::load(&directory).unwrap();
        assert_eq!(bundle.manifest.lifecycle_count, 1);
        assert_eq!(bundle.manifest.modules, vec![module()]);
        assert_eq!(bundle.records, vec![record]);
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn schema_one_manifest_omitting_additive_counters_replays_as_zero() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-legacy-manifest-{unique}"));
        fs::create_dir_all(&directory).unwrap();

        let manifest = RunManifest::new(
            "run".into(),
            "2026-09-03T12:00:00Z".into(),
            "fixture.exe".into(),
            "abc".into(),
        );
        let mut manifest_json = serde_json::to_value(manifest).unwrap();
        let object = manifest_json.as_object_mut().unwrap();
        for field in [
            "lifecycle_count",
            "finding_count",
            "hypothesis_count",
            "correlation_count",
            "dynamic_resolution_count",
            "permission_transition_count",
            "file_activity_count",
            "registry_write_count",
            "network_activity_count",
            "process_activity_count",
        ] {
            object.remove(field);
        }
        fs::write(
            directory.join(MANIFEST_FILE),
            serde_json::to_vec_pretty(&manifest_json).unwrap(),
        )
        .unwrap();
        fs::write(directory.join(EVENTS_FILE), b"").unwrap();

        let bundle = TraceBundle::load(&directory).unwrap();
        assert_eq!(bundle.manifest.lifecycle_count, 0);
        assert_eq!(bundle.manifest.finding_count, 0);
        assert_eq!(bundle.manifest.hypothesis_count, 0);
        assert_eq!(bundle.manifest.correlation_count, 0);
        assert_eq!(bundle.manifest.file_activity_count, 0);
        assert_eq!(bundle.manifest.registry_write_count, 0);
        assert_eq!(bundle.manifest.network_activity_count, 0);
        assert_eq!(bundle.manifest.process_activity_count, 0);
        assert!(bundle.records.is_empty());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn protocol_one_observation_replays_without_inventing_process_or_capture_metadata() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-legacy-observation-{unique}"));
        fs::create_dir_all(&directory).unwrap();

        let mut legacy = observation();
        legacy.source.protocol_version = 1;
        legacy.process_id = None;
        legacy.data.capture = None;
        let record = TraceRecord::Observation(legacy.clone());

        let mut manifest = RunManifest::new(
            "run".into(),
            "2026-09-03T12:00:00Z".into(),
            "fixture.exe".into(),
            "abc".into(),
        );
        manifest.protocol_version = 1;
        manifest.modules = vec![module()];
        manifest.observation_count = 1;
        fs::write(
            directory.join(MANIFEST_FILE),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(
            directory.join(EVENTS_FILE),
            format!("{}\n", serde_json::to_string(&record).unwrap()),
        )
        .unwrap();

        let bundle = TraceBundle::load(&directory).unwrap();
        let TraceRecord::Observation(replayed) = &bundle.records[0] else {
            panic!("legacy fixture did not replay as an observation");
        };
        assert_eq!(replayed.source.protocol_version, 1);
        assert_eq!(replayed.process_id, None);
        assert_eq!(replayed.data.capture, None);
        assert_eq!(replayed, &legacy);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn unsupported_stored_record_schema_reports_expected_version() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-unsupported-schema-{unique}"));
        fs::create_dir_all(&directory).unwrap();

        let manifest = RunManifest::new(
            "run".into(),
            "2026-09-03T12:00:00Z".into(),
            "fixture.exe".into(),
            "abc".into(),
        );
        let mut record = serde_json::to_value(TraceRecord::Observation(observation())).unwrap();
        record["schema_version"] = serde_json::json!(TRACE_SCHEMA_VERSION + 1);
        let record_json = serde_json::to_string(&record).unwrap();
        fs::write(
            directory.join(MANIFEST_FILE),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(directory.join(EVENTS_FILE), format!("{record_json}\n")).unwrap();

        let error = TraceBundle::load(&directory).unwrap_err();
        match error {
            TraceError::Integrity(message) => {
                assert!(message.contains("record schema version 2"));
                assert!(message.contains("expected 1"));
            }
            other => panic!("unsupported stored schema had wrong error: {other:?}"),
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn unknown_stored_record_type_reports_jsonl_line_context() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-unknown-record-{unique}"));
        fs::create_dir_all(&directory).unwrap();

        let manifest = RunManifest::new(
            "run".into(),
            "2026-09-03T12:00:00Z".into(),
            "fixture.exe".into(),
            "abc".into(),
        );
        fs::write(
            directory.join(MANIFEST_FILE),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(
            directory.join(EVENTS_FILE),
            b"{\"record_type\":\"future_record\"}\n",
        )
        .unwrap();

        let error = TraceBundle::load(&directory).unwrap_err();
        let rendered = error.to_string();
        assert!(rendered.contains(EVENTS_FILE));
        assert!(rendered.contains("record 1"));
        assert!(rendered.contains("future_record"));
        assert!(matches!(error, TraceError::JsonLine { line: 1, .. }));
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn multi_run_inventory_is_stable_and_shares_only_hash_identities() {
        let hashed = |name: &str, sha256: &str| ModuleInfo {
            module_id: format!("sha256:{sha256}"),
            name: name.into(),
            path: format!("C:\\{name}"),
            base_address: HexAddress(0x1000),
            size: 4096,
            sha256: Some(sha256.into()),
        };
        let runtime = |name: &str| ModuleInfo {
            module_id: format!("runtime:{name}:0x2000"),
            name: name.into(),
            path: format!("C:\\{name}"),
            base_address: HexAddress(0x2000),
            size: 4096,
            sha256: None,
        };
        let mut left_manifest =
            RunManifest::new("left".into(), "now".into(), "left.exe".into(), "a".into());
        left_manifest.modules = vec![runtime("weak.dll"), hashed("shared.dll", "abc")];
        left_manifest.file_activity_count = 2;
        let mut right_manifest =
            RunManifest::new("right".into(), "now".into(), "right.exe".into(), "b".into());
        right_manifest.completed = true;
        right_manifest.modules = vec![hashed("shared.dll", "abc"), runtime("weak.dll")];
        right_manifest.registry_write_count = 1;
        let left = TraceBundle {
            manifest: left_manifest,
            records: vec![],
        };
        let right = TraceBundle {
            manifest: right_manifest,
            records: vec![],
        };
        let inventory = TraceBundle::multi_run_inventory(&left, &right);
        assert_eq!(inventory.comparison_version, 1);
        assert!(!inventory.left.completed);
        assert!(inventory.right.completed);
        assert_eq!(inventory.left.record_counts.file_activities, 2);
        assert_eq!(inventory.right.record_counts.registry_writes, 1);
        assert_eq!(inventory.shared_module_sha256, vec!["abc"]);
        assert!(matches!(
            inventory.left.modules[0].identity,
            InventoryModuleIdentity::Sha256 { .. }
        ));
        assert_eq!(
            serde_json::to_string(&inventory).unwrap(),
            serde_json::to_string(&TraceBundle::multi_run_inventory(&left, &right)).unwrap()
        );
    }

    #[test]
    fn bounded_loader_enforces_manifest_record_cumulative_and_count_limits() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-load-limits-{unique}"));
        let record = TraceRecord::Observation(observation());
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer.append(&record).unwrap();
        writer
            .finish(RunManifest::new(
                "run".into(),
                "now".into(),
                "fixture".into(),
                "hash".into(),
            ))
            .unwrap();
        let manifest_len = fs::metadata(directory.join(MANIFEST_FILE)).unwrap().len() as usize;
        let record_len = fs::read(directory.join(EVENTS_FILE)).unwrap().len() - 1;
        let exact = TraceLoadLimits {
            max_manifest_bytes: manifest_len,
            max_record_bytes: record_len,
            max_events_bytes: record_len + 1,
            max_records: 1,
        };
        assert_eq!(
            TraceBundle::load_with_limits(&directory, exact)
                .unwrap()
                .records,
            vec![record.clone()]
        );
        assert!(matches!(
            TraceBundle::load_with_limits(
                &directory,
                TraceLoadLimits {
                    max_manifest_bytes: manifest_len - 1,
                    ..exact
                }
            ),
            Err(TraceError::LoadLimit {
                resource: TraceLoadResource::ManifestBytes,
                ..
            })
        ));
        assert!(matches!(
            TraceBundle::load_with_limits(
                &directory,
                TraceLoadLimits {
                    max_record_bytes: record_len - 1,
                    ..exact
                }
            ),
            Err(TraceError::LoadLimit {
                resource: TraceLoadResource::RecordBytes,
                ..
            })
        ));
        assert!(matches!(
            TraceBundle::load_with_limits(
                &directory,
                TraceLoadLimits {
                    max_events_bytes: record_len,
                    ..exact
                }
            ),
            Err(TraceError::LoadLimit {
                resource: TraceLoadResource::EventsBytes,
                ..
            })
        ));
        assert!(matches!(
            TraceBundle::load_with_limits(
                &directory,
                TraceLoadLimits {
                    max_records: 0,
                    ..exact
                }
            ),
            Err(TraceError::LoadLimit {
                resource: TraceLoadResource::RecordCount,
                ..
            })
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn bounded_loader_preserves_blank_lines_and_normal_json_errors() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-load-lines-{unique}"));
        fs::create_dir_all(&directory).unwrap();
        let manifest =
            RunManifest::new("run".into(), "now".into(), "fixture".into(), "hash".into());
        fs::write(
            directory.join(MANIFEST_FILE),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(directory.join(EVENTS_FILE), b" \n\t\n{\n").unwrap();
        let limits = TraceLoadLimits {
            max_manifest_bytes: 4096,
            max_record_bytes: 64,
            max_events_bytes: 64,
            max_records: 2,
        };
        assert!(matches!(
            TraceBundle::load_with_limits(&directory, limits),
            Err(TraceError::JsonLine { line: 3, .. })
        ));
        fs::write(directory.join(EVENTS_FILE), b" \n\t\n").unwrap();
        assert!(TraceBundle::load_with_limits(&directory, limits).is_ok());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn analysis_report_is_deterministic_and_separates_correlations() {
        let evidence = observation();
        let deterministic = Correlation {
            schema_version: TRACE_SCHEMA_VERSION,
            correlation_id: CorrelationId("z".into()),
            run_id: "run".into(),
            relationship: "observed_with".into(),
            from: GraphNodeRef::Evidence(evidence.evidence_id.clone()),
            to: GraphNodeRef::Module(evidence.module.module_id.clone()),
            method: CorrelationMethod::Deterministic,
            source: DerivationSource::DeterministicRule {
                rule_id: "rule".into(),
                rule_version: "1".into(),
            },
            evidence_ids: vec![evidence.evidence_id.clone()],
        };
        let analyst = Correlation {
            correlation_id: CorrelationId("a".into()),
            method: CorrelationMethod::AnalystAsserted,
            source: DerivationSource::Analyst {
                identifier: "analyst".into(),
            },
            ..deterministic.clone()
        };
        let diagnostic = Diagnostic {
            schema_version: TRACE_SCHEMA_VERSION,
            diagnostic_id: DiagnosticId("d".into()),
            run_id: "run".into(),
            severity: DiagnosticSeverity::Warning,
            code: "test".into(),
            message: "test".into(),
            raw_sha256: None,
            raw_excerpt: None,
        };
        let bundle = TraceBundle {
            manifest: RunManifest::new("run".into(), "now".into(), "fixture".into(), "hash".into()),
            records: vec![
                TraceRecord::Correlation(deterministic),
                TraceRecord::Diagnostic(diagnostic),
                TraceRecord::Observation(evidence),
                TraceRecord::Correlation(analyst),
            ],
        };
        let first = bundle.analysis_report();
        let second = bundle.analysis_report();
        assert_eq!(first, second);
        assert_eq!(first.inventory.runtime_observations, 1);
        assert_eq!(first.diagnostics.len(), 1);
        assert_eq!(first.deterministic_correlations[0].correlation_id.0, "z");
        assert_eq!(first.analyst_correlations[0].correlation_id.0, "a");
        assert_eq!(
            serde_json::to_string(&first).unwrap(),
            serde_json::to_string(&second).unwrap()
        );
    }

    #[test]
    fn bundle_content_identity_preserves_legacy_domain_bytes() {
        let identity = super::bundle_content_identity_from_digests([0u8; 32], [1u8; 32]);
        assert_eq!(
            identity.digest,
            "2803e184a5a8a9ef49f73b7930eaee9684d68adfb3a78059ed425fbda62479c1"
        );
    }

    #[test]
    fn bundle_content_identity_is_exact_byte_stable_and_bounded() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-identity-{unique}"));
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer
            .append(&TraceRecord::Observation(observation()))
            .unwrap();
        writer
            .finish(RunManifest::new(
                "run".into(),
                "now".into(),
                "fixture".into(),
                "hash".into(),
            ))
            .unwrap();
        let (_, first) = TraceBundle::load_with_content_identity(&directory).unwrap();
        let (from_open_files, opened_identity) =
            TraceBundle::load_from_files_with_content_identity(
                File::open(directory.join(MANIFEST_FILE)).unwrap(),
                File::open(directory.join(EVENTS_FILE)).unwrap(),
                TraceLoadLimits::default(),
            )
            .unwrap();
        assert_eq!(opened_identity, first);
        assert_eq!(from_open_files, TraceBundle::load(&directory).unwrap());
        let limited = TraceBundle::load_from_files_with_content_identity(
            File::open(directory.join(MANIFEST_FILE)).unwrap(),
            File::open(directory.join(EVENTS_FILE)).unwrap(),
            TraceLoadLimits {
                max_events_bytes: 1,
                ..TraceLoadLimits::default()
            },
        );
        assert!(matches!(
            limited,
            Err(TraceError::LoadLimit {
                resource: TraceLoadResource::EventsBytes,
                ..
            })
        ));
        let (_, repeated) = TraceBundle::load_with_content_identity(&directory).unwrap();
        assert_eq!(first, repeated);
        assert_eq!(first.algorithm, "sha256");
        let copy = std::env::temp_dir().join(format!("tw-core-identity-copy-{unique}"));
        fs::create_dir_all(&copy).unwrap();
        fs::copy(directory.join(MANIFEST_FILE), copy.join(MANIFEST_FILE)).unwrap();
        fs::copy(directory.join(EVENTS_FILE), copy.join(EVENTS_FILE)).unwrap();
        let (_, copied) = TraceBundle::load_with_content_identity(&copy).unwrap();
        assert_eq!(first, copied);
        fs::write(
            copy.join(EVENTS_FILE),
            [fs::read(copy.join(EVENTS_FILE)).unwrap(), b" \n".to_vec()].concat(),
        )
        .unwrap();
        let (_, changed) = TraceBundle::load_with_content_identity(&copy).unwrap();
        assert_ne!(first, changed);
        fs::remove_dir_all(directory).unwrap();
        fs::remove_dir_all(copy).unwrap();
    }

    #[test]
    fn path_content_identity_uses_one_validation_pass_and_preserves_path_errors() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tw-core-identity-once-{unique}"));
        let mut writer = TraceBundleWriter::create(&directory).unwrap();
        writer
            .append(&TraceRecord::Observation(observation()))
            .unwrap();
        writer
            .finish(RunManifest::new(
                "run".into(),
                "now".into(),
                "fixture".into(),
                "hash".into(),
            ))
            .unwrap();

        let manifest_path = directory.join(MANIFEST_FILE);
        let events_path = directory.join(EVENTS_FILE);
        let (bundle, identity) = TraceBundle::load_with_content_identity(&directory).unwrap();

        assert_eq!(bundle.records.len(), 1);
        assert_eq!(
            identity,
            TraceBundle::load_from_files_with_content_identity(
                File::open(&manifest_path).unwrap(),
                File::open(&events_path).unwrap(),
                TraceLoadLimits::default(),
            )
            .unwrap()
            .1
        );

        fs::write(&events_path, b"{invalid json}\n").unwrap();
        let invalid = TraceBundle::load_with_content_identity(&directory);
        assert!(matches!(
            invalid,
            Err(TraceError::JsonLine { path, line: 1, .. }) if path == events_path
        ));

        fs::write(&manifest_path, b"{invalid json}").unwrap();
        fs::remove_file(&events_path).unwrap();
        assert!(matches!(
            TraceBundle::load_with_content_identity(&directory),
            Err(TraceError::Json { path, .. }) if path == manifest_path
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn hypothesis_lifecycle_domain_contract_is_deterministic_and_bounded() {
        let event = |action, note: Option<String>| HypothesisLifecycleEvent {
            lifecycle_event_id: format!("event:{action:?}"),
            run_id: "run".into(),
            hypothesis_id: HypothesisId("hypothesis:1".into()),
            action,
            source: DerivationSource::Analyst {
                identifier: "analyst".into(),
            },
            created_at: "now".into(),
            evidence_ids: vec![],
            note,
        };
        assert_eq!(
            derive_hypothesis_status(&[]).unwrap(),
            HypothesisStatus::Open
        );
        assert_eq!(
            derive_hypothesis_status(&[event(HypothesisLifecycleAction::UnderReview, None)])
                .unwrap(),
            HypothesisStatus::UnderReview
        );
        assert_eq!(
            derive_hypothesis_status(&[event(HypothesisLifecycleAction::Supported, None)]).unwrap(),
            HypothesisStatus::Supported
        );
        assert_eq!(
            derive_hypothesis_status(&[event(HypothesisLifecycleAction::Rejected, None)]).unwrap(),
            HypothesisStatus::Rejected
        );
        assert_eq!(
            derive_hypothesis_status(&[
                event(HypothesisLifecycleAction::Supported, None),
                event(HypothesisLifecycleAction::UnderReview, None),
                event(HypothesisLifecycleAction::Rejected, None)
            ])
            .unwrap(),
            HypothesisStatus::Rejected
        );
        assert!(derive_hypothesis_status(&[
            event(HypothesisLifecycleAction::UnderReview, None),
            event(HypothesisLifecycleAction::UnderReview, None)
        ])
        .is_err());
        assert!(event(
            HypothesisLifecycleAction::Supported,
            Some("x".repeat(MAX_HYPOTHESIS_LIFECYCLE_NOTE_BYTES + 1))
        )
        .validate_intrinsic()
        .is_err());
        let max = event(
            HypothesisLifecycleAction::Supported,
            Some("x".repeat(MAX_HYPOTHESIS_LIFECYCLE_NOTE_BYTES)),
        );
        assert!(max.validate_intrinsic().is_ok());
        assert_eq!(
            serde_json::from_str::<HypothesisLifecycleEvent>(&serde_json::to_string(&max).unwrap())
                .unwrap(),
            max
        );
    }
    #[test]
    fn analysis_recipe_negotiation_is_deterministic_and_preserves_unavailable_capabilities() {
        let node = NodeCapabilityModel {
            node_id: NodeId("node".into()),
            platform: NodePlatform::Windows,
            architecture: "x64".into(),
            adapters: vec![CaptureAdapterKind::Frida],
            capture_capabilities: vec![
                NodeCapability {
                    name: "files.write".into(),
                    status: CapabilityStatus::Available,
                    detail: None,
                },
                NodeCapability {
                    name: "network.connect".into(),
                    status: CapabilityStatus::Unsupported,
                    detail: None,
                },
            ],
            environment_capabilities: vec![],
        };
        let recipe = AnalysisRecipe {
            target: "fixture.exe".into(),
            requested_capabilities: vec![
                "network.connect".into(),
                "files.write".into(),
                "files.write".into(),
            ],
            string_bytes: 4096,
            memory_bytes: 1024,
            stack_frames: 16,
            timeout_seconds: 120,
        };
        let plan = recipe.negotiate(&node).unwrap();
        assert_eq!(plan.enabled_capabilities, vec!["files.write"]);
        assert_eq!(plan.unavailable_capabilities, vec!["network.connect"]);
        assert_eq!(
            serde_json::to_string(&plan).unwrap(),
            serde_json::to_string(&recipe.negotiate(&node).unwrap()).unwrap()
        );
    }

    #[test]
    fn managed_product_terminal_proof_is_typed_bounded_and_versioned() {
        let proof = ManagedProductCaptureProof {
            schema_version: ManagedProductCaptureProof::VERSION,
            target_binding: ManagedProductTargetBindingProof {
                pid: 4242,
                ppid: 12,
                start_time: 9876,
                target_sha256: "a".repeat(64),
                binding_token_sha256: "b".repeat(64),
            },
            observation_epoch: Some(ManagedProductObservationEpochProof {
                binding_token_sha256: "b".repeat(64),
                epoch_token_sha256: "c".repeat(64),
                sensor_ack_sha256: "d".repeat(64),
                accepted_before_resume: true,
            }),
            observation_epoch_unavailable_reason: None,
            terminal_status: Some(ManagedLinuxPidfdStatusProof {
                schema_version: 1,
                state: ManagedLinuxPidfdStatusState::Known,
                provenance: ManagedLinuxPidfdStatusProvenance::ObservedBeforeCleanupIntent,
                authority: ManagedLinuxPidfdAuthority::PidfdGetInfo,
                pidfd_binding: ManagedLinuxPidfdBinding::ExactTarget,
                pid: 4242,
                ppid: 12,
                start_time: 9876,
                pollin_observed: true,
                pollhup_observed: true,
                query_count: 2,
                queries_stable: true,
                requested_mask: 1 << 3,
                query_categories: vec![
                    ManagedLinuxPidfdQueryCategory::Ok,
                    ManagedLinuxPidfdQueryCategory::Ok,
                ],
                returned_masks: vec![Some(1 << 3), Some(1 << 3)],
                raw_statuses: vec![Some(37 << 8), Some(37 << 8)],
                kind: Some(ManagedLinuxPidfdStatusKind::Exited),
                exit_code: Some(37),
                signal: None,
                core_dumped: None,
                unavailable_reason: None,
            }),
            terminal_status_unavailable_reason: None,
            cleanup: ManagedProductCleanupProvenance {
                target_owner: ManagedProductTargetOwner::BridgeSpawnedTarget,
                target_exit_confirmed: true,
                cleanup_confirmed: true,
            },
        };
        proof.validate().unwrap();
        let encoded = serde_json::to_vec(&proof).unwrap();
        assert_eq!(
            serde_json::from_slice::<ManagedProductCaptureProof>(&encoded).unwrap(),
            proof
        );

        assert_eq!(
            decode_linux_wait_status(139),
            Some(DecodedLinuxWaitStatus {
                kind: ManagedLinuxPidfdStatusKind::Signaled,
                exit_code: None,
                signal: Some(11),
                core_dumped: Some(true),
            })
        );
        assert_eq!(
            decode_linux_wait_status(139 << 8),
            Some(DecodedLinuxWaitStatus {
                kind: ManagedLinuxPidfdStatusKind::Exited,
                exit_code: Some(139),
                signal: None,
                core_dumped: None,
            })
        );

        let mut segv = proof.clone();
        let status = segv.terminal_status.as_mut().unwrap();
        status.raw_statuses = vec![Some(139), Some(139)];
        status.kind = Some(ManagedLinuxPidfdStatusKind::Signaled);
        status.exit_code = None;
        status.signal = Some(11);
        status.core_dumped = Some(true);
        segv.validate().unwrap();

        let mut exit_139 = proof.clone();
        let status = exit_139.terminal_status.as_mut().unwrap();
        status.raw_statuses = vec![Some(139 << 8), Some(139 << 8)];
        status.kind = Some(ManagedLinuxPidfdStatusKind::Exited);
        status.exit_code = Some(139);
        status.signal = None;
        status.core_dumped = None;
        exit_139.validate().unwrap();

        let mut contradictory = proof.clone();
        contradictory.terminal_status.as_mut().unwrap().raw_statuses[1] = Some(0);
        assert!(contradictory.validate().is_err());
        let mut wrong_epoch = proof.clone();
        wrong_epoch
            .observation_epoch
            .as_mut()
            .unwrap()
            .binding_token_sha256 = "e".repeat(64);
        assert!(wrong_epoch.validate().is_err());

        let mut unavailable = proof.clone();
        let status = unavailable.terminal_status.as_mut().unwrap();
        status.state = ManagedLinuxPidfdStatusState::Unavailable;
        status.pollin_observed = false;
        status.pollhup_observed = false;
        status.query_count = 0;
        status.queries_stable = false;
        status.query_categories.clear();
        status.returned_masks.clear();
        status.raw_statuses.clear();
        status.kind = None;
        status.exit_code = None;
        status.signal = None;
        status.core_dumped = None;
        status.unavailable_reason = Some(ManagedLinuxPidfdUnavailableReason::PidfdMissingPollin);
        unavailable.cleanup.target_exit_confirmed = false;
        unavailable.cleanup.cleanup_confirmed = false;
        unavailable.validate().unwrap();

        let mut not_received = proof;
        not_received.observation_epoch = None;
        not_received.observation_epoch_unavailable_reason =
            Some(ManagedProductObservationEpochUnavailableReason::NotAccepted);
        not_received.terminal_status = None;
        not_received.terminal_status_unavailable_reason =
            Some(ManagedProductTerminalStatusUnavailableReason::ProofNotReceived);
        not_received.cleanup.target_exit_confirmed = false;
        not_received.cleanup.cleanup_confirmed = false;
        not_received.validate().unwrap();
    }

    #[test]
    fn managed_capture_provenance_round_trips_and_rejects_inconsistent_metadata() {
        let limits = CaptureBudgetProfile::BoundedObservationV1.limits();
        let truth = CapturePlanTruth {
            schema_version: CAPTURE_PLAN_TRUTH_VERSION,
            adapter_kind: CaptureAdapterKind::Frida,
            adapter_version: "adapter-1".into(),
            collector_version: "collector-1".into(),
            collector_sha256: "b".repeat(64),
            node_platform: NodePlatform::Linux,
            node_architecture: "x86_64".into(),
            target_platform: Some(NodePlatform::Linux),
            target_architecture: Some("x86_64".into()),
            target_sha256: Some("a".repeat(64)),
            runtime_version: Some("runtime-1".into()),
            target_mode: CaptureTargetMode::Spawn,
            budget_profile: CaptureBudgetProfile::BoundedObservationV1,
            requested_limits: limits.clone(),
            effective_limits: limits.clone(),
            features: vec![CaptureFeatureTruth {
                name: "calls.selected".into(),
                requested: true,
                sensor_supported: true,
                available: true,
                enabled: true,
                reason: None,
            }],
            layers: vec![
                CapturePlanLayer::Node,
                CapturePlanLayer::Adapter,
                CapturePlanLayer::Interpreter,
                CapturePlanLayer::Runtime,
                CapturePlanLayer::AdapterAsset,
                CapturePlanLayer::CollectorAsset,
                CapturePlanLayer::Target,
                CapturePlanLayer::Sensor,
            ]
            .into_iter()
            .map(|layer| CaptureLayerTruth {
                layer,
                available: true,
                reason: None,
            })
            .collect(),
            node_capability_requirements: Vec::new(),
            sensor_activation_configurable: true,
            runtime_hook_readiness_established: false,
            execution_ready: false,
            reasons: Vec::new(),
        };
        let mut provenance = ManagedCaptureProvenance {
            schema_version: MANAGED_CAPTURE_PROVENANCE_VERSION,
            node_id: "node".into(),
            run_id: "run".into(),
            assignment_fingerprint: "c".repeat(64),
            plan_sha256: String::new(),
            requested_target: "target".into(),
            requested_capabilities: vec!["calls.selected".into()],
            enabled_capabilities: vec!["calls.selected".into()],
            unavailable_capabilities: Vec::new(),
            requested_limits: limits.clone(),
            effective_limits: limits,
            capture_truth: truth,
            adapter_kind: CaptureAdapterKind::Frida,
            adapter_version: "adapter-1".into(),
            collector_version: "collector-1".into(),
            collector_sha256: "b".repeat(64),
            runtime_version: Some("runtime-1".into()),
            node_platform: NodePlatform::Linux,
            node_architecture: "x86_64".into(),
            target_platform: Some(NodePlatform::Linux),
            target_architecture: Some("x86_64".into()),
            target_sha256: Some("a".repeat(64)),
            product_identity: None,
            accepted_through_sequence: 0,
            terminal_outcome: ManagedCaptureTerminal {
                outcome: ManagedCaptureOutcome::Failed,
                classification: ManagedCaptureFailureClass::Runtime,
                source: ManagedCaptureFailureSource::NodeAdapter,
                reported_at_unix: 1,
                accepted_evidence: false,
                backend_ready: false,
                final_sequence: None,
                delivery_drained: false,
                cleanup_confirmed: false,
                product_capture_proof: None,
                diagnostics: String::new(),
            },
        };
        let plan_for_identity = EffectiveCapturePlan {
            requested_capabilities: provenance.requested_capabilities.clone(),
            enabled_capabilities: provenance.enabled_capabilities.clone(),
            unavailable_capabilities: provenance.unavailable_capabilities.clone(),
            string_bytes: provenance.effective_limits.string_bytes,
            memory_bytes: provenance.effective_limits.memory_bytes,
            stack_frames: provenance.effective_limits.stack_frames,
            timeout_seconds: provenance.effective_limits.timeout_seconds,
            capture_truth: Some(provenance.capture_truth.clone()),
        };
        provenance.plan_sha256 = sha256_hex(&serde_json::to_vec(&plan_for_identity).unwrap());
        provenance.validate().unwrap();
        let mut runtime_mismatch = provenance.clone();
        runtime_mismatch.runtime_version = None;
        assert!(runtime_mismatch.validate().is_err());
        let mut drained_without_cursor = provenance.clone();
        drained_without_cursor.terminal_outcome.delivery_drained = true;
        assert!(drained_without_cursor.validate().is_err());
        let mut unproven_success = provenance.clone();
        unproven_success.terminal_outcome.outcome = ManagedCaptureOutcome::Succeeded;
        unproven_success.terminal_outcome.classification = ManagedCaptureFailureClass::None;
        assert!(unproven_success.validate().is_err());
        let encoded = serde_json::to_string(&provenance).unwrap();
        assert!(serde_json::to_value(&provenance)
            .unwrap()
            .get("product_identity")
            .is_none());
        assert_eq!(
            serde_json::from_str::<ManagedCaptureProvenance>(&encoded).unwrap(),
            provenance
        );
        let mut legacy_v1 = provenance.clone();
        legacy_v1.schema_version = LEGACY_MANAGED_CAPTURE_PROVENANCE_VERSION;
        assert!(legacy_v1.validate().is_ok());
        let mut generic_with_product_proof = provenance.clone();
        generic_with_product_proof
            .terminal_outcome
            .product_capture_proof = Some(ManagedProductCaptureProof {
            schema_version: ManagedProductCaptureProof::VERSION,
            target_binding: ManagedProductTargetBindingProof {
                pid: 1,
                ppid: 1,
                start_time: 1,
                target_sha256: "a".repeat(64),
                binding_token_sha256: "b".repeat(64),
            },
            observation_epoch: None,
            observation_epoch_unavailable_reason: Some(
                ManagedProductObservationEpochUnavailableReason::NotAccepted,
            ),
            terminal_status: None,
            terminal_status_unavailable_reason: Some(
                ManagedProductTerminalStatusUnavailableReason::ProofNotReceived,
            ),
            cleanup: ManagedProductCleanupProvenance {
                target_owner: ManagedProductTargetOwner::BridgeSpawnedTarget,
                target_exit_confirmed: false,
                cleanup_confirmed: false,
            },
        });
        assert!(generic_with_product_proof.validate().is_err());
        let mut unknown: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        unknown["unexpected_extension"] = serde_json::json!(true);
        assert!(serde_json::from_value::<ManagedCaptureProvenance>(unknown).is_err());

        let profile = capture_profile::SelectedCallsProfile::builtin();
        let mut product = provenance.clone();
        product.requested_target = profile.name().into();
        product.requested_capabilities = vec!["calls.selected".into(), "modules.lifecycle".into()];
        product.enabled_capabilities = product.requested_capabilities.clone();
        product.capture_truth.features = product
            .requested_capabilities
            .iter()
            .map(|name| CaptureFeatureTruth {
                name: name.clone(),
                requested: true,
                sensor_supported: true,
                available: true,
                enabled: true,
                reason: None,
            })
            .collect();
        product.product_identity = Some(ManagedProductCaptureIdentity {
            schema_version: ManagedProductCaptureIdentity::VERSION,
            profile_name: profile.name().into(),
            profile_version: profile.version(),
            profile_definition_sha256: profile.definition_sha256().into(),
            export_name: "selected_export".into(),
            abi: capture_profile::ProductTargetAbi::Sysv64U64U32,
            request_sha256: "d".repeat(64),
            descriptor_sha256: "e".repeat(64),
        });
        product.capture_truth.node_capability_requirements = vec![CaptureNodeCapabilityTruth {
            name: NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS.into(),
            declared_status: Some(CapabilityStatus::Available),
            observed_status: Some(CapabilityStatus::Available),
            available: true,
            reason: None,
        }];
        let product_plan = EffectiveCapturePlan {
            requested_capabilities: product.requested_capabilities.clone(),
            enabled_capabilities: product.enabled_capabilities.clone(),
            unavailable_capabilities: product.unavailable_capabilities.clone(),
            string_bytes: product.effective_limits.string_bytes,
            memory_bytes: product.effective_limits.memory_bytes,
            stack_frames: product.effective_limits.stack_frames,
            timeout_seconds: product.effective_limits.timeout_seconds,
            capture_truth: Some(product.capture_truth.clone()),
        };
        product.plan_sha256 = sha256_hex(&serde_json::to_vec(&product_plan).unwrap());
        product.validate().unwrap();

        let mut success_with_unaccepted_epoch = product.clone();
        success_with_unaccepted_epoch.accepted_through_sequence = 1;
        success_with_unaccepted_epoch.terminal_outcome.outcome = ManagedCaptureOutcome::Succeeded;
        success_with_unaccepted_epoch
            .terminal_outcome
            .classification = ManagedCaptureFailureClass::None;
        success_with_unaccepted_epoch
            .terminal_outcome
            .accepted_evidence = true;
        success_with_unaccepted_epoch.terminal_outcome.backend_ready = true;
        success_with_unaccepted_epoch
            .terminal_outcome
            .final_sequence = Some(1);
        success_with_unaccepted_epoch
            .terminal_outcome
            .delivery_drained = true;
        success_with_unaccepted_epoch
            .terminal_outcome
            .cleanup_confirmed = true;
        success_with_unaccepted_epoch
            .terminal_outcome
            .product_capture_proof = Some(ManagedProductCaptureProof {
            schema_version: ManagedProductCaptureProof::VERSION,
            target_binding: ManagedProductTargetBindingProof {
                pid: 4242,
                ppid: 12,
                start_time: 9876,
                target_sha256: "a".repeat(64),
                binding_token_sha256: "b".repeat(64),
            },
            observation_epoch: None,
            observation_epoch_unavailable_reason: Some(
                ManagedProductObservationEpochUnavailableReason::NotAccepted,
            ),
            terminal_status: None,
            terminal_status_unavailable_reason: Some(
                ManagedProductTerminalStatusUnavailableReason::ProofNotReceived,
            ),
            cleanup: ManagedProductCleanupProvenance {
                target_owner: ManagedProductTargetOwner::BridgeSpawnedTarget,
                target_exit_confirmed: true,
                cleanup_confirmed: true,
            },
        });
        assert!(success_with_unaccepted_epoch.validate().is_err());

        let mut product_success_without_proof = success_with_unaccepted_epoch.clone();
        product_success_without_proof
            .terminal_outcome
            .product_capture_proof = None;
        assert!(product_success_without_proof.validate().is_err());

        let mut impossible_cleanup = success_with_unaccepted_epoch.clone();
        let proof = impossible_cleanup
            .terminal_outcome
            .product_capture_proof
            .as_mut()
            .unwrap();
        proof.observation_epoch = Some(ManagedProductObservationEpochProof {
            binding_token_sha256: "b".repeat(64),
            epoch_token_sha256: "c".repeat(64),
            sensor_ack_sha256: "d".repeat(64),
            accepted_before_resume: true,
        });
        proof.observation_epoch_unavailable_reason = None;
        proof.cleanup.target_exit_confirmed = false;
        assert!(impossible_cleanup.validate().is_err());

        let mut forged_product = product.clone();
        forged_product.requested_target = "legacy-fixture".into();
        assert!(forged_product.validate().is_err());
        let mut wrong_product_plan = product.clone();
        wrong_product_plan.enabled_capabilities = vec!["calls.selected".into()];
        assert!(wrong_product_plan.validate().is_err());

        let directory = std::env::temp_dir().join(format!(
            "tw-core-managed-provenance-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut manifest =
            RunManifest::new("run".into(), "now".into(), "target".into(), "a".repeat(64));
        manifest.managed_capture = Some(provenance);
        TraceBundleWriter::create(&directory)
            .unwrap()
            .finish_with_completion(manifest, false)
            .unwrap();
        let bundle = TraceBundle::load(&directory).unwrap();
        assert_eq!(bundle.records.len(), 0);
        let mut wrong_target = bundle.manifest.clone();
        wrong_target.target_path = "other-target".into();
        fs::write(
            directory.join(MANIFEST_FILE),
            serde_json::to_vec_pretty(&wrong_target).unwrap(),
        )
        .unwrap();
        assert!(TraceBundle::load(&directory).is_err());
        fs::write(
            directory.join(MANIFEST_FILE),
            serde_json::to_vec_pretty(&bundle.manifest).unwrap(),
        )
        .unwrap();
        let mut corrupt = bundle.manifest.clone();
        corrupt
            .managed_capture
            .as_mut()
            .unwrap()
            .terminal_outcome
            .accepted_evidence = true;
        fs::write(
            directory.join(MANIFEST_FILE),
            serde_json::to_vec_pretty(&corrupt).unwrap(),
        )
        .unwrap();
        assert!(TraceBundle::load(&directory).is_err());

        let product_directory = directory.with_extension("product");
        let mut product_manifest = RunManifest::new(
            "run".into(),
            "now".into(),
            product.requested_target.clone(),
            "a".repeat(64),
        );
        product_manifest.managed_capture = Some(product.clone());
        TraceBundleWriter::create(&product_directory)
            .unwrap()
            .finish_with_completion(product_manifest, false)
            .unwrap();
        let product_bundle = TraceBundle::load(&product_directory).unwrap();
        let mut backend_ready_without_proof = product_bundle.manifest.clone();
        backend_ready_without_proof
            .managed_capture
            .as_mut()
            .unwrap()
            .terminal_outcome
            .backend_ready = true;
        fs::write(
            product_directory.join(MANIFEST_FILE),
            serde_json::to_vec_pretty(&backend_ready_without_proof).unwrap(),
        )
        .unwrap();
        assert!(TraceBundle::load(&product_directory).is_err());
        fs::remove_dir_all(product_directory).unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn legacy_capture_plan_validation_keeps_m6_feature_bounds() {
        let mut requested: Vec<String> =
            (0..63).map(|index| format!("feature.{index:02}")).collect();
        requested.push("x".repeat(MAX_LEGACY_PLAN_NAME_BYTES));
        requested.sort();
        let plan = EffectiveCapturePlan {
            requested_capabilities: requested.clone(),
            enabled_capabilities: requested,
            unavailable_capabilities: Vec::new(),
            string_bytes: 4096,
            memory_bytes: 1024,
            stack_frames: 16,
            timeout_seconds: 120,
            capture_truth: None,
        };
        assert!(plan.validate().is_ok());
    }
}
