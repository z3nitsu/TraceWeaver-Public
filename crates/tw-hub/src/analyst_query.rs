//! Protected local analyst-query protocol foundation.
//!
//! This endpoint is intentionally smaller than the owner control socket and
//! the Node/enrollment transports.  It authenticates the effective Unix UID
//! before parsing a bounded frame and currently accepts only a versioned
//! analyst handshake.  No evidence, filesystem, owner, Node, or enrollment
//! operation is reachable from this protocol.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const ANALYST_PROTOCOL_VERSION: u16 = 1;
/// Query operations are an additive envelope.  Version 1 remains the exact
/// handshake-only security-boundary protocol for existing clients.
pub const ANALYST_QUERY_PROTOCOL_VERSION: u16 = 2;
pub const ANALYST_ROLE: &str = "analyst";
pub const ANALYST_HANDSHAKE_OPERATION: &str = "handshake";
pub const ANALYST_MODULE_RUNS_OPERATION: &str = "module_runs";
pub const ANALYST_RUN_SUMMARY_OPERATION: &str = "run_summary";
pub const ANALYST_FIND_MODULES_OPERATION: &str = "find_modules_by_sha";
pub const ANALYST_GET_RUN_SUMMARY_OPERATION: &str = "get_run_summary";
pub const ANALYST_GET_RUN_CAPTURE_SUMMARY_OPERATION: &str = "get_run_capture_summary";
pub const ANALYST_EVIDENCE_BY_RVA_OPERATION: &str = "evidence_by_rva";
pub const ANALYST_CORRELATIONS_FOR_EVIDENCE_OPERATION: &str = "correlations_for_evidence";
pub const ANALYST_VERIFIED_MAPPINGS_OPERATION: &str = "verified_mappings";
pub const ANALYST_FINDINGS_FOR_RUN_OPERATION: &str = "findings_for_run";
pub const ANALYST_HYPOTHESES_FOR_RUN_OPERATION: &str = "hypotheses_for_run";
pub const ANALYST_SOCKET_DIRECTORY: &str = "analyst";
pub const ANALYST_SOCKET_NAME: &str = "analyst.sock";

pub const MAX_ANALYST_REQUEST_FRAME: usize = 64 * 1024;
pub const MAX_ANALYST_RESPONSE_FRAME: usize = 1024 * 1024;
pub const MAX_ANALYST_METADATA_BYTES: usize = 4 * 1024;
pub const MAX_ANALYST_DIAGNOSTIC_BYTES: usize = 4 * 1024;
pub const MAX_ANALYST_FILTER_BYTES: usize = 4 * 1024;
pub const MAX_ANALYST_CONTINUATION_BYTES: usize = 4 * 1024;
pub const MAX_ANALYST_HUB_ID_BYTES: usize = 256;
pub const MAX_ANALYST_PRODUCT_VERSION_BYTES: usize = 128;
pub const DEFAULT_ANALYST_PAGE_ITEMS: usize = 64;
pub const MAX_ANALYST_PAGE_ITEMS: usize = 256;
pub const MAX_ANALYST_CONNECTIONS: usize = 16;
pub const MAX_ANALYST_REQUESTS_PER_CONNECTION: usize = 1;
pub const ANALYST_IO_TIMEOUT: Duration = Duration::from_secs(8);
pub const MAX_ANALYST_RUN_ID_BYTES: usize = 256;
pub const MAX_ANALYST_DISPLAY_LABEL_BYTES: usize = 256;
pub const MAX_ANALYST_INDEX_WORK: usize = 1_000_000;
pub const MAX_ANALYST_INDEX_MODULES: usize = 16 * 1024;
pub const MAX_ANALYST_CANDIDATE_RUNS: usize = 256;
pub const MAX_ANALYST_PUBLICATION_WORK_BYTES: usize = 16 * 1024 * 1024;
pub const ANALYST_CURSOR_VERSION: u16 = 1;
pub const MAX_ANALYST_CURSOR_TOKENS: usize = 256;
pub const MAX_ANALYST_PUBLICATION_CACHE: usize = 256;
pub const MAX_ANALYST_EVIDENCE_QUERY_RECORDS: usize = tw_core::DEFAULT_MAX_RECORDS;
pub const MAX_ANALYST_RVA_RANGE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_ANALYST_EVIDENCE_TEXT_BYTES: usize = 256;
pub const MAX_ANALYST_CORRELATION_EVIDENCE_IDS: usize = 64;
pub const MAX_ANALYST_CORRELATION_EVIDENCE_ID_BYTES: usize = 1024;
pub const MAX_ANALYST_CORRELATION_SOURCE_RECORDS: usize = 2048;
pub const MAX_ANALYST_CORRELATION_DERIVATION_WORK: usize = 1_000_000;
pub const MAX_ANALYST_CORRELATION_DERIVATION_BYTES_WORK: usize = 64 * 1024 * 1024;
pub const MAX_ANALYST_CORRELATION_ESTIMATED_EDGE_BYTES: usize = 8 * 1024;
pub const MAX_ANALYST_CORRELATION_DERIVED_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_ANALYST_CORRELATION_CACHE_ENTRIES: usize = 8;
pub const MAX_ANALYST_CORRELATION_CACHE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ANALYST_CORRELATION_ITEM_BYTES: usize = 8 * 1024;
pub const MAX_ANALYST_VERIFIED_MAPPING_ITEMS: usize = 4096;
pub const MAX_ANALYST_VERIFIED_MAPPING_ITEM_BYTES: usize = 8 * 1024;
pub const MAX_ANALYST_VERIFIED_MAPPING_PROJECTION_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_ANALYST_DERIVED_MAPPING_BUNDLES: usize = 256;
pub const MAX_ANALYST_INTERPRETATION_ITEMS: usize = 4096;
pub const MAX_ANALYST_INTERPRETATION_CITATIONS: usize = 64;
pub const MAX_ANALYST_INTERPRETATION_TOTAL_CITATIONS: usize = 256;
pub const MAX_ANALYST_INTERPRETATION_TEXT_BYTES: usize = 4096;
pub const MAX_ANALYST_INTERPRETATION_ITEM_BYTES: usize = 32 * 1024;
pub const MAX_ANALYST_INTERPRETATION_PROJECTION_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_ANALYST_CAPTURE_SUMMARY_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalystRequest {
    pub version: u16,
    pub role: String,
    pub operation: String,
    #[serde(default)]
    pub client_name: Option<String>,
}

/// A query request is a distinct wire shape so the original handshake
/// request remains source-compatible for existing analyst clients.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalystQueryRequest {
    pub version: u16,
    pub role: String,
    pub operation: String,
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub module_sha256: Option<String>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub page_size: Option<usize>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_snapshot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_content_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rva_query: Option<AnalystRvaQuery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_ids: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_filters: Option<AnalystEvidenceFilters>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_state: Option<AnalystSourceState>,
}

/// One bounded historical Node declaration. Internal capability detail can
/// contain paths or secrets and is intentionally never part of this DTO.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalystDeclaredCapability {
    pub name: String,
    pub status: tw_core::CapabilityStatus,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AnalystCapturePlanSource {
    AcceptedRunPlan,
    LegacyUnavailable,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AnalystCapturePlanUnavailableReason {
    AcceptedPlanMissing,
    CaptureTruthMissing,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalystCaptureFeature {
    pub name: String,
    pub requested: bool,
    /// `None` means the historical model did not declare the feature, or no
    /// accepted historical declaration snapshot is available (see the flag).
    pub declaration: Option<tw_core::CapabilityStatus>,
    pub sensor_supported: bool,
    pub available: bool,
    pub enabled: bool,
    pub reason: Option<tw_core::CapturePlanReason>,
}

/// Read-only projection of a validated persisted Run plan, bound to one exact
/// selected module and the same snapshot/publication identity as other analyst
/// queries. This contains no requested target or Node capability details.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalystCaptureSummary {
    pub schema_version: u32,
    pub node_id: String,
    pub run_id: String,
    pub module_sha256: String,
    pub module_id: String,
    pub snapshot: String,
    pub content_identity: Option<String>,
    pub assignment_fingerprint: String,
    pub plan_source: AnalystCapturePlanSource,
    pub plan_available: bool,
    pub plan_unavailable_reason: Option<AnalystCapturePlanUnavailableReason>,
    pub plan_sha256: Option<String>,
    pub requested_capabilities: Vec<String>,
    pub declaration_snapshot_available: bool,
    pub declared_capture_capabilities: Vec<AnalystDeclaredCapability>,
    pub declared_environment_capabilities: Vec<AnalystDeclaredCapability>,
    pub features: Vec<AnalystCaptureFeature>,
    pub requested_limits: Option<tw_core::CapturePlanLimits>,
    pub effective_limits: Option<tw_core::CapturePlanLimits>,
    pub budget_profile: Option<tw_core::CaptureBudgetProfile>,
    pub limits_reduced: Option<bool>,
    pub adapter_kind: Option<tw_core::CaptureAdapterKind>,
    pub adapter_version: Option<String>,
    pub collector_version: Option<String>,
    pub collector_sha256: Option<String>,
    pub runtime_version: Option<String>,
    pub node_platform: Option<tw_core::NodePlatform>,
    pub node_architecture: Option<String>,
    pub target_platform: Option<tw_core::NodePlatform>,
    pub target_architecture: Option<String>,
    pub target_sha256: Option<String>,
    pub target_mode: Option<tw_core::CaptureTargetMode>,
    pub layers: Vec<tw_core::CaptureLayerTruth>,
    pub reasons: Vec<tw_core::CapturePlanReason>,
    pub sensor_activation_configurable: Option<bool>,
    pub runtime_hook_readiness_established: Option<bool>,
    pub execution_ready: Option<bool>,
}

/// One exact point or unsigned, half-open RVA interval.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AnalystRvaQuery {
    Point {
        rva: AnalystRvaAddress,
    },
    Range {
        start_rva: AnalystRvaAddress,
        end_rva_exclusive: AnalystRvaAddress,
    },
}

/// Address input for analyst filters. Core trace deserialization remains
/// backward-compatible; this protocol shape is stricter about hexadecimal text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnalystRvaAddress(pub u64);

impl Serialize for AnalystRvaAddress {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&format!("0x{:x}", self.0))
    }
}

impl<'de> Deserialize<'de> for AnalystRvaAddress {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct AddressVisitor;

        impl<'de> serde::de::Visitor<'de> for AddressVisitor {
            type Value = AnalystRvaAddress;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an unsigned 64-bit integer or 0x-prefixed hexadecimal address")
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(AnalystRvaAddress(value))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                let digits = value
                    .strip_prefix("0x")
                    .or_else(|| value.strip_prefix("0X"))
                    .ok_or_else(|| E::custom("RVA address must start with 0x"))?;
                if digits.is_empty()
                    || digits.len() > 16
                    || !digits.bytes().all(|byte| byte.is_ascii_hexdigit())
                {
                    return Err(E::custom(
                        "RVA address must contain 1 to 16 hexadecimal digits",
                    ));
                }
                u64::from_str_radix(digits, 16)
                    .map(AnalystRvaAddress)
                    .map_err(E::custom)
            }
        }

        deserializer.deserialize_any(AddressVisitor)
    }
}

impl AnalystRvaQuery {
    fn validate(&self) -> Result<(), AnalystErrorCode> {
        match self {
            Self::Point { .. } => Ok(()),
            Self::Range {
                start_rva,
                end_rva_exclusive,
            } => {
                let width = end_rva_exclusive
                    .0
                    .checked_sub(start_rva.0)
                    .filter(|width| *width > 0)
                    .ok_or(AnalystErrorCode::InvalidRange)?;
                if width > MAX_ANALYST_RVA_RANGE_BYTES {
                    return Err(AnalystErrorCode::ResourceLimit);
                }
                Ok(())
            }
        }
    }

    fn contains(&self, rva: tw_core::HexAddress) -> bool {
        match self {
            Self::Point { rva: point } => point.0 == rva.0,
            Self::Range {
                start_rva,
                end_rva_exclusive,
            } => start_rva.0 <= rva.0 && rva.0 < end_rva_exclusive.0,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AnalystEvidenceRecordKind {
    Observation,
    MemoryObservation,
    CallEnter,
    CallReturn,
    DynamicResolutionObservation,
    PermissionTransitionObservation,
    FileActivityObservation,
    RegistryWriteObservation,
    NetworkActivityObservation,
    ProcessActivityObservation,
}

/// Bounded scalar predicates over the safe evidence-by-RVA projection.
/// Missing process/thread IDs cannot match a requested value; zero remains a
/// valid persisted identity.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalystEvidenceFilters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_kind: Option<AnalystEvidenceRecordKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<u64>,
}

impl AnalystEvidenceFilters {
    fn normalized(self) -> Option<Self> {
        (self.record_kind.is_some() || self.process_id.is_some() || self.thread_id.is_some())
            .then_some(self)
    }
}

/// Existing Run publication state used only by exact-SHA `module_runs`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AnalystSourceState {
    Active,
    Finalized,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AnalystEvidenceRelation {
    ObservationLocation,
    FunctionBoundary,
    RuntimeBoundary,
    ResolverBoundary,
    ResolvedTarget,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalystEvidenceSource {
    pub backend: String,
    pub agent_version: String,
    pub protocol_version: u32,
}

/// Safe metadata projection of one exact represented address in an accepted record.
/// This intentionally never contains the source TraceRecord or captured payload.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalystEvidenceItem {
    pub append_index: u32,
    pub sequence: u64,
    pub observed_at: String,
    pub event_id: String,
    pub evidence_id: String,
    pub record_kind: AnalystEvidenceRecordKind,
    pub relation: AnalystEvidenceRelation,
    pub source: AnalystEvidenceSource,
    pub module_id: String,
    pub module_sha256: String,
    pub runtime_address: tw_core::HexAddress,
    pub rva: tw_core::HexAddress,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalystCorrelationEndpoint {
    pub kind: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rva: Option<tw_core::HexAddress>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AnalystCorrelationSource {
    DeterministicRule {
        rule_id: String,
        rule_version: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalystCorrelationItem {
    pub schema_version: u32,
    pub correlation_id: String,
    pub run_id: String,
    pub relationship: String,
    pub from: AnalystCorrelationEndpoint,
    pub to: AnalystCorrelationEndpoint,
    pub method: String,
    pub source: AnalystCorrelationSource,
    pub evidence_ids: Vec<String>,
}

/// Safe projection of one exact-SHA verified mapping from a validated
/// CLI-derived bundle. It carries no bundle path, raw records, or payload.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalystVerifiedMappingItem {
    pub schema_version: u32,
    pub mapping_id: String,
    pub run_id: String,
    pub evidence_id: String,
    pub mapping_evidence_id: String,
    pub module_id: String,
    pub module_sha256: String,
    pub rva: tw_core::HexAddress,
    pub frame_position: Option<u32>,
    pub function_id: String,
    pub mapper_backend: String,
    pub mapper_version: String,
    pub verification_basis: String,
    pub source_content_identity: String,
}

/// Persisted derivation provenance. This intentionally mirrors only the
/// source variants stored by tw-core; it adds no confidence or classification.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AnalystDerivationSource {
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

/// A stored citation with its validated record class. Mapping evidence stays
/// distinct from runtime observations and never implies a mapped address.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalystEvidenceReference {
    pub evidence_id: String,
    pub kind: AnalystEvidenceReferenceKind,
    pub resolution: AnalystEvidenceReferenceResolution,
    /// Existing protected evidence projection results for this exact citation
    /// and selected module. Empty means the citation was validated but has no
    /// supported address projection in the current selection.
    pub evidence_items: Vec<AnalystEvidenceItem>,
    /// Existing exact-SHA mapping projection results for this citation. Empty
    /// means mapping metadata is unavailable for this selection, not absent.
    pub verified_mappings: Vec<AnalystVerifiedMappingItem>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AnalystEvidenceReferenceKind {
    RuntimeEvidence,
    MappingEvidence,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AnalystEvidenceReferenceResolution {
    Projected,
    ValidatedOnly,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AnalystReferenceCompleteness {
    /// Every stored citation ID is returned and classified. This says nothing
    /// about whether every citation has an address or mapping projection.
    Complete,
}

/// Safe bounded projection of a persisted Finding. Claim and identifiers are
/// copied verbatim; unsupported or over-bound records fail the whole query.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalystFindingItem {
    pub schema_version: u32,
    pub finding_id: String,
    pub run_id: String,
    pub claim: String,
    pub severity: tw_core::FindingSeverity,
    pub created_at: String,
    pub source: AnalystDerivationSource,
    pub evidence_ids: Vec<String>,
    pub evidence_references: Vec<AnalystEvidenceReference>,
    pub reference_completeness: AnalystReferenceCompleteness,
    pub source_content_identity: String,
}

/// Safe bounded projection of a persisted Hypothesis. No lifecycle state is
/// implied because lifecycle events are not persisted in TraceRecord.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalystHypothesisItem {
    pub schema_version: u32,
    pub hypothesis_id: String,
    pub run_id: String,
    pub claim: String,
    pub created_at: String,
    pub source: AnalystDerivationSource,
    pub evidence_ids: Vec<String>,
    pub evidence_references: Vec<AnalystEvidenceReference>,
    pub reference_completeness: AnalystReferenceCompleteness,
    pub source_content_identity: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalystBudgets {
    pub max_request_frame_bytes: usize,
    pub max_response_frame_bytes: usize,
    pub max_metadata_bytes: usize,
    pub max_diagnostic_bytes: usize,
    pub max_filter_bytes: usize,
    pub max_continuation_bytes: usize,
    pub default_page_items: usize,
    pub max_page_items: usize,
    pub max_connections: usize,
    pub max_requests_per_connection: usize,
    pub deadline_seconds: u64,
    pub continuation: String,
}

impl AnalystBudgets {
    pub fn advertised() -> Self {
        Self {
            max_request_frame_bytes: MAX_ANALYST_REQUEST_FRAME,
            max_response_frame_bytes: MAX_ANALYST_RESPONSE_FRAME,
            max_metadata_bytes: MAX_ANALYST_METADATA_BYTES,
            max_diagnostic_bytes: MAX_ANALYST_DIAGNOSTIC_BYTES,
            max_filter_bytes: MAX_ANALYST_FILTER_BYTES,
            max_continuation_bytes: MAX_ANALYST_CONTINUATION_BYTES,
            default_page_items: DEFAULT_ANALYST_PAGE_ITEMS,
            max_page_items: MAX_ANALYST_PAGE_ITEMS,
            max_connections: MAX_ANALYST_CONNECTIONS,
            max_requests_per_connection: MAX_ANALYST_REQUESTS_PER_CONNECTION,
            deadline_seconds: ANALYST_IO_TIMEOUT.as_secs(),
            continuation: "unsupported".to_owned(),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AnalystErrorCode {
    UnsupportedVersion,
    RoleDenied,
    OperationDenied,
    MetadataLimit,
    InvalidResponse,
    PageSizeLimit,
    FilterLimit,
    ContinuationLimit,
    ContinuationUnsupported,
    InvalidRequest,
    InvalidSha256,
    IdentityMismatch,
    InvalidRange,
    UnknownModule,
    UnknownRun,
    UnknownEvidence,
    SnapshotStale,
    InvalidCursor,
    ResourceLimit,
    ServiceUnavailable,
    CorrelationUnavailable,
    VerifiedMappingUnavailable,
    InterpretationUnavailable,
}

impl std::fmt::Display for AnalystErrorCode {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = match self {
            Self::UnsupportedVersion => "unsupported_version",
            Self::RoleDenied => "role_denied",
            Self::OperationDenied => "operation_denied",
            Self::MetadataLimit => "metadata_limit",
            Self::InvalidResponse => "invalid_response",
            Self::PageSizeLimit => "page_size_limit",
            Self::FilterLimit => "filter_limit",
            Self::ContinuationLimit => "continuation_limit",
            Self::ContinuationUnsupported => "continuation_unsupported",
            Self::InvalidRequest => "invalid_request",
            Self::InvalidSha256 => "invalid_sha256",
            Self::IdentityMismatch => "identity_mismatch",
            Self::InvalidRange => "invalid_range",
            Self::UnknownModule => "unknown_module",
            Self::UnknownRun => "unknown_run",
            Self::UnknownEvidence => "unknown_evidence",
            Self::SnapshotStale => "snapshot_stale",
            Self::InvalidCursor => "invalid_cursor",
            Self::ResourceLimit => "resource_limit",
            Self::ServiceUnavailable => "service_unavailable",
            Self::CorrelationUnavailable => "correlation_unavailable",
            Self::VerifiedMappingUnavailable => "verified_mapping_unavailable",
            Self::InterpretationUnavailable => "interpretation_unavailable",
        };
        output.write_str(value)
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AnalystRunOutcome {
    Succeeded,
    Failed,
    Cancelled,
    Interrupted,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalystRunSummary {
    pub node_id: String,
    pub run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_label: Option<String>,
    pub created_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<AnalystRunOutcome>,
    pub accepted_evidence: bool,
    pub completed: bool,
    pub committed: bool,
    pub live: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_sequence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_identity: Option<String>,
    pub observed_module_count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalystModuleIdentity {
    pub sha256: String,
    pub label: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalystQueryResponse {
    pub version: u16,
    pub role: String,
    pub operation: String,
    pub hub_id: String,
    pub accepted: bool,
    #[serde(default)]
    pub error: Option<AnalystErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_sha256: Option<String>,
    /// Echoed only by an accepted `evidence_by_rva` response, including empty pages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_id: Option<String>,
    #[serde(default)]
    pub modules: Vec<AnalystModuleIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    #[serde(default)]
    pub items: Vec<AnalystRunSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<AnalystRunSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_summary: Option<AnalystCaptureSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_items: Option<Vec<AnalystEvidenceItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_items: Option<Vec<AnalystCorrelationItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derived_snapshot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_mapping_items: Option<Vec<AnalystVerifiedMappingItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping_snapshot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_items: Option<Vec<AnalystFindingItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hypothesis_items: Option<Vec<AnalystHypothesisItem>>,
}

pub(crate) struct AnalystAcceptedResponse {
    pub module_sha256: Option<String>,
    pub module_id: Option<String>,
    pub modules: Vec<AnalystModuleIdentity>,
    pub snapshot: String,
    pub items: Vec<AnalystRunSummary>,
    pub summary: Option<AnalystRunSummary>,
    pub next_cursor: Option<String>,
    pub evidence_items: Vec<AnalystEvidenceItem>,
    pub correlation_items: Vec<AnalystCorrelationItem>,
    pub derived_snapshot: Option<String>,
    pub verified_mapping_items: Vec<AnalystVerifiedMappingItem>,
    pub mapping_snapshot: Option<String>,
    pub finding_items: Vec<AnalystFindingItem>,
    pub hypothesis_items: Vec<AnalystHypothesisItem>,
}

fn bounded_rejected_operation(operation: &str) -> String {
    match operation {
        ANALYST_HANDSHAKE_OPERATION
        | ANALYST_MODULE_RUNS_OPERATION
        | ANALYST_RUN_SUMMARY_OPERATION
        | ANALYST_FIND_MODULES_OPERATION
        | ANALYST_GET_RUN_SUMMARY_OPERATION
        | ANALYST_GET_RUN_CAPTURE_SUMMARY_OPERATION
        | ANALYST_EVIDENCE_BY_RVA_OPERATION
        | ANALYST_CORRELATIONS_FOR_EVIDENCE_OPERATION
        | ANALYST_VERIFIED_MAPPINGS_OPERATION
        | ANALYST_FINDINGS_FOR_RUN_OPERATION
        | ANALYST_HYPOTHESES_FOR_RUN_OPERATION
        | "find_modules" => operation.to_owned(),
        _ => "invalid_operation".to_owned(),
    }
}

impl AnalystQueryResponse {
    pub(crate) fn rejected(hub_id: &str, operation: &str, error: AnalystErrorCode) -> Self {
        Self {
            version: ANALYST_QUERY_PROTOCOL_VERSION,
            role: ANALYST_ROLE.to_owned(),
            operation: bounded_rejected_operation(operation),
            hub_id: hub_id.to_owned(),
            accepted: false,
            error: Some(error),
            module_sha256: None,
            module_id: None,
            modules: Vec::new(),
            snapshot: None,
            items: Vec::new(),
            summary: None,
            capture_summary: None,
            next_cursor: None,
            evidence_items: None,
            correlation_items: None,
            derived_snapshot: None,
            verified_mapping_items: None,
            mapping_snapshot: None,
            finding_items: None,
            hypothesis_items: None,
        }
    }

    pub(crate) fn accepted(
        hub_id: &str,
        operation: &str,
        payload: AnalystAcceptedResponse,
    ) -> Self {
        Self {
            version: ANALYST_QUERY_PROTOCOL_VERSION,
            role: ANALYST_ROLE.to_owned(),
            operation: operation.to_owned(),
            hub_id: hub_id.to_owned(),
            accepted: true,
            error: None,
            module_sha256: payload.module_sha256,
            module_id: payload.module_id,
            modules: payload.modules,
            snapshot: Some(payload.snapshot),
            items: payload.items,
            summary: payload.summary,
            capture_summary: None,
            next_cursor: payload.next_cursor,
            evidence_items: (operation == ANALYST_EVIDENCE_BY_RVA_OPERATION)
                .then_some(payload.evidence_items),
            correlation_items: (operation == ANALYST_CORRELATIONS_FOR_EVIDENCE_OPERATION)
                .then_some(payload.correlation_items),
            derived_snapshot: matches!(
                operation,
                ANALYST_CORRELATIONS_FOR_EVIDENCE_OPERATION
                    | ANALYST_FINDINGS_FOR_RUN_OPERATION
                    | ANALYST_HYPOTHESES_FOR_RUN_OPERATION
            )
            .then_some(payload.derived_snapshot)
            .flatten(),
            verified_mapping_items: (operation == ANALYST_VERIFIED_MAPPINGS_OPERATION)
                .then_some(payload.verified_mapping_items),
            mapping_snapshot: (operation == ANALYST_VERIFIED_MAPPINGS_OPERATION)
                .then_some(payload.mapping_snapshot)
                .flatten(),
            finding_items: (operation == ANALYST_FINDINGS_FOR_RUN_OPERATION)
                .then_some(payload.finding_items),
            hypothesis_items: (operation == ANALYST_HYPOTHESES_FOR_RUN_OPERATION)
                .then_some(payload.hypothesis_items),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AnalystModuleObservation {
    pub label: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AnalystIndex {
    pub(crate) initialized: bool,
    pub(crate) generation: u64,
    pub(crate) module_count: usize,
    pub(crate) modules: BTreeMap<(String, String), BTreeMap<String, AnalystModuleObservation>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AnalystPublishedBundle {
    pub identity: String,
    pub completed: bool,
    pub created_at: String,
    pub observation_count: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AnalystPublicationCache {
    pub binding: String,
    pub file_signature: String,
    pub published: Option<AnalystPublishedBundle>,
}

impl AnalystIndex {
    pub(crate) fn observe_records(
        &mut self,
        node_id: &str,
        run_id: &str,
        records: &[tw_core::TraceRecord],
    ) -> Result<(), AnalystErrorCode> {
        if records.len() > MAX_ANALYST_INDEX_WORK {
            return Err(AnalystErrorCode::ResourceLimit);
        }
        let mut changed = false;
        for record in records {
            for module in record_modules(record) {
                let Some(hash) = module.sha256.as_deref() else {
                    continue;
                };
                if !valid_exact_sha256(hash) {
                    continue;
                }
                let canonical_hash = hash.to_ascii_lowercase();
                if module.module_id != format!("sha256:{canonical_hash}") {
                    return Err(AnalystErrorCode::InvalidResponse);
                }
                let label = sanitize_module_label(module);
                let key = (node_id.to_owned(), run_id.to_owned());
                let existing = self
                    .modules
                    .get(&key)
                    .and_then(|modules| modules.get(&canonical_hash))
                    .cloned();
                if existing.is_none() && self.module_count >= MAX_ANALYST_INDEX_MODULES {
                    return Err(AnalystErrorCode::ResourceLimit);
                }
                let existed = existing.is_some();
                match existing {
                    Some(existing) if existing.label <= label => {}
                    _ => {
                        let modules = self.modules.entry(key).or_default();
                        if !existed {
                            self.module_count = self.module_count.saturating_add(1);
                        }
                        modules.insert(canonical_hash, AnalystModuleObservation { label });
                        changed = true;
                    }
                }
            }
        }
        self.generation = self.generation.wrapping_add(1);
        if changed {
            self.generation = self.generation.wrapping_add(1);
        }
        Ok(())
    }

    pub(crate) fn mark_initialized(&mut self) {
        self.initialized = true;
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct AnalystCursor {
    pub version: u16,
    pub operation: String,
    pub module_sha256: String,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_snapshot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_content_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rva_query: Option<AnalystRvaQuery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_ids_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_filters: Option<AnalystEvidenceFilters>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_state: Option<AnalystSourceState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derived_snapshot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping_snapshot: Option<String>,
    pub page_size: usize,
    pub epoch: String,
    pub revision: String,
    pub offset: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValidatedAnalystEvidenceQuery {
    pub module_sha256: String,
    pub module_id: String,
    pub node_id: String,
    pub run_id: String,
    pub expected_snapshot: String,
    pub expected_content_identity: Option<String>,
    pub rva_query: AnalystRvaQuery,
    pub page_size: usize,
    pub evidence_id_filter: Option<BTreeSet<String>>,
    pub evidence_filters: Option<AnalystEvidenceFilters>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValidatedAnalystCorrelationQuery {
    pub module_sha256: String,
    pub module_id: String,
    pub node_id: String,
    pub run_id: String,
    pub expected_snapshot: String,
    pub expected_content_identity: Option<String>,
    pub evidence_ids: Vec<String>,
    pub evidence_ids_sha256: String,
    pub page_size: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValidatedAnalystVerifiedMappingsQuery {
    pub module_sha256: String,
    pub module_id: String,
    pub node_id: String,
    pub run_id: String,
    pub expected_snapshot: String,
    pub expected_content_identity: Option<String>,
    pub page_size: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValidatedAnalystInterpretationQuery {
    pub module_sha256: String,
    pub module_id: String,
    pub node_id: String,
    pub run_id: String,
    pub expected_snapshot: String,
    pub expected_content_identity: String,
    pub page_size: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValidatedAnalystCaptureSummaryQuery {
    pub module_sha256: String,
    pub module_id: String,
    pub node_id: String,
    pub run_id: String,
    pub expected_snapshot: String,
    pub expected_content_identity: Option<String>,
}

pub(crate) fn validated_capture_summary_query(
    request: &AnalystQueryRequest,
    module_sha256: &str,
) -> Result<ValidatedAnalystCaptureSummaryQuery, AnalystErrorCode> {
    if request.operation != ANALYST_GET_RUN_CAPTURE_SUMMARY_OPERATION
        || request.page_size.is_some()
        || request.cursor.is_some()
        || request.rva_query.is_some()
        || request.evidence_ids.is_some()
    {
        return Err(AnalystErrorCode::InvalidRequest);
    }
    let module_id = request
        .module_id
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    let node_id = request
        .node_id
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    let run_id = request
        .run_id
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    let expected_snapshot = request
        .expected_snapshot
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    if module_id != format!("sha256:{module_sha256}") {
        return Err(AnalystErrorCode::IdentityMismatch);
    }
    if !valid_exact_sha256(expected_snapshot)
        || expected_snapshot
            .bytes()
            .any(|byte| byte.is_ascii_uppercase())
    {
        return Err(AnalystErrorCode::InvalidRequest);
    }
    if request
        .expected_content_identity
        .as_deref()
        .is_some_and(|identity| {
            !identity.strip_prefix("sha256:").is_some_and(|digest| {
                valid_exact_sha256(digest) && !digest.bytes().any(|byte| byte.is_ascii_uppercase())
            })
        })
    {
        return Err(AnalystErrorCode::IdentityMismatch);
    }
    Ok(ValidatedAnalystCaptureSummaryQuery {
        module_sha256: module_sha256.to_owned(),
        module_id: module_id.to_owned(),
        node_id: node_id.to_owned(),
        run_id: run_id.to_owned(),
        expected_snapshot: expected_snapshot.to_owned(),
        expected_content_identity: request.expected_content_identity.clone(),
    })
}

pub(crate) fn validated_interpretation_query(
    request: &AnalystQueryRequest,
    module_sha256: &str,
    page_size: usize,
) -> Result<ValidatedAnalystInterpretationQuery, AnalystErrorCode> {
    if !matches!(
        request.operation.as_str(),
        ANALYST_FINDINGS_FOR_RUN_OPERATION | ANALYST_HYPOTHESES_FOR_RUN_OPERATION
    ) || request.rva_query.is_some()
        || request.evidence_ids.is_some()
    {
        return Err(AnalystErrorCode::InvalidRequest);
    }
    let module_id = request
        .module_id
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    let node_id = request
        .node_id
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    let run_id = request
        .run_id
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    let expected_snapshot = request
        .expected_snapshot
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    let expected_content_identity = request
        .expected_content_identity
        .as_deref()
        .ok_or(AnalystErrorCode::IdentityMismatch)?;
    if module_id != format!("sha256:{module_sha256}") {
        return Err(AnalystErrorCode::IdentityMismatch);
    }
    if !valid_exact_sha256(expected_snapshot)
        || expected_snapshot
            .bytes()
            .any(|byte| byte.is_ascii_uppercase())
    {
        return Err(AnalystErrorCode::InvalidRequest);
    }
    if !expected_content_identity
        .strip_prefix("sha256:")
        .is_some_and(|digest| {
            valid_exact_sha256(digest) && !digest.bytes().any(|byte| byte.is_ascii_uppercase())
        })
    {
        return Err(AnalystErrorCode::IdentityMismatch);
    }
    Ok(ValidatedAnalystInterpretationQuery {
        module_sha256: module_sha256.to_owned(),
        module_id: module_id.to_owned(),
        node_id: node_id.to_owned(),
        run_id: run_id.to_owned(),
        expected_snapshot: expected_snapshot.to_owned(),
        expected_content_identity: expected_content_identity.to_owned(),
        page_size,
    })
}

pub(crate) fn validated_correlation_query(
    request: &AnalystQueryRequest,
    module_sha256: &str,
    page_size: usize,
) -> Result<ValidatedAnalystCorrelationQuery, AnalystErrorCode> {
    if request.operation != ANALYST_CORRELATIONS_FOR_EVIDENCE_OPERATION {
        return Err(AnalystErrorCode::InvalidRequest);
    }
    let module_id = request
        .module_id
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    let node_id = request
        .node_id
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    let run_id = request
        .run_id
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    let expected_snapshot = request
        .expected_snapshot
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    let evidence_ids = request
        .evidence_ids
        .as_ref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    if module_id != format!("sha256:{module_sha256}") {
        return Err(AnalystErrorCode::IdentityMismatch);
    }
    if !valid_exact_sha256(expected_snapshot)
        || expected_snapshot
            .bytes()
            .any(|byte| byte.is_ascii_uppercase())
    {
        return Err(AnalystErrorCode::InvalidRequest);
    }
    if request
        .expected_content_identity
        .as_deref()
        .is_some_and(|identity| {
            !identity.strip_prefix("sha256:").is_some_and(|digest| {
                valid_exact_sha256(digest) && !digest.bytes().any(|byte| byte.is_ascii_uppercase())
            })
        })
    {
        return Err(AnalystErrorCode::InvalidRequest);
    }
    if evidence_ids.is_empty() || evidence_ids.len() > MAX_ANALYST_CORRELATION_EVIDENCE_IDS {
        return Err(AnalystErrorCode::ResourceLimit);
    }
    let mut total_id_bytes = 0usize;
    let mut canonical_ids = std::collections::BTreeSet::new();
    for evidence_id in evidence_ids {
        let id_bytes = evidence_id.len();
        total_id_bytes = total_id_bytes
            .checked_add(id_bytes)
            .ok_or(AnalystErrorCode::ResourceLimit)?;
        if id_bytes == 0
            || id_bytes > MAX_ANALYST_EVIDENCE_TEXT_BYTES
            || !evidence_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.:+-".contains(&byte))
        {
            return Err(AnalystErrorCode::InvalidRequest);
        }
        canonical_ids.insert(evidence_id.clone());
    }
    if total_id_bytes > MAX_ANALYST_CORRELATION_EVIDENCE_ID_BYTES {
        return Err(AnalystErrorCode::ResourceLimit);
    }
    let canonical_ids = canonical_ids.into_iter().collect::<Vec<_>>();
    let canonical_ids_json =
        serde_json::to_vec(&canonical_ids).map_err(|_| AnalystErrorCode::InvalidRequest)?;
    let evidence_ids_sha256 = tw_core::sha256_hex(&canonical_ids_json);
    Ok(ValidatedAnalystCorrelationQuery {
        module_sha256: module_sha256.to_owned(),
        module_id: module_id.to_owned(),
        node_id: node_id.to_owned(),
        run_id: run_id.to_owned(),
        expected_snapshot: expected_snapshot.to_owned(),
        expected_content_identity: request.expected_content_identity.clone(),
        evidence_ids: canonical_ids,
        evidence_ids_sha256,
        page_size,
    })
}

pub(crate) fn validated_verified_mappings_query(
    request: &AnalystQueryRequest,
    module_sha256: &str,
    page_size: usize,
) -> Result<ValidatedAnalystVerifiedMappingsQuery, AnalystErrorCode> {
    if request.operation != ANALYST_VERIFIED_MAPPINGS_OPERATION
        || request.rva_query.is_some()
        || request.evidence_ids.is_some()
    {
        return Err(AnalystErrorCode::InvalidRequest);
    }
    let module_id = request
        .module_id
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    let node_id = request
        .node_id
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    let run_id = request
        .run_id
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    let expected_snapshot = request
        .expected_snapshot
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    let expected_content_identity = request
        .expected_content_identity
        .as_deref()
        .ok_or(AnalystErrorCode::IdentityMismatch)?;
    if module_id != format!("sha256:{module_sha256}") {
        return Err(AnalystErrorCode::IdentityMismatch);
    }
    if !valid_exact_sha256(expected_snapshot)
        || expected_snapshot
            .bytes()
            .any(|byte| byte.is_ascii_uppercase())
    {
        return Err(AnalystErrorCode::InvalidRequest);
    }
    if !expected_content_identity
        .strip_prefix("sha256:")
        .is_some_and(|digest| {
            valid_exact_sha256(digest) && !digest.bytes().any(|byte| byte.is_ascii_uppercase())
        })
    {
        return Err(AnalystErrorCode::IdentityMismatch);
    }
    Ok(ValidatedAnalystVerifiedMappingsQuery {
        module_sha256: module_sha256.to_owned(),
        module_id: module_id.to_owned(),
        node_id: node_id.to_owned(),
        run_id: run_id.to_owned(),
        expected_snapshot: expected_snapshot.to_owned(),
        expected_content_identity: Some(expected_content_identity.to_owned()),
        page_size,
    })
}

pub(crate) fn validated_evidence_query(
    request: &AnalystQueryRequest,
    module_sha256: &str,
    page_size: usize,
) -> Result<ValidatedAnalystEvidenceQuery, AnalystErrorCode> {
    if request.operation != ANALYST_EVIDENCE_BY_RVA_OPERATION {
        return Err(AnalystErrorCode::InvalidRequest);
    }
    let module_id = request
        .module_id
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    let node_id = request
        .node_id
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    let run_id = request
        .run_id
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    let expected_snapshot = request
        .expected_snapshot
        .as_deref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    let rva_query = request
        .rva_query
        .as_ref()
        .ok_or(AnalystErrorCode::InvalidRequest)?;
    rva_query.validate()?;
    if module_id != format!("sha256:{module_sha256}") {
        return Err(AnalystErrorCode::IdentityMismatch);
    }
    if !valid_exact_sha256(expected_snapshot)
        || expected_snapshot
            .bytes()
            .any(|byte| byte.is_ascii_uppercase())
    {
        return Err(AnalystErrorCode::InvalidRequest);
    }
    if request
        .expected_content_identity
        .as_deref()
        .is_some_and(|identity| {
            !identity.strip_prefix("sha256:").is_some_and(|digest| {
                valid_exact_sha256(digest) && !digest.bytes().any(|byte| byte.is_ascii_uppercase())
            })
        })
    {
        return Err(AnalystErrorCode::InvalidRequest);
    }
    Ok(ValidatedAnalystEvidenceQuery {
        module_sha256: module_sha256.to_owned(),
        module_id: module_id.to_owned(),
        node_id: node_id.to_owned(),
        run_id: run_id.to_owned(),
        expected_snapshot: expected_snapshot.to_owned(),
        expected_content_identity: request.expected_content_identity.clone(),
        rva_query: rva_query.clone(),
        page_size,
        evidence_id_filter: None,
        evidence_filters: request.evidence_filters.unwrap_or_default().normalized(),
    })
}

/// Reuse the protected address projector for exact interpretation citations.
/// The ID set is internal and bounded; this never guesses a module or address.
pub(crate) fn project_evidence_for_ids(
    records: &[tw_core::TraceRecord],
    run_id: &str,
    evidence_ids: &BTreeSet<String>,
) -> Result<Vec<AnalystEvidenceItem>, AnalystErrorCode> {
    if evidence_ids.len() > MAX_ANALYST_INTERPRETATION_TOTAL_CITATIONS {
        return Err(AnalystErrorCode::ResourceLimit);
    }
    if evidence_ids.is_empty() {
        return Ok(Vec::new());
    }
    let query = ValidatedAnalystEvidenceQuery {
        module_sha256: String::new(),
        module_id: String::new(),
        node_id: String::new(),
        run_id: run_id.to_owned(),
        expected_snapshot: String::new(),
        expected_content_identity: None,
        rva_query: AnalystRvaQuery::Point {
            rva: AnalystRvaAddress(0),
        },
        page_size: MAX_ANALYST_PAGE_ITEMS,
        evidence_id_filter: Some(evidence_ids.clone()),
        evidence_filters: None,
    };
    let mut items = Vec::new();
    let mut offset = 0usize;
    loop {
        let (page, has_more) = project_evidence_page(records, &query, offset)?;
        offset = offset.saturating_add(page.len());
        items.extend(page);
        if !has_more {
            break;
        }
        if offset >= MAX_ANALYST_INTERPRETATION_TOTAL_CITATIONS.saturating_mul(2) {
            return Err(AnalystErrorCode::ResourceLimit);
        }
    }
    Ok(items)
}

pub(crate) fn valid_exact_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Project accepted records into a bounded page of address-only evidence.
/// The source records are borrowed and never cloned or serialized here.
pub(crate) fn project_evidence_page(
    records: &[tw_core::TraceRecord],
    query: &ValidatedAnalystEvidenceQuery,
    offset: usize,
) -> Result<(Vec<AnalystEvidenceItem>, bool), AnalystErrorCode> {
    if records.len() > MAX_ANALYST_EVIDENCE_QUERY_RECORDS
        || offset > MAX_ANALYST_EVIDENCE_QUERY_RECORDS.saturating_mul(2)
    {
        return Err(AnalystErrorCode::ResourceLimit);
    }
    let mut page = Vec::with_capacity(query.page_size.min(64));
    let mut matched = 0usize;
    let mut known_module = false;
    for (append_index, record) in records.iter().enumerate() {
        if evidence_record_run_id(record).is_some_and(|run_id| run_id != query.run_id) {
            return Err(AnalystErrorCode::ServiceUnavailable);
        }
        if query.evidence_id_filter.is_none() {
            visit_record_modules(record, |module| {
                let id_matches = module.module_id == query.module_id;
                let sha_matches = module
                    .sha256
                    .as_deref()
                    .is_some_and(|sha| sha.eq_ignore_ascii_case(&query.module_sha256));
                if id_matches != sha_matches {
                    return Err(AnalystErrorCode::IdentityMismatch);
                }
                known_module |= id_matches && sha_matches;
                Ok(())
            })?;
        }
        let append_index =
            u32::try_from(append_index).map_err(|_| AnalystErrorCode::ResourceLimit)?;
        match record {
            tw_core::TraceRecord::Observation(value) => project_evidence_endpoint(
                &mut page,
                &mut matched,
                offset,
                query,
                append_index,
                &value.event_id,
                &value.evidence_id,
                value.sequence,
                &value.observed_at,
                &value.source,
                &value.module,
                &value.location,
                None,
                value.process_id,
                Some(value.thread_id),
                AnalystEvidenceRecordKind::Observation,
                AnalystEvidenceRelation::ObservationLocation,
            )?,
            tw_core::TraceRecord::MemoryObservation(value) => project_evidence_endpoint(
                &mut page,
                &mut matched,
                offset,
                query,
                append_index,
                &value.event_id,
                &value.evidence_id,
                value.sequence,
                &value.observed_at,
                &value.source,
                &value.module,
                &value.location,
                None,
                Some(value.process_id),
                Some(value.thread_id),
                AnalystEvidenceRecordKind::MemoryObservation,
                AnalystEvidenceRelation::FunctionBoundary,
            )?,
            tw_core::TraceRecord::CallObservation(value) => {
                let kind = match value.data.as_ref() {
                    tw_core::calls::CallPhase::Enter { .. } => AnalystEvidenceRecordKind::CallEnter,
                    tw_core::calls::CallPhase::Return { .. } => {
                        AnalystEvidenceRecordKind::CallReturn
                    }
                };
                project_evidence_endpoint(
                    &mut page,
                    &mut matched,
                    offset,
                    query,
                    append_index,
                    &value.event_id,
                    &value.evidence_id,
                    value.sequence,
                    &value.observed_at,
                    &value.source,
                    &value.context.module,
                    &value.context.location,
                    Some(value.context.runtime_address),
                    Some(value.context.process_id),
                    Some(value.context.thread_id),
                    kind,
                    AnalystEvidenceRelation::FunctionBoundary,
                )?
            }
            tw_core::TraceRecord::DynamicResolutionObservation(value) => {
                project_evidence_endpoint(
                    &mut page,
                    &mut matched,
                    offset,
                    query,
                    append_index,
                    &value.event_id,
                    &value.evidence_id,
                    value.sequence,
                    &value.observed_at,
                    &value.source,
                    &value.resolver.module,
                    &value.resolver.location,
                    Some(value.resolver.runtime_address),
                    Some(value.process_id),
                    Some(value.thread_id),
                    AnalystEvidenceRecordKind::DynamicResolutionObservation,
                    AnalystEvidenceRelation::ResolverBoundary,
                )?;
                if let tw_core::ResolutionResult::Resolved {
                    module,
                    runtime_address,
                    location,
                } = &value.result
                {
                    project_evidence_endpoint(
                        &mut page,
                        &mut matched,
                        offset,
                        query,
                        append_index,
                        &value.event_id,
                        &value.evidence_id,
                        value.sequence,
                        &value.observed_at,
                        &value.source,
                        module,
                        location,
                        Some(*runtime_address),
                        Some(value.process_id),
                        Some(value.thread_id),
                        AnalystEvidenceRecordKind::DynamicResolutionObservation,
                        AnalystEvidenceRelation::ResolvedTarget,
                    )?;
                }
            }
            tw_core::TraceRecord::PermissionTransitionObservation(value) => {
                project_evidence_endpoint(
                    &mut page,
                    &mut matched,
                    offset,
                    query,
                    append_index,
                    &value.event_id,
                    &value.evidence_id,
                    value.sequence,
                    &value.observed_at,
                    &value.source,
                    &value.module,
                    &value.location,
                    Some(value.runtime_address),
                    Some(value.process_id),
                    Some(value.thread_id),
                    AnalystEvidenceRecordKind::PermissionTransitionObservation,
                    AnalystEvidenceRelation::RuntimeBoundary,
                )?
            }
            tw_core::TraceRecord::FileActivityObservation(value) => project_evidence_endpoint(
                &mut page,
                &mut matched,
                offset,
                query,
                append_index,
                &value.event_id,
                &value.evidence_id,
                value.sequence,
                &value.observed_at,
                &value.source,
                &value.module,
                &value.location,
                Some(value.runtime_address),
                Some(value.process_id),
                Some(value.thread_id),
                AnalystEvidenceRecordKind::FileActivityObservation,
                AnalystEvidenceRelation::RuntimeBoundary,
            )?,
            tw_core::TraceRecord::RegistryWriteObservation(value) => project_evidence_endpoint(
                &mut page,
                &mut matched,
                offset,
                query,
                append_index,
                &value.event_id,
                &value.evidence_id,
                value.sequence,
                &value.observed_at,
                &value.source,
                &value.module,
                &value.location,
                Some(value.runtime_address),
                Some(value.process_id),
                Some(value.thread_id),
                AnalystEvidenceRecordKind::RegistryWriteObservation,
                AnalystEvidenceRelation::RuntimeBoundary,
            )?,
            tw_core::TraceRecord::NetworkActivityObservation(value) => project_evidence_endpoint(
                &mut page,
                &mut matched,
                offset,
                query,
                append_index,
                &value.event_id,
                &value.evidence_id,
                value.sequence,
                &value.observed_at,
                &value.source,
                &value.module,
                &value.location,
                Some(value.runtime_address),
                Some(value.process_id),
                Some(value.thread_id),
                AnalystEvidenceRecordKind::NetworkActivityObservation,
                AnalystEvidenceRelation::RuntimeBoundary,
            )?,
            tw_core::TraceRecord::ProcessActivityObservation(value) => project_evidence_endpoint(
                &mut page,
                &mut matched,
                offset,
                query,
                append_index,
                &value.event_id,
                &value.evidence_id,
                value.sequence,
                &value.observed_at,
                &value.source,
                &value.module,
                &value.location,
                Some(value.runtime_address),
                Some(value.process_id),
                Some(value.thread_id),
                AnalystEvidenceRecordKind::ProcessActivityObservation,
                AnalystEvidenceRelation::RuntimeBoundary,
            )?,
            _ => {}
        }
    }
    if !known_module && query.evidence_id_filter.is_none() {
        return Err(AnalystErrorCode::UnknownModule);
    }
    Ok((page, matched > offset.saturating_add(query.page_size)))
}

fn evidence_record_run_id(record: &tw_core::TraceRecord) -> Option<&str> {
    match record {
        tw_core::TraceRecord::Lifecycle(value) => Some(&value.run_id),
        tw_core::TraceRecord::Observation(value) => Some(&value.run_id),
        tw_core::TraceRecord::MemoryObservation(value) => Some(&value.run_id),
        tw_core::TraceRecord::CallObservation(value) => Some(&value.run_id),
        tw_core::TraceRecord::DynamicResolutionObservation(value) => Some(&value.run_id),
        tw_core::TraceRecord::PermissionTransitionObservation(value) => Some(&value.run_id),
        tw_core::TraceRecord::FileActivityObservation(value) => Some(&value.run_id),
        tw_core::TraceRecord::RegistryWriteObservation(value) => Some(&value.run_id),
        tw_core::TraceRecord::NetworkActivityObservation(value) => Some(&value.run_id),
        tw_core::TraceRecord::ProcessActivityObservation(value) => Some(&value.run_id),
        _ => None,
    }
}

fn visit_record_modules(
    record: &tw_core::TraceRecord,
    mut visit: impl FnMut(&tw_core::ModuleInfo) -> Result<(), AnalystErrorCode>,
) -> Result<(), AnalystErrorCode> {
    match record {
        tw_core::TraceRecord::Lifecycle(value) => match value.data.as_ref() {
            tw_core::LifecycleData::ModuleLoaded { module, .. }
            | tw_core::LifecycleData::ModuleUnloaded { module, .. } => visit(module),
            _ => Ok(()),
        },
        tw_core::TraceRecord::Observation(value) => visit(&value.module),
        tw_core::TraceRecord::MemoryObservation(value) => visit(&value.module),
        tw_core::TraceRecord::CallObservation(value) => visit(&value.context.module),
        tw_core::TraceRecord::DynamicResolutionObservation(value) => {
            visit(&value.resolver.module)?;
            if let tw_core::ResolutionResult::Resolved { module, .. } = &value.result {
                visit(module)?;
            }
            Ok(())
        }
        tw_core::TraceRecord::PermissionTransitionObservation(value) => visit(&value.module),
        tw_core::TraceRecord::FileActivityObservation(value) => visit(&value.module),
        tw_core::TraceRecord::RegistryWriteObservation(value) => visit(&value.module),
        tw_core::TraceRecord::NetworkActivityObservation(value) => visit(&value.module),
        tw_core::TraceRecord::ProcessActivityObservation(value) => visit(&value.module),
        _ => Ok(()),
    }
}

/// Index canonical runtime evidence locations that reference the selected
/// exact-SHA module. Core has already checked mapping Run/evidence/RVA/frame
/// linkage; this adds the exact module SHA guarantee the generic record model
/// intentionally leaves to its static-analysis client.
pub(crate) fn verified_mapping_targets_for_module(
    records: &[tw_core::TraceRecord],
    module_id: &str,
    module_sha256: &str,
) -> Result<std::collections::BTreeSet<(String, Option<u32>)>, AnalystErrorCode> {
    let mut exact_module_seen = false;
    let mut targets = std::collections::BTreeSet::new();
    for record in records {
        visit_record_modules(record, |module| {
            if module.module_id == module_id {
                if !module
                    .sha256
                    .as_deref()
                    .is_some_and(|sha| sha.eq_ignore_ascii_case(module_sha256))
                {
                    return Err(AnalystErrorCode::IdentityMismatch);
                }
                exact_module_seen = true;
            }
            Ok(())
        })?;
        let (evidence_id, module, call_stack) = match record {
            tw_core::TraceRecord::Observation(value) => {
                (&value.evidence_id, &value.module, value.call_stack.as_ref())
            }
            tw_core::TraceRecord::MemoryObservation(value) => {
                (&value.evidence_id, &value.module, value.call_stack.as_ref())
            }
            tw_core::TraceRecord::CallObservation(value) => (
                &value.evidence_id,
                &value.context.module,
                match value.data.as_ref() {
                    tw_core::calls::CallPhase::Enter { call_stack, .. } => call_stack.as_ref(),
                    tw_core::calls::CallPhase::Return { .. } => None,
                },
            ),
            _ => continue,
        };
        if module.module_id == module_id {
            targets.insert((evidence_id.0.clone(), None));
        }
        if let Some(stack) = call_stack
            .filter(|stack| matches!(stack.availability, tw_core::DataAvailability::Captured))
        {
            for frame in &stack.frames {
                let Some(frame_module) = frame.module.as_ref() else {
                    continue;
                };
                if frame_module.module_id == module_id {
                    exact_module_seen = true;
                    if !frame_module
                        .sha256
                        .as_deref()
                        .is_some_and(|sha| sha.eq_ignore_ascii_case(module_sha256))
                    {
                        return Err(AnalystErrorCode::IdentityMismatch);
                    }
                    targets.insert((evidence_id.0.clone(), Some(frame.position)));
                }
            }
        }
    }
    if !exact_module_seen {
        return Err(AnalystErrorCode::UnknownModule);
    }
    Ok(targets)
}

// Borrow heterogeneous record fields directly: projection must not clone raw
// records or their potentially large payloads merely to share endpoint handling.
#[allow(clippy::too_many_arguments)]
fn project_evidence_endpoint(
    page: &mut Vec<AnalystEvidenceItem>,
    matched: &mut usize,
    offset: usize,
    query: &ValidatedAnalystEvidenceQuery,
    append_index: u32,
    event_id: &tw_core::EventId,
    evidence_id: &tw_core::EvidenceId,
    sequence: u64,
    observed_at: &str,
    source: &tw_core::ObservationSource,
    module: &tw_core::ModuleInfo,
    mapping: &tw_core::AddressMapping,
    runtime_hint: Option<tw_core::HexAddress>,
    process_id: Option<u64>,
    thread_id: Option<u64>,
    record_kind: AnalystEvidenceRecordKind,
    relation: AnalystEvidenceRelation,
) -> Result<(), AnalystErrorCode> {
    let reference_projection = query.evidence_id_filter.is_some() && query.module_id.is_empty();
    if query
        .evidence_id_filter
        .as_ref()
        .is_some_and(|evidence_ids| !evidence_ids.contains(&evidence_id.0))
    {
        return Ok(());
    }
    let (projected_module_id, projected_module_sha256) = if reference_projection {
        let Some(module_sha256) = module.sha256.as_deref() else {
            return Ok(());
        };
        let canonical_sha = canonical_sha256(module_sha256)?;
        if module.module_id.is_empty() || module.module_id.len() > MAX_ANALYST_EVIDENCE_TEXT_BYTES {
            return Err(AnalystErrorCode::ResourceLimit);
        }
        if let Some(id_sha) = module.module_id.strip_prefix("sha256:") {
            if !valid_exact_sha256(id_sha) || !id_sha.eq_ignore_ascii_case(&canonical_sha) {
                return Err(AnalystErrorCode::IdentityMismatch);
            }
        }
        (module.module_id.as_str(), canonical_sha)
    } else {
        if module.module_id != query.module_id {
            return Ok(());
        }
        let module_sha256 = module
            .sha256
            .as_deref()
            .ok_or(AnalystErrorCode::ServiceUnavailable)?;
        if !module_sha256.eq_ignore_ascii_case(&query.module_sha256) {
            return Err(AnalystErrorCode::IdentityMismatch);
        }
        (query.module_id.as_str(), query.module_sha256.clone())
    };
    let tw_core::AddressMapping::Mapped {
        module_id: mapping_module_id,
        runtime_address,
        rva,
    } = mapping
    else {
        return Ok(());
    };
    if mapping_module_id != &module.module_id
        || runtime_hint.is_some_and(|hint| hint != *runtime_address)
        || tw_core::AddressNormalizer::normalize_in_module(module, *runtime_address) != *mapping
    {
        return Err(AnalystErrorCode::ServiceUnavailable);
    }
    if !reference_projection && !query.rva_query.contains(*rva) {
        return Ok(());
    }
    if query.evidence_filters.is_some_and(|filters| {
        filters.record_kind.is_some_and(|kind| kind != record_kind)
            || filters
                .process_id
                .is_some_and(|value| process_id != Some(value))
            || filters
                .thread_id
                .is_some_and(|value| thread_id != Some(value))
    }) {
        return Ok(());
    }
    if event_id.0.len() > MAX_ANALYST_EVIDENCE_TEXT_BYTES
        || evidence_id.0.len() > MAX_ANALYST_EVIDENCE_TEXT_BYTES
        || observed_at.len() > MAX_ANALYST_EVIDENCE_TEXT_BYTES
        || source.backend.len() > MAX_ANALYST_EVIDENCE_TEXT_BYTES
        || source.agent_version.len() > MAX_ANALYST_EVIDENCE_TEXT_BYTES
    {
        return Err(AnalystErrorCode::ResourceLimit);
    }
    let page_end = offset.saturating_add(query.page_size);
    if *matched >= offset && *matched < page_end {
        // Bound the worst-case JSON expansion before cloning strings into the
        // response DTO: each untrusted text byte can expand to `\u00XX`.
        // The fixed envelope covers field names, enum values, IDs and address
        // metadata; headroom is reserved for the Run summary and response.
        const RESPONSE_ENVELOPE_HEADROOM: usize = 32 * 1024;
        fn item_bytes(
            event_id: &str,
            evidence_id: &str,
            observed_at: &str,
            backend: &str,
            agent_version: &str,
        ) -> Option<usize> {
            [event_id, evidence_id, observed_at, backend, agent_version]
                .into_iter()
                .try_fold(1024usize, |sum, value| {
                    sum.checked_add(value.len().checked_mul(6)?)
                })
        }
        let current_page_bytes = page.iter().try_fold(0usize, |sum, item| {
            sum.checked_add(item_bytes(
                &item.event_id,
                &item.evidence_id,
                &item.observed_at,
                &item.source.backend,
                &item.source.agent_version,
            )?)
        });
        let projected_page_bytes = current_page_bytes
            .and_then(|bytes| {
                bytes.checked_add(item_bytes(
                    &event_id.0,
                    &evidence_id.0,
                    observed_at,
                    &source.backend,
                    &source.agent_version,
                )?)
            })
            .ok_or(AnalystErrorCode::ResourceLimit)?;
        if projected_page_bytes
            > MAX_ANALYST_RESPONSE_FRAME.saturating_sub(RESPONSE_ENVELOPE_HEADROOM)
        {
            return Err(AnalystErrorCode::ResourceLimit);
        }
        page.push(AnalystEvidenceItem {
            append_index,
            sequence,
            observed_at: observed_at.to_owned(),
            event_id: event_id.0.clone(),
            evidence_id: evidence_id.0.clone(),
            record_kind,
            relation,
            source: AnalystEvidenceSource {
                backend: source.backend.clone(),
                agent_version: source.agent_version.clone(),
                protocol_version: source.protocol_version,
            },
            module_id: projected_module_id.to_owned(),
            module_sha256: projected_module_sha256,
            runtime_address: *runtime_address,
            rva: *rva,
            process_id,
            thread_id,
        });
    }
    *matched = matched.saturating_add(1);
    Ok(())
}

pub(crate) fn canonical_sha256(value: &str) -> Result<String, AnalystErrorCode> {
    if !valid_exact_sha256(value) {
        return Err(AnalystErrorCode::InvalidSha256);
    }
    Ok(value.to_ascii_lowercase())
}

pub(crate) fn encode_cursor(value: &AnalystCursor) -> Result<String, AnalystErrorCode> {
    let bytes = serde_json::to_vec(value).map_err(|_| AnalystErrorCode::InvalidCursor)?;
    let encoded = URL_SAFE_NO_PAD.encode(bytes);
    if encoded.len() > MAX_ANALYST_CONTINUATION_BYTES {
        return Err(AnalystErrorCode::ContinuationLimit);
    }
    Ok(encoded)
}

pub(crate) fn decode_cursor(value: &str) -> Result<AnalystCursor, AnalystErrorCode> {
    if value.is_empty() || value.len() > MAX_ANALYST_CONTINUATION_BYTES {
        return Err(AnalystErrorCode::ContinuationLimit);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| AnalystErrorCode::InvalidCursor)?;
    if bytes.len() > MAX_ANALYST_CONTINUATION_BYTES {
        return Err(AnalystErrorCode::ContinuationLimit);
    }
    let cursor: AnalystCursor =
        serde_json::from_slice(&bytes).map_err(|_| AnalystErrorCode::InvalidCursor)?;
    if URL_SAFE_NO_PAD.encode(&bytes) != value || cursor.version != ANALYST_CURSOR_VERSION {
        return Err(AnalystErrorCode::InvalidCursor);
    }
    Ok(cursor)
}

fn sanitize_module_label(module: &tw_core::ModuleInfo) -> String {
    let source = if !module.name.trim().is_empty() {
        module.name.rsplit(['/', '\\']).next().unwrap_or("module")
    } else {
        module.path.rsplit(['/', '\\']).next().unwrap_or("module")
    };
    let mut label = String::with_capacity(source.len().min(MAX_ANALYST_DISPLAY_LABEL_BYTES));
    for character in source.chars() {
        if label.len() >= MAX_ANALYST_DISPLAY_LABEL_BYTES {
            break;
        }
        if character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_' | ' ') {
            label.push(character);
        } else {
            label.push('_');
        }
    }
    let label = label.trim().to_owned();
    if label.is_empty() {
        "module".to_owned()
    } else {
        label
    }
}

fn record_modules(record: &tw_core::TraceRecord) -> Vec<&tw_core::ModuleInfo> {
    use tw_core::TraceRecord;
    match record {
        TraceRecord::CallObservation(value) => vec![&value.context.module],
        TraceRecord::Observation(value) => vec![&value.module],
        TraceRecord::MemoryObservation(value) => vec![&value.module],
        TraceRecord::Lifecycle(value) => match value.data.as_ref() {
            tw_core::LifecycleData::ModuleLoaded { module, .. }
            | tw_core::LifecycleData::ModuleUnloaded { module, .. } => vec![module],
            tw_core::LifecycleData::SessionStarted { .. }
            | tw_core::LifecycleData::SessionEnded { .. } => Vec::new(),
        },
        TraceRecord::DynamicResolutionObservation(value) => {
            let mut modules = vec![&value.resolver.module];
            if let tw_core::ResolutionResult::Resolved { module, .. } = &value.result {
                modules.push(module);
            }
            modules
        }
        TraceRecord::PermissionTransitionObservation(value) => vec![&value.module],
        TraceRecord::FileActivityObservation(value) => vec![&value.module],
        TraceRecord::RegistryWriteObservation(value) => vec![&value.module],
        TraceRecord::NetworkActivityObservation(value) => vec![&value.module],
        TraceRecord::ProcessActivityObservation(value) => vec![&value.module],
        TraceRecord::Diagnostic(_)
        | TraceRecord::Finding(_)
        | TraceRecord::Hypothesis(_)
        | TraceRecord::Correlation(_)
        | TraceRecord::VerifiedStaticMapping(_) => Vec::new(),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnalystResponse {
    pub version: u16,
    pub role: String,
    pub operation: String,
    pub hub_id: String,
    pub product_version: String,
    pub accepted: bool,
    #[serde(default)]
    pub error: Option<AnalystErrorCode>,
    #[serde(default)]
    pub budgets: Option<AnalystBudgets>,
}

impl AnalystResponse {
    fn rejected(code: AnalystErrorCode) -> Self {
        Self {
            version: ANALYST_PROTOCOL_VERSION,
            role: ANALYST_ROLE.to_owned(),
            operation: ANALYST_HANDSHAKE_OPERATION.to_owned(),
            hub_id: String::new(),
            product_version: env!("CARGO_PKG_VERSION").to_owned(),
            accepted: false,
            error: Some(code),
            budgets: None,
        }
    }

    fn accepted(hub_id: &str) -> Self {
        Self {
            version: ANALYST_PROTOCOL_VERSION,
            role: ANALYST_ROLE.to_owned(),
            operation: ANALYST_HANDSHAKE_OPERATION.to_owned(),
            hub_id: hub_id.to_owned(),
            product_version: env!("CARGO_PKG_VERSION").to_owned(),
            accepted: true,
            error: None,
            budgets: Some(AnalystBudgets::advertised()),
        }
    }

    fn validate_wire(&self) -> Result<(), String> {
        if self.version != ANALYST_PROTOCOL_VERSION
            || self.role != ANALYST_ROLE
            || self.operation != ANALYST_HANDSHAKE_OPERATION
        {
            return Err("analyst response identity mismatch".into());
        }
        if self.product_version.is_empty()
            || self.product_version.len() > MAX_ANALYST_PRODUCT_VERSION_BYTES
        {
            return Err("analyst response product version is invalid".into());
        }
        if self.accepted {
            if self.hub_id.is_empty() || self.hub_id.len() > MAX_ANALYST_HUB_ID_BYTES {
                return Err("accepted analyst response omitted a valid Hub identity".into());
            }
            let budgets = self
                .budgets
                .as_ref()
                .ok_or("accepted analyst response omitted budgets")?;
            if budgets.max_request_frame_bytes != MAX_ANALYST_REQUEST_FRAME
                || budgets.max_response_frame_bytes != MAX_ANALYST_RESPONSE_FRAME
                || budgets.max_metadata_bytes != MAX_ANALYST_METADATA_BYTES
                || budgets.max_diagnostic_bytes != MAX_ANALYST_DIAGNOSTIC_BYTES
                || budgets.max_filter_bytes != MAX_ANALYST_FILTER_BYTES
                || budgets.max_continuation_bytes != MAX_ANALYST_CONTINUATION_BYTES
                || budgets.default_page_items != DEFAULT_ANALYST_PAGE_ITEMS
                || budgets.max_page_items != MAX_ANALYST_PAGE_ITEMS
                || budgets.max_connections != MAX_ANALYST_CONNECTIONS
                || budgets.max_requests_per_connection != MAX_ANALYST_REQUESTS_PER_CONNECTION
                || budgets.deadline_seconds != ANALYST_IO_TIMEOUT.as_secs()
                || budgets.continuation != "unsupported"
            {
                return Err("analyst response advertised invalid budgets".into());
            }
            if self.error.is_some() {
                return Err("accepted analyst response included an error".into());
            }
        } else if self.budgets.is_some() {
            return Err("rejected analyst response included budgets".into());
        }
        Ok(())
    }
}

fn validate_response(response: &AnalystResponse, expected_hub_id: &str) -> Result<(), String> {
    response.validate_wire()?;
    if response.accepted && response.hub_id != expected_hub_id {
        return Err("analyst response Hub identity mismatch".into());
    }
    Ok(())
}

pub fn analyst_socket_path(config_path: &Path) -> Result<PathBuf, String> {
    let bootstrap = crate::managed_pki::enrollment_bootstrap_info(config_path)?;
    analyst_socket_path_from_control_directory(&bootstrap.paths.operator_control_directory)
}

pub(crate) fn analyst_socket_path_from_control_directory(
    control_directory: &Path,
) -> Result<PathBuf, String> {
    if control_directory.as_os_str().is_empty() {
        return Err("managed Hub owner control directory is empty".into());
    }
    let directory = control_directory.join(ANALYST_SOCKET_DIRECTORY);
    let path = directory.join(ANALYST_SOCKET_NAME);
    if path.as_os_str().len() > 100 {
        return Err(
            "Hub analyst socket path exceeds the Unix-domain limit; choose a shorter --config path"
                .into(),
        );
    }
    Ok(path)
}

fn request_metadata_bytes(request: &AnalystRequest) -> usize {
    request.role.len()
        + request.operation.len()
        + request.client_name.as_deref().map_or(0, str::len)
}

fn query_metadata_bytes(request: &AnalystQueryRequest) -> usize {
    request.role.len()
        + request.operation.len()
        + request.client_name.as_deref().map_or(0, str::len)
        + request.module_sha256.as_deref().map_or(0, str::len)
        + request.node_id.as_deref().map_or(0, str::len)
        + request.run_id.as_deref().map_or(0, str::len)
        + request.cursor.as_deref().map_or(0, str::len)
        + request.module_id.as_deref().map_or(0, str::len)
        + request.expected_snapshot.as_deref().map_or(0, str::len)
        + request
            .expected_content_identity
            .as_deref()
            .map_or(0, str::len)
        + request
            .rva_query
            .as_ref()
            .and_then(|query| serde_json::to_vec(query).ok())
            .map_or(0, |query| query.len())
        + request.evidence_ids.as_ref().map_or(0, |evidence_ids| {
            evidence_ids
                .iter()
                .map(|value| value.len().saturating_add(2))
                .sum()
        })
        + request
            .evidence_filters
            .as_ref()
            .and_then(|filters| serde_json::to_vec(filters).ok())
            .map_or(0, |filters| filters.len())
        + request
            .source_state
            .as_ref()
            .and_then(|source| serde_json::to_vec(source).ok())
            .map_or(0, |source| source.len())
}

fn safe_query_identifier(value: &str, limit: usize) -> bool {
    !value.is_empty()
        && value.len() <= limit
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

pub(crate) fn validate_query_request(
    request: &AnalystQueryRequest,
) -> Result<(Option<String>, usize), AnalystErrorCode> {
    if request.version != ANALYST_QUERY_PROTOCOL_VERSION {
        return Err(AnalystErrorCode::UnsupportedVersion);
    }
    if request.role != ANALYST_ROLE {
        return Err(AnalystErrorCode::RoleDenied);
    }
    if query_metadata_bytes(request) > MAX_ANALYST_METADATA_BYTES
        || request.client_name.as_deref().is_some_and(str::is_empty)
    {
        return Err(AnalystErrorCode::MetadataLimit);
    }
    let module_sha256 = request
        .module_sha256
        .as_deref()
        .map(canonical_sha256)
        .transpose()?;
    let page_size = request.page_size.unwrap_or(DEFAULT_ANALYST_PAGE_ITEMS);
    validate_page_size(page_size)?;
    if request
        .node_id
        .as_deref()
        .is_some_and(|value| !safe_query_identifier(value, MAX_ANALYST_HUB_ID_BYTES))
        || request
            .run_id
            .as_deref()
            .is_some_and(|value| !safe_query_identifier(value, MAX_ANALYST_RUN_ID_BYTES))
    {
        return Err(AnalystErrorCode::InvalidRequest);
    }
    let find_modules = matches!(
        request.operation.as_str(),
        ANALYST_FIND_MODULES_OPERATION | "find_modules"
    );
    let module_runs = request.operation == ANALYST_MODULE_RUNS_OPERATION;
    let evidence_by_rva = request.operation == ANALYST_EVIDENCE_BY_RVA_OPERATION;
    let correlations_for_evidence =
        request.operation == ANALYST_CORRELATIONS_FOR_EVIDENCE_OPERATION;
    let verified_mappings = request.operation == ANALYST_VERIFIED_MAPPINGS_OPERATION;
    let capture_summary = request.operation == ANALYST_GET_RUN_CAPTURE_SUMMARY_OPERATION;
    let interpretations = matches!(
        request.operation.as_str(),
        ANALYST_FINDINGS_FOR_RUN_OPERATION | ANALYST_HYPOTHESES_FOR_RUN_OPERATION
    );
    if (request.evidence_filters.is_some() && !evidence_by_rva)
        || (request.source_state.is_some() && !module_runs)
    {
        return Err(AnalystErrorCode::InvalidRequest);
    }
    if evidence_by_rva {
        let sha = module_sha256
            .as_deref()
            .ok_or(AnalystErrorCode::InvalidRequest)?;
        validated_evidence_query(request, sha, page_size)?;
        if request.evidence_ids.is_some() {
            return Err(AnalystErrorCode::InvalidRequest);
        }
    } else if correlations_for_evidence {
        if request.rva_query.is_some() {
            return Err(AnalystErrorCode::InvalidRequest);
        }
        let sha = module_sha256
            .as_deref()
            .ok_or(AnalystErrorCode::InvalidRequest)?;
        validated_correlation_query(request, sha, page_size)?;
    } else if verified_mappings {
        let sha = module_sha256
            .as_deref()
            .ok_or(AnalystErrorCode::InvalidRequest)?;
        validated_verified_mappings_query(request, sha, page_size)?;
    } else if interpretations {
        let sha = module_sha256
            .as_deref()
            .ok_or(AnalystErrorCode::InvalidRequest)?;
        validated_interpretation_query(request, sha, page_size)?;
    } else if capture_summary {
        let sha = module_sha256
            .as_deref()
            .ok_or(AnalystErrorCode::InvalidRequest)?;
        validated_capture_summary_query(request, sha)?;
    } else if request.module_id.is_some()
        || request.expected_snapshot.is_some()
        || request.expected_content_identity.is_some()
        || request.rva_query.is_some()
        || request.evidence_ids.is_some()
    {
        return Err(AnalystErrorCode::InvalidRequest);
    }
    if find_modules || module_runs {
        if module_sha256.is_none() {
            return Err(AnalystErrorCode::InvalidRequest);
        }
        if request.node_id.is_some() || request.run_id.is_some() {
            return Err(AnalystErrorCode::InvalidRequest);
        }
    } else if matches!(
        request.operation.as_str(),
        ANALYST_RUN_SUMMARY_OPERATION | ANALYST_GET_RUN_SUMMARY_OPERATION
    ) {
        if request.run_id.is_none() {
            return Err(AnalystErrorCode::InvalidRequest);
        }
        if request.module_sha256.is_some()
            || request.page_size.is_some()
            || request.cursor.is_some()
        {
            return Err(AnalystErrorCode::InvalidRequest);
        }
    } else if capture_summary {
        if module_sha256.is_none() || request.node_id.is_none() || request.run_id.is_none() {
            return Err(AnalystErrorCode::InvalidRequest);
        }
    } else if !evidence_by_rva
        && !correlations_for_evidence
        && !verified_mappings
        && !interpretations
        && !capture_summary
    {
        return Err(AnalystErrorCode::OperationDenied);
    }
    if request
        .cursor
        .as_deref()
        .is_some_and(|cursor| cursor.len() > MAX_ANALYST_CONTINUATION_BYTES || cursor.is_empty())
    {
        return Err(AnalystErrorCode::ContinuationLimit);
    }
    Ok((module_sha256, page_size))
}

pub(crate) fn run_is_live(status: crate::HubRunState, has_terminal_outcome: bool) -> bool {
    !has_terminal_outcome
        && matches!(
            status,
            crate::HubRunState::CaptureStarting
                | crate::HubRunState::Capturing
                | crate::HubRunState::DeliveryPending
                | crate::HubRunState::CancelRequested
        )
}

/// Shared bounds for the future query packet. No query operation consumes
/// these yet; keeping validation here prevents later handlers from inventing
/// independent limits.
pub fn validate_page_size(page_size: usize) -> Result<(), AnalystErrorCode> {
    if page_size == 0 || page_size > MAX_ANALYST_PAGE_ITEMS {
        return Err(AnalystErrorCode::PageSizeLimit);
    }
    Ok(())
}

pub fn validate_filter_metadata(filter: &str) -> Result<(), AnalystErrorCode> {
    if filter.len() > MAX_ANALYST_FILTER_BYTES {
        return Err(AnalystErrorCode::FilterLimit);
    }
    Ok(())
}

pub fn validate_continuation(continuation: Option<&str>) -> Result<(), AnalystErrorCode> {
    if continuation.is_some_and(|value| value.len() > MAX_ANALYST_CONTINUATION_BYTES) {
        return Err(AnalystErrorCode::ContinuationLimit);
    }
    Err(AnalystErrorCode::ContinuationUnsupported)
}

#[cfg(unix)]
pub(crate) struct AnalystListener {
    listener: tokio::net::UnixListener,
    _cleanup: super::enrollment_control::SocketCleanup,
    hub_id: String,
}

#[cfg(unix)]
pub(crate) async fn bind_analyst_listener(
    owner: &crate::enrollment_invitation::HubProvisioningOwner,
) -> Result<AnalystListener, String> {
    let run_state_path = owner.run_state_path();
    let control_directory = run_state_path
        .parent()
        .ok_or("managed Hub owner control directory is missing")?;
    crate::enrollment_control::ensure_private_directory(control_directory)?;
    let analyst_directory = control_directory.join(ANALYST_SOCKET_DIRECTORY);
    crate::enrollment_control::ensure_private_directory(&analyst_directory)?;
    let path = analyst_directory.join(ANALYST_SOCKET_NAME);
    let (listener, cleanup) =
        crate::enrollment_control::bind_protected_socket(&path, "Hub analyst").await?;
    Ok(AnalystListener {
        listener,
        _cleanup: cleanup,
        hub_id: owner.hub_id().to_owned(),
    })
}

#[cfg(unix)]
#[allow(dead_code)]
pub(crate) async fn serve_analyst_listener(listener: AnalystListener) -> Result<(), String> {
    serve_analyst_listener_with_service(listener, None).await
}

#[cfg(unix)]
pub(crate) async fn serve_analyst_listener_with_service(
    listener: AnalystListener,
    service: Option<crate::HubService>,
) -> Result<(), String> {
    use tokio::sync::Semaphore;
    use tokio::task::JoinSet;

    let permits = std::sync::Arc::new(Semaphore::new(MAX_ANALYST_CONNECTIONS));
    let mut tasks = JoinSet::new();
    let hub_id = listener.hub_id.clone();
    loop {
        while tasks.try_join_next().is_some() {}
        if tasks.len() >= MAX_ANALYST_CONNECTIONS {
            let _ = tasks.join_next().await;
            continue;
        }
        tokio::select! {
            accepted = listener.listener.accept() => {
                let (stream, _) = accepted.map_err(|_| "Hub analyst socket stopped")?;
                let permit = match permits.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        drop(stream);
                        continue;
                    }
                };
                let listener_hub_id = hub_id.clone();
                let listener_service = service.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let _ = handle_connection_with_service(
                        stream,
                        &listener_hub_id,
                        listener_service.as_ref(),
                    )
                    .await;
                });
            }
            _ = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
}

#[cfg(unix)]
#[allow(dead_code)]
async fn handle_connection(stream: tokio::net::UnixStream, hub_id: &str) -> Result<(), String> {
    handle_connection_with_service(stream, hub_id, None).await
}

#[cfg(unix)]
async fn handle_connection_with_service(
    mut stream: tokio::net::UnixStream,
    hub_id: &str,
    service: Option<&crate::HubService>,
) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let credentials = stream
        .peer_cred()
        .map_err(|_| "cannot verify Hub analyst peer")?;
    if !peer_uid_is_authorized(credentials.uid()) {
        return Err("unauthorized Hub analyst peer".into());
    }

    let read = async {
        let len = stream.read_u32().await? as usize;
        if len == 0 || len > MAX_ANALYST_REQUEST_FRAME {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid analyst request frame",
            ));
        }
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await?;
        Ok(payload)
    };
    let payload = match tokio::time::timeout(ANALYST_IO_TIMEOUT, read).await {
        Ok(Ok(payload)) => payload,
        Ok(Err(_)) | Err(_) => return Err("invalid or timed-out analyst request".into()),
    };
    let value: serde_json::Value =
        serde_json::from_slice(&payload).map_err(|_| "malformed analyst request")?;
    let operation = value
        .get("operation")
        .and_then(serde_json::Value::as_str)
        .ok_or("analyst request omitted operation")?;
    let encoded = if operation == ANALYST_HANDSHAKE_OPERATION {
        let request: AnalystRequest =
            serde_json::from_value(value).map_err(|_| "malformed analyst request")?;
        let response = validate_request(&request, hub_id);
        encode_bounded(&response, MAX_ANALYST_RESPONSE_FRAME)
            .map_err(|_| "cannot encode analyst response")?
    } else {
        let request: AnalystQueryRequest =
            serde_json::from_value(value).map_err(|_| "malformed analyst query request")?;
        let response = match validate_query_request(&request) {
            Ok(_) => match service {
                Some(service) => {
                    let service = service.clone();
                    let request = request.clone();
                    let hub_id = hub_id.to_owned();
                    tokio::task::spawn_blocking(move || {
                        service.analyst_query_response(&request, &hub_id)
                    })
                    .await
                    .map_err(|_| "analyst query worker stopped")?
                }
                None => AnalystQueryResponse::rejected(
                    hub_id,
                    &request.operation,
                    AnalystErrorCode::ServiceUnavailable,
                ),
            },
            Err(error) => AnalystQueryResponse::rejected(hub_id, &request.operation, error),
        };
        match encode_bounded(&response, MAX_ANALYST_RESPONSE_FRAME) {
            Ok(bytes) => bytes,
            Err(_) => encode_bounded(
                &AnalystQueryResponse::rejected(
                    hub_id,
                    &request.operation,
                    AnalystErrorCode::ResourceLimit,
                ),
                MAX_ANALYST_RESPONSE_FRAME,
            )
            .map_err(|_| "cannot encode analyst query response")?,
        }
    };
    if encoded.is_empty() || encoded.len() > MAX_ANALYST_RESPONSE_FRAME {
        return Err("analyst response exceeds its frame limit".into());
    }
    let write = async {
        stream.write_u32(encoded.len() as u32).await?;
        stream.write_all(&encoded).await?;
        stream.flush().await
    };
    tokio::time::timeout(ANALYST_IO_TIMEOUT, write)
        .await
        .map_err(|_| "analyst response timed out")?
        .map_err(|_| "cannot send analyst response")?;
    Ok(())
}

fn validate_request(request: &AnalystRequest, hub_id: &str) -> AnalystResponse {
    if request.version != ANALYST_PROTOCOL_VERSION {
        return AnalystResponse::rejected(AnalystErrorCode::UnsupportedVersion);
    }
    if request.role != ANALYST_ROLE {
        return AnalystResponse::rejected(AnalystErrorCode::RoleDenied);
    }
    if request.operation != ANALYST_HANDSHAKE_OPERATION {
        return AnalystResponse::rejected(AnalystErrorCode::OperationDenied);
    }
    if request_metadata_bytes(request) > MAX_ANALYST_METADATA_BYTES
        || request.client_name.as_deref().is_some_and(str::is_empty)
    {
        return AnalystResponse::rejected(AnalystErrorCode::MetadataLimit);
    }
    AnalystResponse::accepted(hub_id)
}

fn encode_bounded<T: Serialize>(value: &T, limit: usize) -> Result<Vec<u8>, std::io::Error> {
    struct CappedWriter {
        bytes: Vec<u8>,
        limit: usize,
    }
    impl std::io::Write for CappedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "encoded analyst response exceeds its bound",
                ));
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut writer = CappedWriter {
        bytes: Vec::with_capacity(limit.min(4096)),
        limit,
    };
    value
        .serialize(&mut serde_json::Serializer::new(&mut writer))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    Ok(writer.bytes)
}

#[cfg(unix)]
fn peer_uid_is_authorized(peer_uid: u32) -> bool {
    peer_uid == unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
pub(crate) async fn bind_analyst_listener(
    _owner: &crate::enrollment_invitation::HubProvisioningOwner,
) -> Result<(), String> {
    Err("managed analyst control is unavailable on this platform".into())
}

#[cfg(not(unix))]
pub(crate) async fn serve_analyst_listener(_listener: ()) -> Result<(), String> {
    Err("managed analyst control is unavailable on this platform".into())
}

pub async fn call_handshake(config_path: &Path) -> Result<AnalystResponse, String> {
    #[cfg(unix)]
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let bootstrap = crate::managed_pki::enrollment_bootstrap_info(config_path)?;
        let expected_hub_id = bootstrap.view.hub_id;
        let path = analyst_socket_path_from_control_directory(
            &bootstrap.paths.operator_control_directory,
        )?;
        let analyst_directory = path.parent().ok_or("analyst socket has no parent")?;
        let control_directory = analyst_directory
            .parent()
            .ok_or("analyst socket has no protected ancestor")?;
        crate::enrollment_control::validate_private_directory(control_directory)?;
        crate::enrollment_control::validate_private_directory(analyst_directory)?;
        {
            use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
            let metadata = std::fs::symlink_metadata(&path)
                .map_err(|_| "cannot inspect managed Hub analyst socket")?;
            if metadata.file_type().is_symlink()
                || !metadata.file_type().is_socket()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.permissions().mode() & 0o077 != 0
            {
                return Err("managed Hub analyst socket path is unsafe".into());
            }
        }
        let mut stream =
            tokio::time::timeout(ANALYST_IO_TIMEOUT, tokio::net::UnixStream::connect(&path))
                .await
                .map_err(|_| "analyst socket connection timed out")?
                .map_err(|_| "cannot connect to the managed Hub analyst socket")?;
        let credentials = stream
            .peer_cred()
            .map_err(|_| "cannot verify managed Hub analyst peer")?;
        if !peer_uid_is_authorized(credentials.uid()) {
            return Err("managed Hub analyst peer has an unauthorized UID".into());
        }
        let request = AnalystRequest {
            version: ANALYST_PROTOCOL_VERSION,
            role: ANALYST_ROLE.to_owned(),
            operation: ANALYST_HANDSHAKE_OPERATION.to_owned(),
            client_name: Some("tw-hub-operator".to_owned()),
        };
        let payload = encode_bounded(&request, MAX_ANALYST_METADATA_BYTES)
            .map_err(|_| "cannot encode analyst request")?;
        if payload.len() > MAX_ANALYST_METADATA_BYTES {
            return Err("analyst request exceeds its metadata limit".into());
        }
        let write = async {
            stream.write_u32(payload.len() as u32).await?;
            stream.write_all(&payload).await?;
            stream.flush().await
        };
        tokio::time::timeout(ANALYST_IO_TIMEOUT, write)
            .await
            .map_err(|_| "analyst request timed out")?
            .map_err(|_| "cannot send analyst request")?;
        let read = async {
            let len = stream.read_u32().await? as usize;
            if len == 0 || len > MAX_ANALYST_RESPONSE_FRAME {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid analyst response frame",
                ));
            }
            let mut payload = vec![0u8; len];
            stream.read_exact(&mut payload).await?;
            Ok(payload)
        };
        let payload = tokio::time::timeout(ANALYST_IO_TIMEOUT, read)
            .await
            .map_err(|_| "analyst response timed out")?
            .map_err(|_| "invalid analyst response frame")?;
        let response: AnalystResponse =
            serde_json::from_slice(&payload).map_err(|_| "malformed analyst response")?;
        validate_response(&response, &expected_hub_id)?;
        Ok(response)
    }
    #[cfg(not(unix))]
    {
        let _ = config_path;
        Err("managed analyst control is unavailable on this platform".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::enrollment_control::{bind_protected_socket, validate_private_directory};

    #[test]
    fn handshake_is_the_only_accepted_operation() {
        let accepted = validate_request(
            &AnalystRequest {
                version: ANALYST_PROTOCOL_VERSION,
                role: ANALYST_ROLE.to_owned(),
                operation: ANALYST_HANDSHAKE_OPERATION.to_owned(),
                client_name: Some("test".to_owned()),
            },
            "hub-test",
        );
        assert!(accepted.accepted);
        assert_eq!(accepted.hub_id, "hub-test");
        assert_eq!(accepted.budgets.unwrap().default_page_items, 64);

        for (role, operation, code) in [
            ("owner", ANALYST_HANDSHAKE_OPERATION, "role_denied"),
            ("node", ANALYST_HANDSHAKE_OPERATION, "role_denied"),
            ("enrollment", ANALYST_HANDSHAKE_OPERATION, "role_denied"),
            (ANALYST_ROLE, "RunCreate", "operation_denied"),
            (ANALYST_ROLE, "RunAssign", "operation_denied"),
            (ANALYST_ROLE, "RunList", "operation_denied"),
            (ANALYST_ROLE, "RunCancel", "operation_denied"),
            (ANALYST_ROLE, "RunFinalize", "operation_denied"),
            (ANALYST_ROLE, "Create", "operation_denied"),
            (ANALYST_ROLE, "Issue", "operation_denied"),
            (ANALYST_ROLE, "Acknowledge", "operation_denied"),
            (ANALYST_ROLE, "query", "operation_denied"),
        ] {
            let rejected = validate_request(
                &AnalystRequest {
                    version: ANALYST_PROTOCOL_VERSION,
                    role: role.to_owned(),
                    operation: operation.to_owned(),
                    client_name: None,
                },
                "hub-test",
            );
            assert!(!rejected.accepted);
            assert_eq!(
                rejected.error.map(|error| error.to_string()),
                Some(code.into())
            );
        }
    }

    #[test]
    fn request_schema_rejects_cross_role_fields() {
        for field in [
            "node_id",
            "run_id",
            "invitation_id",
            "certificate",
            "csr",
            "enrollment_code",
        ] {
            let request = format!(
                r#"{{"version":1,"role":"analyst","operation":"handshake","{field}":"value"}}"#
            );
            let error = serde_json::from_str::<AnalystRequest>(&request).unwrap_err();
            assert!(error.to_string().contains("unknown field"));
        }
    }

    #[test]
    fn bounds_are_fixed_and_continuation_is_not_supported() {
        let budgets = AnalystBudgets::advertised();
        assert_eq!(budgets.max_request_frame_bytes, 64 * 1024);
        assert_eq!(budgets.max_response_frame_bytes, 1024 * 1024);
        assert_eq!(budgets.max_metadata_bytes, 4 * 1024);
        assert_eq!(budgets.max_diagnostic_bytes, 4 * 1024);
        assert_eq!(budgets.max_filter_bytes, 4 * 1024);
        assert_eq!(budgets.max_continuation_bytes, 4 * 1024);
        assert_eq!(budgets.default_page_items, 64);
        assert_eq!(budgets.max_page_items, 256);
        assert_eq!(budgets.max_connections, 16);
        assert_eq!(budgets.max_requests_per_connection, 1);
        assert_eq!(budgets.continuation, "unsupported");
        assert!(validate_page_size(DEFAULT_ANALYST_PAGE_ITEMS).is_ok());
        assert!(validate_page_size(0).is_err());
        assert!(validate_page_size(MAX_ANALYST_PAGE_ITEMS).is_ok());
        assert!(validate_page_size(MAX_ANALYST_PAGE_ITEMS + 1).is_err());
        assert!(validate_filter_metadata(&"x".repeat(MAX_ANALYST_FILTER_BYTES)).is_ok());
        assert!(
            validate_filter_metadata("x".repeat(MAX_ANALYST_FILTER_BYTES + 1).as_str()).is_err()
        );
        assert_eq!(
            validate_continuation(Some(&"x".repeat(MAX_ANALYST_CONTINUATION_BYTES))),
            Err(AnalystErrorCode::ContinuationUnsupported)
        );
        assert_eq!(
            validate_continuation(Some(&"x".repeat(MAX_ANALYST_CONTINUATION_BYTES + 1))),
            Err(AnalystErrorCode::ContinuationLimit)
        );
        assert_eq!(
            validate_continuation(None),
            Err(AnalystErrorCode::ContinuationUnsupported)
        );
    }

    #[test]
    fn response_wire_validation_rejects_tampered_identity_and_budgets() {
        let response = AnalystResponse::accepted("hub-test");
        response.validate_wire().unwrap();

        let mut response = AnalystResponse::accepted("hub-test");
        response.version = ANALYST_PROTOCOL_VERSION + 1;
        assert!(response.validate_wire().is_err());

        let mut response = AnalystResponse::accepted("hub-test");
        response.role = "owner".to_owned();
        assert!(response.validate_wire().is_err());

        let mut response = AnalystResponse::accepted("hub-test");
        response.hub_id.clear();
        assert!(response.validate_wire().is_err());

        let response = AnalystResponse::accepted("other-hub");
        assert!(validate_response(&response, "hub-test").is_err());

        let mut response = AnalystResponse::accepted("hub-test");
        response.budgets.as_mut().unwrap().max_page_items += 1;
        assert!(response.validate_wire().is_err());

        let mut response = AnalystResponse::accepted("hub-test");
        response.product_version = "x".repeat(MAX_ANALYST_PRODUCT_VERSION_BYTES + 1);
        assert!(response.validate_wire().is_err());
    }

    #[test]
    fn query_protocol_is_additive_and_run_summary_is_run_only() {
        let handshake = AnalystRequest {
            version: ANALYST_PROTOCOL_VERSION,
            role: ANALYST_ROLE.to_owned(),
            operation: ANALYST_HANDSHAKE_OPERATION.to_owned(),
            client_name: Some("legacy-boundary-client".to_owned()),
        };
        assert!(validate_request(&handshake, "hub-test").accepted);

        let query = AnalystQueryRequest {
            version: ANALYST_QUERY_PROTOCOL_VERSION,
            role: ANALYST_ROLE.to_owned(),
            operation: ANALYST_GET_RUN_SUMMARY_OPERATION.to_owned(),
            client_name: None,
            module_sha256: None,
            node_id: None,
            run_id: Some("run-1".to_owned()),
            page_size: None,
            cursor: None,
            module_id: None,
            expected_snapshot: None,
            expected_content_identity: None,
            rva_query: None,
            evidence_ids: None,
            evidence_filters: None,
            source_state: None,
        };
        assert_eq!(validate_query_request(&query).unwrap().0, None);
        let mut downgraded = query.clone();
        downgraded.version = ANALYST_PROTOCOL_VERSION;
        assert_eq!(
            validate_query_request(&downgraded),
            Err(AnalystErrorCode::UnsupportedVersion)
        );
        let mut scoped = query;
        scoped.module_sha256 = Some("a".repeat(64));
        assert_eq!(
            validate_query_request(&scoped),
            Err(AnalystErrorCode::InvalidRequest)
        );
    }

    #[test]
    fn capture_summary_requires_exact_context_and_rejects_extra_filters() {
        let sha = "a".repeat(64);
        let mut query = AnalystQueryRequest {
            version: ANALYST_QUERY_PROTOCOL_VERSION,
            role: ANALYST_ROLE.to_owned(),
            operation: ANALYST_GET_RUN_CAPTURE_SUMMARY_OPERATION.to_owned(),
            client_name: None,
            module_sha256: Some(sha.clone()),
            node_id: Some("node-1".to_owned()),
            run_id: Some("run-1".to_owned()),
            page_size: None,
            cursor: None,
            module_id: Some(format!("sha256:{sha}")),
            expected_snapshot: Some("b".repeat(64)),
            expected_content_identity: None,
            rva_query: None,
            evidence_ids: None,
            evidence_filters: None,
            source_state: None,
        };
        assert_eq!(validate_query_request(&query).unwrap().0, Some(sha.clone()));
        query.expected_content_identity = Some(format!("sha256:{}", "c".repeat(64)));
        assert!(validate_query_request(&query).is_ok());

        let mut malformed = query.clone();
        malformed.run_id = None;
        assert_eq!(
            validate_query_request(&malformed),
            Err(AnalystErrorCode::InvalidRequest)
        );
        let mut malformed = query.clone();
        malformed.module_id = Some(format!("sha256:{}", "d".repeat(64)));
        assert_eq!(
            validate_query_request(&malformed),
            Err(AnalystErrorCode::IdentityMismatch)
        );
        let mut malformed = query.clone();
        malformed.expected_snapshot = Some("B".repeat(64));
        assert_eq!(
            validate_query_request(&malformed),
            Err(AnalystErrorCode::InvalidRequest)
        );
        let mut malformed = query.clone();
        malformed.expected_content_identity = Some(format!("sha256:{}", "C".repeat(64)));
        assert_eq!(
            validate_query_request(&malformed),
            Err(AnalystErrorCode::IdentityMismatch)
        );
        let extra_filters: [fn(&mut AnalystQueryRequest); 4] = [
            |request: &mut AnalystQueryRequest| request.page_size = Some(1),
            |request: &mut AnalystQueryRequest| request.cursor = Some("cursor".into()),
            |request: &mut AnalystQueryRequest| {
                request.rva_query = Some(AnalystRvaQuery::Point {
                    rva: AnalystRvaAddress(0),
                })
            },
            |request: &mut AnalystQueryRequest| request.evidence_ids = Some(Vec::new()),
        ];
        for mutate in extra_filters {
            let mut malformed = query.clone();
            mutate(&mut malformed);
            assert_eq!(
                validate_query_request(&malformed),
                Err(AnalystErrorCode::InvalidRequest)
            );
        }
        let mut malformed = query.clone();
        malformed.role = "owner".to_owned();
        assert_eq!(
            validate_query_request(&malformed),
            Err(AnalystErrorCode::RoleDenied)
        );

        let mut unknown_field = serde_json::to_value(query).unwrap();
        unknown_field["extra_filter"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<AnalystQueryRequest>(unknown_field).is_err());
    }

    #[test]
    fn rejected_query_operation_is_canonical_and_bounded() {
        let oversized = "secret-path/".repeat(MAX_ANALYST_METADATA_BYTES);
        let rejected =
            AnalystQueryResponse::rejected("hub-test", &oversized, AnalystErrorCode::MetadataLimit);
        assert_eq!(rejected.operation, "invalid_operation");
        assert!(serde_json::to_vec(&rejected).unwrap().len() < MAX_ANALYST_METADATA_BYTES);

        let known = AnalystQueryResponse::rejected(
            "hub-test",
            ANALYST_MODULE_RUNS_OPERATION,
            AnalystErrorCode::InvalidRequest,
        );
        assert_eq!(known.operation, ANALYST_MODULE_RUNS_OPERATION);
    }

    #[test]
    fn only_execution_progress_runs_are_live() {
        for status in [
            crate::HubRunState::Created,
            crate::HubRunState::Assigned,
            crate::HubRunState::Accepted,
            crate::HubRunState::Rejected,
            crate::HubRunState::CaptureEnded,
            crate::HubRunState::CaptureFailed,
            crate::HubRunState::CaptureInterrupted,
            crate::HubRunState::Cancelled,
            crate::HubRunState::Active,
            crate::HubRunState::Completed,
            crate::HubRunState::Aborted,
        ] {
            assert!(!run_is_live(status, false));
        }
        for status in [
            crate::HubRunState::CaptureStarting,
            crate::HubRunState::Capturing,
            crate::HubRunState::DeliveryPending,
            crate::HubRunState::CancelRequested,
        ] {
            assert!(run_is_live(status, false));
            assert!(!run_is_live(status, true));
        }
    }

    #[test]
    fn query_sha_is_exact_canonical_and_unknown_search_is_valid_shape() {
        let uppercase = AnalystQueryRequest {
            version: ANALYST_QUERY_PROTOCOL_VERSION,
            role: ANALYST_ROLE.to_owned(),
            operation: ANALYST_FIND_MODULES_OPERATION.to_owned(),
            client_name: None,
            module_sha256: Some("A".repeat(64)),
            node_id: None,
            run_id: None,
            page_size: Some(1),
            cursor: None,
            module_id: None,
            expected_snapshot: None,
            expected_content_identity: None,
            rva_query: None,
            evidence_ids: None,
            evidence_filters: None,
            source_state: None,
        };
        assert_eq!(
            validate_query_request(&uppercase).unwrap().0,
            Some("a".repeat(64))
        );
        for value in ["", "a", &"a".repeat(63), &"g".repeat(64), &"a".repeat(65)] {
            let mut malformed = uppercase.clone();
            malformed.module_sha256 = Some(value.to_string());
            assert_eq!(
                validate_query_request(&malformed),
                Err(AnalystErrorCode::InvalidSha256)
            );
        }
    }

    #[test]
    fn evidence_rva_wire_addresses_are_strict_and_ranges_are_bounded() {
        let sha = "a".repeat(64);
        let base = serde_json::json!({
            "version": ANALYST_QUERY_PROTOCOL_VERSION,
            "role": ANALYST_ROLE,
            "operation": ANALYST_EVIDENCE_BY_RVA_OPERATION,
            "module_sha256": sha,
            "module_id": format!("sha256:{sha}"),
            "node_id": "node-a",
            "run_id": "run-a",
            "expected_snapshot": "b".repeat(64),
            "page_size": 1,
            "rva_query": {"kind": "point", "rva": "0X0a"},
        });
        let request: AnalystQueryRequest = serde_json::from_value(base.clone()).unwrap();
        assert_eq!(
            validate_query_request(&request).unwrap().0,
            Some("a".repeat(64))
        );
        assert_eq!(
            serde_json::to_value(&request).unwrap()["rva_query"]["rva"],
            "0xa"
        );

        let mut empty_filters = base.clone();
        empty_filters["evidence_filters"] = serde_json::json!({});
        let empty_filter_request: AnalystQueryRequest =
            serde_json::from_value(empty_filters.clone()).unwrap();
        let empty_filter_query =
            validated_evidence_query(&empty_filter_request, &"a".repeat(64), 1).unwrap();
        assert_eq!(empty_filter_query.evidence_filters, None);

        let zero_filters = serde_json::json!({
            "record_kind": "observation",
            "process_id": 0,
            "thread_id": 0,
        });
        let mut zero_filter_value = base.clone();
        zero_filter_value["evidence_filters"] = zero_filters;
        let zero_filter_request: AnalystQueryRequest =
            serde_json::from_value(zero_filter_value).unwrap();
        let zero_filter_query =
            validated_evidence_query(&zero_filter_request, &"a".repeat(64), 1).unwrap();
        assert_eq!(
            zero_filter_query.evidence_filters,
            Some(AnalystEvidenceFilters {
                record_kind: Some(AnalystEvidenceRecordKind::Observation),
                process_id: Some(0),
                thread_id: Some(0),
            })
        );

        for invalid_id in [
            serde_json::json!(true),
            serde_json::json!(1.0),
            serde_json::json!("1"),
            serde_json::json!(-1),
        ] {
            let mut invalid = base.clone();
            invalid["evidence_filters"] = serde_json::json!({"process_id": invalid_id});
            assert!(serde_json::from_value::<AnalystQueryRequest>(invalid).is_err());
        }
        let overflow_id = format!(
            r#"{{"version":{},"role":"{}","operation":"{}","module_sha256":"{}","module_id":"sha256:{}","node_id":"node-a","run_id":"run-a","expected_snapshot":"{}","page_size":1,"rva_query":{{"kind":"point","rva":"0x1"}},"evidence_filters":{{"process_id":18446744073709551616}}}}"#,
            ANALYST_QUERY_PROTOCOL_VERSION,
            ANALYST_ROLE,
            ANALYST_EVIDENCE_BY_RVA_OPERATION,
            "a".repeat(64),
            "a".repeat(64),
            "b".repeat(64),
        );
        assert!(serde_json::from_str::<AnalystQueryRequest>(&overflow_id).is_err());
        let mut unsupported_kind = base.clone();
        unsupported_kind["evidence_filters"] = serde_json::json!({"record_kind": "finding"});
        assert!(serde_json::from_value::<AnalystQueryRequest>(unsupported_kind).is_err());
        let mut unknown_filter = base.clone();
        unknown_filter["evidence_filters"] = serde_json::json!({"predicate": "contains"});
        assert!(serde_json::from_value::<AnalystQueryRequest>(unknown_filter).is_err());

        let mut unrelated_source_filter = base.clone();
        unrelated_source_filter["source_state"] = serde_json::json!("active");
        let unrelated_source_request: AnalystQueryRequest =
            serde_json::from_value(unrelated_source_filter).unwrap();
        assert_eq!(
            validate_query_request(&unrelated_source_request),
            Err(AnalystErrorCode::InvalidRequest)
        );
        let source_request: AnalystQueryRequest = serde_json::from_value(serde_json::json!({
            "version": ANALYST_QUERY_PROTOCOL_VERSION,
            "role": ANALYST_ROLE,
            "operation": ANALYST_MODULE_RUNS_OPERATION,
            "module_sha256": "a".repeat(64),
            "source_state": "finalized",
        }))
        .unwrap();
        assert!(validate_query_request(&source_request).is_ok());
        let invalid_source = serde_json::json!({
            "version": ANALYST_QUERY_PROTOCOL_VERSION,
            "role": ANALYST_ROLE,
            "operation": ANALYST_MODULE_RUNS_OPERATION,
            "module_sha256": "a".repeat(64),
            "source_state": "unpublished",
        });
        assert!(serde_json::from_value::<AnalystQueryRequest>(invalid_source.clone()).is_err());
        for malformed in [
            serde_json::json!(-1),
            serde_json::json!(true),
            serde_json::json!(1.0),
            serde_json::json!("+0x1"),
            serde_json::json!("0x+1"),
            serde_json::json!("0x1_0"),
            serde_json::json!("1"),
            serde_json::json!("0x"),
            serde_json::json!("0x10000000000000000"),
        ] {
            let mut invalid = base.clone();
            invalid["rva_query"]["rva"] = malformed;
            assert!(serde_json::from_value::<AnalystQueryRequest>(invalid).is_err());
        }
        for (start, end, expected) in [
            ("0x10", "0x10", AnalystErrorCode::InvalidRange),
            ("0x11", "0x10", AnalystErrorCode::InvalidRange),
            ("0x0", "0x1000001", AnalystErrorCode::ResourceLimit),
        ] {
            let mut ranged = base.clone();
            ranged["rva_query"] = serde_json::json!({
                "kind": "range",
                "start_rva": start,
                "end_rva_exclusive": end,
            });
            let request: AnalystQueryRequest = serde_json::from_value(ranged).unwrap();
            assert_eq!(validate_query_request(&request), Err(expected));
        }
        let mut mismatched_module = base.clone();
        mismatched_module["module_id"] = serde_json::json!(format!("sha256:{}", "c".repeat(64)));
        let request: AnalystQueryRequest = serde_json::from_value(mismatched_module).unwrap();
        assert_eq!(
            validate_query_request(&request),
            Err(AnalystErrorCode::IdentityMismatch)
        );
    }

    #[test]
    fn evidence_projection_caps_escaped_metadata_before_response_allocation() {
        let sha = "a".repeat(64);
        let module = tw_core::ModuleInfo {
            module_id: format!("sha256:{sha}"),
            name: "bounded.dll".into(),
            path: "/private/bounded.dll".into(),
            base_address: tw_core::HexAddress(0x2000),
            size: 0x1000,
            sha256: Some(sha.clone()),
        };
        let query = ValidatedAnalystEvidenceQuery {
            module_sha256: sha.clone(),
            module_id: module.module_id.clone(),
            node_id: "node-a".into(),
            run_id: "run-a".into(),
            expected_snapshot: "b".repeat(64),
            expected_content_identity: None,
            rva_query: AnalystRvaQuery::Point {
                rva: AnalystRvaAddress(0x30),
            },
            page_size: MAX_ANALYST_PAGE_ITEMS,
            evidence_id_filter: None,
            evidence_filters: None,
        };
        let compact_record = |index: usize, hostile_metadata: bool| {
            let address = tw_core::HexAddress(0x2030);
            let repeated = |character: char| {
                if hostile_metadata {
                    std::iter::repeat_n(character, MAX_ANALYST_EVIDENCE_TEXT_BYTES).collect()
                } else {
                    character.to_string()
                }
            };
            tw_core::TraceRecord::Observation(tw_core::RuntimeObservation {
                schema_version: tw_core::TRACE_SCHEMA_VERSION,
                event_id: tw_core::EventId(repeated('e')),
                evidence_id: tw_core::EvidenceId(repeated('v')),
                run_id: "run-a".into(),
                sequence: index as u64 + 1,
                observed_at: repeated('\u{1}'),
                source: tw_core::ObservationSource {
                    backend: repeated('\u{2}'),
                    agent_version: repeated('\u{3}'),
                    protocol_version: tw_core::COLLECTOR_PROTOCOL_VERSION,
                },
                kind: tw_core::ObservationKind::StringTransformed,
                module: module.clone(),
                location: tw_core::AddressNormalizer::normalize_in_module(&module, address),
                process_id: Some(42),
                thread_id: 99,
                call_stack: None,
                data: Box::new(tw_core::StringTransformation {
                    transformed_string: "PRIVATE_CAPTURE_PAYLOAD".into(),
                    truncated: false,
                    capture: None,
                }),
            })
        };
        let compact = (0..MAX_ANALYST_PAGE_ITEMS)
            .map(|index| compact_record(index, false))
            .collect::<Vec<_>>();
        let (page, has_more) = project_evidence_page(&compact, &query, 0).unwrap();
        assert_eq!(page.len(), MAX_ANALYST_PAGE_ITEMS);
        assert!(!has_more);
        assert!(!serde_json::to_string(&page)
            .unwrap()
            .contains("PRIVATE_CAPTURE_PAYLOAD"));

        let mut filtered_query = query.clone();
        filtered_query.page_size = 17;
        filtered_query.evidence_filters = Some(AnalystEvidenceFilters {
            record_kind: Some(AnalystEvidenceRecordKind::Observation),
            process_id: Some(42),
            thread_id: Some(99),
        });
        let (first_filtered_page, has_more) =
            project_evidence_page(&compact, &filtered_query, 0).unwrap();
        assert_eq!(first_filtered_page.len(), 17);
        assert!(has_more);
        assert_eq!(first_filtered_page[0].append_index, 0);
        assert_eq!(first_filtered_page[16].append_index, 16);
        let (second_filtered_page, has_more) =
            project_evidence_page(&compact, &filtered_query, 17).unwrap();
        assert_eq!(second_filtered_page.len(), 17);
        assert!(has_more);
        assert_eq!(second_filtered_page[0].append_index, 17);
        assert_eq!(second_filtered_page[16].append_index, 33);
        assert_ne!(
            first_filtered_page[16].sequence,
            second_filtered_page[0].sequence
        );

        let mut thread_paged_query = query.clone();
        thread_paged_query.page_size = 17;
        thread_paged_query.evidence_filters = Some(AnalystEvidenceFilters {
            record_kind: None,
            process_id: None,
            thread_id: Some(99),
        });
        let (first_thread_page, has_more) =
            project_evidence_page(&compact, &thread_paged_query, 0).unwrap();
        assert_eq!(first_thread_page.len(), 17);
        assert!(has_more);
        let (second_thread_page, has_more) =
            project_evidence_page(&compact, &thread_paged_query, 17).unwrap();
        assert_eq!(second_thread_page.len(), 17);
        assert!(has_more);
        assert_eq!(first_thread_page[0].append_index, 0);
        assert_eq!(second_thread_page[0].append_index, 17);

        let mut zero_id = compact_record(0, false);
        let mut missing_process_id = compact_record(1, false);
        if let tw_core::TraceRecord::Observation(observation) = &mut zero_id {
            observation.process_id = Some(0);
            observation.thread_id = 0;
        }
        if let tw_core::TraceRecord::Observation(observation) = &mut missing_process_id {
            observation.process_id = None;
            observation.thread_id = 0;
        }
        let identity_records = [zero_id, missing_process_id];
        let mut zero_filter_query = query.clone();
        zero_filter_query.evidence_filters = Some(AnalystEvidenceFilters {
            record_kind: Some(AnalystEvidenceRecordKind::Observation),
            process_id: Some(0),
            thread_id: Some(0),
        });
        let (zero_page, has_more) =
            project_evidence_page(&identity_records, &zero_filter_query, 0).unwrap();
        assert!(!has_more);
        assert_eq!(zero_page.len(), 1);
        assert_eq!(zero_page[0].process_id, Some(0));
        assert_eq!(zero_page[0].thread_id, Some(0));

        let mut missing_id_query = zero_filter_query.clone();
        missing_id_query.evidence_filters = Some(AnalystEvidenceFilters {
            record_kind: None,
            process_id: Some(0),
            thread_id: None,
        });
        let (missing_id_page, has_more) =
            project_evidence_page(&identity_records, &missing_id_query, 0).unwrap();
        assert!(!has_more);
        assert_eq!(missing_id_page.len(), 1);
        assert_eq!(missing_id_page[0].process_id, Some(0));

        let mut mismatch_query = zero_filter_query.clone();
        mismatch_query.evidence_filters = Some(AnalystEvidenceFilters {
            record_kind: Some(AnalystEvidenceRecordKind::CallEnter),
            process_id: None,
            thread_id: None,
        });
        let (kind_mismatch_page, has_more) =
            project_evidence_page(&identity_records, &mismatch_query, 0).unwrap();
        assert!(!has_more);
        assert!(kind_mismatch_page.is_empty());

        let mut thread_only_query = query.clone();
        thread_only_query.evidence_filters = Some(AnalystEvidenceFilters {
            record_kind: Some(AnalystEvidenceRecordKind::Observation),
            process_id: None,
            thread_id: Some(0),
        });
        let (thread_only_page, has_more) =
            project_evidence_page(&identity_records, &thread_only_query, 0).unwrap();
        assert!(!has_more);
        assert_eq!(thread_only_page.len(), 2);
        assert!(thread_only_page
            .iter()
            .all(|item| item.thread_id == Some(0)));
        assert_eq!(thread_only_page[1].process_id, None);

        let mut unmatched_thread_query = thread_only_query.clone();
        unmatched_thread_query.evidence_filters = Some(AnalystEvidenceFilters {
            record_kind: None,
            process_id: None,
            thread_id: Some(1),
        });
        let (unmatched_thread_page, has_more) =
            project_evidence_page(&identity_records, &unmatched_thread_query, 0).unwrap();
        assert!(!has_more);
        assert!(unmatched_thread_page.is_empty());

        let hostile = (0..MAX_ANALYST_PAGE_ITEMS)
            .map(|index| compact_record(index, true))
            .collect::<Vec<_>>();
        assert_eq!(
            project_evidence_page(&hostile, &query, 0),
            Err(AnalystErrorCode::ResourceLimit)
        );
    }

    #[test]
    fn cursor_is_bounded_canonical_and_offset_tampering_is_not_issued() {
        let cursor = AnalystCursor {
            version: ANALYST_CURSOR_VERSION,
            operation: ANALYST_MODULE_RUNS_OPERATION.to_owned(),
            module_sha256: "a".repeat(64),
            node_id: None,
            run_id: None,
            module_id: None,
            expected_snapshot: None,
            expected_content_identity: None,
            rva_query: None,
            evidence_ids_sha256: None,
            evidence_filters: None,
            source_state: None,
            derived_snapshot: None,
            mapping_snapshot: None,
            page_size: DEFAULT_ANALYST_PAGE_ITEMS,
            epoch: "epoch".to_owned(),
            revision: "revision".to_owned(),
            offset: 64,
        };
        let encoded = encode_cursor(&cursor).unwrap();
        assert_eq!(decode_cursor(&encoded).unwrap(), cursor);
        let mut changed = cursor;
        changed.offset = 128;
        let changed_encoded = encode_cursor(&changed).unwrap();
        assert_ne!(changed_encoded, encoded);
    }

    #[test]
    fn module_label_is_a_bounded_basename_not_a_collector_path() {
        let module = tw_core::ModuleInfo {
            module_id: format!("sha256:{}", "a".repeat(64)),
            name: "/home/alice/private/libsecret.so".to_owned(),
            path: "C:\\Users\\alice\\private\\libsecret.so".to_owned(),
            base_address: tw_core::HexAddress(0x1000),
            size: 1,
            sha256: Some("a".repeat(64)),
        };
        let label = sanitize_module_label(&module);
        assert_eq!(label, "libsecret.so");
        assert!(!label.contains("alice"));
        assert!(label.len() <= MAX_ANALYST_DISPLAY_LABEL_BYTES);
    }

    #[test]
    fn capped_response_encoding_rejects_before_growing_past_limit() {
        let large = "x".repeat(4096);
        assert!(encode_bounded(&large, 128).is_err());
        let response = AnalystResponse::accepted("hub-test");
        let bytes = encode_bounded(&response, MAX_ANALYST_RESPONSE_FRAME).unwrap();
        assert!(bytes.len() < MAX_ANALYST_RESPONSE_FRAME);
    }

    #[cfg(unix)]
    #[test]
    fn analyst_peer_requires_the_effective_uid() {
        let uid = unsafe { libc::geteuid() };
        assert!(peer_uid_is_authorized(uid));
        assert!(!peer_uid_is_authorized(uid ^ 1));
    }

    #[tokio::test]
    async fn node_operational_router_rejects_analyst_method_path() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let service = crate::protocol::node_registry_server::NodeRegistryServer::new(
            crate::HubService::default(),
        );
        let response = service
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/traceweaver.hub.v1.AnalystQuery/Handshake")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response
                .headers()
                .get(tonic::Status::GRPC_STATUS)
                .and_then(|value| value.to_str().ok()),
            Some("12")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn analyst_ipc_authenticates_before_closed_handshake_dispatch() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{UnixListener, UnixStream};

        async fn exchange(path: &std::path::Path, request: &[u8]) -> Option<Vec<u8>> {
            let listener = UnixListener::bind(path).unwrap();
            let task = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                handle_connection(stream, "hub-test").await
            });
            let mut stream = UnixStream::connect(path).await.unwrap();
            if stream.write_u32(request.len() as u32).await.is_err()
                || stream.write_all(request).await.is_err()
                || stream.flush().await.is_err()
            {
                let _ = task.await;
                let _ = std::fs::remove_file(path);
                return None;
            }
            let result = match tokio::time::timeout(Duration::from_secs(1), async {
                let len = stream.read_u32().await? as usize;
                let mut response = vec![0u8; len];
                stream.read_exact(&mut response).await?;
                Ok::<_, std::io::Error>(response)
            })
            .await
            {
                Ok(Ok(response)) => Some(response),
                _ => None,
            };
            let _ = task.await;
            let _ = std::fs::remove_file(path);
            result
        }

        let root = std::env::temp_dir().join(format!(
            "traceweaver-analyst-ipc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("analyst.sock");
        let valid = serde_json::to_vec(&AnalystRequest {
            version: ANALYST_PROTOCOL_VERSION,
            role: ANALYST_ROLE.to_owned(),
            operation: ANALYST_HANDSHAKE_OPERATION.to_owned(),
            client_name: Some("portable-test".to_owned()),
        })
        .unwrap();
        let response = exchange(&path, &valid).await.unwrap();
        let response: AnalystResponse = serde_json::from_slice(&response).unwrap();
        assert!(response.accepted);
        assert_eq!(response.hub_id, "hub-test");
        response.validate_wire().unwrap();

        let mut padded = vec![b' '; MAX_ANALYST_REQUEST_FRAME - valid.len()];
        padded.extend_from_slice(&valid);
        let response = exchange(&path, &padded).await.unwrap();
        let response: AnalystResponse = serde_json::from_slice(&response).unwrap();
        assert!(response.accepted);

        let metadata = serde_json::to_vec(&AnalystRequest {
            version: ANALYST_PROTOCOL_VERSION,
            role: ANALYST_ROLE.to_owned(),
            operation: ANALYST_HANDSHAKE_OPERATION.to_owned(),
            client_name: Some("m".repeat(MAX_ANALYST_METADATA_BYTES)),
        })
        .unwrap();
        let response = exchange(&path, &metadata).await.unwrap();
        let response: AnalystResponse = serde_json::from_slice(&response).unwrap();
        assert_eq!(response.error, Some(AnalystErrorCode::MetadataLimit));

        let denied = serde_json::to_vec(&AnalystRequest {
            version: ANALYST_PROTOCOL_VERSION,
            role: "node".to_owned(),
            operation: ANALYST_HANDSHAKE_OPERATION.to_owned(),
            client_name: None,
        })
        .unwrap();
        let response = exchange(&path, &denied).await.unwrap();
        let response: AnalystResponse = serde_json::from_slice(&response).unwrap();
        assert!(!response.accepted);
        assert_eq!(response.error, Some(AnalystErrorCode::RoleDenied));

        let unknown = br#"{"version":1,"role":"analyst","operation":"handshake","node_id":"n"}"#;
        assert!(exchange(&path, unknown).await.is_none());
        assert!(exchange(&path, b"{").await.is_none());
        assert!(exchange(&path, &[0xff]).await.is_none());
        assert!(exchange(&path, &[]).await.is_none());
        assert!(exchange(&path, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .is_none());
        let listener = UnixListener::bind(&path).unwrap();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_connection(stream, "hub-test").await
        });
        let mut truncated = UnixStream::connect(&path).await.unwrap();
        truncated.write_u32(4).await.unwrap();
        truncated.write_all(b"{}").await.unwrap();
        drop(truncated);
        assert!(tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .is_ok());
        let _ = std::fs::remove_file(&path);
        let oversized = vec![b' '; MAX_ANALYST_REQUEST_FRAME + 1];
        assert!(exchange(&path, &oversized).await.is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn protected_analyst_socket_rejects_unsafe_paths_and_preserves_replacements() {
        use std::os::unix::fs::{symlink, FileTypeExt, MetadataExt, PermissionsExt};
        use tokio::net::UnixListener;

        let root = std::env::temp_dir().join(format!(
            "traceweaver-analyst-paths-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("analyst.sock");
        let target = root.join("target");
        std::fs::write(&target, b"preserve").unwrap();

        symlink(&target, &path).unwrap();
        assert!(bind_protected_socket(&path, "Hub analyst").await.is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"preserve");
        std::fs::remove_file(&path).unwrap();

        std::fs::write(&path, b"regular").unwrap();
        assert!(bind_protected_socket(&path, "Hub analyst").await.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"regular");
        std::fs::remove_file(&path).unwrap();

        let active = UnixListener::bind(&path).unwrap();
        assert!(bind_protected_socket(&path, "Hub analyst").await.is_err());
        drop(active);

        let (listener, cleanup) = bind_protected_socket(&path, "Hub analyst").await.unwrap();
        let metadata = std::fs::symlink_metadata(&path).unwrap();
        assert!(metadata.file_type().is_socket());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
        std::fs::remove_file(&path).unwrap();
        let replacement = UnixListener::bind(&path).unwrap();
        drop(listener);
        drop(cleanup);
        assert!(std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_socket());
        drop(replacement);
        std::fs::remove_file(&path).unwrap();

        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(validate_private_directory(&root).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn analyst_listener_bounds_stalled_tasks_and_releases_disconnects() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixStream;

        let root = std::env::temp_dir().join(format!(
            "traceweaver-analyst-capacity-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("analyst.sock");
        let (listener, cleanup) = bind_protected_socket(&path, "Hub analyst").await.unwrap();
        let task = tokio::spawn(serve_analyst_listener(AnalystListener {
            listener,
            _cleanup: cleanup,
            hub_id: "hub-test".to_owned(),
        }));

        let mut stalled = Vec::new();
        for _ in 0..MAX_ANALYST_CONNECTIONS {
            let mut stream = UnixStream::connect(&path).await.unwrap();
            stream
                .write_u32(MAX_ANALYST_REQUEST_FRAME as u32)
                .await
                .unwrap();
            stalled.push(stream);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut queued = UnixStream::connect(&path).await.unwrap();
        let valid = serde_json::to_vec(&AnalystRequest {
            version: ANALYST_PROTOCOL_VERSION,
            role: ANALYST_ROLE.to_owned(),
            operation: ANALYST_HANDSHAKE_OPERATION.to_owned(),
            client_name: None,
        })
        .unwrap();
        queued.write_u32(valid.len() as u32).await.unwrap();
        queued.write_all(&valid).await.unwrap();
        queued.flush().await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), queued.read_u32())
                .await
                .is_err()
        );
        let response_len = tokio::time::timeout(
            ANALYST_IO_TIMEOUT + Duration::from_secs(2),
            queued.read_u32(),
        )
        .await
        .expect("stalled analyst requests did not release by their deadline")
        .expect("analyst listener closed before releasing stalled requests");
        assert!(response_len > 0 && response_len <= MAX_ANALYST_RESPONSE_FRAME as u32);
        drop(queued);
        drop(stalled);
        task.abort();
        let _ = task.await;
        assert!(ANALYST_IO_TIMEOUT <= Duration::from_secs(8));
        assert!(!path.exists());
        std::fs::remove_dir_all(root).unwrap();

        let root = std::env::temp_dir().join(format!(
            "traceweaver-analyst-disconnect-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("analyst.sock");
        let (listener, cleanup) = bind_protected_socket(&path, "Hub analyst").await.unwrap();
        let task = tokio::spawn(serve_analyst_listener(AnalystListener {
            listener,
            _cleanup: cleanup,
            hub_id: "hub-test".to_owned(),
        }));
        let disconnected = UnixStream::connect(&path).await.unwrap();
        drop(disconnected);
        tokio::time::sleep(Duration::from_millis(25)).await;
        let mut stream = UnixStream::connect(&path).await.unwrap();
        stream.write_u32(valid.len() as u32).await.unwrap();
        stream.write_all(&valid).await.unwrap();
        stream.flush().await.unwrap();
        let len = tokio::time::timeout(Duration::from_secs(1), stream.read_u32())
            .await
            .unwrap()
            .unwrap();
        assert!(len > 0 && len <= MAX_ANALYST_RESPONSE_FRAME as u32);
        drop(stream);
        task.abort();
        let _ = task.await;
        assert!(!path.exists());
        std::fs::remove_dir_all(root).unwrap();
    }
}
