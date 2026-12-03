//! Bounded, protected Hub-owned Run assignment, planning, and capture-control state.
//!
//! Capture execution and evidence delivery are implemented by the separate
//! managed-capture runtime and sequenced transport paths; this module stores
//! their bounded assignment and lifecycle state.

use crate::enrollment_invitation::HubProvisioningOwner;
use crate::identity_config;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use tw_core::{AnalysisRecipe, EffectiveCapturePlan};

pub mod cache_capacity;
pub mod capacity;
mod persistence;

pub const RUN_CONTROL_VERSION: u32 = 1;
// Immutable v1 assignment identity is independent of future wire negotiation.
const ASSIGNMENT_FINGERPRINT_V1_CONTROL_VERSION: u32 = 1;
pub const RUN_STORE_SCHEMA_VERSION: u32 = 2;
const LEGACY_RUN_STORE_SCHEMA_VERSION: u32 = 1;
pub const MAX_RUNS: usize = 32;
pub const MAX_RUN_STORE_BYTES: usize = persistence::MAX_HUB_RUN_STORE_BYTES;
pub const MAX_TARGET_ID_BYTES: usize = 64;
pub const MAX_TERMINAL_DIAGNOSTIC_BYTES: usize = 1024;
pub const TERMINAL_OUTCOME_VERSION: u32 = 1;
pub const CAPTURE_REQUEST_VERSION: u32 = 1;
pub const PRODUCT_CAPTURE_TARGET_ID: &str = "selected-calls-v1";
pub const RUN_REVIEW_SCHEMA_VERSION: u32 = 1;
pub const MAX_PRODUCT_NODE_MODEL_ENVELOPE_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetIntent {
    pub target_id: String,
}
/// Unverified operator intent for a future Node-local preparation and
/// managed workflow. It is not a `PreparedTarget` and carries no executable
/// identity, export-resolution, capability, or readiness proof.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureRequest {
    schema_version: u32,
    node_id: String,
    profile: tw_core::capture_profile::SelectedCallsProfile,
    target: tw_core::capture_profile::ProductTargetSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_target_sha256: Option<String>,
}

impl CaptureRequest {
    pub fn new(
        node_id: String,
        profile: tw_core::capture_profile::SelectedCallsProfile,
        target: tw_core::capture_profile::ProductTargetSpec,
    ) -> Result<Self, String> {
        let request = Self {
            schema_version: CAPTURE_REQUEST_VERSION,
            node_id,
            profile,
            target,
            expected_target_sha256: None,
        };
        request.validate()?;
        Ok(request)
    }

    pub fn builtin(
        node_id: String,
        target: tw_core::capture_profile::ProductTargetSpec,
    ) -> Result<Self, String> {
        Self::new(
            node_id,
            tw_core::capture_profile::SelectedCallsProfile::builtin(),
            target,
        )
    }

    pub fn with_expected_target_sha256(
        mut self,
        expected_target_sha256: Option<String>,
    ) -> Result<Self, String> {
        self.expected_target_sha256 = expected_target_sha256;
        self.validate()?;
        Ok(self)
    }

    pub fn expected_target_sha256(&self) -> Option<&str> {
        self.expected_target_sha256.as_deref()
    }

    fn target_sha256_matches_expected(&self, actual: &str) -> bool {
        self.expected_target_sha256
            .as_deref()
            .is_none_or(|expected| expected == actual)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != CAPTURE_REQUEST_VERSION
            || !valid_id(&self.node_id, crate::MAX_NODE_ID_BYTES)
        {
            return Err("invalid bounded product CaptureRequest".into());
        }
        self.profile
            .validate()
            .map_err(|_| "unsupported selected-calls profile identity")?;
        self.target
            .validate()
            .map_err(|_| "invalid bounded selected-calls target intent")?;
        if self
            .expected_target_sha256
            .as_deref()
            .is_some_and(|digest| !valid_lowercase_digest(digest))
        {
            return Err(
                "expected target SHA-256 must be 64 lowercase hexadecimal characters".into(),
            );
        }
        Ok(())
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn profile(&self) -> &tw_core::capture_profile::SelectedCallsProfile {
        &self.profile
    }

    pub fn target(&self) -> &tw_core::capture_profile::ProductTargetSpec {
        &self.target
    }

    pub fn analysis_recipe(&self) -> Result<AnalysisRecipe, String> {
        self.validate()?;
        self.target
            .analysis_recipe(&self.profile, PRODUCT_CAPTURE_TARGET_ID)
            .map_err(|_| "invalid selected-calls profile-to-recipe mapping".into())
    }

    fn literal_arguments_sha256(&self) -> String {
        let mut framed = Vec::new();
        for argument in self.target.literal_arguments() {
            framed.extend_from_slice(argument.as_bytes());
            framed.push(0);
        }
        tw_core::sha256_hex(&framed)
    }
}

impl std::fmt::Debug for CaptureRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaptureRequest")
            .field("schema_version", &self.schema_version)
            .field("node_id", &self.node_id)
            .field("profile", &self.profile)
            .field("node_local_path", &self.target.executable_path())
            .field("export_name", &self.target.selector().export_name())
            .field(
                "literal_argument_count",
                &self.target.literal_arguments().len(),
            )
            .field("literal_arguments_sha256", &self.literal_arguments_sha256())
            .field(
                "requested_duration_seconds",
                &self.target.duration_seconds(),
            )
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureRequestWire {
    schema_version: u32,
    node_id: String,
    profile: tw_core::capture_profile::SelectedCallsProfile,
    target: tw_core::capture_profile::ProductTargetSpec,
    #[serde(default)]
    expected_target_sha256: Option<String>,
}

impl<'de> Deserialize<'de> for CaptureRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = CaptureRequestWire::deserialize(deserializer)?;
        let request = Self {
            schema_version: wire.schema_version,
            node_id: wire.node_id,
            profile: wire.profile,
            target: wire.target,
            expected_target_sha256: wire.expected_target_sha256,
        };
        request.validate().map_err(serde::de::Error::custom)?;
        Ok(request)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureRequestReview {
    pub profile_name: String,
    pub profile_version: u32,
    pub profile_definition_sha256: String,
    pub abi: String,
    pub node_local_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_target_sha256: Option<String>,
    pub export_name: String,
    pub argv_count: usize,
    pub argv_sha256: String,
    pub requested_capabilities: Vec<String>,
    pub requested_limits: tw_core::CapturePlanLimits,
}

impl CaptureRequestReview {
    fn from_request(request: &CaptureRequest, recipe: &AnalysisRecipe) -> Self {
        Self {
            profile_name: request.profile.name().to_owned(),
            profile_version: request.profile.version(),
            profile_definition_sha256: request.profile.definition_sha256().to_owned(),
            abi: "sysv64-u64-u32".to_owned(),
            node_local_path: request.target.executable_path().to_owned(),
            expected_target_sha256: request.expected_target_sha256.clone(),
            export_name: request.target.selector().export_name().to_owned(),
            argv_count: request.target.literal_arguments().len(),
            argv_sha256: request.literal_arguments_sha256(),
            requested_capabilities: recipe.requested_capabilities.clone(),
            requested_limits: tw_core::CapturePlanLimits {
                string_bytes: recipe.string_bytes,
                memory_bytes: recipe.memory_bytes,
                stack_frames: recipe.stack_frames,
                timeout_seconds: recipe.timeout_seconds,
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status", deny_unknown_fields)]
pub enum RunPlanningReview {
    Unavailable,
    Rejected {
        reason: RejectionReason,
    },
    Accepted {
        node_capture_capabilities: Vec<tw_core::NodeCapability>,
        plan: Box<EffectiveCapturePlan>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureOutcomeReview {
    pub outcome: CaptureOutcome,
    pub classification: CaptureFailureClass,
    pub source: CaptureFailureSource,
    pub accepted_evidence: bool,
    pub backend_ready: bool,
    pub final_sequence: Option<u64>,
    pub delivery_drained: bool,
    pub cleanup_confirmed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicationReviewState {
    ServiceUnavailable,
    NotInspected,
    NoReceipt,
    Prepared,
    Published,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationReview {
    pub state: PublicationReviewState,
    pub completed: Option<bool>,
    pub content_identity: Option<tw_core::BundleContentIdentity>,
}

impl PublicationReview {
    pub const fn service_unavailable() -> Self {
        Self {
            state: PublicationReviewState::ServiceUnavailable,
            completed: None,
            content_identity: None,
        }
    }

    pub const fn no_receipt() -> Self {
        Self {
            state: PublicationReviewState::NoReceipt,
            completed: None,
            content_identity: None,
        }
    }

    pub const fn not_inspected() -> Self {
        Self {
            state: PublicationReviewState::NotInspected,
            completed: None,
            content_identity: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubRunReview {
    pub schema_version: u32,
    pub run_id: String,
    pub node_id: String,
    pub target_id: String,
    pub assignment_fingerprint: String,
    pub capture_request: Option<CaptureRequestReview>,
    pub product_planning_identity: Option<ProductPlanningIdentity>,
    pub execution_authorized: bool,
    pub requested_capabilities: Vec<String>,
    pub requested_limits: tw_core::CapturePlanLimits,
    pub planning: RunPlanningReview,
    pub control_state: crate::HubRunState,
    pub outcome: Option<CaptureOutcomeReview>,
    pub completeness: Option<bool>,
    pub publication: PublicationReview,
}

impl HubRunReview {
    pub fn from_record(record: &RunRecord, publication: PublicationReview) -> Self {
        let planning = match (
            record.plan.as_ref(),
            record.accepted_node_model.as_ref(),
            record.result_reason,
        ) {
            (Some(plan), Some(node), _) => RunPlanningReview::Accepted {
                node_capture_capabilities: node.capture_capabilities.clone(),
                plan: Box::new(plan.clone()),
            },
            (None, _, Some(reason)) => RunPlanningReview::Rejected { reason },
            _ => RunPlanningReview::Unavailable,
        };
        let outcome = record
            .terminal_outcome
            .as_ref()
            .map(|terminal| CaptureOutcomeReview {
                outcome: terminal.outcome,
                classification: terminal.classification,
                source: terminal.source,
                accepted_evidence: terminal.accepted_evidence,
                backend_ready: terminal.backend_ready,
                final_sequence: terminal.final_sequence,
                delivery_drained: terminal.delivery_drained,
                cleanup_confirmed: terminal.cleanup_confirmed,
            });
        Self {
            schema_version: RUN_REVIEW_SCHEMA_VERSION,
            run_id: record.run_id.clone(),
            node_id: record.node_id.clone(),
            target_id: record.target.target_id.clone(),
            assignment_fingerprint: record.assignment_fingerprint.clone(),
            capture_request: record
                .capture_request
                .as_ref()
                .map(|request| CaptureRequestReview::from_request(request, &record.recipe)),
            product_planning_identity: record.product_planning_identity.clone(),
            execution_authorized: record.execution_authorization.is_some(),
            requested_capabilities: record.recipe.requested_capabilities.clone(),
            requested_limits: tw_core::CapturePlanLimits {
                string_bytes: record.recipe.string_bytes,
                memory_bytes: record.recipe.memory_bytes,
                stack_frames: record.recipe.stack_frames,
                timeout_seconds: record.recipe.timeout_seconds,
            },
            planning,
            control_state: record.status,
            outcome,
            completeness: publication.completed,
            publication,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRecord {
    pub run_id: String,
    pub node_id: String,
    pub target: TargetIntent,
    pub recipe: AnalysisRecipe,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_request: Option<CaptureRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_authorization: Option<ProductExecutionAuthorization>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_planning_identity: Option<ProductPlanningIdentity>,
    pub created_at_unix: i64,
    pub assignment_fingerprint: String,
    pub status: crate::HubRunState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<EffectiveCapturePlan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_reason: Option<RejectionReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_node_model: Option<tw_core::NodeCapabilityModel>,
    /// The immutable managed-capture result, when one has been durably
    /// reported.  Lifecycle state remains separate for compatibility; an old
    /// lifecycle-only `CaptureEnded` record is never treated as success.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_outcome: Option<CaptureTerminalOutcome>,
    /// Exact target binding and accepted Sensor epoch durably checkpointed at
    /// product BackendReady, before terminal status or cleanup is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_readiness_proof: Option<tw_core::ManagedProductReadinessProof>,
    /// Explicit provenance marker for a terminal product Run migrated from
    /// Run-store schema v1, which predates durable readiness and capture proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compatibility_marker: Option<RunCompatibilityMarker>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunCompatibilityMarker {
    HistoricalProductTerminalV1,
}

/// Owner authorization for the exact immutable product request and accepted
/// SHA-bound capture plan. It is operational state, not part of the assignment
/// fingerprint and cannot be supplied by a Node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductExecutionAuthorization {
    pub schema_version: u32,
    pub assignment_fingerprint: String,
    pub plan_sha256: String,
    pub planning_identity_sha256: String,
    pub authorized_at_unix: i64,
}

impl ProductExecutionAuthorization {
    pub const VERSION: u32 = 1;

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != Self::VERSION
            || !valid_digest(&self.assignment_fingerprint)
            || !valid_digest(&self.plan_sha256)
            || !valid_digest(&self.planning_identity_sha256)
            || self.authorized_at_unix <= 0
        {
            return Err("invalid bounded product execution authorization".into());
        }
        Ok(())
    }
}

/// Persisted, non-authoritative identity facts from Option B planning. This
/// records what the Node observed; it is never deserialized into a fresh
/// PreparedTarget and cannot itself authorize execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductPlanningIdentity {
    pub schema_version: u32,
    pub profile_name: String,
    pub profile_version: u32,
    pub profile_definition_sha256: String,
    pub target_sha256: String,
    pub descriptor_sha256: String,
    pub elf_type: crate::target_preparation::PreparedElfType,
    pub object: crate::target_preparation::TargetObjectMetadata,
    pub bridge_sha256: String,
    pub sensor_sha256: String,
}

fn prepare_product_planning_identity(
    request: &CaptureRequest,
    prepared: &crate::target_preparation::PreparedTarget,
    bridge_sha256: String,
    sensor_sha256: String,
) -> Result<ProductPlanningIdentity, RejectionReason> {
    if !request.target_sha256_matches_expected(prepared.descriptor().target_sha256()) {
        return Err(RejectionReason::TargetSha256Mismatch);
    }
    ProductPlanningIdentity::from_prepared(request, prepared, bridge_sha256, sensor_sha256)
        .map_err(|_| RejectionReason::InvalidAssignment)
}

impl ProductPlanningIdentity {
    pub const VERSION: u32 = 1;

    pub fn from_prepared(
        request: &CaptureRequest,
        prepared: &crate::target_preparation::PreparedTarget,
        bridge_sha256: String,
        sensor_sha256: String,
    ) -> Result<Self, String> {
        let descriptor = prepared.descriptor();
        if descriptor.profile() != request.profile() || descriptor.target() != request.target() {
            return Err("prepared target does not match the immutable product request".into());
        }
        let identity = Self {
            schema_version: Self::VERSION,
            profile_name: request.profile().name().to_owned(),
            profile_version: request.profile().version(),
            profile_definition_sha256: request.profile().definition_sha256().to_owned(),
            target_sha256: descriptor.target_sha256().to_owned(),
            descriptor_sha256: descriptor.descriptor_sha256().to_owned(),
            elf_type: descriptor.elf_type(),
            object: descriptor.object().clone(),
            bridge_sha256,
            sensor_sha256,
        };
        identity.validate(request)?;
        Ok(identity)
    }

    pub fn validate(&self, request: &CaptureRequest) -> Result<(), String> {
        self.validate_shape()?;
        if self.profile_name != request.profile().name()
            || self.profile_version != request.profile().version()
            || self.profile_definition_sha256 != request.profile().definition_sha256()
        {
            return Err("product planning identity differs from requested profile".into());
        }
        if !request.target_sha256_matches_expected(&self.target_sha256) {
            return Err(
                "Node-prepared target SHA-256 does not match the owner-supplied target SHA-256"
                    .into(),
            );
        }
        crate::target_preparation::validate_descriptor_binding(
            request.profile(),
            request.target(),
            &self.target_sha256,
            self.elf_type,
            &self.object,
            &self.descriptor_sha256,
        )
        .map_err(|_| "product descriptor does not bind the exact request")?;
        Ok(())
    }

    pub fn validate_shape(&self) -> Result<(), String> {
        let object = &self.object;
        if self.schema_version != Self::VERSION
            || self.profile_name != tw_core::capture_profile::SELECTED_CALLS_PROFILE_NAME
            || self.profile_version != tw_core::capture_profile::SELECTED_CALLS_PROFILE_VERSION
            || !valid_digest(&self.profile_definition_sha256)
            || !valid_digest(&self.target_sha256)
            || !valid_digest(&self.descriptor_sha256)
            || !valid_digest(&self.bridge_sha256)
            || !valid_digest(&self.sensor_sha256)
            || object.size() == 0
            || object.size() > crate::target_preparation::MAX_TARGET_FILE_BYTES
            || object.mode() & 0o170000 != 0o100000
            || object.mode() & 0o500 != 0o500
            || object.mode() & 0o022 != 0
            || object.mode() & 0o6000 != 0
            || object.mtime_nanoseconds() < 0
            || object.mtime_nanoseconds() >= 1_000_000_000
            || object.ctime_nanoseconds() < 0
            || object.ctime_nanoseconds() >= 1_000_000_000
        {
            return Err("invalid bounded product planning identity".into());
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<String, String> {
        let bytes =
            serde_json::to_vec(self).map_err(|_| "cannot encode product planning identity")?;
        Ok(tw_core::sha256_hex(&bytes))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureOutcome {
    Succeeded,
    Failed,
    Cancelled,
    Interrupted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureFailureClass {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureFailureSource {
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

/// Bounded, immutable terminal proof for one managed capture claim.
///
/// This is intentionally not folded into `HubRunState`: lifecycle describes
/// control progress while this record describes the first terminal decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureTerminalOutcome {
    pub schema_version: u32,
    pub node_id: String,
    pub run_id: String,
    pub assignment_fingerprint: String,
    pub outcome: CaptureOutcome,
    pub classification: CaptureFailureClass,
    pub source: CaptureFailureSource,
    pub reported_at_unix: i64,
    pub accepted_evidence: bool,
    pub backend_ready: bool,
    pub final_sequence: Option<u64>,
    pub delivery_drained: bool,
    pub cleanup_confirmed: bool,
    /// Additive product-only proof. Generic terminal v1 and persisted records
    /// created before this field remain valid when it is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_capture_proof: Option<tw_core::ManagedProductCaptureProof>,
    pub diagnostics: String,
}

pub(crate) fn product_terminal_proof_from_readiness(
    readiness: &tw_core::ManagedProductReadinessProof,
) -> tw_core::ManagedProductCaptureProof {
    tw_core::ManagedProductCaptureProof {
        schema_version: tw_core::ManagedProductCaptureProof::VERSION,
        target_binding: readiness.target_binding.clone(),
        observation_epoch: Some(readiness.observation_epoch.clone()),
        observation_epoch_unavailable_reason: None,
        terminal_status: None,
        terminal_status_unavailable_reason: Some(
            tw_core::ManagedProductTerminalStatusUnavailableReason::ProofNotReceived,
        ),
        cleanup: tw_core::ManagedProductCleanupProvenance {
            target_owner: tw_core::ManagedProductTargetOwner::BridgeSpawnedTarget,
            target_exit_confirmed: false,
            cleanup_confirmed: false,
        },
    }
}

impl CaptureTerminalOutcome {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != TERMINAL_OUTCOME_VERSION
            || !valid_id(&self.node_id, crate::MAX_NODE_ID_BYTES)
            || !valid_id(&self.run_id, crate::MAX_RUN_ID_BYTES)
            || !valid_digest(&self.assignment_fingerprint)
            || self.reported_at_unix <= 0
            || self.diagnostics.len() > MAX_TERMINAL_DIAGNOSTIC_BYTES
            || self.diagnostics.chars().any(|character| character == '\0')
            || self
                .final_sequence
                .is_some_and(|value| value == 0 || value > crate::MAX_TRANSPORT_SEQUENCE)
        {
            return Err("invalid bounded managed capture terminal outcome".into());
        }
        let success = self.outcome == CaptureOutcome::Succeeded;
        if success
            && (self.classification != CaptureFailureClass::None
                || !self.accepted_evidence
                || !self.backend_ready
                || self.final_sequence.is_none()
                || !self.delivery_drained
                || !self.cleanup_confirmed)
        {
            return Err("managed capture success lacks independent terminal proof".into());
        }
        if !success && self.classification == CaptureFailureClass::None {
            return Err("managed capture failure lacks a stable classification".into());
        }
        if self.outcome == CaptureOutcome::Cancelled
            && (self.classification != CaptureFailureClass::Cancellation
                || self.source != CaptureFailureSource::Cancellation
                || !self.cleanup_confirmed)
        {
            return Err("cancelled capture has a conflicting failure classification".into());
        }
        if self.delivery_drained && self.final_sequence.is_none() {
            return Err("drained capture terminal lacks a final sequence".into());
        }
        if self.outcome == CaptureOutcome::Interrupted
            && (self.classification != CaptureFailureClass::Interruption
                || !matches!(
                    self.source,
                    CaptureFailureSource::NodeAdapter
                        | CaptureFailureSource::Recovery
                        | CaptureFailureSource::HubEvidence
                ))
        {
            return Err("interrupted capture has a conflicting failure classification".into());
        }
        if let Some(proof) = &self.product_capture_proof {
            proof.validate()?;
            if proof.cleanup.cleanup_confirmed != self.cleanup_confirmed {
                return Err("product terminal proof conflicts with cleanup outcome".into());
            }
            if proof.cleanup.cleanup_confirmed && !proof.cleanup.target_exit_confirmed {
                return Err("product cleanup cannot be confirmed before target exit".into());
            }
            if self.backend_ready && proof.observation_epoch.is_none() {
                return Err(
                    "product backend readiness lacks accepted observation epoch proof".into(),
                );
            }
            if success {
                if proof.observation_epoch.is_none() {
                    return Err("product success lacks accepted observation epoch proof".into());
                }
                let status = proof
                    .terminal_status
                    .as_ref()
                    .ok_or("product success lacks Linux terminal status proof")?;
                if status.state != tw_core::ManagedLinuxPidfdStatusState::Known
                    || status.kind != Some(tw_core::ManagedLinuxPidfdStatusKind::Exited)
                    || status.exit_code.is_none()
                    || !proof.cleanup.target_exit_confirmed
                    || !proof.cleanup.cleanup_confirmed
                {
                    return Err("product success lacks a clean exact target exit".into());
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionReason {
    LocalPolicyMismatch,
    InvalidAssignment,
    TargetSha256Mismatch,
    UnsupportedPlan,
    RuntimeUnavailable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunStore {
    pub schema_version: u32,
    pub hub_id: String,
    pub runs: Vec<RunRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeRunPolicy {
    pub schema_version: u32,
    pub python: PathBuf,
    pub bridge_path: PathBuf,
    pub bridge_sha256: String,
    pub sensor_path: PathBuf,
    pub sensor_sha256: String,
    pub target_path: PathBuf,
    pub target_sha256: String,
    pub plugin_path: PathBuf,
    pub plugin_sha256: String,
    pub target_exports: Vec<String>,
}

/// Node-owned runtime and packaged-asset pins for the product profile. It
/// intentionally contains no target, environment, cwd, or Hub-provided path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeProductRuntimePolicy {
    pub schema_version: u32,
    pub python: PathBuf,
    pub bridge_path: PathBuf,
    pub bridge_sha256: String,
    pub sensor_path: PathBuf,
    pub sensor_sha256: String,
}

impl NodeProductRuntimePolicy {
    pub const VERSION: u32 = 1;

    pub fn validate(&self) -> Result<(), String> {
        let valid_path = |path: &Path| {
            path.is_absolute() && !path.as_os_str().is_empty() && path.as_os_str().len() <= 4096
        };
        if self.schema_version != Self::VERSION
            || !valid_path(&self.python)
            || !valid_path(&self.bridge_path)
            || !valid_path(&self.sensor_path)
            || !valid_digest(&self.bridge_sha256)
            || !valid_digest(&self.sensor_sha256)
        {
            return Err("invalid bounded Node product runtime policy".into());
        }
        Ok(())
    }
}

/// Validate a proposed Node-local interpreter invocation and exact packaged
/// capture assets before the caller launches the bounded passive Frida probe.
pub fn validate_node_product_runtime_inputs(
    python: &Path,
    bridge_path: &Path,
    sensor_path: &Path,
) -> Result<PathBuf, String> {
    let python = crate::capture_plan::product_python_executable(python)
        .ok_or("local Python interpreter path is not a trusted executable")?;
    crate::capture_plan::product_asset_pins(bridge_path, sensor_path)
        .ok_or("local bridge or Sensor is untrusted or does not match this packaged build")?;
    Ok(python)
}

fn resolve_node_product_runtime_policy_path(
    config: &identity_config::NodeConfig,
) -> Result<PathBuf, String> {
    let directory = config
        .spool_directory
        .clone()
        .or(identity_config::default_node_spool_directory()?)
        .ok_or("Node has no protected state directory for product runtime policy")?;
    Ok(directory.join("product-runtime-policy-v1.json"))
}

pub fn node_product_runtime_policy_path(
    config: &identity_config::NodeConfig,
) -> Result<PathBuf, String> {
    let path = resolve_node_product_runtime_policy_path(config)?;
    let directory = path
        .parent()
        .ok_or("Node has no protected state directory for product runtime policy")?;
    identity_config::ensure_private_state_directory(directory)?;
    identity_config::validate_owner_private_state_path(&path)?;
    Ok(path)
}

/// Resolve and validate an existing protected runtime-policy location without
/// creating the Node state directory. This is for read-only operator review.
pub fn node_product_runtime_policy_path_read_only(
    config: &identity_config::NodeConfig,
) -> Result<PathBuf, String> {
    let path = resolve_node_product_runtime_policy_path(config)?;
    let parent = path
        .parent()
        .ok_or("Node has no protected state directory for product runtime policy")?;
    match fs::symlink_metadata(parent) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(
            "Node protected state directory is missing; run node-product-runtime configure first"
                .into(),
        ),
        Err(_) => return Err("cannot inspect Node protected state directory".into()),
    }
    identity_config::validate_owner_private_state_path(&path)?;
    Ok(path)
}

/// Create a Node-owned runtime policy for already-provisioned local assets.
/// This records local paths and pins only; it installs or executes nothing.
pub fn create_node_product_runtime_policy(
    config: &identity_config::NodeConfig,
    python: PathBuf,
    bridge_path: PathBuf,
    sensor_path: PathBuf,
) -> Result<PathBuf, String> {
    let python = validate_node_product_runtime_inputs(&python, &bridge_path, &sensor_path)?;
    let (bridge_pin, sensor_pin) =
        crate::capture_plan::product_asset_pins(&bridge_path, &sensor_path)
            .ok_or("local bridge or Sensor is untrusted or does not match this packaged build")?;
    let policy = NodeProductRuntimePolicy {
        schema_version: NodeProductRuntimePolicy::VERSION,
        python,
        bridge_path,
        bridge_sha256: bridge_pin.expected_sha256,
        sensor_path,
        sensor_sha256: sensor_pin.expected_sha256,
    };
    policy.validate()?;
    let path = node_product_runtime_policy_path(config)?;
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {
            identity_config::validate_owner_private_state_path(&path)?;
            let existing: NodeProductRuntimePolicy =
                identity_config::read_bounded_json(&path, "Node product runtime policy")?;
            existing.validate()?;
            if existing != policy {
                identity_config::write_replace_atomic(&path, &policy)?;
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            identity_config::create_new_json_atomic(&path, &policy)?;
        }
        Err(_) => return Err("cannot inspect Node product runtime policy path".into()),
    }
    Ok(path)
}

pub fn validate_node_product_runtime_policy_file(
    path: &Path,
) -> Result<NodeProductRuntimePolicy, String> {
    identity_config::validate_owner_private_state_path(path)?;
    let policy: NodeProductRuntimePolicy =
        identity_config::read_bounded_json(path, "Node product runtime policy")?;
    policy.validate()?;
    if crate::capture_plan::product_python_executable(&policy.python).as_deref()
        != Some(policy.python.as_path())
    {
        return Err("Node product Python executable is no longer trusted".into());
    }
    let (bridge_pin, sensor_pin) =
        crate::capture_plan::product_asset_pins(&policy.bridge_path, &policy.sensor_path)
            .ok_or("Node product assets are not trusted or do not match the packaged build")?;
    if bridge_pin.expected_sha256 != policy.bridge_sha256
        || sensor_pin.expected_sha256 != policy.sensor_sha256
    {
        return Err("Node product asset pins changed after local policy setup".into());
    }
    Ok(policy)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedPlanningResult {
    pub run_id: String,
    pub assignment_fingerprint: String,
    pub result: Result<EffectiveCapturePlan, RejectionReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_planning_identity: Option<ProductPlanningIdentity>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NodePlanningCache {
    schema_version: u32,
    node_id: String,
    results: Vec<CachedPlanningResult>,
}

impl NodeRunPolicy {
    pub fn validate(&self) -> Result<(), String> {
        let path_valid =
            |path: &Path| !path.as_os_str().is_empty() && path.as_os_str().len() <= 4096;
        if self.schema_version != 1
            || !path_valid(&self.python)
            || !path_valid(&self.bridge_path)
            || !path_valid(&self.sensor_path)
            || !path_valid(&self.target_path)
            || !path_valid(&self.plugin_path)
            || !valid_digest(&self.bridge_sha256)
            || !valid_digest(&self.sensor_sha256)
            || !valid_digest(&self.target_sha256)
            || !valid_digest(&self.plugin_sha256)
            || self.target_exports.len() > MAX_TARGET_EXPORTS
            || self.target_exports.iter().any(|name| !valid_id(name, 128))
            || self
                .target_exports
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err("invalid bounded Node Run policy".into());
        }
        Ok(())
    }
}

const MAX_TARGET_EXPORTS: usize = 64;
const MAX_RUN_TARGET_BYTES: u64 = 64 * 1024 * 1024;

pub fn validate_node_policy_file(path: &Path) -> Result<NodeRunPolicy, String> {
    identity_config::validate_owner_private_state_path(path)?;
    let policy: NodeRunPolicy = identity_config::read_bounded_json(path, "Node Run policy")?;
    policy.validate()?;
    verify_policy_file(&policy.target_path, &policy.target_sha256)?;
    verify_policy_file(&policy.plugin_path, &policy.plugin_sha256)?;
    Ok(policy)
}

fn verify_policy_file(path: &Path, expected_sha256: &str) -> Result<(), String> {
    if path.as_os_str().is_empty() || path.as_os_str().len() > 4096 {
        return Err("invalid local target path".into());
    }
    let metadata =
        fs::symlink_metadata(path).map_err(|_| "cannot inspect allowlisted local target")?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_RUN_TARGET_BYTES
    {
        return Err("allowlisted local target is not a bounded regular file".into());
    }
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| "cannot open allowlisted local target")?
    };
    #[cfg(not(unix))]
    let mut file = fs::File::open(path).map_err(|_| "cannot open allowlisted local target")?;
    let opened = file
        .metadata()
        .map_err(|_| "cannot inspect allowlisted local target")?;
    if !opened.is_file() || opened.len() != metadata.len() {
        return Err("allowlisted local target changed during validation".into());
    }
    let mut hash = sha2::Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 8192];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|_| "cannot read allowlisted local target")?;
        if read == 0 {
            break;
        }
        total = total
            .checked_add(read as u64)
            .filter(|size| *size <= MAX_RUN_TARGET_BYTES)
            .ok_or("allowlisted local target exceeds its bound")?;
        sha2::Digest::update(&mut hash, &buffer[..read]);
    }
    let actual = hash
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    if total != metadata.len() || actual != expected_sha256 {
        return Err("allowlisted local target hash mismatch".into());
    }
    Ok(())
}

pub fn cached_result(
    config: &identity_config::NodeConfig,
    run_id: &str,
    fingerprint: &str,
) -> Result<Option<CachedPlanningResult>, String> {
    let path = node_cache_path(config)?;
    let cache = match fs::symlink_metadata(&path) {
        Ok(_) => persistence::read_node_planning_cache(&path)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("cannot inspect Node Run planning cache".into()),
    };
    validate_cache(&cache, &config.node_id)?;
    let found = cache
        .results
        .into_iter()
        .find(|entry| entry.run_id == run_id);
    match found {
        Some(entry) if entry.assignment_fingerprint == fingerprint => Ok(Some(entry)),
        Some(_) => Err("Node Run assignment conflicts with protected planning cache".into()),
        None => Ok(None),
    }
}

pub fn save_cached_result(
    config: &identity_config::NodeConfig,
    result: CachedPlanningResult,
) -> Result<(), String> {
    let path = node_cache_path(config)?;
    let _cache_writer = persistence::acquire_node_planning_cache_writer(&path)?;
    let mut cache = match fs::symlink_metadata(&path) {
        Ok(_) => persistence::read_node_planning_cache(&path)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => NodePlanningCache {
            schema_version: 1,
            node_id: config.node_id.clone(),
            results: Vec::new(),
        },
        Err(_) => return Err("cannot inspect Node Run planning cache".into()),
    };
    validate_cache(&cache, &config.node_id)?;
    if let Some(existing) = cache
        .results
        .iter()
        .find(|entry| entry.run_id == result.run_id)
    {
        if existing != &result {
            return Err("Node Run result conflicts with protected planning cache".into());
        }
        return Ok(());
    }
    if cache.results.len() >= MAX_RUNS {
        return Err("Node Run planning cache is full".into());
    }
    cache.results.push(result);
    persistence::write_node_planning_cache_atomic(&path, &cache, &config.node_id)
}

fn node_cache_path(config: &identity_config::NodeConfig) -> Result<PathBuf, String> {
    let directory = config
        .spool_directory
        .as_ref()
        .ok_or("Node configuration has no protected spool directory")?;
    identity_config::ensure_private_state_directory(directory)?;
    let path = directory.join("run-planning-cache.json");
    identity_config::validate_owner_private_state_path(&path)?;
    Ok(path)
}

fn validate_cache(cache: &NodePlanningCache, node_id: &str) -> Result<(), String> {
    if cache.schema_version != 1 || cache.node_id != node_id || cache.results.len() > MAX_RUNS {
        return Err("invalid Node Run planning cache".into());
    }
    let mut ids = BTreeSet::new();
    for entry in &cache.results {
        if !valid_id(&entry.run_id, 256)
            || !ids.insert(entry.run_id.as_str())
            || !valid_digest(&entry.assignment_fingerprint)
        {
            return Err("invalid or duplicate Node Run planning cache entry".into());
        }
        if let Ok(plan) = &entry.result {
            plan.validate().map_err(|_| "invalid cached Run plan")?;
            let truth = plan
                .capture_truth
                .as_ref()
                .ok_or("cached Run plan lacks detailed truth")?;
            if truth.execution_ready
                || truth.runtime_hook_readiness_established
                || truth.target_mode != tw_core::CaptureTargetMode::Spawn
            {
                return Err("cached Run plan is not planning-only".into());
            }
        }
        if let Some(identity) = &entry.product_planning_identity {
            identity.validate_shape()?;
        }
    }
    Ok(())
}

pub fn validate_cached_assignment(
    result: &CachedPlanningResult,
    recipe: &AnalysisRecipe,
    node: &tw_core::NodeCapabilityModel,
    target_id: &str,
) -> Result<(), String> {
    if let Ok(plan) = &result.result {
        if target_id == PRODUCT_CAPTURE_TARGET_ID || result.product_planning_identity.is_some() {
            return Err("product Run cache requires product request validation".into());
        }
        validate_accepted_plan(plan, recipe, node, &node.node_id.0, target_id)
            .map_err(|_| "cached Run result conflicts with immutable assignment")?;
    }
    Ok(())
}

pub fn validate_cached_product_assignment(
    result: &CachedPlanningResult,
    request: &CaptureRequest,
    node: &tw_core::NodeCapabilityModel,
) -> Result<(), String> {
    if request.node_id() != node.node_id.0 {
        return Err("cached product Run targets a different Node".into());
    }
    match (&result.result, &result.product_planning_identity) {
        (Ok(plan), Some(identity)) => {
            validate_product_accepted_plan(plan, request, identity, node, request.node_id())
                .map_err(|_| "cached product Run conflicts with immutable request".to_owned())
        }
        (Err(_), None) => Ok(()),
        _ => Err("cached product Run has incomplete planning identity".into()),
    }
}

fn validate_accepted_plan(
    plan: &EffectiveCapturePlan,
    recipe: &AnalysisRecipe,
    node: &tw_core::NodeCapabilityModel,
    expected_node_id: &str,
    target_id: &str,
) -> Result<(), String> {
    validate_recipe(recipe)?;
    plan.validate()
        .map_err(|_| "invalid bounded effective capture plan")?;
    let truth = plan
        .capture_truth
        .as_ref()
        .ok_or("detailed passive plan is required")?;
    if target_id != "dynamic_loading_linux_x86_64"
        || recipe.target != target_id
        || node.node_id.0 != expected_node_id
        || crate::validate_registered_node_model(node).is_err()
        || plan.requested_capabilities != recipe.requested_capabilities
        || truth.requested_limits.string_bytes != recipe.string_bytes
        || truth.requested_limits.memory_bytes != recipe.memory_bytes
        || truth.requested_limits.stack_frames != recipe.stack_frames
        || truth.requested_limits.timeout_seconds != recipe.timeout_seconds
        || truth.node_platform != node.platform
        || truth.node_architecture != node.architecture
        || truth.target_platform != Some(tw_core::NodePlatform::Linux)
        || truth.target_architecture.as_deref() != Some("x86_64")
        || truth
            .target_sha256
            .as_deref()
            .is_none_or(|value| !valid_digest(value))
        || truth.target_mode != tw_core::CaptureTargetMode::Spawn
        || truth.runtime_hook_readiness_established
        || truth.execution_ready
        || truth.adapter_kind != tw_core::CaptureAdapterKind::Frida
        || plan.enabled_capabilities.iter().any(|name| {
            !node
                .capture_capabilities
                .iter()
                .any(|cap| cap.name == *name && cap.status == tw_core::CapabilityStatus::Available)
                || !crate::capture_plan::sensor_supports_feature(name)
        })
        || truth.features.iter().any(|feature| {
            feature.available
                && (!feature.sensor_supported
                    || !crate::capture_plan::sensor_supports_feature(&feature.name)
                    || !crate::capture_plan::sensor_supports_feature_on(
                        &feature.name,
                        tw_core::NodePlatform::Linux,
                    )
                    || !node.capture_capabilities.iter().any(|cap| {
                        cap.name == feature.name
                            && cap.status == tw_core::CapabilityStatus::Available
                    })
                    || !node.adapters.contains(&tw_core::CaptureAdapterKind::Frida)
                    || node.platform != tw_core::NodePlatform::Linux
                    || node.architecture != "x86_64")
        })
    {
        return Err("Run plan conflicts with immutable assignment or registered Node".into());
    }
    Ok(())
}

fn validate_product_accepted_plan(
    plan: &EffectiveCapturePlan,
    request: &CaptureRequest,
    identity: &ProductPlanningIdentity,
    node: &tw_core::NodeCapabilityModel,
    expected_node_id: &str,
) -> Result<(), String> {
    request.validate()?;
    identity.validate(request)?;
    plan.validate()
        .map_err(|_| "invalid product effective capture plan")?;
    let recipe = request.analysis_recipe()?;
    let truth = plan
        .capture_truth
        .as_ref()
        .ok_or("product plan lacks detailed M8 truth")?;
    truth
        .validate()
        .map_err(|_| "invalid product M8 capture truth")?;
    if node.node_id.0 != expected_node_id
        || crate::validate_registered_node_model(node).is_err()
        || plan.requested_capabilities != recipe.requested_capabilities
        || plan.requested_capabilities
            != vec!["calls.selected".to_owned(), "modules.lifecycle".to_owned()]
        || truth.requested_limits.string_bytes != recipe.string_bytes
        || truth.requested_limits.memory_bytes != recipe.memory_bytes
        || truth.requested_limits.stack_frames != recipe.stack_frames
        || truth.requested_limits.timeout_seconds != recipe.timeout_seconds
        || truth.node_platform != node.platform
        || truth.node_architecture != node.architecture
        || truth.node_platform != tw_core::NodePlatform::Linux
        || truth.node_architecture != "x86_64"
        || truth.target_platform != Some(tw_core::NodePlatform::Linux)
        || truth.target_architecture.as_deref() != Some("x86_64")
        || truth.target_sha256.as_deref() != Some(identity.target_sha256.as_str())
        || !truth.target_sha256.as_deref().is_some_and(valid_digest)
        || truth.target_mode != tw_core::CaptureTargetMode::Spawn
        || truth.runtime_hook_readiness_established
        || truth.execution_ready
        || truth.adapter_kind != tw_core::CaptureAdapterKind::Frida
        || !truth.sensor_activation_configurable
        || truth.collector_sha256 != identity.sensor_sha256
        || plan.enabled_capabilities.iter().any(|name| {
            !recipe.requested_capabilities.contains(name)
                || !node.capture_capabilities.iter().any(|cap| {
                    cap.name == *name && cap.status == tw_core::CapabilityStatus::Available
                })
                || !crate::capture_plan::sensor_supports_feature(name)
        })
        || truth.features.iter().any(|feature| {
            feature.available
                && (!feature.sensor_supported
                    || !crate::capture_plan::sensor_supports_feature(&feature.name)
                    || !crate::capture_plan::sensor_supports_feature_on(
                        &feature.name,
                        tw_core::NodePlatform::Linux,
                    )
                    || !node.capture_capabilities.iter().any(|cap| {
                        cap.name == feature.name
                            && cap.status == tw_core::CapabilityStatus::Available
                    })
                    || !node.adapters.contains(&tw_core::CaptureAdapterKind::Frida))
        })
    {
        return Err("product M8 plan conflicts with its request, identity, or Node".into());
    }
    Ok(())
}

/// Perform the Node's bounded, passive planning step and durably checkpoint
/// its result before it is reported to the Hub. This is intentionally not a
/// capture entry point.
pub fn prepare_node_planning_result(
    config: &identity_config::NodeConfig,
    policy_path: &Path,
    assignment: &RunRecord,
    node: &tw_core::NodeCapabilityModel,
) -> Result<CachedPlanningResult, String> {
    if assignment.status != crate::HubRunState::Assigned {
        return Err("Node planning requires an assigned Run".into());
    }
    if let Some(request) = &assignment.capture_request {
        return prepare_node_product_planning_result(
            config,
            policy_path,
            assignment,
            node,
            request,
        );
    }
    validate_recipe(&assignment.recipe)?;
    let computed = match validate_node_policy_file(policy_path) {
        Ok(policy) => {
            let target = crate::capture_plan::TrustedTargetFacts {
                target: assignment.recipe.target.clone(),
                platform: tw_core::NodePlatform::Linux,
                architecture: "x86_64".into(),
                sha256: policy.target_sha256.clone(),
                exported_functions: policy.target_exports.clone(),
            };
            let adapter = crate::FridaAdapter {
                backend: crate::PythonBridgeBackend {
                    python: policy.python.to_string_lossy().into_owned(),
                    bridge: policy.bridge_path.clone(),
                },
            };
            crate::capture_plan::query_capture_plan(
                &adapter,
                &policy.sensor_path,
                &crate::capture_plan::CaptureAssetPin {
                    expected_sha256: policy.bridge_sha256,
                },
                &crate::capture_plan::CaptureAssetPin {
                    expected_sha256: policy.sensor_sha256,
                },
                &assignment.recipe,
                node,
                Some(&target),
                tw_core::CaptureTargetMode::Spawn,
            )
            .map_err(|_| RejectionReason::UnsupportedPlan)
        }
        Err(_) => Err(RejectionReason::LocalPolicyMismatch),
    };
    let checkpoint = CachedPlanningResult {
        run_id: assignment.run_id.clone(),
        assignment_fingerprint: assignment.assignment_fingerprint.clone(),
        result: computed,
        product_planning_identity: None,
    };
    validate_cached_assignment(
        &checkpoint,
        &assignment.recipe,
        node,
        &assignment.target.target_id,
    )?;
    save_cached_result(config, checkpoint.clone())?;
    Ok(checkpoint)
}

fn prepare_node_product_planning_result(
    config: &identity_config::NodeConfig,
    policy_path: &Path,
    assignment: &RunRecord,
    node: &tw_core::NodeCapabilityModel,
    request: &CaptureRequest,
) -> Result<CachedPlanningResult, String> {
    request.validate()?;
    if request.node_id() != config.node_id
        || request.node_id() != node.node_id.0
        || assignment.node_id != request.node_id()
        || assignment.target.target_id != PRODUCT_CAPTURE_TARGET_ID
        || assignment.recipe != request.analysis_recipe()?
    {
        return Err("product planning assignment does not match local Node identity".into());
    }
    let checkpoint = match validate_node_product_runtime_policy_file(policy_path) {
        Err(_) => CachedPlanningResult {
            run_id: assignment.run_id.clone(),
            assignment_fingerprint: assignment.assignment_fingerprint.clone(),
            result: Err(RejectionReason::LocalPolicyMismatch),
            product_planning_identity: None,
        },
        Ok(policy) => {
            let prepared =
                crate::target_preparation::prepare_target(request.profile(), request.target());
            match prepared {
                Err(_) => CachedPlanningResult {
                    run_id: assignment.run_id.clone(),
                    assignment_fingerprint: assignment.assignment_fingerprint.clone(),
                    result: Err(RejectionReason::InvalidAssignment),
                    product_planning_identity: None,
                },
                Ok(prepared) => {
                    let identity = prepare_product_planning_identity(
                        request,
                        &prepared,
                        policy.bridge_sha256.clone(),
                        policy.sensor_sha256.clone(),
                    );
                    match identity {
                        Err(reason) => CachedPlanningResult {
                            run_id: assignment.run_id.clone(),
                            assignment_fingerprint: assignment.assignment_fingerprint.clone(),
                            result: Err(reason),
                            product_planning_identity: None,
                        },
                        Ok(identity) => {
                            let adapter = crate::FridaAdapter {
                                backend: crate::PythonBridgeBackend {
                                    python: policy.python.to_string_lossy().into_owned(),
                                    bridge: policy.bridge_path.clone(),
                                },
                            };
                            let plan = crate::capture_plan::query_product_capture_plan(
                                &adapter,
                                &policy.sensor_path,
                                &crate::capture_plan::CaptureAssetPin {
                                    expected_sha256: policy.bridge_sha256,
                                },
                                &crate::capture_plan::CaptureAssetPin {
                                    expected_sha256: policy.sensor_sha256,
                                },
                                request.profile(),
                                &prepared,
                                node,
                            );
                            match plan {
                                Ok(plan) => CachedPlanningResult {
                                    run_id: assignment.run_id.clone(),
                                    assignment_fingerprint: assignment
                                        .assignment_fingerprint
                                        .clone(),
                                    result: Ok(plan),
                                    product_planning_identity: Some(identity),
                                },
                                Err(error) => CachedPlanningResult {
                                    run_id: assignment.run_id.clone(),
                                    assignment_fingerprint: assignment
                                        .assignment_fingerprint
                                        .clone(),
                                    result: Err(match error {
                                        crate::capture_plan::PlanQueryError::InvalidAssetPin => {
                                            RejectionReason::LocalPolicyMismatch
                                        }
                                        crate::capture_plan::PlanQueryError::InvalidRecipe
                                        | crate::capture_plan::PlanQueryError::InvalidNodeModel
                                        | crate::capture_plan::PlanQueryError::InvalidTargetFacts
                                        | crate::capture_plan::PlanQueryError::UnenforceableLowerBudget => {
                                            RejectionReason::UnsupportedPlan
                                        }
                                    }),
                                    product_planning_identity: None,
                                },
                            }
                        }
                    }
                }
            }
        }
    };
    validate_cached_product_assignment(&checkpoint, request, node)?;
    save_cached_result(config, checkpoint.clone())?;
    Ok(checkpoint)
}

impl RunStore {
    pub fn empty(hub_id: &str) -> Self {
        Self {
            schema_version: RUN_STORE_SCHEMA_VERSION,
            hub_id: hub_id.to_owned(),
            runs: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != RUN_STORE_SCHEMA_VERSION || self.runs.len() > MAX_RUNS {
            return Err("unsupported or oversized Hub Run-control store".into());
        }
        let mut ids = BTreeSet::new();
        for run in &self.runs {
            if !valid_id(&run.run_id, 256)
                || !ids.insert(run.run_id.as_str())
                || !valid_id(&run.node_id, crate::MAX_NODE_ID_BYTES)
                || !valid_id(&run.target.target_id, MAX_TARGET_ID_BYTES)
                || run.created_at_unix <= 0
                || !valid_digest(&run.assignment_fingerprint)
            {
                return Err("invalid or duplicate Hub Run-control record".into());
            }
            if let Some(request) = &run.capture_request {
                request.validate()?;
                let expected_recipe = request.analysis_recipe()?;
                if request.node_id != run.node_id
                    || run.target.target_id != PRODUCT_CAPTURE_TARGET_ID
                    || run.recipe != expected_recipe
                    || matches!(
                        run.status,
                        crate::HubRunState::Active
                            | crate::HubRunState::Completed
                            | crate::HubRunState::Aborted
                    )
                {
                    return Err("product CaptureRequest conflicts with its Hub Run".into());
                }
            } else {
                validate_recipe(&run.recipe)?;
            }
            if let Some(authorization) = &run.execution_authorization {
                authorization.validate()?;
                let plan = run
                    .plan
                    .as_ref()
                    .ok_or("product execution authorization has no accepted plan")?;
                if run.capture_request.is_none()
                    || !matches!(
                        run.status,
                        crate::HubRunState::Accepted
                            | crate::HubRunState::CaptureStarting
                            | crate::HubRunState::Capturing
                            | crate::HubRunState::DeliveryPending
                            | crate::HubRunState::CaptureEnded
                            | crate::HubRunState::CaptureFailed
                            | crate::HubRunState::CaptureInterrupted
                            | crate::HubRunState::CancelRequested
                            | crate::HubRunState::Cancelled
                    )
                    || authorization.assignment_fingerprint != run.assignment_fingerprint
                    || authorization.plan_sha256 != accepted_plan_sha256(plan)?
                    || authorization.planning_identity_sha256
                        != run
                            .product_planning_identity
                            .as_ref()
                            .ok_or("product execution authorization has no planning identity")?
                            .digest()?
                {
                    return Err("product execution authorization conflicts with its Run".into());
                }
            }
            if let Some(plan) = &run.plan {
                let node = run
                    .accepted_node_model
                    .as_ref()
                    .ok_or("accepted Hub Run lacks its Node capability snapshot")?;
                if let Some(request) = &run.capture_request {
                    let identity = run
                        .product_planning_identity
                        .as_ref()
                        .ok_or("accepted product Run lacks its planning identity")?;
                    validate_product_accepted_plan(plan, request, identity, node, &run.node_id)
                        .map_err(|_| {
                            "stored product Hub Run plan conflicts with its immutable request"
                        })?;
                } else {
                    if run.product_planning_identity.is_some() {
                        return Err("legacy Hub Run contains product planning identity".into());
                    }
                    validate_accepted_plan(
                        plan,
                        &run.recipe,
                        node,
                        &run.node_id,
                        &run.target.target_id,
                    )
                    .map_err(|_| "stored Hub Run plan conflicts with its immutable assignment")?;
                }
            } else if run.product_planning_identity.is_some() {
                return Err("product planning identity has no accepted M8 plan".into());
            }
            if assignment_fingerprint(run)? != run.assignment_fingerprint {
                return Err("Hub Run assignment fingerprint is invalid".into());
            }
            if let Some(readiness) = &run.product_readiness_proof {
                readiness.validate()?;
                let expected_target_sha256 = run
                    .plan
                    .as_ref()
                    .and_then(|plan| plan.capture_truth.as_ref())
                    .and_then(|truth| truth.target_sha256.as_deref())
                    .ok_or("product readiness proof has no accepted target identity")?;
                if run.capture_request.is_none()
                    || !expected_target_sha256
                        .eq_ignore_ascii_case(&readiness.target_binding.target_sha256)
                    || matches!(
                        run.status,
                        crate::HubRunState::Created
                            | crate::HubRunState::Assigned
                            | crate::HubRunState::Accepted
                            | crate::HubRunState::CaptureStarting
                            | crate::HubRunState::Rejected
                    )
                {
                    return Err("product readiness proof conflicts with its accepted Run".into());
                }
            }
            if run.capture_request.is_some()
                && matches!(
                    run.status,
                    crate::HubRunState::Capturing | crate::HubRunState::DeliveryPending
                )
                && run.product_readiness_proof.is_none()
            {
                return Err("product execution state lacks durable readiness proof".into());
            }
            if let Some(outcome) = &run.terminal_outcome {
                outcome.validate()?;
                if outcome.node_id != run.node_id
                    || outcome.run_id != run.run_id
                    || outcome.assignment_fingerprint != run.assignment_fingerprint
                {
                    return Err("managed capture terminal outcome is not bound to its Run".into());
                }
                if run.capture_request.is_some()
                    && (outcome.outcome == CaptureOutcome::Succeeded || outcome.backend_ready)
                    && (outcome.product_capture_proof.is_none()
                        || run.product_readiness_proof.is_none())
                {
                    let historical_v1_terminal = outcome.product_capture_proof.is_none()
                        && run.product_readiness_proof.is_none()
                        && run.compatibility_marker
                            == Some(RunCompatibilityMarker::HistoricalProductTerminalV1);
                    if !historical_v1_terminal {
                        return Err(
                            "product terminal lacks durable target and observation proof".into(),
                        );
                    }
                }
                if run.capture_request.is_some()
                    && run.compatibility_marker
                        != Some(RunCompatibilityMarker::HistoricalProductTerminalV1)
                    && (run.product_readiness_proof.is_some() != outcome.backend_ready)
                {
                    return Err(
                        "product terminal backend readiness conflicts with durable checkpoint"
                            .into(),
                    );
                }
                if let Some(proof) = &outcome.product_capture_proof {
                    let expected_target_sha256 = run
                        .plan
                        .as_ref()
                        .and_then(|plan| plan.capture_truth.as_ref())
                        .and_then(|truth| truth.target_sha256.as_deref())
                        .ok_or("product terminal proof has no accepted target identity")?;
                    if run.capture_request.is_none()
                        || !expected_target_sha256
                            .eq_ignore_ascii_case(&proof.target_binding.target_sha256)
                        || (outcome.backend_ready && proof.observation_epoch.is_none())
                        || run
                            .product_readiness_proof
                            .as_ref()
                            .is_some_and(|readiness| {
                                proof.target_binding != readiness.target_binding
                                    || proof.observation_epoch.as_ref()
                                        != Some(&readiness.observation_epoch)
                            })
                    {
                        return Err(
                            "product terminal proof conflicts with its accepted Run truth".into(),
                        );
                    }
                }
                let expected_state = match outcome.outcome {
                    CaptureOutcome::Succeeded => crate::HubRunState::CaptureEnded,
                    CaptureOutcome::Failed => crate::HubRunState::CaptureFailed,
                    CaptureOutcome::Cancelled => crate::HubRunState::Cancelled,
                    CaptureOutcome::Interrupted => crate::HubRunState::CaptureInterrupted,
                };
                if run.status != expected_state {
                    return Err("managed capture terminal outcome conflicts with Run state".into());
                }
            }
            let legacy_terminal_marker_is_valid = run.capture_request.is_some()
                && run.product_readiness_proof.is_none()
                && run.terminal_outcome.as_ref().is_some_and(|outcome| {
                    outcome.product_capture_proof.is_none()
                        && (outcome.outcome == CaptureOutcome::Succeeded || outcome.backend_ready)
                });
            if run.compatibility_marker.is_some() != legacy_terminal_marker_is_valid {
                return Err("historical product terminal compatibility marker is invalid".into());
            }
            if run.recipe.target != run.target.target_id {
                return Err("Hub Run target differs from immutable recipe target".into());
            }
            match run.status {
                crate::HubRunState::Created | crate::HubRunState::Assigned => {
                    if run.plan.is_some()
                        || run.result_reason.is_some()
                        || run.accepted_node_model.is_some()
                        || run.terminal_outcome.is_some()
                    {
                        return Err("nonterminal Hub Run has a result".into());
                    }
                }
                crate::HubRunState::Accepted => {
                    if run.plan.is_none()
                        || run.result_reason.is_some()
                        || run.accepted_node_model.is_none()
                        || run.terminal_outcome.is_some()
                    {
                        return Err("accepted Hub Run has invalid result metadata".into());
                    }
                }
                crate::HubRunState::CaptureStarting
                | crate::HubRunState::Capturing
                | crate::HubRunState::DeliveryPending
                | crate::HubRunState::CaptureEnded
                | crate::HubRunState::CaptureFailed
                | crate::HubRunState::CaptureInterrupted
                | crate::HubRunState::CancelRequested => {
                    if run.plan.is_none()
                        || run.result_reason.is_some()
                        || run.accepted_node_model.is_none()
                    {
                        return Err("capturing Hub Run has invalid accepted plan metadata".into());
                    }
                }
                crate::HubRunState::Rejected => {
                    if run.plan.is_some()
                        || run.result_reason.is_none()
                        || run.accepted_node_model.is_some()
                        || run.terminal_outcome.is_some()
                    {
                        return Err("rejected Hub Run has invalid result metadata".into());
                    }
                }
                crate::HubRunState::Cancelled => {
                    if run.result_reason.is_some()
                        || run.plan.is_some() != run.accepted_node_model.is_some()
                        || (run.terminal_outcome.is_some()
                            && run.terminal_outcome.as_ref().is_some_and(|outcome| {
                                outcome.outcome != CaptureOutcome::Cancelled
                            }))
                    {
                        return Err("cancelled Hub Run has invalid retained result metadata".into());
                    }
                }
                crate::HubRunState::Active
                | crate::HubRunState::Completed
                | crate::HubRunState::Aborted => {
                    return Err(
                        "capture lifecycle state is invalid for a planning-only Hub Run".into(),
                    )
                }
            }
        }
        Ok(())
    }
}

pub fn assignment_fingerprint(record: &RunRecord) -> Result<String, String> {
    #[derive(Serialize)]
    struct AssignmentIntent<'a> {
        control_version: u32,
        run_id: &'a str,
        node_id: &'a str,
        target: &'a TargetIntent,
        recipe: &'a AnalysisRecipe,
        created_at_unix: i64,
        #[serde(skip_serializing_if = "Option::is_none")]
        capture_request: Option<&'a CaptureRequest>,
    }
    let intent = AssignmentIntent {
        control_version: ASSIGNMENT_FINGERPRINT_V1_CONTROL_VERSION,
        run_id: &record.run_id,
        node_id: &record.node_id,
        target: &record.target,
        recipe: &record.recipe,
        created_at_unix: record.created_at_unix,
        capture_request: record.capture_request.as_ref(),
    };
    let encoded = serde_json::to_vec(&intent).map_err(|_| "cannot encode Run intent")?;
    let mut hash = sha2::Sha256::new();
    use sha2::Digest;
    if record.capture_request.is_some() {
        hash.update(b"TraceWeaver Hub product Run request fingerprint v1\0");
    } else {
        hash.update(b"TraceWeaver Hub Run assignment v1\0");
    }
    hash.update(encoded);
    Ok(hash
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

pub fn decode_assignment(
    value: crate::protocol::AcquireAssignedRunResponse,
    expected_node_id: &str,
) -> Result<Option<RunRecord>, String> {
    decode_assignment_with_selection(
        value,
        expected_node_id,
        crate::RunControlSelection::legacy_v1(),
    )
}

/// Decode against the validated selection carried by this Node control path.
pub fn decode_assignment_with_selection(
    value: crate::protocol::AcquireAssignedRunResponse,
    expected_node_id: &str,
    selection: crate::RunControlSelection,
) -> Result<Option<RunRecord>, String> {
    if value.protocol_version != crate::HUB_NODE_PROTOCOL_VERSION
        || value.control_version != selection.version()
        || selection.version() != RUN_CONTROL_VERSION
    {
        return Err("unsupported Run-control response version".into());
    }
    if !value.has_assignment {
        if !value.run_id.is_empty()
            || !value.node_id.is_empty()
            || !value.target_id.is_empty()
            || !value.assignment_fingerprint.is_empty()
            || !value.recipe_target.is_empty()
            || !value.requested_capabilities.is_empty()
            || value.string_bytes != 0
            || value.memory_bytes != 0
            || value.stack_frames != 0
            || value.timeout_seconds != 0
            || value.created_at_unix != 0
            || !value.state.is_empty()
            || value.stored_plan.is_some()
            || value.stored_rejection != crate::protocol::RunPlanningReason::Unspecified as i32
            || value.stored_terminal.is_some()
            || value.product_readiness_proof.is_some()
            || value.product_envelope_version != 0
            || !value.product_capture_request_json.is_empty()
            || !value.product_planning_identity_json.is_empty()
            || !value.product_execution_authorization_json.is_empty()
            || !value.product_accepted_node_model_json.is_empty()
        {
            return Err("empty Run-control response contains assignment data".into());
        }
        return Ok(None);
    }
    if value.node_id != expected_node_id
        || !valid_id(&value.run_id, crate::MAX_RUN_ID_BYTES)
        || !valid_digest(&value.assignment_fingerprint)
        || value.created_at_unix <= 0
        || value.target_id != "dynamic_loading_linux_x86_64"
        || value.recipe_target != value.target_id
        || value.product_envelope_version != 0
        || !value.product_capture_request_json.is_empty()
        || !value.product_planning_identity_json.is_empty()
        || !value.product_execution_authorization_json.is_empty()
        || !value.product_accepted_node_model_json.is_empty()
        || value.product_readiness_proof.is_some()
    {
        return Err("invalid bounded Run assignment identity".into());
    }
    let received_capabilities = value.requested_capabilities.clone();
    let mut recipe = AnalysisRecipe {
        target: value.recipe_target,
        requested_capabilities: value.requested_capabilities,
        string_bytes: value.string_bytes,
        memory_bytes: value.memory_bytes,
        stack_frames: value.stack_frames,
        timeout_seconds: value.timeout_seconds,
    };
    if recipe.requested_capabilities.len() > tw_core::MAX_CAPTURE_PLAN_FEATURES {
        return Err("Run assignment has too many requested features".into());
    }
    recipe.requested_capabilities.sort();
    if recipe
        .requested_capabilities
        .windows(2)
        .any(|pair| pair[0] == pair[1])
        || recipe.requested_capabilities != received_capabilities
    {
        return Err("Run assignment features are not canonical".into());
    }
    validate_recipe(&recipe)?;
    let status = serde_json::from_str::<crate::HubRunState>(&format!("\"{}\"", value.state))
        .map_err(|_| "unknown Run assignment state")?;
    let terminal_outcome = value
        .stored_terminal
        .map(|terminal| {
            crate::terminal_from_proto(
                terminal,
                &value.node_id,
                &value.run_id,
                &value.assignment_fingerprint,
            )
        })
        .transpose()?;
    let mut record = RunRecord {
        run_id: value.run_id,
        node_id: value.node_id,
        target: TargetIntent {
            target_id: value.target_id,
        },
        recipe,
        capture_request: None,
        execution_authorization: None,
        product_planning_identity: None,
        created_at_unix: value.created_at_unix,
        assignment_fingerprint: value.assignment_fingerprint,
        status,
        plan: None,
        result_reason: None,
        accepted_node_model: None,
        terminal_outcome,
        product_readiness_proof: None,
        compatibility_marker: None,
    };
    if assignment_fingerprint(&record)? != record.assignment_fingerprint {
        return Err("Run assignment fingerprint does not match immutable intent".into());
    }
    match status {
        crate::HubRunState::Assigned => {
            if value.stored_plan.is_some()
                || value.stored_rejection != crate::protocol::RunPlanningReason::Unspecified as i32
            {
                return Err("assigned Run contains a contradictory stored result".into());
            }
        }
        crate::HubRunState::Accepted => {
            if value.stored_rejection != crate::protocol::RunPlanningReason::Unspecified as i32 {
                return Err("accepted Run contains a rejection reason".into());
            }
            record.plan = Some(plan_from_proto(
                value
                    .stored_plan
                    .ok_or("accepted Run is missing its stored plan")?,
            )?);
        }
        crate::HubRunState::CaptureStarting
        | crate::HubRunState::Capturing
        | crate::HubRunState::DeliveryPending
        | crate::HubRunState::CaptureEnded
        | crate::HubRunState::CaptureFailed
        | crate::HubRunState::CaptureInterrupted
        | crate::HubRunState::CancelRequested => {
            if value.stored_rejection != crate::protocol::RunPlanningReason::Unspecified as i32 {
                return Err("capture Run contains a contradictory rejection reason".into());
            }
            record.plan = Some(plan_from_proto(
                value
                    .stored_plan
                    .ok_or("capture Run is missing its accepted plan")?,
            )?);
        }
        crate::HubRunState::Rejected => {
            if value.stored_plan.is_some() {
                return Err("rejected Run contains a stored plan".into());
            }
            record.result_reason = Some(
                rejection_from_proto(value.stored_rejection)
                    .ok_or("rejected Run has no recognized reason")?,
            );
        }
        crate::HubRunState::Cancelled => {
            if value.stored_rejection != crate::protocol::RunPlanningReason::Unspecified as i32 {
                return Err("cancelled Run contains a contradictory rejection reason".into());
            }
            record.plan = value.stored_plan.map(plan_from_proto).transpose()?;
        }
        _ => return Err("Hub returned a non-acquirable Run state".into()),
    }
    Ok(Some(record))
}

pub fn decode_product_assignment(
    value: crate::protocol::AcquireAssignedRunResponse,
    expected_node_id: &str,
    expected_run_id: &str,
    node: &tw_core::NodeCapabilityModel,
) -> Result<Option<RunRecord>, String> {
    decode_product_assignment_with_selection(
        value,
        expected_node_id,
        expected_run_id,
        node,
        crate::RunControlSelection::legacy_v1(),
    )
}

pub fn decode_product_assignment_with_selection(
    value: crate::protocol::AcquireAssignedRunResponse,
    expected_node_id: &str,
    expected_run_id: &str,
    node: &tw_core::NodeCapabilityModel,
    selection: crate::RunControlSelection,
) -> Result<Option<RunRecord>, String> {
    decode_product_assignment_with_historical_model(
        value,
        expected_node_id,
        expected_run_id,
        node,
        false,
        selection,
    )
}

/// Decode an exact product Run for retained-delivery replay. The plan is
/// validated against the immutable capability snapshot accepted by the Hub,
/// not today's local declaration, which may legitimately have changed since
/// the original one-shot capture. This role never authorizes preparation or
/// execution; callers must keep replay on its separate code path.
pub fn decode_product_assignment_for_delivery_resume(
    value: crate::protocol::AcquireAssignedRunResponse,
    expected_node_id: &str,
    expected_run_id: &str,
    current_node: &tw_core::NodeCapabilityModel,
) -> Result<Option<RunRecord>, String> {
    decode_product_assignment_for_delivery_resume_with_selection(
        value,
        expected_node_id,
        expected_run_id,
        current_node,
        crate::RunControlSelection::legacy_v1(),
    )
}

pub fn decode_product_assignment_for_delivery_resume_with_selection(
    value: crate::protocol::AcquireAssignedRunResponse,
    expected_node_id: &str,
    expected_run_id: &str,
    current_node: &tw_core::NodeCapabilityModel,
    selection: crate::RunControlSelection,
) -> Result<Option<RunRecord>, String> {
    decode_product_assignment_with_historical_model(
        value,
        expected_node_id,
        expected_run_id,
        current_node,
        true,
        selection,
    )
}

fn decode_product_assignment_with_historical_model(
    value: crate::protocol::AcquireAssignedRunResponse,
    expected_node_id: &str,
    expected_run_id: &str,
    node: &tw_core::NodeCapabilityModel,
    replay_only: bool,
    selection: crate::RunControlSelection,
) -> Result<Option<RunRecord>, String> {
    if value.protocol_version != crate::HUB_NODE_PROTOCOL_VERSION
        || value.control_version != selection.version()
        || selection.version() != RUN_CONTROL_VERSION
    {
        return Err("invalid exact product Run acquisition".into());
    }
    decode_product_assignment_after_version_check(
        value,
        expected_node_id,
        expected_run_id,
        node,
        replay_only,
    )
}

#[cfg(test)]
const COHORT_FENCING_QUALIFICATION_CONTROL_VERSION: u32 = 2;

#[cfg(test)]
fn decode_product_assignment_for_delivery_resume_control2_qualification(
    value: crate::protocol::AcquireAssignedRunResponse,
    expected_node_id: &str,
    expected_run_id: &str,
    current_node: &tw_core::NodeCapabilityModel,
) -> Result<Option<RunRecord>, String> {
    if value.protocol_version != crate::HUB_NODE_PROTOCOL_VERSION
        || value.control_version != COHORT_FENCING_QUALIFICATION_CONTROL_VERSION
    {
        return Err("invalid exact product Run acquisition".into());
    }
    decode_product_assignment_after_version_check(
        value,
        expected_node_id,
        expected_run_id,
        current_node,
        true,
    )
}

fn decode_product_assignment_after_version_check(
    value: crate::protocol::AcquireAssignedRunResponse,
    expected_node_id: &str,
    expected_run_id: &str,
    node: &tw_core::NodeCapabilityModel,
    replay_only: bool,
) -> Result<Option<RunRecord>, String> {
    if !valid_id(expected_run_id, crate::MAX_RUN_ID_BYTES)
        || node.node_id.0 != expected_node_id
        || node.validate().is_err()
    {
        return Err("invalid exact product Run acquisition".into());
    }
    if !value.has_assignment {
        if !value.run_id.is_empty()
            || !value.node_id.is_empty()
            || !value.target_id.is_empty()
            || !value.assignment_fingerprint.is_empty()
            || !value.recipe_target.is_empty()
            || !value.requested_capabilities.is_empty()
            || value.string_bytes != 0
            || value.memory_bytes != 0
            || value.stack_frames != 0
            || value.timeout_seconds != 0
            || value.created_at_unix != 0
            || !value.state.is_empty()
            || value.stored_plan.is_some()
            || value.stored_rejection != crate::protocol::RunPlanningReason::Unspecified as i32
            || value.stored_terminal.is_some()
            || value.product_readiness_proof.is_some()
            || value.product_envelope_version != 0
            || !value.product_capture_request_json.is_empty()
            || !value.product_planning_identity_json.is_empty()
            || !value.product_execution_authorization_json.is_empty()
            || !value.product_accepted_node_model_json.is_empty()
        {
            return Err("empty exact Run response contains assignment data".into());
        }
        return Ok(None);
    }
    if value.node_id != expected_node_id
        || value.run_id != expected_run_id
        || value.target_id != PRODUCT_CAPTURE_TARGET_ID
        || value.recipe_target != PRODUCT_CAPTURE_TARGET_ID
        || !valid_digest(&value.assignment_fingerprint)
        || value.created_at_unix <= 0
        || value.product_envelope_version != 1
        || value.product_capture_request_json.is_empty()
        || value.product_capture_request_json.len() > 64 * 1024
        || value.product_planning_identity_json.len() > 16 * 1024
        || value.product_execution_authorization_json.len() > 16 * 1024
        || value.product_accepted_node_model_json.len() > MAX_PRODUCT_NODE_MODEL_ENVELOPE_BYTES
    {
        return Err("invalid bounded product Run envelope".into());
    }
    let request: CaptureRequest = serde_json::from_slice(&value.product_capture_request_json)
        .map_err(|_| "invalid product CaptureRequest envelope")?;
    if request.node_id() != expected_node_id {
        return Err("product Run request targets a different Node".into());
    }
    let expected_recipe = request.analysis_recipe()?;
    let mut recipe = AnalysisRecipe {
        target: value.recipe_target,
        requested_capabilities: value.requested_capabilities,
        string_bytes: value.string_bytes,
        memory_bytes: value.memory_bytes,
        stack_frames: value.stack_frames,
        timeout_seconds: value.timeout_seconds,
    };
    let received_capabilities = recipe.requested_capabilities.clone();
    recipe.requested_capabilities.sort();
    if recipe.requested_capabilities != received_capabilities || recipe != expected_recipe {
        return Err("product Run recipe differs from immutable request".into());
    }
    let status = serde_json::from_str::<crate::HubRunState>(&format!("\"{}\"", value.state))
        .map_err(|_| "unknown product Run state")?;
    let plan = value.stored_plan.map(plan_from_proto).transpose()?;
    let result_reason = rejection_from_proto(value.stored_rejection);
    let terminal_outcome = value
        .stored_terminal
        .map(|terminal| {
            crate::terminal_from_proto(
                terminal,
                &value.node_id,
                &value.run_id,
                &value.assignment_fingerprint,
            )
        })
        .transpose()?;
    let product_planning_identity = if value.product_planning_identity_json.is_empty() {
        None
    } else {
        Some(
            serde_json::from_slice::<ProductPlanningIdentity>(
                &value.product_planning_identity_json,
            )
            .map_err(|_| "invalid product planning identity envelope")?,
        )
    };
    let accepted_node_model = if value.product_accepted_node_model_json.is_empty() {
        None
    } else {
        let model = serde_json::from_slice::<tw_core::NodeCapabilityModel>(
            &value.product_accepted_node_model_json,
        )
        .map_err(|_| "invalid accepted Node capability snapshot envelope")?;
        if model.node_id.0 != expected_node_id || model.validate().is_err() {
            return Err("accepted Node capability snapshot has conflicting identity".into());
        }
        Some(model)
    };
    let execution_authorization = if value.product_execution_authorization_json.is_empty() {
        None
    } else {
        let authorization = serde_json::from_slice::<ProductExecutionAuthorization>(
            &value.product_execution_authorization_json,
        )
        .map_err(|_| "invalid product execution authorization envelope")?;
        authorization.validate()?;
        Some(authorization)
    };
    let record = RunRecord {
        run_id: value.run_id,
        node_id: value.node_id,
        target: TargetIntent {
            target_id: PRODUCT_CAPTURE_TARGET_ID.to_owned(),
        },
        recipe,
        capture_request: Some(request),
        execution_authorization,
        product_planning_identity,
        created_at_unix: value.created_at_unix,
        assignment_fingerprint: value.assignment_fingerprint,
        status,
        plan,
        result_reason,
        accepted_node_model,
        terminal_outcome,
        product_readiness_proof: value
            .product_readiness_proof
            .map(crate::product_readiness_proof_from_proto)
            .transpose()?,
        compatibility_marker: None,
    };
    if assignment_fingerprint(&record)? != record.assignment_fingerprint {
        return Err("product Run fingerprint does not match immutable request".into());
    }
    if record.plan.is_some() != record.accepted_node_model.is_some() {
        return Err("product Run has incomplete historical accepted-plan metadata".into());
    }
    match status {
        crate::HubRunState::Assigned => {
            if record.plan.is_some()
                || record.result_reason.is_some()
                || record.product_planning_identity.is_some()
                || record.execution_authorization.is_some()
                || record.terminal_outcome.is_some()
            {
                return Err("assigned product Run has contradictory result data".into());
            }
        }
        crate::HubRunState::Accepted => {
            let plan = record
                .plan
                .as_ref()
                .ok_or("accepted product Run has no plan")?;
            let identity = record
                .product_planning_identity
                .as_ref()
                .ok_or("accepted product Run has no planning identity")?;
            validate_product_accepted_plan(
                plan,
                record.capture_request.as_ref().unwrap(),
                identity,
                record.accepted_node_model.as_ref().unwrap(),
                expected_node_id,
            )?;
            if !replay_only {
                validate_product_accepted_plan(
                    plan,
                    record.capture_request.as_ref().unwrap(),
                    identity,
                    node,
                    expected_node_id,
                )?;
            }
            if record.result_reason.is_some() || record.terminal_outcome.is_some() {
                return Err("accepted product Run has contradictory result data".into());
            }
        }
        crate::HubRunState::Rejected => {
            if record.plan.is_some()
                || record.result_reason.is_none()
                || record.product_planning_identity.is_some()
                || record.execution_authorization.is_some()
                || record.terminal_outcome.is_some()
            {
                return Err("rejected product Run has contradictory result data".into());
            }
        }
        crate::HubRunState::Cancelled => {
            if record.result_reason.is_some()
                || record.plan.is_some() != record.product_planning_identity.is_some()
            {
                return Err("cancelled product Run has contradictory result data".into());
            }
            if let (Some(plan), Some(identity)) = (&record.plan, &record.product_planning_identity)
            {
                validate_product_accepted_plan(
                    plan,
                    record.capture_request.as_ref().unwrap(),
                    identity,
                    record.accepted_node_model.as_ref().unwrap(),
                    expected_node_id,
                )?;
                if !replay_only {
                    validate_product_accepted_plan(
                        plan,
                        record.capture_request.as_ref().unwrap(),
                        identity,
                        node,
                        expected_node_id,
                    )?;
                }
            }
        }
        crate::HubRunState::CaptureStarting
        | crate::HubRunState::Capturing
        | crate::HubRunState::DeliveryPending
        | crate::HubRunState::CaptureEnded
        | crate::HubRunState::CaptureFailed
        | crate::HubRunState::CaptureInterrupted
        | crate::HubRunState::CancelRequested => {
            let plan = record
                .plan
                .as_ref()
                .ok_or("claimed product Run has no plan")?;
            let identity = record
                .product_planning_identity
                .as_ref()
                .ok_or("claimed product Run has no planning identity")?;
            validate_product_accepted_plan(
                plan,
                record.capture_request.as_ref().unwrap(),
                identity,
                record.accepted_node_model.as_ref().unwrap(),
                expected_node_id,
            )?;
            if !replay_only {
                validate_product_accepted_plan(
                    plan,
                    record.capture_request.as_ref().unwrap(),
                    identity,
                    node,
                    expected_node_id,
                )?;
            }
            let authorization = record
                .execution_authorization
                .as_ref()
                .ok_or("claimed product Run has no owner execution authorization")?;
            if authorization.assignment_fingerprint != record.assignment_fingerprint
                || authorization.plan_sha256 != accepted_plan_sha256(plan)?
                || authorization.planning_identity_sha256 != identity.digest()?
            {
                return Err("product Run execution authorization binding is invalid".into());
            }
            if record.result_reason.is_some() {
                return Err("claimed product Run has a rejection reason".into());
            }
        }
        _ => return Err("unsupported product Run state".into()),
    }
    if let Some(authorization) = record.execution_authorization.as_ref() {
        let plan = record
            .plan
            .as_ref()
            .ok_or("authorized product Run has no plan")?;
        let identity = record
            .product_planning_identity
            .as_ref()
            .ok_or("authorized product Run has no planning identity")?;
        if authorization.assignment_fingerprint != record.assignment_fingerprint
            || authorization.plan_sha256 != accepted_plan_sha256(plan)?
            || authorization.planning_identity_sha256 != identity.digest()?
        {
            return Err("product Run execution authorization binding is invalid".into());
        }
    }
    Ok(Some(record))
}

pub(crate) fn rejection_from_proto(value: i32) -> Option<RejectionReason> {
    match crate::protocol::RunPlanningReason::try_from(value).ok()? {
        crate::protocol::RunPlanningReason::LocalPolicyMismatch => {
            Some(RejectionReason::LocalPolicyMismatch)
        }
        crate::protocol::RunPlanningReason::InvalidAssignment => {
            Some(RejectionReason::InvalidAssignment)
        }
        crate::protocol::RunPlanningReason::TargetSha256Mismatch => {
            Some(RejectionReason::TargetSha256Mismatch)
        }
        crate::protocol::RunPlanningReason::UnsupportedPlan => {
            Some(RejectionReason::UnsupportedPlan)
        }
        crate::protocol::RunPlanningReason::RuntimeUnavailable => {
            Some(RejectionReason::RuntimeUnavailable)
        }
        _ => None,
    }
}

pub fn validate_recipe(recipe: &AnalysisRecipe) -> Result<(), String> {
    if recipe.target == PRODUCT_CAPTURE_TARGET_ID {
        let limits = tw_core::CaptureBudgetProfile::BoundedObservationV1.limits();
        if recipe.requested_capabilities
            != vec!["calls.selected".to_owned(), "modules.lifecycle".to_owned()]
            || recipe.string_bytes != limits.string_bytes
            || recipe.memory_bytes != limits.memory_bytes
            || recipe.stack_frames != limits.stack_frames
            || recipe.timeout_seconds == 0
            || recipe.timeout_seconds > tw_core::capture_profile::MAX_PRODUCT_DURATION_SECONDS
        {
            return Err("invalid or unsupported bounded product Run recipe".into());
        }
        return Ok(());
    }
    let mut names = BTreeSet::new();
    if recipe.target != "dynamic_loading_linux_x86_64"
        || recipe.requested_capabilities.is_empty()
        || recipe.requested_capabilities.len() > tw_core::MAX_CAPTURE_PLAN_FEATURES
        || recipe.requested_capabilities.iter().any(|name| {
            !valid_id(name, tw_core::MAX_CAPTURE_PLAN_NAME_BYTES) || !names.insert(name)
        })
        || recipe
            .requested_capabilities
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        || recipe.string_bytes
            < tw_core::CaptureBudgetProfile::BoundedObservationV1
                .limits()
                .string_bytes
        || recipe.memory_bytes
            < tw_core::CaptureBudgetProfile::BoundedObservationV1
                .limits()
                .memory_bytes
        || recipe.stack_frames
            < tw_core::CaptureBudgetProfile::BoundedObservationV1
                .limits()
                .stack_frames
        || recipe.timeout_seconds == 0
        || recipe.string_bytes > tw_core::MAX_CAPTURE_PLAN_STRING_BYTES
        || recipe.memory_bytes > tw_core::MAX_CAPTURE_PLAN_MEMORY_BYTES
        || recipe.stack_frames > tw_core::MAX_CAPTURE_PLAN_STACK_FRAMES
        || recipe.timeout_seconds > tw_core::MAX_CAPTURE_PLAN_TIMEOUT_SECONDS
    {
        return Err("invalid or unsupported bounded Hub Run recipe".into());
    }
    Ok(())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_lowercase_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn is_valid_expected_target_sha256(value: &str) -> bool {
    valid_lowercase_digest(value)
}
fn valid_id(value: &str, max: usize) -> bool {
    !value.trim().is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn migrate_legacy_run_store(mut store: RunStore) -> Result<RunStore, String> {
    if store.schema_version != LEGACY_RUN_STORE_SCHEMA_VERSION {
        return Err("unsupported Hub Run-control store schema".into());
    }
    if store
        .runs
        .iter()
        .any(|run| run.compatibility_marker.is_some())
    {
        return Err("legacy Hub Run-control store contains a newer compatibility marker".into());
    }
    store.schema_version = RUN_STORE_SCHEMA_VERSION;
    for run in &mut store.runs {
        if run.capture_request.is_some()
            && run.product_readiness_proof.is_none()
            && run.terminal_outcome.as_ref().is_some_and(|outcome| {
                outcome.product_capture_proof.is_none()
                    && (outcome.outcome == CaptureOutcome::Succeeded || outcome.backend_ready)
            })
        {
            run.compatibility_marker = Some(RunCompatibilityMarker::HistoricalProductTerminalV1);
        }
    }
    store.validate()?;
    Ok(store)
}

fn read_store_path_with_provenance(
    path: &Path,
    hub_id: &str,
) -> Result<(RunStore, capacity::RunStoreReadProvenance), String> {
    identity_config::validate_owner_private_state_path(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            let store = persistence::read_run_store(path)?;
            let source_schema_version = store.schema_version;
            let (store, source, normalized_in_memory) = match store.schema_version {
                LEGACY_RUN_STORE_SCHEMA_VERSION => (
                    migrate_legacy_run_store(store)?,
                    capacity::RunStoreSource::LegacyNormalized,
                    true,
                ),
                RUN_STORE_SCHEMA_VERSION => {
                    store.validate()?;
                    (store, capacity::RunStoreSource::CurrentSchema, false)
                }
                _ => return Err("unsupported Hub Run-control store schema".into()),
            };
            if store.hub_id != hub_id {
                return Err("Hub Run-control state belongs to another Hub".into());
            }
            let provenance = capacity::RunStoreReadProvenance {
                source,
                source_schema_version: Some(source_schema_version),
                projected_schema_version: store.schema_version,
                normalized_in_memory,
            };
            Ok((store, provenance))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let store = RunStore::empty(hub_id);
            let provenance = capacity::RunStoreReadProvenance {
                source: capacity::RunStoreSource::Missing,
                source_schema_version: None,
                projected_schema_version: store.schema_version,
                normalized_in_memory: false,
            };
            Ok((store, provenance))
        }
        Err(_) => Err("cannot inspect Hub Run-control state".into()),
    }
}

fn read_store_path(path: &Path, hub_id: &str) -> Result<(RunStore, bool), String> {
    let (store, provenance) = read_store_path_with_provenance(path, hub_id)?;
    Ok((store, provenance.normalized_in_memory))
}

/// Read and normalize in memory while retaining provenance from the same read.
pub(crate) fn read_capacity_store(
    path: &Path,
    hub_id: &str,
) -> Result<(RunStore, capacity::RunStoreReadProvenance), String> {
    read_store_path_with_provenance(path, hub_id)
}

/// Validate startup Run state while the provisioning owner lock is held but
/// before owner acquisition advances persisted trust observation time.
pub(crate) fn validate_startup_store(path: &Path, hub_id: &str) -> Result<(), String> {
    read_store_path(path, hub_id).map(|_| ())
}

/// Read and validate a Run snapshot without persisting legacy migrations.
/// Used only by stopped-Hub review commands that must leave refusals byte-stable.
pub(crate) fn read_store_for_disable(path: &Path, hub_id: &str) -> Result<RunStore, String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => read_store_path(path, hub_id).map(|(store, _migrated)| store),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or("invalid Hub Run-control state path")?;
            match std::fs::symlink_metadata(parent) {
                Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                    Err("Hub Run-control state parent must be a real directory".into())
                }
                Ok(_) => {
                    identity_config::validate_owner_private_state_path(path)?;
                    Ok(RunStore::empty(hub_id))
                }
                Err(parent_error) if parent_error.kind() == std::io::ErrorKind::NotFound => {
                    let ancestor = parent
                        .parent()
                        .ok_or("invalid Hub Run-control state path")?;
                    let metadata = std::fs::symlink_metadata(ancestor)
                        .map_err(|_| "cannot inspect Hub Run-control state ancestor")?;
                    if metadata.file_type().is_symlink() || !metadata.is_dir() {
                        return Err(
                            "Hub Run-control state ancestor must be a real directory".into()
                        );
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::{MetadataExt, PermissionsExt};
                        if metadata.permissions().mode() & 0o077 != 0
                            || metadata.uid() != unsafe { libc::geteuid() }
                        {
                            return Err(
                                "Hub Run-control state ancestor is not owner-private".into()
                            );
                        }
                    }
                    Ok(RunStore::empty(hub_id))
                }
                Err(_) => Err("cannot inspect Hub Run-control state parent".into()),
            }
        }
        Err(_) => Err("cannot inspect Hub Run-control state".into()),
    }
}

/// Read an owner list-page snapshot without persisting legacy normalization.
pub(crate) fn read_list_page_store(path: &Path, hub_id: &str) -> Result<RunStore, String> {
    read_store_path(path, hub_id).map(|(store, _migrated)| store)
}

pub(crate) fn load(owner: &HubProvisioningOwner) -> Result<RunStore, String> {
    let (store, migrated) = read_store_path(&owner.run_state_path(), owner.hub_id())?;
    if migrated {
        save(owner, &store)?;
    }
    Ok(store)
}

pub(crate) fn save(owner: &HubProvisioningOwner, store: &RunStore) -> Result<(), String> {
    store.validate()?;
    let bytes = serde_json::to_vec(store).map_err(|_| "cannot encode Hub Run-control state")?;
    if bytes.len() > MAX_RUN_STORE_BYTES {
        return Err("Hub Run-control state exceeds its bounded file limit".into());
    }
    let _ = bytes;
    persistence::write_run_store_atomic(&owner.run_state_path(), store)
}

pub(crate) fn create_run(
    owner: &HubProvisioningOwner,
    node_id: String,
    target_id: String,
    recipe: AnalysisRecipe,
    now: i64,
) -> Result<RunRecord, String> {
    let mut store = load(owner)?;
    if store.runs.len() >= MAX_RUNS {
        return Err("Hub Run-control store is full; Runs are not evicted".into());
    }
    if !valid_id(&node_id, crate::MAX_NODE_ID_BYTES)
        || !valid_id(&target_id, MAX_TARGET_ID_BYTES)
        || now <= 0
    {
        return Err("invalid Hub Run assignment input".into());
    }
    if !owner.trusts_node(&node_id)? {
        return Err("selected Node is not in the Hub trust registry".into());
    }
    validate_recipe(&recipe)?;
    let run_id = new_run_id(&store)?;
    let mut record = RunRecord {
        run_id,
        node_id,
        target: TargetIntent { target_id },
        recipe,
        capture_request: None,
        execution_authorization: None,
        product_planning_identity: None,
        created_at_unix: now,
        assignment_fingerprint: String::new(),
        status: crate::HubRunState::Created,
        plan: None,
        result_reason: None,
        accepted_node_model: None,
        terminal_outcome: None,
        product_readiness_proof: None,
        compatibility_marker: None,
    };
    record.assignment_fingerprint = assignment_fingerprint(&record)?;
    store.runs.push(record.clone());
    save(owner, &store)?;
    Ok(record)
}

pub(crate) fn create_product_run(
    owner: &HubProvisioningOwner,
    request: CaptureRequest,
    now: i64,
) -> Result<RunRecord, String> {
    request.validate()?;
    if now <= 0 || !owner.trusts_node(request.node_id())? {
        return Err("selected Node is not in the Hub trust registry".into());
    }
    let recipe = request.analysis_recipe()?;
    let mut store = load(owner)?;
    if store.runs.len() >= MAX_RUNS {
        return Err("Hub Run-control store is full; Runs are not evicted".into());
    }
    let run_id = new_run_id(&store)?;
    let mut record = RunRecord {
        run_id,
        node_id: request.node_id().to_owned(),
        target: TargetIntent {
            target_id: PRODUCT_CAPTURE_TARGET_ID.to_owned(),
        },
        recipe,
        capture_request: Some(request),
        execution_authorization: None,
        product_planning_identity: None,
        created_at_unix: now,
        assignment_fingerprint: String::new(),
        status: crate::HubRunState::Created,
        plan: None,
        result_reason: None,
        accepted_node_model: None,
        terminal_outcome: None,
        product_readiness_proof: None,
        compatibility_marker: None,
    };
    record.assignment_fingerprint = assignment_fingerprint(&record)?;
    store.runs.push(record.clone());
    save(owner, &store)?;
    Ok(record)
}

pub(crate) fn assign(owner: &HubProvisioningOwner, run_id: &str) -> Result<RunRecord, String> {
    let mut store = load(owner)?;
    let record = store
        .runs
        .iter_mut()
        .find(|record| record.run_id == run_id)
        .ok_or("Hub Run does not exist")?;
    if record.status == crate::HubRunState::Assigned {
        return Ok(record.clone());
    }
    record.status = crate::transition_run(record.status, crate::HubRunState::Assigned)
        .map_err(str::to_owned)?;
    let result = record.clone();
    save(owner, &store)?;
    Ok(result)
}

fn new_run_id(store: &RunStore) -> Result<String, String> {
    for _ in 0..8 {
        let mut bytes = [0u8; 16];
        rand::rngs::OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| "operating-system random source unavailable")?;
        let id = format!(
            "run-{}",
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        if !store.runs.iter().any(|run| run.run_id == id) {
            return Ok(id);
        }
    }
    Err("cannot allocate unique Hub Run ID".into())
}

pub(crate) fn list(owner: &HubProvisioningOwner) -> Result<Vec<RunRecord>, String> {
    Ok(load(owner)?.runs)
}

pub(crate) fn cancel(owner: &HubProvisioningOwner, run_id: &str) -> Result<RunRecord, String> {
    let mut store = load(owner)?;
    let record = store
        .runs
        .iter_mut()
        .find(|record| record.run_id == run_id)
        .ok_or("Hub Run does not exist")?;
    if matches!(
        record.status,
        crate::HubRunState::Created | crate::HubRunState::Assigned | crate::HubRunState::Accepted
    ) {
        record.status = crate::transition_run(record.status, crate::HubRunState::Cancelled)
            .map_err(str::to_owned)?;
    } else if matches!(
        record.status,
        crate::HubRunState::CaptureStarting
            | crate::HubRunState::Capturing
            | crate::HubRunState::DeliveryPending
    ) {
        record.status = crate::transition_run(record.status, crate::HubRunState::CancelRequested)
            .map_err(str::to_owned)?;
    } else if record.status != crate::HubRunState::Cancelled {
        return Err("Hub Run can no longer be cancelled".into());
    }
    let result = record.clone();
    save(owner, &store)?;
    Ok(result)
}

pub(crate) fn find_assignment(
    owner: &HubProvisioningOwner,
    node_id: &str,
) -> Result<Option<RunRecord>, String> {
    let runs = load(owner)?.runs;
    let selected = runs
        .iter()
        .find(|run| {
            run.node_id == node_id
                && run.capture_request.is_none()
                && run.status == crate::HubRunState::Assigned
        })
        .cloned()
        .or_else(|| {
            runs.iter()
                .rev()
                .find(|run| {
                    run.node_id == node_id
                        && run.capture_request.is_none()
                        && matches!(
                            run.status,
                            crate::HubRunState::Accepted
                                | crate::HubRunState::Rejected
                                | crate::HubRunState::CaptureStarting
                                | crate::HubRunState::Capturing
                                | crate::HubRunState::DeliveryPending
                                | crate::HubRunState::CaptureEnded
                                | crate::HubRunState::CaptureFailed
                                | crate::HubRunState::CaptureInterrupted
                                | crate::HubRunState::CancelRequested
                        )
                })
                .cloned()
        });
    Ok(selected)
}

pub(crate) fn find_assignment_by_id(
    owner: &HubProvisioningOwner,
    node_id: &str,
    run_id: &str,
) -> Result<Option<RunRecord>, String> {
    let run = load(owner)?
        .runs
        .into_iter()
        .find(|run| run.run_id == run_id && run.node_id == node_id);
    Ok(run)
}

fn accepted_plan_sha256(plan: &EffectiveCapturePlan) -> Result<String, String> {
    let bytes = serde_json::to_vec(plan).map_err(|_| "cannot serialize accepted capture plan")?;
    Ok(tw_core::sha256_hex(&bytes))
}

pub fn accepted_plan_digest(plan: &EffectiveCapturePlan) -> Result<String, String> {
    accepted_plan_sha256(plan)
}

pub fn validate_product_plan_binding(
    plan: &EffectiveCapturePlan,
    request: &CaptureRequest,
    identity: &ProductPlanningIdentity,
    node: &tw_core::NodeCapabilityModel,
) -> Result<(), String> {
    validate_product_accepted_plan(plan, request, identity, node, request.node_id())
}

pub(crate) fn authorize_product_execution(
    owner: &HubProvisioningOwner,
    run_id: &str,
    now: i64,
) -> Result<RunRecord, String> {
    let mut store = load(owner)?;
    let record = store
        .runs
        .iter_mut()
        .find(|record| record.run_id == run_id)
        .ok_or("Hub Run does not exist")?;
    if record.capture_request.is_none() || record.result_reason.is_some() || now <= 0 {
        return Err("product Run is not eligible for owner execution authorization".into());
    }
    let plan = record
        .plan
        .as_ref()
        .ok_or("product Run has no accepted effective plan")?;
    let expected = ProductExecutionAuthorization {
        schema_version: ProductExecutionAuthorization::VERSION,
        assignment_fingerprint: record.assignment_fingerprint.clone(),
        plan_sha256: accepted_plan_sha256(plan)?,
        planning_identity_sha256: record
            .product_planning_identity
            .as_ref()
            .ok_or("product Run has no accepted target planning identity")?
            .digest()?,
        authorized_at_unix: now,
    };
    if let Some(existing) = &record.execution_authorization {
        if existing.assignment_fingerprint == expected.assignment_fingerprint
            && existing.plan_sha256 == expected.plan_sha256
            && existing.planning_identity_sha256 == expected.planning_identity_sha256
        {
            return Ok(record.clone());
        }
        return Err("product Run execution authorization conflicts with its accepted plan".into());
    }
    if record.status != crate::HubRunState::Accepted
        || !product_plan_enables_required_features(plan)
    {
        return Err("product Run is not eligible for owner execution authorization".into());
    }
    record.execution_authorization = Some(expected);
    let result = record.clone();
    save(owner, &store)?;
    Ok(result)
}

fn product_plan_enables_required_features(plan: &EffectiveCapturePlan) -> bool {
    let required = ["calls.selected", "modules.lifecycle"];
    plan.enabled_capabilities.len() == required.len()
        && required.iter().all(|name| {
            plan.enabled_capabilities
                .iter()
                .any(|enabled| enabled == name)
        })
        && plan.unavailable_capabilities.is_empty()
}

pub(crate) fn record_result(
    owner: &HubProvisioningOwner,
    node_id: &str,
    run_id: &str,
    fingerprint: &str,
    node: &tw_core::NodeCapabilityModel,
    result: Result<EffectiveCapturePlan, RejectionReason>,
) -> Result<RunRecord, String> {
    if load(owner)?
        .runs
        .iter()
        .any(|record| record.run_id == run_id && record.capture_request.is_some())
    {
        return Err("product planning result requires its verified planning identity".into());
    }
    record_result_inner(owner, node_id, run_id, fingerprint, node, result, None)
}

pub(crate) fn record_product_result(
    owner: &HubProvisioningOwner,
    node_id: &str,
    run_id: &str,
    fingerprint: &str,
    node: &tw_core::NodeCapabilityModel,
    result: Result<EffectiveCapturePlan, RejectionReason>,
    identity: Option<ProductPlanningIdentity>,
) -> Result<RunRecord, String> {
    if load(owner)?
        .runs
        .iter()
        .all(|record| record.run_id != run_id || record.capture_request.is_none())
    {
        return Err("product planning result targeted a legacy Hub Run".into());
    }
    record_result_inner(owner, node_id, run_id, fingerprint, node, result, identity)
}

fn record_result_inner(
    owner: &HubProvisioningOwner,
    node_id: &str,
    run_id: &str,
    fingerprint: &str,
    node: &tw_core::NodeCapabilityModel,
    result: Result<EffectiveCapturePlan, RejectionReason>,
    identity: Option<ProductPlanningIdentity>,
) -> Result<RunRecord, String> {
    let mut store = load(owner)?;
    let record = store
        .runs
        .iter_mut()
        .find(|record| record.run_id == run_id)
        .ok_or("Hub Run does not exist")?;
    if record.node_id != node_id || record.assignment_fingerprint != fingerprint {
        return Err("Hub Run assignment identity conflict".into());
    }
    if record.capture_request.is_some() != identity.is_some() && result.is_ok() {
        return Err("product planning result lacks its immutable Node planning identity".into());
    }
    match (&record.status, &result) {
        (crate::HubRunState::Cancelled, _) => {
            return Err("Hub Run was cancelled before planning acceptance".into())
        }
        (crate::HubRunState::Accepted, Ok(plan))
            if record.plan.as_ref() == Some(plan)
                && record.product_planning_identity == identity =>
        {
            return Ok(record.clone())
        }
        (crate::HubRunState::Rejected, Err(reason)) if record.result_reason == Some(*reason) => {
            return Ok(record.clone())
        }
        (crate::HubRunState::Assigned, _) => {}
        _ => return Err("Hub Run already has a conflicting terminal result".into()),
    }
    match result {
        Ok(plan) => {
            if let Some(request) = &record.capture_request {
                let product_identity = identity
                    .as_ref()
                    .ok_or("product planning result has no Node planning identity")?;
                validate_product_accepted_plan(
                    &plan,
                    request,
                    product_identity,
                    node,
                    &record.node_id,
                )?;
                let encoded = serde_json::to_vec(node)
                    .map_err(|_| "cannot encode accepted Node capability snapshot".to_owned())?;
                if encoded.len() > MAX_PRODUCT_NODE_MODEL_ENVELOPE_BYTES {
                    return Err("accepted Node capability snapshot exceeds its bound".to_owned());
                }
            } else {
                if identity.is_some() {
                    return Err("legacy planning result contains product identity".into());
                }
                validate_accepted_plan(
                    &plan,
                    &record.recipe,
                    node,
                    &record.node_id,
                    &record.target.target_id,
                )?;
            }
            record.status = crate::transition_run(record.status, crate::HubRunState::Accepted)
                .map_err(str::to_owned)?;
            record.plan = Some(plan);
            record.result_reason = None;
            record.accepted_node_model = Some(node.clone());
            record.product_planning_identity = identity;
        }
        Err(reason) => {
            record.status = crate::transition_run(record.status, crate::HubRunState::Rejected)
                .map_err(str::to_owned)?;
            record.plan = None;
            record.result_reason = Some(reason);
            record.accepted_node_model = None;
            record.product_planning_identity = None;
        }
    }
    let result = record.clone();
    save(owner, &store)?;
    Ok(result)
}

/// Persist the one-shot execution claim before the Node starts its backend.
/// A repeated claim is deliberately not an authorization to launch again.
pub(crate) fn claim_capture(
    owner: &HubProvisioningOwner,
    node_id: &str,
    run_id: &str,
    fingerprint: &str,
) -> Result<RunRecord, String> {
    let mut store = load(owner)?;
    let record = store
        .runs
        .iter_mut()
        .find(|record| record.run_id == run_id)
        .ok_or("Hub Run does not exist")?;
    if record.node_id != node_id || record.assignment_fingerprint != fingerprint {
        return Err("Hub Run capture claim conflicts with immutable assignment".into());
    }
    if record.status != crate::HubRunState::Accepted
        || record.plan.is_none()
        || record.accepted_node_model.is_none()
        || (record.capture_request.is_some() && record.execution_authorization.is_none())
        || record
            .plan
            .as_ref()
            .is_some_and(|plan| plan.enabled_capabilities.is_empty())
    {
        return Err("Hub Run is not eligible for a one-shot capture claim".into());
    }
    record.status = crate::transition_run(record.status, crate::HubRunState::CaptureStarting)
        .map_err(str::to_owned)?;
    let result = record.clone();
    save(owner, &store)?;
    Ok(result)
}

pub(crate) fn validate_capture_identity(
    owner: &HubProvisioningOwner,
    node_id: &str,
    run_id: &str,
    fingerprint: &str,
) -> Result<RunRecord, String> {
    let record = load(owner)?
        .runs
        .into_iter()
        .find(|record| record.run_id == run_id)
        .ok_or("Hub Run does not exist")?;
    if record.node_id != node_id || record.assignment_fingerprint != fingerprint {
        return Err("Hub Run capture identity conflicts with immutable assignment".into());
    }
    Ok(record)
}

pub(crate) fn report_capture_state(
    owner: &HubProvisioningOwner,
    node_id: &str,
    run_id: &str,
    fingerprint: &str,
    next: crate::HubRunState,
) -> Result<RunRecord, String> {
    report_capture_state_with_product_readiness(owner, node_id, run_id, fingerprint, next, None)
}

pub(crate) fn report_capture_state_with_product_readiness(
    owner: &HubProvisioningOwner,
    node_id: &str,
    run_id: &str,
    fingerprint: &str,
    next: crate::HubRunState,
    readiness: Option<tw_core::ManagedProductReadinessProof>,
) -> Result<RunRecord, String> {
    if !matches!(
        next,
        crate::HubRunState::Capturing
            | crate::HubRunState::DeliveryPending
            | crate::HubRunState::CaptureEnded
            | crate::HubRunState::CaptureFailed
            | crate::HubRunState::CaptureInterrupted
            | crate::HubRunState::Cancelled
    ) {
        return Err("invalid Hub capture lifecycle state".into());
    }
    let mut store = load(owner)?;
    let record = store
        .runs
        .iter_mut()
        .find(|record| record.run_id == run_id)
        .ok_or("Hub Run does not exist")?;
    if record.node_id != node_id || record.assignment_fingerprint != fingerprint {
        return Err("Hub Run capture report conflicts with immutable assignment".into());
    }
    if readiness.is_some() && next != crate::HubRunState::Capturing {
        return Err("product readiness proof is valid only with BackendReady".into());
    }
    if next == crate::HubRunState::Capturing && record.capture_request.is_some() {
        let readiness = readiness
            .as_ref()
            .ok_or("product BackendReady lacks durable target and observation proof")?;
        readiness.validate()?;
        let expected_target_sha256 = record
            .plan
            .as_ref()
            .and_then(|plan| plan.capture_truth.as_ref())
            .and_then(|truth| truth.target_sha256.as_deref())
            .ok_or("product BackendReady has no accepted target identity")?;
        if !expected_target_sha256.eq_ignore_ascii_case(&readiness.target_binding.target_sha256)
            || record
                .product_readiness_proof
                .as_ref()
                .is_some_and(|accepted| accepted != readiness)
        {
            return Err("product readiness proof conflicts with accepted Run truth".into());
        }
    }
    if next == crate::HubRunState::DeliveryPending
        && record.capture_request.is_some()
        && record.product_readiness_proof.is_none()
    {
        return Err("product DeliveryPending lacks durable readiness proof".into());
    }
    if record.status == crate::HubRunState::CancelRequested && next != crate::HubRunState::Cancelled
    {
        return Err("pending cancellation dominates late capture lifecycle progress".into());
    }
    if record.terminal_outcome.is_some() && record.status != next {
        return Err("managed capture terminal outcome is immutable".into());
    }
    if record.status == next {
        if let Some(readiness) = readiness {
            if record.product_readiness_proof.as_ref() != Some(&readiness) {
                return Err("product BackendReady retry conflicts with durable proof".into());
            }
        }
        return Ok(record.clone());
    }
    if let Some(readiness) = readiness {
        record.product_readiness_proof = Some(readiness);
    }
    record.status = crate::transition_run(record.status, next).map_err(str::to_owned)?;
    let result = record.clone();
    save(owner, &store)?;
    Ok(result)
}

/// Compare-and-set the first durable managed capture terminal result.  A
/// terminal result is bound to the one-shot assignment and is never rewritten
/// by recovery or a late adapter report.
pub(crate) fn report_terminal_outcome(
    owner: &HubProvisioningOwner,
    node_id: &str,
    run_id: &str,
    fingerprint: &str,
    mut outcome: CaptureTerminalOutcome,
) -> Result<RunRecord, String> {
    outcome.node_id = outcome.node_id.trim().to_owned();
    outcome.run_id = outcome.run_id.trim().to_owned();
    outcome.validate()?;
    if outcome.node_id != node_id || outcome.run_id != run_id {
        return Err("managed capture terminal outcome identity conflicts with request".into());
    }
    if outcome.assignment_fingerprint != fingerprint {
        return Err("managed capture terminal outcome assignment conflicts with request".into());
    }
    let mut store = load(owner)?;
    let record = store
        .runs
        .iter_mut()
        .find(|record| record.run_id == run_id)
        .ok_or("Hub Run does not exist")?;
    if record.node_id != node_id || record.assignment_fingerprint != fingerprint {
        return Err("Hub Run terminal report conflicts with immutable assignment".into());
    }
    if record.capture_request.is_none() && outcome.product_capture_proof.is_some() {
        return Err("generic capture cannot persist product terminal proof".into());
    }
    if record.capture_request.is_some()
        && (outcome.outcome == CaptureOutcome::Succeeded || outcome.backend_ready)
        && outcome.product_capture_proof.is_none()
    {
        return Err("product terminal lacks durable target and observation proof".into());
    }
    if record.capture_request.is_some()
        && (record.product_readiness_proof.is_some() != outcome.backend_ready)
    {
        return Err("product terminal readiness conflicts with durable Run checkpoint".into());
    }
    if let Some(proof) = &outcome.product_capture_proof {
        let plan_target_sha256 = record
            .plan
            .as_ref()
            .and_then(|plan| plan.capture_truth.as_ref())
            .and_then(|truth| truth.target_sha256.as_deref())
            .ok_or("product terminal proof has no accepted target identity")?;
        if !plan_target_sha256.eq_ignore_ascii_case(&proof.target_binding.target_sha256)
            || (outcome.backend_ready && proof.observation_epoch.is_none())
            || record
                .product_readiness_proof
                .as_ref()
                .is_some_and(|readiness| {
                    proof.target_binding != readiness.target_binding
                        || proof.observation_epoch.as_ref() != Some(&readiness.observation_epoch)
                })
        {
            return Err("product terminal proof conflicts with accepted Run truth".into());
        }
    }
    if let Some(existing) = &record.terminal_outcome {
        if existing == &outcome {
            return Ok(record.clone());
        }
        return Err("managed capture terminal outcome conflicts with its immutable result".into());
    }
    let target_state = match outcome.outcome {
        CaptureOutcome::Succeeded => crate::HubRunState::CaptureEnded,
        CaptureOutcome::Failed => crate::HubRunState::CaptureFailed,
        CaptureOutcome::Cancelled => {
            if record.status != crate::HubRunState::CancelRequested {
                return Err("capture cancellation requires an authoritative cancel request".into());
            }
            crate::HubRunState::Cancelled
        }
        CaptureOutcome::Interrupted => crate::HubRunState::CaptureInterrupted,
    };
    if record.status == crate::HubRunState::CancelRequested {
        let truthful_cleanup_failure = outcome.outcome == CaptureOutcome::Failed
            && outcome.classification == CaptureFailureClass::Cleanup
            && outcome.source == CaptureFailureSource::Target
            && !outcome.cleanup_confirmed;
        if outcome.outcome != CaptureOutcome::Cancelled && !truthful_cleanup_failure {
            return Err("pending cancellation dominates a late capture terminal result".into());
        }
    }
    if record.status != target_state
        && !matches!(
            record.status,
            crate::HubRunState::CaptureStarting
                | crate::HubRunState::Capturing
                | crate::HubRunState::DeliveryPending
                | crate::HubRunState::CaptureEnded
                | crate::HubRunState::CaptureFailed
                | crate::HubRunState::CaptureInterrupted
                | crate::HubRunState::CancelRequested
                | crate::HubRunState::Cancelled
        )
    {
        return Err("Hub Run is not in a reportable one-shot capture state".into());
    }
    if record.status != target_state {
        record.status =
            crate::transition_run(record.status, target_state).map_err(str::to_owned)?;
    }
    record.terminal_outcome = Some(outcome);
    let result = record.clone();
    save(owner, &store)?;
    Ok(result)
}

fn capability_status_to_proto(value: tw_core::CapabilityStatus) -> i32 {
    match value {
        tw_core::CapabilityStatus::Available => crate::protocol::CapabilityStatus::Available as i32,
        tw_core::CapabilityStatus::Unavailable => {
            crate::protocol::CapabilityStatus::Unavailable as i32
        }
        tw_core::CapabilityStatus::Unsupported => {
            crate::protocol::CapabilityStatus::Unsupported as i32
        }
    }
}

fn capability_status_from_proto(value: i32) -> Result<tw_core::CapabilityStatus, String> {
    match crate::protocol::CapabilityStatus::try_from(value).ok() {
        Some(crate::protocol::CapabilityStatus::Available) => {
            Ok(tw_core::CapabilityStatus::Available)
        }
        Some(crate::protocol::CapabilityStatus::Unavailable) => {
            Ok(tw_core::CapabilityStatus::Unavailable)
        }
        Some(crate::protocol::CapabilityStatus::Unsupported) => {
            Ok(tw_core::CapabilityStatus::Unsupported)
        }
        _ => Err("invalid node capability status in capture plan".to_owned()),
    }
}

pub fn plan_to_proto(plan: &EffectiveCapturePlan) -> crate::protocol::EffectiveCapturePlanResult {
    use crate::protocol as p;
    let truth = plan.capture_truth.as_ref().expect("detailed plans only");
    p::EffectiveCapturePlanResult {
        truth_version: truth.schema_version,
        adapter_kind: string_enum(&truth.adapter_kind),
        adapter_version: truth.adapter_version.clone(),
        collector_version: truth.collector_version.clone(),
        collector_sha256: truth.collector_sha256.clone(),
        node_platform: string_enum(&truth.node_platform),
        node_architecture: truth.node_architecture.clone(),
        target_platform: truth
            .target_platform
            .as_ref()
            .map(string_enum)
            .unwrap_or_default(),
        target_architecture: truth.target_architecture.clone().unwrap_or_default(),
        target_sha256: truth.target_sha256.clone().unwrap_or_default(),
        runtime_version: truth.runtime_version.clone().unwrap_or_default(),
        target_mode: string_enum(&truth.target_mode),
        requested_limits: Some(limits_to_proto(&truth.requested_limits)),
        effective_limits: Some(limits_to_proto(&truth.effective_limits)),
        features: truth
            .features
            .iter()
            .map(|f| p::CapturePlanFeatureResult {
                name: f.name.clone(),
                requested: f.requested,
                sensor_supported: f.sensor_supported,
                available: f.available,
                enabled: f.enabled,
                reason: f.reason.as_ref().map(reason_to_string).unwrap_or_default(),
            })
            .collect(),
        layers: truth
            .layers
            .iter()
            .map(|l| p::CapturePlanLayerResult {
                layer: match l.layer {
                    tw_core::CapturePlanLayer::Node => 1,
                    tw_core::CapturePlanLayer::Adapter => 2,
                    tw_core::CapturePlanLayer::Interpreter => 3,
                    tw_core::CapturePlanLayer::Runtime => 4,
                    tw_core::CapturePlanLayer::AdapterAsset => 5,
                    tw_core::CapturePlanLayer::CollectorAsset => 6,
                    tw_core::CapturePlanLayer::Target => 7,
                    tw_core::CapturePlanLayer::Sensor => 8,
                },
                available: l.available,
                reason: l.reason.as_ref().map(reason_to_string).unwrap_or_default(),
            })
            .collect(),
        reasons: truth.reasons.iter().map(reason_to_string).collect(),
        node_capability_requirements: truth
            .node_capability_requirements
            .iter()
            .map(|requirement| p::CaptureNodeCapabilityTruthResult {
                name: requirement.name.clone(),
                has_declared_status: requirement.declared_status.is_some(),
                declared_status: requirement
                    .declared_status
                    .map(capability_status_to_proto)
                    .unwrap_or_default(),
                has_observed_status: requirement.observed_status.is_some(),
                observed_status: requirement
                    .observed_status
                    .map(capability_status_to_proto)
                    .unwrap_or_default(),
                available: requirement.available,
                reason: requirement
                    .reason
                    .as_ref()
                    .map(reason_to_string)
                    .unwrap_or_default(),
            })
            .collect(),
        sensor_activation_configurable: truth.sensor_activation_configurable,
        runtime_hook_readiness_established: truth.runtime_hook_readiness_established,
        execution_ready: truth.execution_ready,
        requested_capabilities: plan.requested_capabilities.clone(),
        enabled_capabilities: plan.enabled_capabilities.clone(),
        unavailable_capabilities: plan.unavailable_capabilities.clone(),
    }
}

pub(crate) fn plan_from_proto(
    value: crate::protocol::EffectiveCapturePlanResult,
) -> Result<EffectiveCapturePlan, String> {
    if value.adapter_kind.len() > 16
        || value.adapter_version.len() > tw_core::MAX_CAPTURE_PLAN_NAME_BYTES
        || value.collector_version.len() > tw_core::MAX_CAPTURE_PLAN_NAME_BYTES
        || value.collector_sha256.len() > 64
        || value.node_platform.len() > 16
        || value.node_architecture.len() > tw_core::MAX_CAPTURE_PLAN_NAME_BYTES
        || value.target_platform.len() > 16
        || value.target_architecture.len() > tw_core::MAX_CAPTURE_PLAN_NAME_BYTES
        || value.target_sha256.len() > 64
        || value.runtime_version.len() > tw_core::MAX_CAPTURE_PLAN_NAME_BYTES
        || value.target_mode.len() > 16
        || value.features.len() > tw_core::MAX_CAPTURE_PLAN_FEATURES
        || value.layers.len() != tw_core::MAX_CAPTURE_PLAN_LAYERS
        || value.node_capability_requirements.len() > 1
        || value
            .node_capability_requirements
            .iter()
            .any(|requirement| {
                requirement.name.len() > tw_core::MAX_CAPTURE_PLAN_NAME_BYTES
                    || requirement.reason.len() > 64
            })
        || value.reasons.len() > tw_core::MAX_CAPTURE_PLAN_LAYERS
        || value.requested_capabilities.len() > tw_core::MAX_CAPTURE_PLAN_FEATURES
        || value.enabled_capabilities.len() > tw_core::MAX_CAPTURE_PLAN_FEATURES
        || value.unavailable_capabilities.len() > tw_core::MAX_CAPTURE_PLAN_FEATURES
        || value
            .features
            .iter()
            .any(|f| f.name.len() > tw_core::MAX_CAPTURE_PLAN_NAME_BYTES || f.reason.len() > 64)
        || value.reasons.iter().any(|r| r.len() > 64)
        || value.layers.iter().any(|l| l.reason.len() > 64)
    {
        return Err("effective capture plan exceeds wire field limits".into());
    }
    let parse_reason = |s: &str| {
        serde_json::from_str::<tw_core::CapturePlanReason>(&format!("\"{s}\""))
            .map_err(|_| "unknown capture-plan reason".to_owned())
    };
    let adapter_kind: tw_core::CaptureAdapterKind = parse_enum(&value.adapter_kind)?;
    let node_platform: tw_core::NodePlatform = parse_enum(&value.node_platform)?;
    let target_platform = if value.target_platform.is_empty() {
        None
    } else {
        Some(parse_enum::<tw_core::NodePlatform>(&value.target_platform)?)
    };
    let target_metadata = target_platform.is_some();
    let target_architecture =
        (!value.target_architecture.is_empty()).then_some(value.target_architecture);
    let target_sha256 = (!value.target_sha256.is_empty()).then_some(value.target_sha256);
    let runtime_version = (!value.runtime_version.is_empty()).then_some(value.runtime_version);
    let target_mode: tw_core::CaptureTargetMode = parse_enum(&value.target_mode)?;
    let requested_limits =
        limits_from_proto(value.requested_limits.ok_or("missing requested limits")?);
    let effective_limits =
        limits_from_proto(value.effective_limits.ok_or("missing effective limits")?);
    let features = value
        .features
        .into_iter()
        .map(|f| {
            Ok(tw_core::CaptureFeatureTruth {
                name: f.name,
                requested: f.requested,
                sensor_supported: f.sensor_supported,
                available: f.available,
                enabled: f.enabled,
                reason: (!f.reason.is_empty())
                    .then(|| parse_reason(&f.reason))
                    .transpose()?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let layers = value
        .layers
        .into_iter()
        .map(|l| {
            let layer = match l.layer {
                1 => tw_core::CapturePlanLayer::Node,
                2 => tw_core::CapturePlanLayer::Adapter,
                3 => tw_core::CapturePlanLayer::Interpreter,
                4 => tw_core::CapturePlanLayer::Runtime,
                5 => tw_core::CapturePlanLayer::AdapterAsset,
                6 => tw_core::CapturePlanLayer::CollectorAsset,
                7 => tw_core::CapturePlanLayer::Target,
                8 => tw_core::CapturePlanLayer::Sensor,
                _ => return Err("unknown capture-plan layer".to_owned()),
            };
            Ok(tw_core::CaptureLayerTruth {
                layer,
                available: l.available,
                reason: (!l.reason.is_empty())
                    .then(|| parse_reason(&l.reason))
                    .transpose()?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let reasons = value
        .reasons
        .iter()
        .map(|s| parse_reason(s))
        .collect::<Result<Vec<_>, _>>()?;
    let node_capability_requirements = value
        .node_capability_requirements
        .into_iter()
        .map(|requirement| {
            let declared_status = if requirement.has_declared_status {
                Some(capability_status_from_proto(requirement.declared_status)?)
            } else if requirement.declared_status == 0 {
                None
            } else {
                return Err("unspecified node capability declaration has a value".to_owned());
            };
            let observed_status = if requirement.has_observed_status {
                Some(capability_status_from_proto(requirement.observed_status)?)
            } else if requirement.observed_status == 0 {
                None
            } else {
                return Err("unspecified node capability observation has a value".to_owned());
            };
            Ok(tw_core::CaptureNodeCapabilityTruth {
                name: requirement.name,
                declared_status,
                observed_status,
                available: requirement.available,
                reason: (!requirement.reason.is_empty())
                    .then(|| parse_reason(&requirement.reason))
                    .transpose()?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let truth = tw_core::CapturePlanTruth {
        schema_version: value.truth_version,
        adapter_kind,
        adapter_version: value.adapter_version,
        collector_version: value.collector_version,
        collector_sha256: value.collector_sha256,
        node_platform,
        node_architecture: value.node_architecture,
        target_platform,
        target_architecture,
        target_sha256,
        runtime_version,
        target_mode,
        budget_profile: tw_core::CaptureBudgetProfile::BoundedObservationV1,
        requested_limits: requested_limits.clone(),
        effective_limits: effective_limits.clone(),
        features,
        layers,
        node_capability_requirements,
        sensor_activation_configurable: value.sensor_activation_configurable,
        runtime_hook_readiness_established: value.runtime_hook_readiness_established,
        execution_ready: value.execution_ready,
        reasons,
    };
    if target_metadata != truth.target_architecture.is_some()
        || target_metadata != truth.target_sha256.is_some()
    {
        return Err("inconsistent target identity metadata".into());
    }
    let plan = EffectiveCapturePlan {
        requested_capabilities: value.requested_capabilities,
        enabled_capabilities: value.enabled_capabilities,
        unavailable_capabilities: value.unavailable_capabilities,
        string_bytes: effective_limits.string_bytes,
        memory_bytes: effective_limits.memory_bytes,
        stack_frames: effective_limits.stack_frames,
        timeout_seconds: effective_limits.timeout_seconds,
        capture_truth: Some(truth),
    };
    plan.validate()
        .map_err(|_| "invalid bounded capture plan")?;
    Ok(plan)
}

fn string_enum(value: &impl Serialize) -> String {
    serde_json::to_value(value)
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}
fn reason_to_string(value: &tw_core::CapturePlanReason) -> String {
    string_enum(value)
}
fn parse_enum<T: serde::de::DeserializeOwned>(value: &str) -> Result<T, String> {
    serde_json::from_str(&format!("\"{value}\""))
        .map_err(|_| "unknown capture-plan enum".to_owned())
}
fn limits_to_proto(l: &tw_core::CapturePlanLimits) -> crate::protocol::PlanningLimits {
    crate::protocol::PlanningLimits {
        string_bytes: l.string_bytes,
        memory_bytes: l.memory_bytes,
        stack_frames: l.stack_frames,
        timeout_seconds: l.timeout_seconds,
    }
}
fn limits_from_proto(l: crate::protocol::PlanningLimits) -> tw_core::CapturePlanLimits {
    tw_core::CapturePlanLimits {
        string_bytes: l.string_bytes,
        memory_bytes: l.memory_bytes,
        stack_frames: l.stack_frames,
        timeout_seconds: l.timeout_seconds,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    mod capacity_projection;
    #[cfg(unix)]
    mod capacity_qualification;

    #[cfg(unix)]
    fn codec_fixture_directory(label: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tw-run-cache-codec-{label}-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        root
    }

    #[cfg(unix)]
    fn codec_product_identity_fixture(request: &CaptureRequest) -> ProductPlanningIdentity {
        // Ordinary serialized metadata only; no target is opened or prepared.
        let mut identity = ProductPlanningIdentity {
            schema_version: ProductPlanningIdentity::VERSION,
            profile_name: request.profile().name().to_owned(),
            profile_version: request.profile().version(),
            profile_definition_sha256: request.profile().definition_sha256().to_owned(),
            target_sha256: "a".repeat(64),
            descriptor_sha256: "b".repeat(64),
            elf_type: crate::target_preparation::PreparedElfType::EtDynPie,
            object: serde_json::from_value(serde_json::json!({
                "device": 1,
                "inode": 2,
                "size": 4096,
                "mode": 0o100700,
                "uid": 1000,
                "mtime_seconds": 1_800_000_000,
                "mtime_nanoseconds": 0,
                "ctime_seconds": 1_800_000_000,
                "ctime_nanoseconds": 0
            }))
            .unwrap(),
            bridge_sha256: "c".repeat(64),
            sensor_sha256: "d".repeat(64),
        };
        #[derive(Serialize)]
        struct DescriptorPayload<'a> {
            schema_version: u32,
            profile: &'a tw_core::capture_profile::SelectedCallsProfile,
            target: &'a tw_core::capture_profile::ProductTargetSpec,
            target_sha256: &'a str,
            elf_type: crate::target_preparation::PreparedElfType,
            object: &'a crate::target_preparation::TargetObjectMetadata,
            export_existence: crate::target_preparation::ExportExistence,
            hook_readiness: crate::target_preparation::HookReadiness,
        }
        let mut descriptor = b"TraceWeaver TargetDescriptor v1\0".to_vec();
        descriptor.extend(
            serde_json::to_vec(&DescriptorPayload {
                schema_version: crate::target_preparation::TARGET_DESCRIPTOR_VERSION,
                profile: request.profile(),
                target: request.target(),
                target_sha256: &identity.target_sha256,
                elf_type: identity.elf_type,
                object: &identity.object,
                export_existence: crate::target_preparation::ExportExistence::Unverified,
                hook_readiness: crate::target_preparation::HookReadiness::Unverified,
            })
            .unwrap(),
        );
        identity.descriptor_sha256 = tw_core::sha256_hex(&descriptor);
        identity.validate(request).unwrap();
        identity
    }

    #[cfg(unix)]
    #[test]
    fn owner_run_list_page_read_preserves_current_and_legacy_bytes() {
        let root = codec_fixture_directory("owner-page");
        let path = root.join("run-control.json");
        let legacy_path = root.join("legacy-run-control.json");
        let mut store = RunStore::empty("hub-page-read");
        let request = product_request(
            "node-test",
            "/ordinary-fixture/selected-call",
            "selected_function",
            vec![],
            Some(30),
        );
        let identity = codec_product_identity_fixture(&request);
        let mut accepted = product_record(request.clone());
        accepted.status = crate::HubRunState::Accepted;
        accepted.plan = Some(product_plan_fixture(&request, &identity));
        accepted.accepted_node_model = Some(product_model());
        accepted.product_planning_identity = Some(identity);
        store.runs = vec![record(), accepted];
        store.validate().unwrap();
        persistence::write_run_store_atomic(&path, &store).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(read_list_page_store(&path, "hub-page-read").unwrap(), store);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);

        let mut legacy = RunStore::empty("hub-page-read");
        legacy.runs = vec![record()];
        legacy.schema_version = LEGACY_RUN_STORE_SCHEMA_VERSION;
        identity_config::write_replace_atomic(&legacy_path, &legacy).unwrap();
        let legacy_bytes = std::fs::read(&legacy_path).unwrap();
        let normalized = read_list_page_store(&legacy_path, "hub-page-read").unwrap();
        legacy.schema_version = RUN_STORE_SCHEMA_VERSION;
        assert_eq!(normalized, legacy);
        assert_eq!(std::fs::read(&legacy_path).unwrap(), legacy_bytes);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn dedicated_run_store_codec_preserves_legacy_bytes_and_records() {
        let root = codec_fixture_directory("hub");
        let path = root.join("run-control.json");
        let legacy_path = root.join("legacy-run-control.json");
        let mut store = RunStore::empty("hub-codec");
        persistence::write_run_store_atomic(&path, &store).unwrap();
        assert_eq!(persistence::read_run_store(&path).unwrap(), store);

        let request = product_request(
            "node-test",
            "/ordinary-fixture/selected-call",
            "selected_function",
            vec!["literal argument".into()],
            Some(30),
        );
        let identity = codec_product_identity_fixture(&request);
        let mut accepted = product_record(request.clone());
        accepted.status = crate::HubRunState::Accepted;
        accepted.plan = Some(product_plan_fixture(&request, &identity));
        accepted.accepted_node_model = Some(product_model());
        accepted.product_planning_identity = Some(identity.clone());
        accepted.execution_authorization = Some(ProductExecutionAuthorization {
            schema_version: ProductExecutionAuthorization::VERSION,
            assignment_fingerprint: accepted.assignment_fingerprint.clone(),
            plan_sha256: accepted_plan_digest(accepted.plan.as_ref().unwrap()).unwrap(),
            planning_identity_sha256: identity.digest().unwrap(),
            authorized_at_unix: 1_800_000_001,
        });
        let mut rejected = record();
        rejected.run_id = "run-codec-rejected".into();
        rejected.assignment_fingerprint = assignment_fingerprint(&rejected).unwrap();
        rejected.status = crate::HubRunState::Rejected;
        rejected.result_reason = Some(RejectionReason::RuntimeUnavailable);
        store.runs = vec![record(), accepted, rejected];
        store.validate().unwrap();

        identity_config::write_replace_atomic(&legacy_path, &store).unwrap();
        let legacy_bytes = std::fs::read(&legacy_path).unwrap();
        persistence::write_run_store_atomic(&path, &store).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), legacy_bytes);
        assert_eq!(legacy_bytes, serde_json::to_vec_pretty(&store).unwrap());
        assert_eq!(persistence::read_run_store(&path).unwrap(), store);
        assert_eq!(
            identity_config::read_bounded_json::<RunStore>(&path, "Hub Run-control state").unwrap(),
            store
        );
        assert_eq!(std::fs::read(&legacy_path).unwrap(), legacy_bytes);
        assert_eq!(store.schema_version, 2);
        assert_eq!(MAX_RUNS, 32);
        assert_eq!(MAX_RUN_STORE_BYTES, 262_144);
        assert_eq!(identity_config::MAX_STATE_FILE_BYTES, 262_144);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn dedicated_node_cache_codec_preserves_legacy_bytes_and_results() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let root = codec_fixture_directory("node");
        let mut config = identity_config::NodeConfig::for_initialization().unwrap();
        config.node_id = "node-test".into();
        config.spool_directory = Some(root.join("spool"));
        let request = product_request(
            "node-test",
            "/ordinary-fixture/selected-call",
            "selected_function",
            vec![],
            Some(30),
        );
        let identity = codec_product_identity_fixture(&request);
        let accepted = CachedPlanningResult {
            run_id: "run-cache-accepted".into(),
            assignment_fingerprint: "e".repeat(64),
            result: Ok(product_plan_fixture(&request, &identity)),
            product_planning_identity: Some(identity),
        };
        let rejected = CachedPlanningResult {
            run_id: "run-cache-rejected".into(),
            assignment_fingerprint: "f".repeat(64),
            result: Err(RejectionReason::LocalPolicyMismatch),
            product_planning_identity: None,
        };
        assert_eq!(
            cached_result(&config, &accepted.run_id, &accepted.assignment_fingerprint).unwrap(),
            None
        );
        let lock_path = root.join("spool").join("run-planning-cache.lock");
        assert!(!lock_path.exists());
        save_cached_result(&config, accepted.clone()).unwrap();
        let lock = std::fs::metadata(&lock_path).unwrap();
        assert!(lock.is_file());
        assert_eq!(lock.permissions().mode() & 0o777, 0o600);
        assert_eq!(lock.uid(), std::fs::metadata(&root).unwrap().uid());
        save_cached_result(&config, rejected.clone()).unwrap();
        let path = node_cache_path(&config).unwrap();
        let cache = persistence::read_node_planning_cache(&path).unwrap();
        validate_cache(&cache, &config.node_id).unwrap();
        assert_eq!(cache.schema_version, 1);
        assert_eq!(cache.node_id, config.node_id);
        assert_eq!(cache.results, vec![accepted.clone(), rejected.clone()]);
        let legacy_path = root.join("legacy-planning-cache.json");
        identity_config::write_replace_atomic(&legacy_path, &cache).unwrap();
        let legacy_bytes = std::fs::read(&legacy_path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), legacy_bytes);
        assert_eq!(legacy_bytes, serde_json::to_vec_pretty(&cache).unwrap());
        assert_eq!(
            cached_result(&config, &accepted.run_id, &accepted.assignment_fingerprint).unwrap(),
            Some(accepted.clone())
        );
        assert_eq!(
            cached_result(&config, &rejected.run_id, &rejected.assignment_fingerprint).unwrap(),
            Some(rejected)
        );
        save_cached_result(&config, accepted.clone()).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), legacy_bytes);
        assert_eq!(std::fs::read(&legacy_path).unwrap(), legacy_bytes);
        let current_lock = std::fs::metadata(&lock_path).unwrap();
        assert_eq!(
            (current_lock.dev(), current_lock.ino()),
            (lock.dev(), lock.ino())
        );

        let mut other = config.clone();
        other.spool_directory = Some(root.join("other-spool"));
        save_cached_result(&other, accepted.clone()).unwrap();
        assert_eq!(
            cached_result(&other, &accepted.run_id, &accepted.assignment_fingerprint).unwrap(),
            Some(accepted)
        );
        assert_eq!(std::fs::read(&path).unwrap(), legacy_bytes);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn read_only_product_runtime_policy_path_does_not_create_missing_parent() {
        use std::os::unix::fs::PermissionsExt;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tw-runtime-policy-read-only-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let missing_parent = root.join("missing").join("spool");
        let mut config = identity_config::NodeConfig::for_initialization().unwrap();
        config.spool_directory = Some(missing_parent.clone());

        let error = node_product_runtime_policy_path_read_only(&config).unwrap_err();
        assert!(error.contains("state directory is missing"));
        assert!(!root.join("missing").exists());

        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    fn compile_sample_export(directory: &Path, target_name: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let source = directory.join("sample-target.c");
        let target = directory.join(target_name);
        std::fs::write(
            &source,
            r#"#include <stdint.h>

__attribute__((visibility("default"), noinline))
uint32_t sample_export(uint64_t value) {
    return (uint32_t)(value ^ (value >> 32));
}

int main(void) {
    return 0;
}
"#,
        )
        .unwrap();
        let output = std::process::Command::new("cc")
            .args(["-fPIE", "-pie", "-rdynamic"])
            .arg(&source)
            .arg("-o")
            .arg(&target)
            .output()
            .expect("cc is needed to compile the selected-call test target");
        assert!(
            output.status.success(),
            "cc failed to compile the selected-call test target: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        target
    }

    fn recipe() -> AnalysisRecipe {
        AnalysisRecipe {
            target: "dynamic_loading_linux_x86_64".into(),
            requested_capabilities: vec!["unknown.feature".into()],
            string_bytes: 4096,
            memory_bytes: 1024,
            stack_frames: 16,
            timeout_seconds: 600,
        }
    }

    fn record() -> RunRecord {
        let mut run = RunRecord {
            run_id: "run-test-001".into(),
            node_id: "node-test".into(),
            target: TargetIntent {
                target_id: "dynamic_loading_linux_x86_64".into(),
            },
            recipe: recipe(),
            capture_request: None,
            execution_authorization: None,
            product_planning_identity: None,
            created_at_unix: 1_800_000_000,
            assignment_fingerprint: String::new(),
            status: crate::HubRunState::Created,
            plan: None,
            result_reason: None,
            accepted_node_model: None,
            terminal_outcome: None,
            product_readiness_proof: None,
            compatibility_marker: None,
        };
        run.assignment_fingerprint = assignment_fingerprint(&run).unwrap();
        run
    }

    fn product_request(
        node_id: &str,
        path: &str,
        export: &str,
        arguments: Vec<String>,
        duration: Option<u32>,
    ) -> CaptureRequest {
        let target = tw_core::capture_profile::ProductTargetSpec::new(
            path.to_owned(),
            export.to_owned(),
            arguments,
            duration,
        )
        .unwrap();
        CaptureRequest::builtin(node_id.to_owned(), target).unwrap()
    }

    fn product_record(request: CaptureRequest) -> RunRecord {
        let recipe = request.analysis_recipe().unwrap();
        let mut run = RunRecord {
            run_id: "run-product-test".into(),
            node_id: request.node_id().to_owned(),
            target: TargetIntent {
                target_id: PRODUCT_CAPTURE_TARGET_ID.to_owned(),
            },
            recipe,
            capture_request: Some(request),
            execution_authorization: None,
            product_planning_identity: None,
            created_at_unix: 1_800_000_000,
            assignment_fingerprint: String::new(),
            status: crate::HubRunState::Created,
            plan: None,
            result_reason: None,
            accepted_node_model: None,
            terminal_outcome: None,
            product_readiness_proof: None,
            compatibility_marker: None,
        };
        run.assignment_fingerprint = assignment_fingerprint(&run).unwrap();
        run
    }

    fn product_model() -> tw_core::NodeCapabilityModel {
        let mut model = model();
        model.capture_capabilities = [
            "calls.selected",
            "modules.lifecycle",
            tw_core::NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS,
        ]
        .into_iter()
        .map(|name| tw_core::NodeCapability {
            name: name.to_owned(),
            status: tw_core::CapabilityStatus::Available,
            detail: None,
        })
        .collect();
        model
    }

    fn product_plan_fixture(
        request: &CaptureRequest,
        identity: &ProductPlanningIdentity,
    ) -> EffectiveCapturePlan {
        let budget = tw_core::CaptureBudgetProfile::BoundedObservationV1.limits();
        let timeout_seconds = request.target().duration_seconds();
        let limits = tw_core::CapturePlanLimits {
            string_bytes: budget.string_bytes,
            memory_bytes: budget.memory_bytes,
            stack_frames: budget.stack_frames,
            timeout_seconds,
        };
        let layers = [
            tw_core::CapturePlanLayer::Node,
            tw_core::CapturePlanLayer::Adapter,
            tw_core::CapturePlanLayer::Interpreter,
            tw_core::CapturePlanLayer::Runtime,
            tw_core::CapturePlanLayer::AdapterAsset,
            tw_core::CapturePlanLayer::CollectorAsset,
            tw_core::CapturePlanLayer::Target,
            tw_core::CapturePlanLayer::Sensor,
        ]
        .into_iter()
        .map(|layer| tw_core::CaptureLayerTruth {
            layer,
            available: true,
            reason: None,
        })
        .collect();
        let features = ["calls.selected", "modules.lifecycle"]
            .into_iter()
            .map(|name| tw_core::CaptureFeatureTruth {
                name: name.to_owned(),
                requested: true,
                sensor_supported: true,
                available: true,
                enabled: true,
                reason: None,
            })
            .collect();
        let truth = tw_core::CapturePlanTruth {
            schema_version: tw_core::CAPTURE_PLAN_TRUTH_VERSION,
            adapter_kind: tw_core::CaptureAdapterKind::Frida,
            adapter_version: "frida-adapter-v1".into(),
            collector_version: "sensor-v1".into(),
            collector_sha256: identity.sensor_sha256.clone(),
            node_platform: tw_core::NodePlatform::Linux,
            node_architecture: "x86_64".into(),
            target_platform: Some(tw_core::NodePlatform::Linux),
            target_architecture: Some("x86_64".into()),
            target_sha256: Some(identity.target_sha256.clone()),
            runtime_version: Some("17.17.0".into()),
            target_mode: tw_core::CaptureTargetMode::Spawn,
            budget_profile: tw_core::CaptureBudgetProfile::BoundedObservationV1,
            requested_limits: limits.clone(),
            effective_limits: limits.clone(),
            features,
            layers,
            node_capability_requirements: vec![tw_core::CaptureNodeCapabilityTruth {
                name: tw_core::NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS.into(),
                declared_status: Some(tw_core::CapabilityStatus::Available),
                observed_status: Some(tw_core::CapabilityStatus::Available),
                available: true,
                reason: None,
            }],
            sensor_activation_configurable: true,
            runtime_hook_readiness_established: false,
            execution_ready: false,
            reasons: vec![tw_core::CapturePlanReason::RuntimeHookReadinessUnproven],
        };
        EffectiveCapturePlan {
            requested_capabilities: vec!["calls.selected".into(), "modules.lifecycle".into()],
            enabled_capabilities: vec!["calls.selected".into(), "modules.lifecycle".into()],
            unavailable_capabilities: Vec::new(),
            string_bytes: limits.string_bytes,
            memory_bytes: limits.memory_bytes,
            stack_frames: limits.stack_frames,
            timeout_seconds: limits.timeout_seconds,
            capture_truth: Some(truth),
        }
    }

    #[cfg(unix)]
    fn product_model_fixture_total_bytes(root: &Path) -> u64 {
        use std::os::unix::fs::PermissionsExt;

        fn visit(path: &Path, total: &mut u64) {
            let metadata = std::fs::symlink_metadata(path).unwrap();
            assert!(
                !metadata.file_type().is_symlink(),
                "fixture contains a symlink"
            );
            let mode = metadata.permissions().mode() & 0o777;
            if metadata.is_dir() {
                assert_eq!(mode, 0o700, "fixture directory must remain private");
                for entry in std::fs::read_dir(path).unwrap() {
                    visit(&entry.unwrap().path(), total);
                }
            } else {
                assert!(metadata.is_file(), "fixture contains a non-regular file");
                assert_eq!(mode, 0o600, "fixture file must remain private");
                *total = total.checked_add(metadata.len()).unwrap();
            }
        }

        let mut total = 0;
        visit(root, &mut total);
        assert!(
            total <= (16 * 1024 * 1024) / 3,
            "fixture scratch exceeds per-case packet share"
        );
        total
    }

    #[cfg(unix)]
    fn product_model_envelope_hub_fixture(label: &str) -> (PathBuf, HubProvisioningOwner) {
        use std::os::unix::fs::PermissionsExt;

        let root = codec_fixture_directory(&format!("product-model-{label}"));
        assert_eq!(
            std::fs::metadata(&root).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(product_model_fixture_total_bytes(&root), 0);

        let config = root.join("hub.json");
        let mut options = crate::managed_pki::HubInitOptions::loopback(config.clone());
        options.enrollment_listen_address = Some("127.0.0.1:7444".parse().unwrap());
        crate::managed_pki::initialize_hub(&options, "r18-disposable-fixture-passphrase").unwrap();
        let owner = HubProvisioningOwner::acquire(&config, 1_800_000_000).unwrap();
        crate::enrollment_control::ensure_private_directory(
            owner.run_state_path().parent().unwrap(),
        )
        .unwrap();
        product_model_fixture_total_bytes(&root);
        (root, owner)
    }

    #[cfg(unix)]
    #[test]
    fn product_model_envelope_refusal_preserves_assigned_store() {
        use std::os::unix::fs::PermissionsExt;

        let (root, owner) = product_model_envelope_hub_fixture("refusal");
        let request = product_request(
            "node-test",
            "/ordinary-fixture/selected-call",
            "selected_function",
            vec![],
            Some(30),
        );
        let identity = codec_product_identity_fixture(&request);
        let plan = product_plan_fixture(&request, &identity);
        let mut oversized_model = product_model();
        for index in 0..33 {
            oversized_model
                .environment_capabilities
                .push(tw_core::NodeCapability {
                    name: format!("r18.unused.environment.{index}"),
                    status: tw_core::CapabilityStatus::Unsupported,
                    detail: Some("u".repeat(512)),
                });
        }
        let model_bytes = serde_json::to_vec(&oversized_model).unwrap();
        assert!(model_bytes.len() > MAX_PRODUCT_NODE_MODEL_ENVELOPE_BYTES);
        assert!(model_bytes.len() <= 64 * 1024);
        assert!(
            oversized_model.capture_capabilities.len()
                + oversized_model.environment_capabilities.len()
                <= 64
        );
        oversized_model.validate().unwrap();
        validate_product_accepted_plan(&plan, &request, &identity, &oversized_model, "node-test")
            .unwrap();

        let mut assigned = product_record(request.clone());
        assigned.status = crate::HubRunState::Assigned;
        assigned.assignment_fingerprint = assignment_fingerprint(&assigned).unwrap();
        let mut assigned_store = RunStore::empty(owner.hub_id());
        assigned_store.runs.push(assigned.clone());
        assigned_store.validate().unwrap();
        save(&owner, &assigned_store).unwrap();
        let store_path = owner.run_state_path();
        let before_bytes = std::fs::read(&store_path).unwrap();
        assert_eq!(
            before_bytes,
            serde_json::to_vec_pretty(&assigned_store).unwrap()
        );
        assert!(before_bytes.len() < 256 * 1024);
        assert_eq!(
            std::fs::metadata(&store_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let before_sha256 = tw_core::sha256_hex(&before_bytes);

        let mut prospective = assigned_store.clone();
        prospective.runs[0].status = crate::HubRunState::Accepted;
        prospective.runs[0].plan = Some(plan.clone());
        prospective.runs[0].accepted_node_model = Some(oversized_model.clone());
        prospective.runs[0].product_planning_identity = Some(identity.clone());
        prospective.validate().unwrap();
        let candidate_store_bytes = serde_json::to_vec_pretty(&prospective).unwrap();
        assert!(candidate_store_bytes.len() < 256 * 1024);
        assert!(
            product_model_fixture_total_bytes(&root)
                + model_bytes.len() as u64
                + candidate_store_bytes.len() as u64
                <= (16 * 1024 * 1024) / 3
        );

        let error = record_product_result(
            &owner,
            "node-test",
            &assigned.run_id,
            &assigned.assignment_fingerprint,
            &oversized_model,
            Ok(plan),
            Some(identity),
        )
        .unwrap_err();
        assert_eq!(error, "accepted Node capability snapshot exceeds its bound");
        let after_bytes = std::fs::read(&store_path).unwrap();
        assert_eq!(after_bytes, before_bytes);
        assert_eq!(tw_core::sha256_hex(&after_bytes), before_sha256);
        let loaded = load(&owner).unwrap();
        assert_eq!(loaded, assigned_store);
        assert_eq!(loaded.runs[0].status, crate::HubRunState::Assigned);
        product_model_fixture_total_bytes(&root);
        println!(
            "case=product_model_envelope_refusal_preserves_assigned_store model_json_bytes={} candidate_run_store_json_bytes={} unchanged_run_store_bytes={} unchanged_sha256=true",
            model_bytes.len(),
            candidate_store_bytes.len(),
            after_bytes.len()
        );

        drop(owner);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn product_model_envelope_valid_acceptance_round_trips() {
        let (root, owner) = product_model_envelope_hub_fixture("positive");
        let request = product_request(
            "node-test",
            "/ordinary-fixture/selected-call",
            "selected_function",
            vec![],
            Some(30),
        );
        let identity = codec_product_identity_fixture(&request);
        let plan = product_plan_fixture(&request, &identity);
        let accepted_model = product_model();
        let model_bytes = serde_json::to_vec(&accepted_model).unwrap();
        assert!(model_bytes.len() < 4 * 1024);
        assert!(model_bytes.len() < MAX_PRODUCT_NODE_MODEL_ENVELOPE_BYTES);
        accepted_model.validate().unwrap();
        validate_product_accepted_plan(&plan, &request, &identity, &accepted_model, "node-test")
            .unwrap();

        let mut assigned = product_record(request.clone());
        assigned.status = crate::HubRunState::Assigned;
        assigned.assignment_fingerprint = assignment_fingerprint(&assigned).unwrap();
        let mut assigned_store = RunStore::empty(owner.hub_id());
        assigned_store.runs.push(assigned.clone());
        assigned_store.validate().unwrap();
        save(&owner, &assigned_store).unwrap();

        let accepted = record_product_result(
            &owner,
            "node-test",
            &assigned.run_id,
            &assigned.assignment_fingerprint,
            &accepted_model,
            Ok(plan.clone()),
            Some(identity.clone()),
        )
        .unwrap();
        assert_eq!(accepted.status, crate::HubRunState::Accepted);
        assert_eq!(accepted.plan, Some(plan.clone()));
        assert_eq!(accepted.accepted_node_model, Some(accepted_model.clone()));
        assert_eq!(accepted.product_planning_identity, Some(identity.clone()));

        let loaded = load(&owner).unwrap();
        assert_eq!(loaded.runs, vec![accepted.clone()]);
        assert_eq!(loaded.runs[0].plan, Some(plan));
        assert_eq!(loaded.runs[0].accepted_node_model, Some(accepted_model));
        assert_eq!(loaded.runs[0].product_planning_identity, Some(identity));
        let stored_model_bytes =
            serde_json::to_vec(loaded.runs[0].accepted_node_model.as_ref().unwrap()).unwrap();
        assert!(stored_model_bytes.len() <= MAX_PRODUCT_NODE_MODEL_ENVELOPE_BYTES);
        let store_bytes = std::fs::read(owner.run_state_path()).unwrap();
        assert_eq!(store_bytes, serde_json::to_vec_pretty(&loaded).unwrap());
        assert!(store_bytes.len() < 256 * 1024);
        assert!(
            product_model_fixture_total_bytes(&root)
                + stored_model_bytes.len() as u64
                + store_bytes.len() as u64
                <= (16 * 1024 * 1024) / 3
        );
        println!(
            "case=product_model_envelope_valid_acceptance_round_trips model_json_bytes={} run_store_json_bytes={}",
            stored_model_bytes.len(),
            store_bytes.len()
        );

        drop(owner);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn product_model_envelope_identical_retry_preserves_accepted_snapshot() {
        let (root, owner) = product_model_envelope_hub_fixture("identical-retry");
        let request = product_request(
            "node-test",
            "/ordinary-fixture/selected-call",
            "selected_function",
            vec![],
            Some(30),
        );
        let identity = codec_product_identity_fixture(&request);
        let plan = product_plan_fixture(&request, &identity);
        let stored_model = product_model();
        assert!(serde_json::to_vec(&stored_model).unwrap().len() < 4 * 1024);
        let mut retry_model = product_model();
        for index in 0..33 {
            retry_model
                .environment_capabilities
                .push(tw_core::NodeCapability {
                    name: format!("r18.unused.environment.{index}"),
                    status: tw_core::CapabilityStatus::Unsupported,
                    detail: Some("u".repeat(512)),
                });
        }
        let retry_model_bytes = serde_json::to_vec(&retry_model).unwrap();
        assert!(retry_model_bytes.len() > MAX_PRODUCT_NODE_MODEL_ENVELOPE_BYTES);
        assert!(retry_model_bytes.len() <= 64 * 1024);
        assert!(
            retry_model.capture_capabilities.len() + retry_model.environment_capabilities.len()
                <= 64
        );
        retry_model.validate().unwrap();
        validate_product_accepted_plan(&plan, &request, &identity, &retry_model, "node-test")
            .unwrap();

        let mut accepted = product_record(request.clone());
        accepted.status = crate::HubRunState::Accepted;
        accepted.assignment_fingerprint = assignment_fingerprint(&accepted).unwrap();
        accepted.plan = Some(plan.clone());
        accepted.accepted_node_model = Some(stored_model.clone());
        accepted.product_planning_identity = Some(identity.clone());
        let mut accepted_store = RunStore::empty(owner.hub_id());
        accepted_store.runs.push(accepted.clone());
        accepted_store.validate().unwrap();
        save(&owner, &accepted_store).unwrap();
        let store_path = owner.run_state_path();
        let before_bytes = std::fs::read(&store_path).unwrap();
        assert_eq!(
            before_bytes,
            serde_json::to_vec_pretty(&accepted_store).unwrap()
        );
        assert!(before_bytes.len() < 256 * 1024);
        let before_sha256 = tw_core::sha256_hex(&before_bytes);
        assert!(
            product_model_fixture_total_bytes(&root)
                + retry_model_bytes.len() as u64
                + before_bytes.len() as u64
                <= (16 * 1024 * 1024) / 3
        );

        let retried = record_product_result(
            &owner,
            "node-test",
            &accepted.run_id,
            &accepted.assignment_fingerprint,
            &retry_model,
            Ok(plan.clone()),
            Some(identity.clone()),
        )
        .unwrap();
        assert_eq!(retried, accepted);
        assert_eq!(retried.accepted_node_model, Some(stored_model.clone()));
        assert_eq!(retried.plan, Some(plan));
        assert_eq!(retried.product_planning_identity, Some(identity));
        let after_bytes = std::fs::read(&store_path).unwrap();
        assert_eq!(after_bytes, before_bytes);
        assert_eq!(tw_core::sha256_hex(&after_bytes), before_sha256);
        let loaded = load(&owner).unwrap();
        assert_eq!(loaded, accepted_store);
        assert_eq!(loaded.runs[0].accepted_node_model, Some(stored_model));
        assert_eq!(loaded.runs[0].plan, retried.plan);
        assert_eq!(
            loaded.runs[0].product_planning_identity,
            retried.product_planning_identity
        );
        product_model_fixture_total_bytes(&root);
        println!(
            "case=product_model_envelope_identical_retry_preserves_accepted_snapshot retry_model_json_bytes={} unchanged_run_store_bytes={} unchanged_sha256=true",
            retry_model_bytes.len(),
            after_bytes.len()
        );

        drop(owner);
        std::fs::remove_dir_all(&root).unwrap();
    }

    fn prepared_product_identity(request: &CaptureRequest) -> ProductPlanningIdentity {
        let profile = request.profile();
        let prepared =
            crate::target_preparation::prepare_target(profile, request.target()).unwrap();
        ProductPlanningIdentity::from_prepared(request, &prepared, "a".repeat(64), "b".repeat(64))
            .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn persisted_product_terminal_proof_requires_accepted_epoch_and_exact_target() {
        use std::os::unix::fs::PermissionsExt;
        use tw_core as c;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tw-product-terminal-proof-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let executable = compile_sample_export(&root, "selected-target");
        let request = product_request(
            "node-test",
            &executable.to_string_lossy(),
            "sample_export",
            vec![],
            None,
        );
        let identity = prepared_product_identity(&request);
        let mut run = product_record(request.clone());
        run.status = crate::HubRunState::CaptureEnded;
        run.plan = Some(product_plan_fixture(&request, &identity));
        run.accepted_node_model = Some(product_model());
        run.product_planning_identity = Some(identity.clone());
        let proof = c::ManagedProductCaptureProof {
            schema_version: c::ManagedProductCaptureProof::VERSION,
            target_binding: c::ManagedProductTargetBindingProof {
                pid: 4242,
                ppid: 12,
                start_time: 9876,
                target_sha256: identity.target_sha256.clone(),
                binding_token_sha256: "b".repeat(64),
            },
            observation_epoch: Some(c::ManagedProductObservationEpochProof {
                binding_token_sha256: "b".repeat(64),
                epoch_token_sha256: "c".repeat(64),
                sensor_ack_sha256: "d".repeat(64),
                accepted_before_resume: true,
            }),
            observation_epoch_unavailable_reason: None,
            terminal_status: Some(c::ManagedLinuxPidfdStatusProof {
                schema_version: 1,
                state: c::ManagedLinuxPidfdStatusState::Known,
                provenance: c::ManagedLinuxPidfdStatusProvenance::ObservedBeforeCleanupIntent,
                authority: c::ManagedLinuxPidfdAuthority::PidfdGetInfo,
                pidfd_binding: c::ManagedLinuxPidfdBinding::ExactTarget,
                pid: 4242,
                ppid: 12,
                start_time: 9876,
                pollin_observed: true,
                pollhup_observed: true,
                query_count: 2,
                queries_stable: true,
                requested_mask: 1 << 3,
                query_categories: vec![
                    c::ManagedLinuxPidfdQueryCategory::Ok,
                    c::ManagedLinuxPidfdQueryCategory::Ok,
                ],
                returned_masks: vec![Some(1 << 3), Some(1 << 3)],
                raw_statuses: vec![Some(37 << 8), Some(37 << 8)],
                kind: Some(c::ManagedLinuxPidfdStatusKind::Exited),
                exit_code: Some(37),
                signal: None,
                core_dumped: None,
                unavailable_reason: None,
            }),
            terminal_status_unavailable_reason: None,
            cleanup: c::ManagedProductCleanupProvenance {
                target_owner: c::ManagedProductTargetOwner::BridgeSpawnedTarget,
                target_exit_confirmed: true,
                cleanup_confirmed: true,
            },
        };
        let readiness = c::ManagedProductReadinessProof {
            schema_version: c::ManagedProductReadinessProof::VERSION,
            target_binding: proof.target_binding.clone(),
            observation_epoch: proof.observation_epoch.clone().unwrap(),
        };
        run.product_readiness_proof = Some(readiness.clone());
        let terminal = CaptureTerminalOutcome {
            schema_version: TERMINAL_OUTCOME_VERSION,
            node_id: run.node_id.clone(),
            run_id: run.run_id.clone(),
            assignment_fingerprint: run.assignment_fingerprint.clone(),
            outcome: CaptureOutcome::Succeeded,
            classification: CaptureFailureClass::None,
            source: CaptureFailureSource::NodeAdapter,
            reported_at_unix: 1_800_000_000,
            accepted_evidence: true,
            backend_ready: true,
            final_sequence: Some(2),
            delivery_drained: true,
            cleanup_confirmed: true,
            product_capture_proof: Some(proof),
            diagnostics: String::new(),
        };
        run.terminal_outcome = Some(terminal);
        let mut store = RunStore::empty("hub-test");
        store.runs.push(run);
        store.validate().unwrap();

        let mut pending_run = store.runs[0].clone();
        pending_run.status = crate::HubRunState::DeliveryPending;
        pending_run.terminal_outcome = None;
        let mut pending_store = RunStore::empty("hub-test");
        pending_store.runs.push(pending_run);
        pending_store.validate().unwrap();
        let persisted_checkpoint = serde_json::to_vec(&pending_store).unwrap();
        let mut recovered: RunStore = serde_json::from_slice(&persisted_checkpoint).unwrap();
        recovered.validate().unwrap();
        assert_eq!(
            recovered.runs[0].product_readiness_proof.as_ref(),
            Some(&readiness)
        );
        let readiness_terminal = CaptureTerminalOutcome {
            schema_version: TERMINAL_OUTCOME_VERSION,
            node_id: recovered.runs[0].node_id.clone(),
            run_id: recovered.runs[0].run_id.clone(),
            assignment_fingerprint: recovered.runs[0].assignment_fingerprint.clone(),
            outcome: CaptureOutcome::Interrupted,
            classification: CaptureFailureClass::Interruption,
            source: CaptureFailureSource::Recovery,
            reported_at_unix: 1_800_000_001,
            accepted_evidence: true,
            backend_ready: true,
            final_sequence: Some(2),
            delivery_drained: true,
            cleanup_confirmed: false,
            product_capture_proof: Some(c::ManagedProductCaptureProof {
                schema_version: c::ManagedProductCaptureProof::VERSION,
                target_binding: readiness.target_binding.clone(),
                observation_epoch: Some(readiness.observation_epoch.clone()),
                observation_epoch_unavailable_reason: None,
                terminal_status: None,
                terminal_status_unavailable_reason: Some(
                    c::ManagedProductTerminalStatusUnavailableReason::ProofNotReceived,
                ),
                cleanup: c::ManagedProductCleanupProvenance {
                    target_owner: c::ManagedProductTargetOwner::BridgeSpawnedTarget,
                    target_exit_confirmed: false,
                    cleanup_confirmed: false,
                },
            }),
            diagnostics: "recovered after Node restart".into(),
        };
        recovered.runs[0].status = crate::HubRunState::CaptureInterrupted;
        recovered.runs[0].terminal_outcome = Some(readiness_terminal);
        recovered.validate().unwrap();

        let mut lost_checkpoint = recovered.clone();
        lost_checkpoint.runs[0].product_readiness_proof = None;
        assert!(lost_checkpoint.validate().is_err());

        let mut pending_without_checkpoint = pending_store.clone();
        pending_without_checkpoint.runs[0].product_readiness_proof = None;
        assert!(pending_without_checkpoint.validate().is_err());

        let mut mismatched_checkpoint = pending_store.clone();
        mismatched_checkpoint.runs[0]
            .product_readiness_proof
            .as_mut()
            .unwrap()
            .target_binding
            .target_sha256 = "f".repeat(64);
        assert!(mismatched_checkpoint.validate().is_err());

        let mut rejected_epoch = pending_store.clone();
        rejected_epoch.runs[0]
            .product_readiness_proof
            .as_mut()
            .unwrap()
            .observation_epoch
            .accepted_before_resume = false;
        assert!(rejected_epoch.validate().is_err());

        let mut proofless_success = store.clone();
        proofless_success.runs[0]
            .terminal_outcome
            .as_mut()
            .unwrap()
            .product_capture_proof = None;
        assert!(proofless_success.validate().is_err());

        let mut proofless_backend_ready_failure = store.clone();
        proofless_backend_ready_failure.runs[0].status = crate::HubRunState::CaptureFailed;
        let failed_terminal = proofless_backend_ready_failure.runs[0]
            .terminal_outcome
            .as_mut()
            .unwrap();
        failed_terminal.outcome = CaptureOutcome::Failed;
        failed_terminal.classification = CaptureFailureClass::Runtime;
        failed_terminal.product_capture_proof = None;
        assert!(proofless_backend_ready_failure.validate().is_err());

        let mut conflicting_cleanup = store.clone();
        conflicting_cleanup.runs[0]
            .terminal_outcome
            .as_mut()
            .unwrap()
            .product_capture_proof
            .as_mut()
            .unwrap()
            .cleanup
            .cleanup_confirmed = false;
        assert!(conflicting_cleanup.validate().is_err());

        let mut cleanup_without_exit = store.clone();
        cleanup_without_exit.runs[0]
            .terminal_outcome
            .as_mut()
            .unwrap()
            .product_capture_proof
            .as_mut()
            .unwrap()
            .cleanup
            .target_exit_confirmed = false;
        assert!(cleanup_without_exit.validate().is_err());

        {
            let terminal = store.runs[0].terminal_outcome.as_mut().unwrap();
            let proof = terminal.product_capture_proof.as_mut().unwrap();
            proof.observation_epoch = None;
            proof.observation_epoch_unavailable_reason =
                Some(c::ManagedProductObservationEpochUnavailableReason::NotAccepted);
        }
        assert!(store.validate().is_err());

        {
            let terminal = store.runs[0].terminal_outcome.as_mut().unwrap();
            let proof = terminal.product_capture_proof.as_mut().unwrap();
            proof.observation_epoch = Some(c::ManagedProductObservationEpochProof {
                binding_token_sha256: "b".repeat(64),
                epoch_token_sha256: "c".repeat(64),
                sensor_ack_sha256: "d".repeat(64),
                accepted_before_resume: true,
            });
            proof.observation_epoch_unavailable_reason = None;
            proof.target_binding.target_sha256 = "e".repeat(64);
        }
        assert!(store.validate().is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn product_backend_ready_checkpoint_is_atomic_and_survives_owner_restart() {
        use std::os::unix::fs::PermissionsExt;
        use tw_core as c;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tw-product-readiness-checkpoint-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = root.join("hub.json");
        let mut options = crate::managed_pki::HubInitOptions::loopback(config.clone());
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        options.enrollment_listen_address = Some(probe.local_addr().unwrap());
        drop(probe);
        crate::managed_pki::initialize_hub(&options, "readiness-checkpoint-passphrase").unwrap();
        let owner =
            crate::enrollment_invitation::HubProvisioningOwner::acquire(&config, 1_800_000_000)
                .unwrap();
        crate::enrollment_control::ensure_private_directory(
            owner.run_state_path().parent().unwrap(),
        )
        .unwrap();

        let executable = compile_sample_export(&root, "selected-target");
        let request = product_request(
            "node-test",
            &executable.to_string_lossy(),
            "sample_export",
            vec![],
            None,
        );
        let identity = prepared_product_identity(&request);
        let mut run = product_record(request.clone());
        run.status = crate::HubRunState::Accepted;
        run.plan = Some(product_plan_fixture(&request, &identity));
        run.accepted_node_model = Some(product_model());
        run.product_planning_identity = Some(identity.clone());
        save(
            &owner,
            &RunStore {
                schema_version: RUN_STORE_SCHEMA_VERSION,
                hub_id: owner.hub_id().to_owned(),
                runs: vec![run.clone()],
            },
        )
        .unwrap();
        let authorized = authorize_product_execution(&owner, &run.run_id, 1_800_000_001).unwrap();
        let claimed = claim_capture(
            &owner,
            &run.node_id,
            &run.run_id,
            &authorized.assignment_fingerprint,
        )
        .unwrap();
        assert_eq!(claimed.status, crate::HubRunState::CaptureStarting);

        let readiness = c::ManagedProductReadinessProof {
            schema_version: c::ManagedProductReadinessProof::VERSION,
            target_binding: c::ManagedProductTargetBindingProof {
                pid: 4242,
                ppid: 12,
                start_time: 9876,
                target_sha256: identity.target_sha256,
                binding_token_sha256: "b".repeat(64),
            },
            observation_epoch: c::ManagedProductObservationEpochProof {
                binding_token_sha256: "b".repeat(64),
                epoch_token_sha256: "c".repeat(64),
                sensor_ack_sha256: "d".repeat(64),
                accepted_before_resume: true,
            },
        };
        let capturing = report_capture_state_with_product_readiness(
            &owner,
            &run.node_id,
            &run.run_id,
            &authorized.assignment_fingerprint,
            crate::HubRunState::Capturing,
            Some(readiness.clone()),
        )
        .unwrap();
        assert_eq!(capturing.product_readiness_proof.as_ref(), Some(&readiness));
        let pending = report_capture_state(
            &owner,
            &run.node_id,
            &run.run_id,
            &authorized.assignment_fingerprint,
            crate::HubRunState::DeliveryPending,
        )
        .unwrap();
        assert_eq!(pending.product_readiness_proof.as_ref(), Some(&readiness));

        drop(owner);
        let owner =
            crate::enrollment_invitation::HubProvisioningOwner::acquire(&config, 1_800_000_002)
                .unwrap();
        let recovered = load(&owner).unwrap().runs.remove(0);
        assert_eq!(recovered.status, crate::HubRunState::DeliveryPending);
        assert_eq!(recovered.product_readiness_proof.as_ref(), Some(&readiness));

        let interrupted = CaptureTerminalOutcome {
            schema_version: TERMINAL_OUTCOME_VERSION,
            node_id: recovered.node_id.clone(),
            run_id: recovered.run_id.clone(),
            assignment_fingerprint: recovered.assignment_fingerprint.clone(),
            outcome: CaptureOutcome::Interrupted,
            classification: CaptureFailureClass::Interruption,
            source: CaptureFailureSource::Recovery,
            reported_at_unix: 1_800_000_003,
            accepted_evidence: false,
            backend_ready: true,
            final_sequence: None,
            delivery_drained: false,
            cleanup_confirmed: false,
            product_capture_proof: Some(c::ManagedProductCaptureProof {
                schema_version: c::ManagedProductCaptureProof::VERSION,
                target_binding: readiness.target_binding.clone(),
                observation_epoch: Some(readiness.observation_epoch.clone()),
                observation_epoch_unavailable_reason: None,
                terminal_status: None,
                terminal_status_unavailable_reason: Some(
                    c::ManagedProductTerminalStatusUnavailableReason::ProofNotReceived,
                ),
                cleanup: c::ManagedProductCleanupProvenance {
                    target_owner: c::ManagedProductTargetOwner::BridgeSpawnedTarget,
                    target_exit_confirmed: false,
                    cleanup_confirmed: false,
                },
            }),
            diagnostics: "recovered without target exit authority".into(),
        };
        let terminal = report_terminal_outcome(
            &owner,
            &recovered.node_id,
            &recovered.run_id,
            &recovered.assignment_fingerprint,
            interrupted,
        )
        .unwrap();
        assert_eq!(terminal.status, crate::HubRunState::CaptureInterrupted);
        assert!(terminal.terminal_outcome.as_ref().unwrap().backend_ready);
        assert!(
            !terminal
                .terminal_outcome
                .as_ref()
                .unwrap()
                .cleanup_confirmed
        );

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn capture_request_round_trips_literal_argv_without_preparing_a_target() {
        let arguments = vec![String::new(), "two words".into(), ";|$`*?'\"".into()];
        let request = product_request(
            "node-test",
            "/not-present-on-the-hub/selected target",
            "sample_export",
            arguments.clone(),
            None,
        );
        assert_eq!(request.target().literal_arguments(), arguments);
        assert_eq!(request.expected_target_sha256(), None);
        assert_eq!(request.target().duration_seconds(), 60);
        assert_eq!(
            request.target().selector().abi(),
            tw_core::capture_profile::ProductTargetAbi::Sysv64U64U32
        );
        assert_eq!(request.analysis_recipe().unwrap().timeout_seconds, 60);

        let encoded = serde_json::to_vec(&request).unwrap();
        let decoded: CaptureRequest = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, request);
        let value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert!(value.get("target_sha256").is_none());
        assert!(value.get("expected_target_sha256").is_none());
        assert!(value.get("prepared_target").is_none());

        let mut future_request = value.clone();
        future_request["schema_version"] = serde_json::json!(2);
        assert!(serde_json::from_value::<CaptureRequest>(future_request).is_err());
        let mut unknown_profile = value.clone();
        unknown_profile["profile"]["name"] = serde_json::json!("selected-calls-v2");
        assert!(serde_json::from_value::<CaptureRequest>(unknown_profile).is_err());
        let mut unknown_version = value.clone();
        unknown_version["profile"]["version"] = serde_json::json!(2);
        assert!(serde_json::from_value::<CaptureRequest>(unknown_version).is_err());
        let mut unknown_digest = value;
        unknown_digest["profile"]["definition_sha256"] = serde_json::json!("0".repeat(64));
        assert!(serde_json::from_value::<CaptureRequest>(unknown_digest).is_err());
    }

    #[test]
    fn expected_target_sha256_is_optional_backward_compatible_and_fingerprinted() {
        let request = product_request(
            "node-test",
            "/not-present-on-the-hub/selected target",
            "sample_export",
            vec!["two words".into()],
            Some(30),
        );
        let old_json = serde_json::to_vec(&request).unwrap();
        let old_value: serde_json::Value = serde_json::from_slice(&old_json).unwrap();
        assert!(old_value.get("expected_target_sha256").is_none());
        assert_eq!(
            serde_json::from_slice::<CaptureRequest>(&old_json).unwrap(),
            request
        );

        let expected = "a".repeat(64);
        let pinned = request
            .clone()
            .with_expected_target_sha256(Some(expected.clone()))
            .unwrap();
        let encoded = serde_json::to_vec(&pinned).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(value["expected_target_sha256"], expected);
        assert_eq!(
            serde_json::from_slice::<CaptureRequest>(&encoded).unwrap(),
            pinned
        );

        assert_ne!(
            product_record(request).assignment_fingerprint,
            product_record(pinned).assignment_fingerprint
        );
    }

    #[cfg(unix)]
    #[test]
    fn expected_target_sha256_preflight_accepts_real_prepared_target_and_rejects_mismatch() {
        let root = codec_fixture_directory("expected-target-sha256");
        let path = compile_sample_export(&root, "target");
        let request = product_request(
            "node-test",
            path.to_str().unwrap(),
            "sample_export",
            vec!["literal value".into()],
            Some(30),
        );
        let prepared =
            crate::target_preparation::prepare_target(request.profile(), request.target()).unwrap();
        let actual = prepared.descriptor().target_sha256().to_owned();
        assert!(is_valid_expected_target_sha256(&actual));

        let correct = request
            .clone()
            .with_expected_target_sha256(Some(actual.clone()))
            .unwrap();
        let identity =
            prepare_product_planning_identity(&correct, &prepared, "a".repeat(64), "b".repeat(64))
                .unwrap();
        assert_eq!(identity.target_sha256, actual);
        let plan = product_plan_fixture(&correct, &identity);
        validate_product_accepted_plan(&plan, &correct, &identity, &product_model(), "node-test")
            .unwrap();
        let cached = CachedPlanningResult {
            run_id: "run-product-test".into(),
            assignment_fingerprint: "c".repeat(64),
            result: Ok(plan.clone()),
            product_planning_identity: Some(identity.clone()),
        };
        validate_cached_product_assignment(&cached, &correct, &product_model()).unwrap();

        let wrong = correct
            .clone()
            .with_expected_target_sha256(Some("f".repeat(64)))
            .unwrap();
        assert_eq!(
            prepare_product_planning_identity(&wrong, &prepared, "a".repeat(64), "b".repeat(64)),
            Err(RejectionReason::TargetSha256Mismatch)
        );
        assert!(validate_product_accepted_plan(
            &plan,
            &wrong,
            &identity,
            &product_model(),
            "node-test"
        )
        .is_err());
        assert!(validate_cached_product_assignment(&cached, &wrong, &product_model()).is_err());

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn assignment_fingerprint_v1_golden_legacy() {
        let run = record();
        let mut store = RunStore::empty("hub-fingerprint-golden");
        store.runs.push(run.clone());
        store.validate().unwrap();
        assert_eq!(
            assignment_fingerprint(&run).unwrap(),
            "2fcf8acdcf721be4691d7e1332288e82dc2076441844f64bda653dd80fc3b5e1"
        );
    }

    #[test]
    fn assignment_fingerprint_v1_golden_product() {
        let run = product_record(product_request(
            "node-test",
            "/node/local/sample",
            "sample_export",
            vec!["literal".into()],
            Some(60),
        ));
        let mut store = RunStore::empty("hub-fingerprint-golden");
        store.runs.push(run.clone());
        store.validate().unwrap();
        assert_eq!(
            assignment_fingerprint(&run).unwrap(),
            "649257d64d51c8c0be323c2ce29e24719f5afa2af68fd92c199ec031192cc59e"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cohort_fencing_f4_fixed_v1_identity_and_replay_under_control2_qualification() {
        const MAX_SYNTHETIC_DOCUMENT_BYTES: usize = 2 * 1024 * 1024;

        let request = product_request(
            "node-test",
            "/node/local/sample",
            "sample_export",
            vec!["literal".into()],
            Some(60),
        );
        let identity = codec_product_identity_fixture(&request);
        let plan = product_plan_fixture(&request, &identity);
        let accepted_model = product_model();
        let mut historical = product_record(request.clone());
        historical.status = crate::HubRunState::Cancelled;
        historical.plan = Some(plan.clone());
        historical.product_planning_identity = Some(identity.clone());
        historical.accepted_node_model = Some(accepted_model.clone());
        assert_eq!(
            historical.assignment_fingerprint,
            "649257d64d51c8c0be323c2ce29e24719f5afa2af68fd92c199ec031192cc59e"
        );

        let request_json = serde_json::to_vec(&request).unwrap();
        let identity_json = serde_json::to_vec(&identity).unwrap();
        let accepted_model_json = serde_json::to_vec(&accepted_model).unwrap();
        let request_json_bytes = request_json.len();
        let identity_json_bytes = identity_json.len();
        let accepted_model_json_bytes = accepted_model_json.len();
        let synthetic_json_bytes =
            request_json_bytes + identity_json_bytes + accepted_model_json_bytes;
        assert!(request_json_bytes <= MAX_SYNTHETIC_DOCUMENT_BYTES);
        assert!(identity_json_bytes <= MAX_SYNTHETIC_DOCUMENT_BYTES);
        assert!(accepted_model_json_bytes <= MAX_SYNTHETIC_DOCUMENT_BYTES);
        assert!(synthetic_json_bytes <= MAX_SYNTHETIC_DOCUMENT_BYTES);

        let wire = crate::protocol::AcquireAssignedRunResponse {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: COHORT_FENCING_QUALIFICATION_CONTROL_VERSION,
            has_assignment: true,
            run_id: historical.run_id.clone(),
            node_id: historical.node_id.clone(),
            target_id: PRODUCT_CAPTURE_TARGET_ID.to_owned(),
            assignment_fingerprint: historical.assignment_fingerprint.clone(),
            recipe_target: historical.recipe.target.clone(),
            requested_capabilities: historical.recipe.requested_capabilities.clone(),
            string_bytes: historical.recipe.string_bytes,
            memory_bytes: historical.recipe.memory_bytes,
            stack_frames: historical.recipe.stack_frames,
            timeout_seconds: historical.recipe.timeout_seconds,
            created_at_unix: historical.created_at_unix,
            state: "cancelled".into(),
            stored_plan: Some(plan_to_proto(&plan)),
            stored_rejection: crate::protocol::RunPlanningReason::Unspecified as i32,
            stored_terminal: None,
            product_readiness_proof: None,
            product_envelope_version: 1,
            product_capture_request_json: request_json,
            product_planning_identity_json: identity_json,
            product_execution_authorization_json: Vec::new(),
            product_accepted_node_model_json: accepted_model_json,
        };
        let mut redeclared_model = product_model();
        for capability in &mut redeclared_model.capture_capabilities {
            capability.status = tw_core::CapabilityStatus::Unavailable;
            capability.detail = Some("locally redeclared unavailable".into());
        }
        assert!(
            decode_product_assignment_for_delivery_resume(
                wire.clone(),
                &historical.node_id,
                &historical.run_id,
                &redeclared_model,
            )
            .is_err(),
            "production decoder must retain its fixed-v1 version gate"
        );

        let mut v1_wire = wire.clone();
        v1_wire.control_version = RUN_CONTROL_VERSION;
        assert!(
            decode_product_assignment(
                v1_wire.clone(),
                &historical.node_id,
                &historical.run_id,
                &redeclared_model,
            )
            .is_err(),
            "ordinary v1 decode must not use the stale current model for replay"
        );
        let v1_replay = decode_product_assignment_for_delivery_resume(
            v1_wire,
            &historical.node_id,
            &historical.run_id,
            &redeclared_model,
        )
        .unwrap()
        .unwrap();
        assert_eq!(v1_replay.accepted_node_model, Some(accepted_model.clone()));
        assert_eq!(v1_replay.capture_request, Some(request.clone()));
        assert_eq!(v1_replay.status, crate::HubRunState::Cancelled);

        let replayed = decode_product_assignment_for_delivery_resume_control2_qualification(
            wire,
            &historical.node_id,
            &historical.run_id,
            &redeclared_model,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            replayed.assignment_fingerprint,
            historical.assignment_fingerprint
        );
        assert_eq!(replayed.capture_request, Some(request.clone()));
        assert_eq!(
            replayed
                .capture_request
                .as_ref()
                .unwrap()
                .target()
                .literal_arguments(),
            vec!["literal".to_owned()]
        );
        assert_eq!(replayed.accepted_node_model, Some(accepted_model));
        assert_eq!(replayed.plan, Some(plan));
        assert_eq!(replayed.status, crate::HubRunState::Cancelled);
        println!(
            r#"{{"case":"cohort_fencing_f4_fixed_v1_identity_and_replay_under_control2_qualification","scope":"shared_parser_qualification_only","control_version":2,"fingerprint_v1":true,"historical_model_preserved":true,"immutable_request_preserved":true,"replay_only":true,"v1_ordinary_rejected":true,"v1_replay_resume":true,"production_v2_rejected":true,"retained_delivery_frames_exercised":false,"target_execution":"none","request_json_bytes":{},"identity_json_bytes":{},"accepted_model_json_bytes":{},"synthetic_json_bytes":{},"max_document_bytes":2097152}}"#,
            request_json_bytes,
            identity_json_bytes,
            accepted_model_json_bytes,
            synthetic_json_bytes
        );
    }

    #[test]
    fn product_request_fingerprint_is_immutable_and_legacy_fingerprint_is_v1_exact() {
        #[derive(Serialize)]
        struct LegacyIntent<'a> {
            control_version: u32,
            run_id: &'a str,
            node_id: &'a str,
            target: &'a TargetIntent,
            recipe: &'a AnalysisRecipe,
            created_at_unix: i64,
        }
        let legacy = record();
        let encoded = serde_json::to_vec(&LegacyIntent {
            control_version: 1,
            run_id: &legacy.run_id,
            node_id: &legacy.node_id,
            target: &legacy.target,
            recipe: &legacy.recipe,
            created_at_unix: legacy.created_at_unix,
        })
        .unwrap();
        let mut hash = sha2::Sha256::new();
        use sha2::Digest;
        hash.update(b"TraceWeaver Hub Run assignment v1\0");
        hash.update(encoded);
        let legacy_v1 = hash
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_eq!(legacy.assignment_fingerprint, legacy_v1);

        let base = product_record(product_request(
            "node-test",
            "/node/local/sample",
            "sample_export",
            vec!["literal".into()],
            Some(60),
        ));
        let alternatives = [
            product_request(
                "node-test",
                "/node/local/other",
                "sample_export",
                vec!["literal".into()],
                Some(60),
            ),
            product_request(
                "node-test",
                "/node/local/sample",
                "other_export",
                vec!["literal".into()],
                Some(60),
            ),
            product_request(
                "node-test",
                "/node/local/sample",
                "sample_export",
                vec!["literal".into(), "".into()],
                Some(60),
            ),
            product_request(
                "node-test",
                "/node/local/sample",
                "sample_export",
                vec!["literal".into()],
                Some(59),
            ),
            product_request(
                "node-other",
                "/node/local/sample",
                "sample_export",
                vec!["literal".into()],
                Some(60),
            ),
        ];
        for request in alternatives {
            let variant = product_record(request);
            assert_ne!(variant.assignment_fingerprint, base.assignment_fingerprint);
        }

        let mut drifted = base.clone();
        drifted.recipe.timeout_seconds = 59;
        drifted.assignment_fingerprint = assignment_fingerprint(&drifted).unwrap();
        let store = RunStore {
            schema_version: RUN_STORE_SCHEMA_VERSION,
            hub_id: "hub-test".into(),
            runs: vec![drifted],
        };
        assert!(store.validate().is_err());
    }

    #[test]
    fn product_request_debug_and_review_redact_literal_argv() {
        let sentinel = "private-argv-sentinel";
        let request = product_request(
            "node-test",
            "/node/local/sample\npath",
            "sample_export",
            vec![sentinel.into()],
            None,
        );
        let debug = format!("{request:?}");
        assert!(!debug.contains(sentinel));
        let run = product_record(request.clone());
        assert!(!format!("{run:?}").contains(sentinel));
        let store = RunStore {
            schema_version: RUN_STORE_SCHEMA_VERSION,
            hub_id: "hub-test".into(),
            runs: vec![run.clone()],
        };
        store.validate().unwrap();
        let review = HubRunReview::from_record(&run, PublicationReview::no_receipt());
        let json = serde_json::to_string(&review).unwrap();
        assert!(!json.contains(sentinel));
        assert!(json.contains("argv_sha256"));
        assert!(json.contains("planning"));
        assert!(matches!(review.planning, RunPlanningReview::Unavailable));
        assert_eq!(review.publication.state, PublicationReviewState::NoReceipt);
    }

    fn model() -> tw_core::NodeCapabilityModel {
        tw_core::NodeCapabilityModel {
            node_id: tw_core::NodeId("node-test".into()),
            platform: tw_core::NodePlatform::Linux,
            architecture: "x86_64".into(),
            adapters: vec![tw_core::CaptureAdapterKind::Frida],
            capture_capabilities: Vec::new(),
            environment_capabilities: Vec::new(),
        }
    }

    fn passive_plan() -> EffectiveCapturePlan {
        let recipe = recipe();
        let layers = [
            tw_core::CapturePlanLayer::Node,
            tw_core::CapturePlanLayer::Adapter,
            tw_core::CapturePlanLayer::Interpreter,
            tw_core::CapturePlanLayer::Runtime,
            tw_core::CapturePlanLayer::AdapterAsset,
            tw_core::CapturePlanLayer::CollectorAsset,
            tw_core::CapturePlanLayer::Target,
            tw_core::CapturePlanLayer::Sensor,
        ]
        .into_iter()
        .map(|layer| tw_core::CaptureLayerTruth {
            layer,
            available: true,
            reason: None,
        })
        .collect();
        let limits = tw_core::CapturePlanLimits {
            string_bytes: 4096,
            memory_bytes: 1024,
            stack_frames: 16,
            timeout_seconds: 600,
        };
        let truth = tw_core::CapturePlanTruth {
            schema_version: tw_core::CAPTURE_PLAN_TRUTH_VERSION,
            adapter_kind: tw_core::CaptureAdapterKind::Frida,
            adapter_version: "frida-adapter-v1".into(),
            collector_version: "sensor-v1".into(),
            collector_sha256: "a".repeat(64),
            node_platform: tw_core::NodePlatform::Linux,
            node_architecture: "x86_64".into(),
            target_platform: Some(tw_core::NodePlatform::Linux),
            target_architecture: Some("x86_64".into()),
            target_sha256: Some("b".repeat(64)),
            runtime_version: Some("17.0".into()),
            target_mode: tw_core::CaptureTargetMode::Spawn,
            budget_profile: tw_core::CaptureBudgetProfile::BoundedObservationV1,
            requested_limits: limits.clone(),
            effective_limits: limits.clone(),
            features: vec![tw_core::CaptureFeatureTruth {
                name: "unknown.feature".into(),
                requested: true,
                sensor_supported: false,
                available: false,
                enabled: false,
                reason: Some(tw_core::CapturePlanReason::UnknownFeature),
            }],
            layers,
            node_capability_requirements: Vec::new(),
            sensor_activation_configurable: false,
            runtime_hook_readiness_established: false,
            execution_ready: false,
            reasons: vec![tw_core::CapturePlanReason::UnknownFeature],
        };
        EffectiveCapturePlan {
            requested_capabilities: recipe.requested_capabilities,
            enabled_capabilities: vec![],
            unavailable_capabilities: vec!["unknown.feature".into()],
            string_bytes: 4096,
            memory_bytes: 1024,
            stack_frames: 16,
            timeout_seconds: 600,
            capture_truth: Some(truth),
        }
    }

    #[test]
    fn assignment_fingerprint_binds_only_immutable_intent_and_decoder_checks_it() {
        let run = record();
        let mut wire = crate::protocol::AcquireAssignedRunResponse {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: RUN_CONTROL_VERSION,
            has_assignment: true,
            run_id: run.run_id.clone(),
            node_id: run.node_id.clone(),
            target_id: run.target.target_id.clone(),
            assignment_fingerprint: run.assignment_fingerprint.clone(),
            recipe_target: run.recipe.target.clone(),
            requested_capabilities: run.recipe.requested_capabilities.clone(),
            string_bytes: run.recipe.string_bytes,
            memory_bytes: run.recipe.memory_bytes,
            stack_frames: run.recipe.stack_frames,
            timeout_seconds: run.recipe.timeout_seconds,
            created_at_unix: run.created_at_unix,
            state: "assigned".into(),
            stored_plan: None,
            stored_rejection: crate::protocol::RunPlanningReason::Unspecified as i32,
            stored_terminal: None,
            product_readiness_proof: None,
            product_envelope_version: 0,
            product_capture_request_json: Vec::new(),
            product_planning_identity_json: Vec::new(),
            product_execution_authorization_json: Vec::new(),
            product_accepted_node_model_json: Vec::new(),
        };
        assert_eq!(
            decode_assignment(wire.clone(), &run.node_id)
                .unwrap()
                .unwrap()
                .assignment_fingerprint,
            run.assignment_fingerprint
        );
        let mut product_snapshot_on_legacy_wire = wire.clone();
        product_snapshot_on_legacy_wire.product_accepted_node_model_json =
            serde_json::to_vec(&product_model()).unwrap();
        assert!(decode_assignment(product_snapshot_on_legacy_wire, &run.node_id).is_err());
        wire.target_id.push_str("-other");
        assert!(decode_assignment(wire, &run.node_id).is_err());
    }

    #[test]
    fn typed_plan_round_trip_preserves_unavailable_truth_not_observations() {
        let plan = passive_plan();
        plan.validate().unwrap();
        let decoded = plan_from_proto(plan_to_proto(&plan)).unwrap();
        assert_eq!(decoded, plan);
        assert!(!decoded.capture_truth.unwrap().execution_ready);
    }

    #[test]
    fn hub_run_state_transitions_keep_accepted_plan_when_cancelled() {
        assert!(
            crate::transition_run(crate::HubRunState::Created, crate::HubRunState::Cancelled)
                .is_ok()
        );
        assert!(
            crate::transition_run(crate::HubRunState::Assigned, crate::HubRunState::Cancelled)
                .is_ok()
        );
        assert!(
            crate::transition_run(crate::HubRunState::Accepted, crate::HubRunState::Cancelled)
                .is_ok()
        );
        assert!(
            crate::transition_run(crate::HubRunState::Cancelled, crate::HubRunState::Accepted)
                .is_err()
        );
        let mut accepted = record();
        accepted.status = crate::HubRunState::Accepted;
        accepted.plan = Some(passive_plan());
        accepted.accepted_node_model = Some(model());
        accepted.status = crate::HubRunState::Cancelled;
        RunStore {
            schema_version: RUN_STORE_SCHEMA_VERSION,
            hub_id: "hub-test".into(),
            runs: vec![accepted],
        }
        .validate()
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn authorized_product_cancel_before_claim_is_fetchable_without_execution_proof() {
        use std::os::unix::fs::PermissionsExt;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tw-product-cancel-before-claim-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = root.join("hub.json");
        let mut options = crate::managed_pki::HubInitOptions::loopback(config.clone());
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        options.enrollment_listen_address = Some(probe.local_addr().unwrap());
        drop(probe);
        crate::managed_pki::initialize_hub(&options, "product-cancel-test-passphrase").unwrap();
        let owner =
            crate::enrollment_invitation::HubProvisioningOwner::acquire(&config, 1_800_000_000)
                .unwrap();
        crate::enrollment_control::ensure_private_directory(
            owner.run_state_path().parent().unwrap(),
        )
        .unwrap();

        let executable = compile_sample_export(&root, "read-only-planning-target");
        let target = tw_core::capture_profile::ProductTargetSpec::new(
            executable.to_string_lossy().into_owned(),
            "sample_export".into(),
            Vec::new(),
            Some(60),
        )
        .unwrap();
        let request = CaptureRequest::builtin("node-test".into(), target).unwrap();
        let identity = prepared_product_identity(&request);
        let plan = product_plan_fixture(&request, &identity);
        let plan_wire = plan_to_proto(&plan);
        assert_eq!(plan_from_proto(plan_wire.clone()).unwrap(), plan);
        let mut malformed_plan = plan_wire.clone();
        malformed_plan.node_capability_requirements[0].has_declared_status = false;
        assert!(plan_from_proto(malformed_plan).is_err());
        let mut unknown_capability_status = plan_wire;
        unknown_capability_status.node_capability_requirements[0].declared_status = 99;
        assert!(plan_from_proto(unknown_capability_status).is_err());
        let mut record = product_record(request.clone());
        record.status = crate::HubRunState::Accepted;
        record.plan = Some(plan.clone());
        record.accepted_node_model = Some(product_model());
        record.product_planning_identity = Some(identity.clone());
        save(
            &owner,
            &RunStore {
                schema_version: RUN_STORE_SCHEMA_VERSION,
                hub_id: owner.hub_id().to_owned(),
                runs: vec![record.clone()],
            },
        )
        .unwrap();

        let authorized =
            authorize_product_execution(&owner, &record.run_id, 1_800_000_001).unwrap();
        assert!(authorized.execution_authorization.is_some());
        let cancelled = cancel(&owner, &record.run_id).unwrap();
        assert_eq!(cancelled.status, crate::HubRunState::Cancelled);
        assert_eq!(cancelled.plan.as_ref(), Some(&plan));
        assert_eq!(
            cancelled.product_planning_identity.as_ref(),
            Some(&identity)
        );
        assert!(cancelled.execution_authorization.is_some());
        assert!(cancelled.terminal_outcome.is_none());
        assert_eq!(load(&owner).unwrap().runs[0], cancelled);

        let authorization =
            serde_json::to_vec(cancelled.execution_authorization.as_ref().unwrap()).unwrap();
        let wire = crate::protocol::AcquireAssignedRunResponse {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: RUN_CONTROL_VERSION,
            has_assignment: true,
            run_id: cancelled.run_id.clone(),
            node_id: cancelled.node_id.clone(),
            target_id: PRODUCT_CAPTURE_TARGET_ID.to_owned(),
            assignment_fingerprint: cancelled.assignment_fingerprint.clone(),
            recipe_target: cancelled.recipe.target.clone(),
            requested_capabilities: cancelled.recipe.requested_capabilities.clone(),
            string_bytes: cancelled.recipe.string_bytes,
            memory_bytes: cancelled.recipe.memory_bytes,
            stack_frames: cancelled.recipe.stack_frames,
            timeout_seconds: cancelled.recipe.timeout_seconds,
            created_at_unix: cancelled.created_at_unix,
            state: "cancelled".into(),
            stored_plan: Some(plan_to_proto(&plan)),
            stored_rejection: crate::protocol::RunPlanningReason::Unspecified as i32,
            stored_terminal: None,
            product_readiness_proof: None,
            product_envelope_version: 1,
            product_capture_request_json: serde_json::to_vec(&request).unwrap(),
            product_planning_identity_json: serde_json::to_vec(&identity).unwrap(),
            product_execution_authorization_json: authorization,
            product_accepted_node_model_json: serde_json::to_vec(&product_model()).unwrap(),
        };
        let mut redeclared_model = product_model();
        for capability in &mut redeclared_model.capture_capabilities {
            capability.status = tw_core::CapabilityStatus::Unavailable;
            capability.detail = Some("locally redeclared unavailable".into());
        }
        assert!(decode_product_assignment(
            wire.clone(),
            &cancelled.node_id,
            &cancelled.run_id,
            &redeclared_model,
        )
        .is_err());
        let fetched = decode_product_assignment_for_delivery_resume(
            wire.clone(),
            &cancelled.node_id,
            &cancelled.run_id,
            &redeclared_model,
        )
        .unwrap()
        .unwrap();
        assert_eq!(fetched.status, crate::HubRunState::Cancelled);
        assert_eq!(fetched.accepted_node_model, Some(product_model()));
        assert!(fetched.terminal_outcome.is_none());
        let mut claimed_wire = wire.clone();
        claimed_wire.state = "delivery_pending".into();
        assert!(decode_product_assignment(
            claimed_wire.clone(),
            &cancelled.node_id,
            &cancelled.run_id,
            &redeclared_model,
        )
        .is_err());
        let replayable = decode_product_assignment_for_delivery_resume(
            claimed_wire,
            &cancelled.node_id,
            &cancelled.run_id,
            &redeclared_model,
        )
        .unwrap()
        .unwrap();
        assert_eq!(replayable.status, crate::HubRunState::DeliveryPending);
        assert_eq!(replayable.accepted_node_model, Some(product_model()));
        assert!(claim_capture(
            &owner,
            &cancelled.node_id,
            &cancelled.run_id,
            &cancelled.assignment_fingerprint,
        )
        .is_err());

        drop(owner);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn run_store_rejects_invalid_versions_duplicates_oversize_and_recipe_bounds() {
        let base = record();
        let unsupported = RunStore {
            schema_version: RUN_STORE_SCHEMA_VERSION + 1,
            hub_id: "hub-test".into(),
            runs: vec![base.clone()],
        };
        assert!(unsupported.validate().is_err());

        let duplicate = RunStore {
            schema_version: RUN_STORE_SCHEMA_VERSION,
            hub_id: "hub-test".into(),
            runs: vec![base.clone(), base.clone()],
        };
        assert!(duplicate.validate().is_err());

        let mut oversized = Vec::with_capacity(MAX_RUNS + 1);
        for index in 0..=MAX_RUNS {
            let mut run = base.clone();
            run.run_id = format!("run-{index:03}");
            run.assignment_fingerprint = assignment_fingerprint(&run).unwrap();
            oversized.push(run);
        }
        assert!(RunStore {
            schema_version: RUN_STORE_SCHEMA_VERSION,
            hub_id: "hub-test".into(),
            runs: oversized,
        }
        .validate()
        .is_err());

        let mut wrong_target = base.clone();
        wrong_target.recipe.target = "other-target".into();
        wrong_target.assignment_fingerprint = assignment_fingerprint(&wrong_target).unwrap();
        assert!(RunStore {
            schema_version: RUN_STORE_SCHEMA_VERSION,
            hub_id: "hub-test".into(),
            runs: vec![wrong_target],
        }
        .validate()
        .is_err());

        let mut malformed_recipe = base;
        malformed_recipe.recipe.requested_capabilities.clear();
        malformed_recipe.assignment_fingerprint =
            assignment_fingerprint(&malformed_recipe).unwrap();
        assert!(RunStore {
            schema_version: RUN_STORE_SCHEMA_VERSION,
            hub_id: "hub-test".into(),
            runs: vec![malformed_recipe],
        }
        .validate()
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn historical_product_terminal_migrates_without_proof_and_new_reports_remain_strict() {
        use std::os::unix::fs::PermissionsExt;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tw-run-store-v1-migration-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

        let config = root.join("hub.json");
        let mut options = crate::managed_pki::HubInitOptions::loopback(config.clone());
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        options.enrollment_listen_address = Some(probe.local_addr().unwrap());
        drop(probe);
        crate::managed_pki::initialize_hub(&options, "run-store-migration-passphrase").unwrap();
        let owner = HubProvisioningOwner::acquire(&config, 1_800_000_000).unwrap();
        crate::enrollment_control::ensure_private_directory(
            owner.run_state_path().parent().unwrap(),
        )
        .unwrap();

        let executable = compile_sample_export(&root, "historical-product-target");
        let request = product_request(
            "node-test",
            &executable.to_string_lossy(),
            "sample_export",
            Vec::new(),
            None,
        );
        let identity = prepared_product_identity(&request);
        let mut historical = product_record(request.clone());
        historical.run_id = "run-historical-v1".into();
        historical.assignment_fingerprint = assignment_fingerprint(&historical).unwrap();
        historical.status = crate::HubRunState::CaptureEnded;
        historical.plan = Some(product_plan_fixture(&request, &identity));
        historical.accepted_node_model = Some(product_model());
        historical.product_planning_identity = Some(identity);
        historical.terminal_outcome = Some(CaptureTerminalOutcome {
            schema_version: TERMINAL_OUTCOME_VERSION,
            node_id: historical.node_id.clone(),
            run_id: historical.run_id.clone(),
            assignment_fingerprint: historical.assignment_fingerprint.clone(),
            outcome: CaptureOutcome::Succeeded,
            classification: CaptureFailureClass::None,
            source: CaptureFailureSource::NodeAdapter,
            reported_at_unix: 1_800_000_001,
            accepted_evidence: true,
            backend_ready: true,
            final_sequence: Some(2),
            delivery_drained: true,
            cleanup_confirmed: true,
            product_capture_proof: None,
            diagnostics: String::new(),
        });
        let old_store = RunStore {
            schema_version: LEGACY_RUN_STORE_SCHEMA_VERSION,
            hub_id: owner.hub_id().to_owned(),
            runs: vec![historical.clone()],
        };
        identity_config::write_replace_atomic(&owner.run_state_path(), &old_store).unwrap();

        let migrated = load(&owner).unwrap();
        assert_eq!(migrated.schema_version, RUN_STORE_SCHEMA_VERSION);
        assert_eq!(migrated.runs[0].status, crate::HubRunState::CaptureEnded);
        assert_eq!(
            migrated.runs[0].assignment_fingerprint,
            historical.assignment_fingerprint
        );
        assert!(migrated.runs[0].product_readiness_proof.is_none());
        assert!(migrated.runs[0]
            .terminal_outcome
            .as_ref()
            .unwrap()
            .product_capture_proof
            .is_none());
        assert_eq!(
            migrated.runs[0].compatibility_marker,
            Some(RunCompatibilityMarker::HistoricalProductTerminalV1)
        );
        let persisted: RunStore =
            identity_config::read_bounded_json(&owner.run_state_path(), "migrated test Run store")
                .unwrap();
        assert_eq!(persisted.schema_version, RUN_STORE_SCHEMA_VERSION);
        assert_eq!(persisted.runs[0], migrated.runs[0]);

        let mut stripped = migrated.clone();
        stripped.runs[0].compatibility_marker = None;
        assert!(stripped.validate().is_err());
        identity_config::write_replace_atomic(&owner.run_state_path(), &stripped).unwrap();
        assert!(load(&owner).is_err());
        let mut downgraded = migrated.clone();
        downgraded.schema_version = LEGACY_RUN_STORE_SCHEMA_VERSION;
        identity_config::write_replace_atomic(&owner.run_state_path(), &downgraded).unwrap();
        assert!(load(&owner).is_err());
        identity_config::write_replace_atomic(&owner.run_state_path(), &migrated).unwrap();

        let mut new_run = historical;
        new_run.run_id = "run-new-strict".into();
        new_run.assignment_fingerprint = assignment_fingerprint(&new_run).unwrap();
        new_run.status = crate::HubRunState::CaptureStarting;
        new_run.terminal_outcome = None;
        new_run.compatibility_marker = None;
        let mut with_new_run = migrated;
        with_new_run.runs.push(new_run.clone());
        save(&owner, &with_new_run).unwrap();
        let proofless_success = CaptureTerminalOutcome {
            schema_version: TERMINAL_OUTCOME_VERSION,
            node_id: new_run.node_id.clone(),
            run_id: new_run.run_id.clone(),
            assignment_fingerprint: new_run.assignment_fingerprint.clone(),
            outcome: CaptureOutcome::Succeeded,
            classification: CaptureFailureClass::None,
            source: CaptureFailureSource::NodeAdapter,
            reported_at_unix: 1_800_000_002,
            accepted_evidence: true,
            backend_ready: true,
            final_sequence: Some(2),
            delivery_drained: true,
            cleanup_confirmed: true,
            product_capture_proof: None,
            diagnostics: String::new(),
        };
        assert!(report_terminal_outcome(
            &owner,
            &new_run.node_id,
            &new_run.run_id,
            &new_run.assignment_fingerprint,
            proofless_success,
        )
        .is_err());
        assert!(load(&owner).unwrap().runs[1].terminal_outcome.is_none());

        drop(owner);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn failed_startup_run_store_preflight_does_not_advance_trust_observation() {
        use std::os::unix::fs::PermissionsExt;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tw-run-store-startup-preflight-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

        let config = root.join("hub.json");
        let mut options = crate::managed_pki::HubInitOptions::loopback(config.clone());
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        options.enrollment_listen_address = Some(probe.local_addr().unwrap());
        drop(probe);
        crate::managed_pki::initialize_hub(&options, "startup-preflight-passphrase").unwrap();
        let bootstrap = crate::managed_pki::enrollment_bootstrap_info(&config).unwrap();
        crate::enrollment_control::ensure_private_directory(
            &bootstrap.paths.operator_control_directory,
        )
        .unwrap();
        let state_path = bootstrap
            .paths
            .operator_control_directory
            .join("run-control.json");
        let duplicate = record();
        let invalid = RunStore {
            schema_version: RUN_STORE_SCHEMA_VERSION,
            hub_id: bootstrap.view.hub_id.clone(),
            runs: vec![duplicate.clone(), duplicate],
        };
        identity_config::write_replace_atomic(&state_path, &invalid).unwrap();
        let trust_before = std::fs::read(&bootstrap.paths.provisioning_state).unwrap();

        let acquired = HubProvisioningOwner::acquire_with_preflight(
            &config,
            1_800_000_001,
            |run_state_path, hub_id| {
                crate::enrollment_control::ensure_private_directory(
                    run_state_path.parent().unwrap(),
                )?;
                validate_startup_store(run_state_path, hub_id)
            },
        );
        assert!(acquired.is_err());
        assert_eq!(
            std::fs::read(&bootstrap.paths.provisioning_state).unwrap(),
            trust_before
        );

        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn run_control_rpc_rejects_default_plaintext_service() {
        use crate::protocol::node_registry_server::NodeRegistry;

        let service = crate::HubService::default();
        let acquired = service
            .acquire_assigned_run(tonic::Request::new(
                crate::protocol::AcquireAssignedRunRequest {
                    protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
                    control_version: RUN_CONTROL_VERSION,
                    node_id: "node-test".into(),
                    requested_run_id: String::new(),
                },
            ))
            .await
            .unwrap_err();
        assert_eq!(acquired.code(), tonic::Code::Unauthenticated);

        let reported = service
            .report_run_planning_result(tonic::Request::new(
                crate::protocol::ReportRunPlanningResultRequest {
                    protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
                    control_version: RUN_CONTROL_VERSION,
                    node_id: "node-test".into(),
                    ..Default::default()
                },
            ))
            .await
            .unwrap_err();
        assert_eq!(reported.code(), tonic::Code::Unauthenticated);
    }

    #[test]
    fn persisted_accepted_and_cancelled_results_reject_forged_truth() {
        let accepted = || {
            let mut run = record();
            run.status = crate::HubRunState::Accepted;
            run.plan = Some(passive_plan());
            run.accepted_node_model = Some(model());
            RunStore {
                schema_version: RUN_STORE_SCHEMA_VERSION,
                hub_id: "hub-test".into(),
                runs: vec![run],
            }
        };
        accepted().validate().unwrap();

        let mut wrong_mode = accepted();
        wrong_mode.runs[0]
            .plan
            .as_mut()
            .unwrap()
            .capture_truth
            .as_mut()
            .unwrap()
            .target_mode = tw_core::CaptureTargetMode::Attach;
        assert!(
            wrong_mode.validate().is_err(),
            "stored plan must bind spawn mode"
        );

        let mut wrong_target = accepted();
        wrong_target.runs[0]
            .plan
            .as_mut()
            .unwrap()
            .capture_truth
            .as_mut()
            .unwrap()
            .target_platform = Some(tw_core::NodePlatform::Windows);
        assert!(
            wrong_target.validate().is_err(),
            "stored plan must bind target platform"
        );

        let mut false_hook_readiness = accepted();
        false_hook_readiness.runs[0]
            .plan
            .as_mut()
            .unwrap()
            .capture_truth
            .as_mut()
            .unwrap()
            .runtime_hook_readiness_established = true;
        assert!(
            false_hook_readiness.validate().is_err(),
            "stored plan must remain planning-only"
        );

        let mut unrequested_available = accepted();
        let plan = unrequested_available.runs[0].plan.as_mut().unwrap();
        let truth = plan.capture_truth.as_mut().unwrap();
        for layer in &mut truth.layers {
            layer.available = true;
            layer.reason = None;
        }
        truth.features.push(tw_core::CaptureFeatureTruth {
            name: "modules.lifecycle".into(),
            requested: false,
            sensor_supported: true,
            available: true,
            enabled: false,
            reason: None,
        });
        truth
            .features
            .sort_by(|left, right| left.name.cmp(&right.name));
        assert!(
            unrequested_available.validate().is_err(),
            "available feature must have been explicitly declared by the Node"
        );

        let mut oversized_snapshot = accepted();
        oversized_snapshot.runs[0]
            .accepted_node_model
            .as_mut()
            .unwrap()
            .capture_capabilities = (0..crate::MAX_NODE_CAPABILITIES + 1)
            .map(|index| tw_core::NodeCapability {
                name: format!("capability-{index}"),
                status: tw_core::CapabilityStatus::Unavailable,
                detail: None,
            })
            .collect();
        assert!(
            oversized_snapshot.validate().is_err(),
            "persisted Node snapshot must obey live registration count bounds"
        );

        let mut duplicate_capability = accepted();
        duplicate_capability.runs[0]
            .accepted_node_model
            .as_mut()
            .unwrap()
            .capture_capabilities = vec![
            tw_core::NodeCapability {
                name: "duplicate.capability".into(),
                status: tw_core::CapabilityStatus::Unavailable,
                detail: None,
            },
            tw_core::NodeCapability {
                name: "duplicate.capability".into(),
                status: tw_core::CapabilityStatus::Available,
                detail: None,
            },
        ];
        assert!(duplicate_capability.validate().is_err());

        let mut duplicate_snapshot = accepted();
        duplicate_snapshot.runs[0]
            .accepted_node_model
            .as_mut()
            .unwrap()
            .adapters = vec![
            tw_core::CaptureAdapterKind::Frida,
            tw_core::CaptureAdapterKind::Frida,
        ];
        assert!(duplicate_snapshot.validate().is_err());

        let mut forged_windows_feature = accepted();
        forged_windows_feature.runs[0].recipe.requested_capabilities = vec!["files.write".into()];
        forged_windows_feature.runs[0].assignment_fingerprint =
            assignment_fingerprint(&forged_windows_feature.runs[0]).unwrap();
        forged_windows_feature.runs[0]
            .accepted_node_model
            .as_mut()
            .unwrap()
            .capture_capabilities = vec![tw_core::NodeCapability {
            name: "files.write".into(),
            status: tw_core::CapabilityStatus::Available,
            detail: None,
        }];
        let plan = forged_windows_feature.runs[0].plan.as_mut().unwrap();
        plan.requested_capabilities = vec!["files.write".into()];
        plan.enabled_capabilities = vec!["files.write".into()];
        plan.unavailable_capabilities.clear();
        let truth = plan.capture_truth.as_mut().unwrap();
        truth.features = vec![tw_core::CaptureFeatureTruth {
            name: "files.write".into(),
            requested: true,
            sensor_supported: true,
            available: true,
            enabled: true,
            reason: None,
        }];
        truth.layers.iter_mut().for_each(|layer| {
            layer.available = true;
            layer.reason = None;
        });
        truth.reasons.clear();
        plan.validate().unwrap();
        assert!(
            forged_windows_feature.validate().is_err(),
            "Windows-only producer must not be promoted for the fixed Linux target"
        );

        let mut omitted_adapter = forged_windows_feature;
        omitted_adapter.runs[0]
            .accepted_node_model
            .as_mut()
            .unwrap()
            .adapters
            .clear();
        assert!(
            omitted_adapter.validate().is_err(),
            "an available feature cannot be reported without the registered adapter"
        );

        let mut unpaired_cancelled = accepted();
        unpaired_cancelled.runs[0].status = crate::HubRunState::Cancelled;
        unpaired_cancelled.runs[0].plan = None;
        assert!(
            unpaired_cancelled.validate().is_err(),
            "cancelled provenance fields must be paired"
        );
    }

    #[test]
    fn malformed_plan_bounds_and_node_cache_conflicts_fail_closed() {
        let mut wire = plan_to_proto(&passive_plan());
        wire.features.push(wire.features[0].clone());
        assert!(plan_from_proto(wire).is_err());
        let root = std::env::temp_dir().join(format!(
            "tw-run-cache-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut config = identity_config::NodeConfig::for_initialization().unwrap();
        config.node_id = "node-test".into();
        config.spool_directory = Some(root.join("spool"));
        let cached = CachedPlanningResult {
            run_id: "run-test-001".into(),
            assignment_fingerprint: "a".repeat(64),
            result: Ok(passive_plan()),
            product_planning_identity: None,
        };
        assert!(validate_cached_assignment(
            &cached,
            &recipe(),
            &model(),
            "dynamic_loading_linux_x86_64"
        )
        .is_ok());
        save_cached_result(&config, cached.clone()).unwrap();
        save_cached_result(&config, cached.clone()).unwrap();
        assert_eq!(
            cached_result(&config, &cached.run_id, &cached.assignment_fingerprint).unwrap(),
            Some(cached.clone())
        );
        let mut wrong = cached.clone();
        wrong.assignment_fingerprint = "b".repeat(64);
        assert!(cached_result(&config, &wrong.run_id, &wrong.assignment_fingerprint).is_err());
        let path = config
            .spool_directory
            .as_ref()
            .unwrap()
            .join("run-planning-cache.json");
        std::fs::write(&path, b"not-json").unwrap();
        assert!(cached_result(&config, &cached.run_id, &cached.assignment_fingerprint).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn owner_run_store_reloads_acceptance_cancellation_and_rejects_late_result() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("tw-run-control-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = root.join("hub.json");
        let mut options = crate::managed_pki::HubInitOptions::loopback(config.clone());
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        options.enrollment_listen_address = Some(probe.local_addr().unwrap());
        drop(probe);
        crate::managed_pki::initialize_hub(&options, "run-control-test-passphrase").unwrap();
        let owner =
            crate::enrollment_invitation::HubProvisioningOwner::acquire(&config, 1_800_000_000)
                .unwrap();
        crate::enrollment_control::ensure_private_directory(
            owner.run_state_path().parent().unwrap(),
        )
        .unwrap();
        owner
            .live_bindings()
            .write()
            .unwrap()
            .insert("a".repeat(64), ("node-test".into(), true));
        let mut run = create_run(
            &owner,
            "node-test".into(),
            "dynamic_loading_linux_x86_64".into(),
            recipe(),
            1_800_000_000,
        )
        .unwrap();
        assert_eq!(run.status, crate::HubRunState::Created);
        run = assign(&owner, &run.run_id).unwrap();
        assert_eq!(run.status, crate::HubRunState::Assigned);
        let run = record_result(
            &owner,
            "node-test",
            &run.run_id,
            &run.assignment_fingerprint,
            &model(),
            Ok(passive_plan()),
        )
        .unwrap();
        assert_eq!(run.status, crate::HubRunState::Accepted);
        let store_path = owner.run_state_path();
        let accepted_bytes = std::fs::read(&store_path).unwrap();
        let mut forged = load(&owner).unwrap();
        forged.runs[0]
            .plan
            .as_mut()
            .unwrap()
            .capture_truth
            .as_mut()
            .unwrap()
            .target_mode = tw_core::CaptureTargetMode::Attach;
        assert!(save(&owner, &forged).is_err());
        assert_eq!(std::fs::read(&store_path).unwrap(), accepted_bytes);
        let forged_bytes = serde_json::to_vec(&forged).unwrap();
        std::fs::write(&store_path, forged_bytes).unwrap();
        assert!(
            load(&owner).is_err(),
            "bounded startup load rejects a forged persisted result"
        );
        std::fs::write(&store_path, &accepted_bytes).unwrap();
        assert_eq!(load(&owner).unwrap().runs[0], run);
        std::fs::write(&store_path, b"not-json").unwrap();
        assert!(
            load(&owner).is_err(),
            "corrupt bounded Hub Run JSON fails closed"
        );
        std::fs::write(&store_path, &accepted_bytes).unwrap();
        assert_eq!(load(&owner).unwrap().runs[0], run);
        let run = cancel(&owner, &run.run_id).unwrap();
        assert_eq!(run.status, crate::HubRunState::Cancelled);
        assert!(
            run.plan.is_some(),
            "pre-execution cancellation preserves planning provenance"
        );
        drop(owner);
        let reopened =
            crate::enrollment_invitation::HubProvisioningOwner::acquire(&config, 1_800_000_001)
                .unwrap();
        reopened
            .live_bindings()
            .write()
            .unwrap()
            .insert("a".repeat(64), ("node-test".into(), true));
        assert_eq!(load(&reopened).unwrap().runs[0], run);
        assert!(record_result(
            &reopened,
            "node-test",
            &run.run_id,
            &run.assignment_fingerprint,
            &model(),
            Ok(passive_plan())
        )
        .is_err());
        let created = create_run(
            &reopened,
            "node-test".into(),
            "dynamic_loading_linux_x86_64".into(),
            recipe(),
            1_800_000_002,
        )
        .unwrap();
        let cancelled_created = cancel(&reopened, &created.run_id).unwrap();
        assert_eq!(cancelled_created.status, crate::HubRunState::Cancelled);
        assert!(cancelled_created.plan.is_none());

        let rejected_assignment = create_run(
            &reopened,
            "node-test".into(),
            "dynamic_loading_linux_x86_64".into(),
            recipe(),
            1_800_000_003,
        )
        .and_then(|run| assign(&reopened, &run.run_id))
        .unwrap();
        let rejected = record_result(
            &reopened,
            "node-test",
            &rejected_assignment.run_id,
            &rejected_assignment.assignment_fingerprint,
            &model(),
            Err(RejectionReason::RuntimeUnavailable),
        )
        .unwrap();
        assert_eq!(rejected.status, crate::HubRunState::Rejected);
        assert_eq!(
            record_result(
                &reopened,
                "node-test",
                &rejected.run_id,
                &rejected.assignment_fingerprint,
                &model(),
                Err(RejectionReason::RuntimeUnavailable),
            )
            .unwrap(),
            rejected
        );
        assert!(record_result(
            &reopened,
            "node-test",
            &rejected.run_id,
            &rejected.assignment_fingerprint,
            &model(),
            Err(RejectionReason::UnsupportedPlan),
        )
        .is_err());
        load(&reopened).unwrap().validate().unwrap();
        drop(reopened);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn terminal_outcome_validation_rejects_unproven_success_and_bad_retry_shape() {
        let base = CaptureTerminalOutcome {
            schema_version: TERMINAL_OUTCOME_VERSION,
            node_id: "node-test".into(),
            run_id: "run-test-001".into(),
            assignment_fingerprint: "a".repeat(64),
            outcome: CaptureOutcome::Succeeded,
            classification: CaptureFailureClass::None,
            source: CaptureFailureSource::NodeAdapter,
            reported_at_unix: 1_800_000_000,
            accepted_evidence: true,
            backend_ready: true,
            final_sequence: Some(1),
            delivery_drained: true,
            cleanup_confirmed: true,
            product_capture_proof: None,
            diagnostics: "fixture complete".into(),
        };
        assert!(base.validate().is_ok());
        let mut incomplete = base.clone();
        incomplete.delivery_drained = false;
        assert!(incomplete.validate().is_err());
        let mut cancelled = base;
        cancelled.outcome = CaptureOutcome::Cancelled;
        cancelled.classification = CaptureFailureClass::Cancellation;
        cancelled.source = CaptureFailureSource::Cancellation;
        assert!(cancelled.validate().is_ok());
        cancelled.cleanup_confirmed = false;
        assert!(cancelled.validate().is_err());
        let mut drained_without_sequence = cancelled.clone();
        drained_without_sequence.cleanup_confirmed = true;
        drained_without_sequence.final_sequence = None;
        drained_without_sequence.delivery_drained = true;
        assert!(drained_without_sequence.validate().is_err());

        let mut process_restart = incomplete;
        process_restart.outcome = CaptureOutcome::Interrupted;
        process_restart.classification = CaptureFailureClass::Interruption;
        process_restart.source = CaptureFailureSource::NodeAdapter;
        process_restart.accepted_evidence = false;
        process_restart.backend_ready = false;
        process_restart.final_sequence = None;
        process_restart.delivery_drained = false;
        process_restart.cleanup_confirmed = false;
        assert!(process_restart.validate().is_ok());
    }

    #[test]
    fn terminal_outcome_is_not_lifecycle_success_without_typed_proof() {
        let run = record();
        assert!(run.terminal_outcome.is_none());
        assert_eq!(run.status, crate::HubRunState::Created);
    }

    #[cfg(unix)]
    #[test]
    fn rejected_late_terminal_report_requeries_authoritative_cancellation() {
        use std::os::unix::fs::PermissionsExt;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tw-terminal-cancel-requery-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = root.join("hub.json");
        let mut options = crate::managed_pki::HubInitOptions::loopback(config.clone());
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        options.enrollment_listen_address = Some(probe.local_addr().unwrap());
        drop(probe);
        crate::managed_pki::initialize_hub(&options, "terminal-cancel-requery-passphrase").unwrap();
        let owner =
            crate::enrollment_invitation::HubProvisioningOwner::acquire(&config, 1_800_000_000)
                .unwrap();
        crate::enrollment_control::ensure_private_directory(
            owner.run_state_path().parent().unwrap(),
        )
        .unwrap();

        let mut pending = record();
        pending.status = crate::HubRunState::CaptureStarting;
        pending.plan = Some(passive_plan());
        pending.accepted_node_model = Some(model());
        let mut pending_cleanup = pending.clone();
        pending_cleanup.run_id = "run-cancel-requery-cleanup".into();
        pending_cleanup.assignment_fingerprint = assignment_fingerprint(&pending_cleanup).unwrap();
        save(
            &owner,
            &RunStore {
                schema_version: RUN_STORE_SCHEMA_VERSION,
                hub_id: owner.hub_id().to_owned(),
                runs: vec![pending.clone(), pending_cleanup.clone()],
            },
        )
        .unwrap();

        // This snapshot models a reporter that observed CaptureStarting before
        // the canonical owner committed the cancellation request.
        let stale = load(&owner).unwrap();
        let stale_pending = stale
            .runs
            .iter()
            .find(|r| r.run_id == pending.run_id)
            .unwrap();
        let stale_cleanup = stale
            .runs
            .iter()
            .find(|r| r.run_id == pending_cleanup.run_id)
            .unwrap()
            .clone();
        assert_eq!(stale_pending.status, crate::HubRunState::CaptureStarting);
        assert_eq!(stale_cleanup.status, crate::HubRunState::CaptureStarting);
        let stale_pending = stale_pending.clone();
        assert_eq!(
            cancel(&owner, &pending.run_id).unwrap().status,
            crate::HubRunState::CancelRequested
        );
        assert_eq!(
            cancel(&owner, &pending_cleanup.run_id).unwrap().status,
            crate::HubRunState::CancelRequested
        );
        let bytes_after_cancellation = std::fs::read(owner.run_state_path()).unwrap();

        let late_delivery_failure = CaptureTerminalOutcome {
            schema_version: TERMINAL_OUTCOME_VERSION,
            node_id: stale_pending.node_id.clone(),
            run_id: stale_pending.run_id.clone(),
            assignment_fingerprint: stale_pending.assignment_fingerprint.clone(),
            outcome: CaptureOutcome::Failed,
            classification: CaptureFailureClass::Delivery,
            source: CaptureFailureSource::HubDelivery,
            reported_at_unix: 1_800_000_001,
            accepted_evidence: false,
            backend_ready: true,
            final_sequence: Some(1),
            delivery_drained: false,
            cleanup_confirmed: true,
            product_capture_proof: None,
            diagnostics: "late delivery failure from stale capture snapshot".into(),
        };
        assert_eq!(
            report_terminal_outcome(
                &owner,
                &stale_pending.node_id,
                &stale_pending.run_id,
                &stale_pending.assignment_fingerprint,
                late_delivery_failure,
            )
            .unwrap_err(),
            "pending cancellation dominates a late capture terminal result"
        );
        assert_eq!(
            std::fs::read(owner.run_state_path()).unwrap(),
            bytes_after_cancellation,
            "rejected stale report must not rewrite the authoritative store"
        );

        // Reacquire the canonical owner and requery the durable cancellation.
        drop(owner);
        let owner =
            crate::enrollment_invitation::HubProvisioningOwner::acquire(&config, 1_800_000_002)
                .unwrap();
        let fresh = load(&owner).unwrap();
        let reloaded = fresh
            .runs
            .iter()
            .find(|r| r.run_id == pending.run_id)
            .unwrap();
        let reloaded_cleanup = fresh
            .runs
            .iter()
            .find(|r| r.run_id == pending_cleanup.run_id)
            .unwrap();
        for run in [reloaded, reloaded_cleanup] {
            assert_eq!(run.status, crate::HubRunState::CancelRequested);
            assert!(run.terminal_outcome.is_none());
        }

        let cancelled = CaptureTerminalOutcome {
            schema_version: TERMINAL_OUTCOME_VERSION,
            node_id: reloaded.node_id.clone(),
            run_id: reloaded.run_id.clone(),
            assignment_fingerprint: reloaded.assignment_fingerprint.clone(),
            outcome: CaptureOutcome::Cancelled,
            classification: CaptureFailureClass::Cancellation,
            source: CaptureFailureSource::Cancellation,
            reported_at_unix: 1_800_000_003,
            accepted_evidence: false,
            backend_ready: true,
            final_sequence: None,
            delivery_drained: false,
            cleanup_confirmed: true,
            product_capture_proof: None,
            diagnostics: "operator cancellation cleanup confirmed".into(),
        };
        assert_eq!(
            report_terminal_outcome(
                &owner,
                &reloaded.node_id,
                &reloaded.run_id,
                &reloaded.assignment_fingerprint,
                cancelled,
            )
            .unwrap()
            .status,
            crate::HubRunState::Cancelled
        );

        let cleanup_failure = CaptureTerminalOutcome {
            schema_version: TERMINAL_OUTCOME_VERSION,
            node_id: reloaded_cleanup.node_id.clone(),
            run_id: reloaded_cleanup.run_id.clone(),
            assignment_fingerprint: reloaded_cleanup.assignment_fingerprint.clone(),
            outcome: CaptureOutcome::Failed,
            classification: CaptureFailureClass::Cleanup,
            source: CaptureFailureSource::Target,
            reported_at_unix: 1_800_000_004,
            accepted_evidence: false,
            backend_ready: true,
            final_sequence: Some(1),
            delivery_drained: false,
            cleanup_confirmed: false,
            product_capture_proof: None,
            diagnostics: "target cleanup failed after operator cancellation".into(),
        };
        let failed_cleanup = report_terminal_outcome(
            &owner,
            &reloaded_cleanup.node_id,
            &reloaded_cleanup.run_id,
            &reloaded_cleanup.assignment_fingerprint,
            cleanup_failure,
        )
        .unwrap();
        assert_eq!(failed_cleanup.status, crate::HubRunState::CaptureFailed);
        let persisted_cleanup = failed_cleanup.terminal_outcome.unwrap();
        assert_eq!(
            persisted_cleanup.classification,
            CaptureFailureClass::Cleanup
        );
        assert_eq!(persisted_cleanup.source, CaptureFailureSource::Target);
        assert!(!persisted_cleanup.cleanup_confirmed);

        drop(owner);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn terminal_outcome_owner_cas_reload_and_pending_cancel_are_fail_closed() {
        use std::os::unix::fs::PermissionsExt;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("tw-terminal-policy-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = root.join("hub.json");
        let options = crate::managed_pki::HubInitOptions::loopback(config.clone());
        crate::managed_pki::initialize_hub(&options, "terminal-policy-passphrase").unwrap();
        let owner =
            crate::enrollment_invitation::HubProvisioningOwner::acquire(&config, 1_800_000_000)
                .unwrap();
        crate::enrollment_control::ensure_private_directory(
            owner.run_state_path().parent().unwrap(),
        )
        .unwrap();

        let mut run = record();
        run.status = crate::HubRunState::CaptureStarting;
        run.plan = Some(passive_plan());
        run.accepted_node_model = Some(model());
        save(
            &owner,
            &RunStore {
                schema_version: RUN_STORE_SCHEMA_VERSION,
                hub_id: owner.hub_id().to_owned(),
                runs: vec![run.clone()],
            },
        )
        .unwrap();

        let failed = CaptureTerminalOutcome {
            schema_version: TERMINAL_OUTCOME_VERSION,
            node_id: run.node_id.clone(),
            run_id: run.run_id.clone(),
            assignment_fingerprint: run.assignment_fingerprint.clone(),
            outcome: CaptureOutcome::Failed,
            classification: CaptureFailureClass::Runtime,
            source: CaptureFailureSource::NodeAdapter,
            reported_at_unix: 1_800_000_001,
            accepted_evidence: false,
            backend_ready: true,
            final_sequence: Some(1),
            delivery_drained: false,
            cleanup_confirmed: false,
            product_capture_proof: None,
            diagnostics: "bounded adapter failure".into(),
        };
        let committed = report_terminal_outcome(
            &owner,
            &run.node_id,
            &run.run_id,
            &run.assignment_fingerprint,
            failed.clone(),
        )
        .unwrap();
        assert_eq!(committed.status, crate::HubRunState::CaptureFailed);
        let bytes = std::fs::read(owner.run_state_path()).unwrap();
        assert_eq!(
            report_terminal_outcome(
                &owner,
                &run.node_id,
                &run.run_id,
                &run.assignment_fingerprint,
                failed.clone(),
            )
            .unwrap(),
            committed
        );
        assert_eq!(std::fs::read(owner.run_state_path()).unwrap(), bytes);

        let mut conflicting = failed.clone();
        conflicting.diagnostics = "different terminal".into();
        assert!(report_terminal_outcome(
            &owner,
            &run.node_id,
            &run.run_id,
            &run.assignment_fingerprint,
            conflicting,
        )
        .is_err());
        let mut wrong_node = failed.clone();
        wrong_node.node_id = "node-other".into();
        assert!(report_terminal_outcome(
            &owner,
            "node-other",
            &run.run_id,
            &run.assignment_fingerprint,
            wrong_node,
        )
        .is_err());
        let mut wrong_version = failed.clone();
        wrong_version.schema_version += 1;
        assert!(report_terminal_outcome(
            &owner,
            &run.node_id,
            &run.run_id,
            &run.assignment_fingerprint,
            wrong_version,
        )
        .is_err());
        let mut oversized_diagnostic = failed.clone();
        oversized_diagnostic.diagnostics = "x".repeat(MAX_TERMINAL_DIAGNOSTIC_BYTES + 1);
        assert!(report_terminal_outcome(
            &owner,
            &run.node_id,
            &run.run_id,
            &run.assignment_fingerprint,
            oversized_diagnostic,
        )
        .is_err());
        assert_eq!(std::fs::read(owner.run_state_path()).unwrap(), bytes);
        assert!(report_capture_state(
            &owner,
            &run.node_id,
            &run.run_id,
            &run.assignment_fingerprint,
            crate::HubRunState::CaptureEnded,
        )
        .is_err());

        drop(owner);
        let owner =
            crate::enrollment_invitation::HubProvisioningOwner::acquire(&config, 1_800_000_002)
                .unwrap();
        assert_eq!(
            load(&owner).unwrap().runs[0].terminal_outcome,
            Some(failed.clone())
        );

        let mut pending = record();
        pending.run_id = "run-test-002".into();
        pending.status = crate::HubRunState::CancelRequested;
        pending.plan = Some(passive_plan());
        pending.accepted_node_model = Some(model());
        pending.assignment_fingerprint = assignment_fingerprint(&pending).unwrap();
        let mut pending_cleanup = pending.clone();
        pending_cleanup.run_id = "run-test-003".into();
        pending_cleanup.assignment_fingerprint = assignment_fingerprint(&pending_cleanup).unwrap();
        let mut store = load(&owner).unwrap();
        store.runs.push(pending.clone());
        store.runs.push(pending_cleanup.clone());
        save(&owner, &store).unwrap();

        let mut late_success = failed.clone();
        late_success.run_id = pending.run_id.clone();
        late_success.assignment_fingerprint = pending.assignment_fingerprint.clone();
        late_success.outcome = CaptureOutcome::Succeeded;
        late_success.classification = CaptureFailureClass::None;
        late_success.accepted_evidence = true;
        late_success.delivery_drained = true;
        late_success.cleanup_confirmed = true;
        assert!(report_terminal_outcome(
            &owner,
            &pending.node_id,
            &pending.run_id,
            &pending.assignment_fingerprint,
            late_success,
        )
        .is_err());
        let mut late_failure = failed.clone();
        late_failure.run_id = pending.run_id.clone();
        late_failure.assignment_fingerprint = pending.assignment_fingerprint.clone();
        late_failure.outcome = CaptureOutcome::Failed;
        late_failure.classification = CaptureFailureClass::Delivery;
        late_failure.source = CaptureFailureSource::HubDelivery;
        late_failure.cleanup_confirmed = true;
        assert!(report_terminal_outcome(
            &owner,
            &pending.node_id,
            &pending.run_id,
            &pending.assignment_fingerprint,
            late_failure,
        )
        .is_err());
        let mut late_interruption = failed.clone();
        late_interruption.run_id = pending.run_id.clone();
        late_interruption.assignment_fingerprint = pending.assignment_fingerprint.clone();
        late_interruption.outcome = CaptureOutcome::Interrupted;
        late_interruption.classification = CaptureFailureClass::Interruption;
        late_interruption.source = CaptureFailureSource::Recovery;
        assert!(report_terminal_outcome(
            &owner,
            &pending.node_id,
            &pending.run_id,
            &pending.assignment_fingerprint,
            late_interruption,
        )
        .is_err());
        assert_eq!(
            load(&owner).unwrap().runs[1].status,
            crate::HubRunState::CancelRequested
        );
        let mut late_cleanup_failure = failed.clone();
        late_cleanup_failure.run_id = pending_cleanup.run_id.clone();
        late_cleanup_failure.assignment_fingerprint =
            pending_cleanup.assignment_fingerprint.clone();
        late_cleanup_failure.classification = CaptureFailureClass::Cleanup;
        late_cleanup_failure.source = CaptureFailureSource::Target;
        late_cleanup_failure.cleanup_confirmed = false;
        let cleanup_failed = report_terminal_outcome(
            &owner,
            &pending_cleanup.node_id,
            &pending_cleanup.run_id,
            &pending_cleanup.assignment_fingerprint,
            late_cleanup_failure,
        )
        .unwrap();
        assert_eq!(cleanup_failed.status, crate::HubRunState::CaptureFailed);
        assert_eq!(
            cleanup_failed
                .terminal_outcome
                .as_ref()
                .map(|outcome| outcome.classification),
            Some(CaptureFailureClass::Cleanup)
        );
        let cancelled = CaptureTerminalOutcome {
            schema_version: TERMINAL_OUTCOME_VERSION,
            node_id: pending.node_id.clone(),
            run_id: pending.run_id.clone(),
            assignment_fingerprint: pending.assignment_fingerprint.clone(),
            outcome: CaptureOutcome::Cancelled,
            classification: CaptureFailureClass::Cancellation,
            source: CaptureFailureSource::Cancellation,
            reported_at_unix: 1_800_000_003,
            accepted_evidence: false,
            backend_ready: true,
            final_sequence: None,
            delivery_drained: false,
            cleanup_confirmed: true,
            product_capture_proof: None,
            diagnostics: "operator cancellation cleanup confirmed".into(),
        };
        assert_eq!(
            report_terminal_outcome(
                &owner,
                &pending.node_id,
                &pending.run_id,
                &pending.assignment_fingerprint,
                cancelled,
            )
            .unwrap()
            .status,
            crate::HubRunState::Cancelled
        );
        drop(owner);
        std::fs::remove_dir_all(root).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn rejected_managed_batch_persists_only_committed_terminal_facts() {
        use std::os::unix::fs::PermissionsExt;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tw-managed-batch-checkpoint-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = root.join("hub.json");
        let options = crate::managed_pki::HubInitOptions::loopback(config.clone());
        crate::managed_pki::initialize_hub(&options, "batch-checkpoint-passphrase").unwrap();
        let owner = std::sync::Arc::new(
            crate::enrollment_invitation::HubProvisioningOwner::acquire(&config, 1_800_000_000)
                .unwrap(),
        );
        crate::enrollment_control::ensure_private_directory(
            owner.run_state_path().parent().unwrap(),
        )
        .unwrap();
        let bundle_root = root.join("bundles");
        std::fs::create_dir(&bundle_root).unwrap();
        std::fs::set_permissions(&bundle_root, std::fs::Permissions::from_mode(0o700)).unwrap();

        let mut run = record();
        run.status = crate::HubRunState::CaptureStarting;
        run.plan = Some(passive_plan());
        run.accepted_node_model = Some(model());

        let mut service = crate::HubService::with_bundle_root(&bundle_root)
            .with_run_control_owner(owner.clone())
            .unwrap();
        service.registry.nodes.lock().unwrap().insert(
            run.node_id.clone(),
            crate::RegisteredNode {
                node_version: "test".into(),
                platform: "linux".into(),
                architecture: "x86_64".into(),
                capability_model: model(),
                selected_run_control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
                heartbeat_count: 0,
            },
        );
        service.prepare_delivery_state_writer().unwrap();
        std::fs::set_permissions(
            bundle_root.join(".traceweaver-delivery-state"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        save(
            &owner,
            &RunStore {
                schema_version: RUN_STORE_SCHEMA_VERSION,
                hub_id: owner.hub_id().to_owned(),
                runs: vec![run.clone()],
            },
        )
        .unwrap();
        service
            .create_managed_evidence_session(&run, owner.hub_id())
            .unwrap();

        let valid = serde_json::to_vec(&serde_json::json!({
            "protocol_version": 2,
            "message_type": "traceweaver.event",
            "payload": {
                "event_type": "session_started",
                "sequence": 1,
                "observed_at": "2026-09-16T00:00:00Z",
                "agent_version": "batch-checkpoint-test",
                "process_id": 42,
                "executable_path": "fixture.exe"
            }
        }))
        .unwrap();
        let authority = crate::ManagedCaptureAuthority {
            state: crate::HubRunState::CaptureStarting,
            hub_id: owner.hub_id().to_owned(),
            assignment_fingerprint: run.assignment_fingerprint.clone(),
            plan_sha256: crate::accepted_plan_sha256(&run).unwrap(),
            product_capture: false,
            product_readiness_proof: None,
        };
        let request = crate::protocol::SequencedEventBatchRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            node_id: run.node_id.clone(),
            run_id: run.run_id.clone(),
            deliveries: [valid, b"not a collector frame".to_vec()]
                .into_iter()
                .enumerate()
                .map(
                    |(index, collector_message)| crate::protocol::SequencedCollectorMessage {
                        stream_sequence: index as u64 + 1,
                        payload_sha256: tw_core::sha256_hex(&collector_message),
                        collector_message,
                    },
                )
                .collect(),
        };
        let _operation = owner.lock_operation().unwrap();
        let error = service
            .submit_sequenced_event_batch_with_capture_state(request, false, Some(&authority))
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert!(service
            .ingested_records(&run.node_id, &run.run_id)
            .is_empty());
        let terminal = crate::hub_run_control::load(&owner)
            .unwrap()
            .runs
            .into_iter()
            .find(|candidate| candidate.run_id == run.run_id)
            .unwrap();
        let outcome = terminal.terminal_outcome.as_ref().unwrap();
        assert_eq!(terminal.status, crate::HubRunState::CaptureFailed);
        assert!(!outcome.accepted_evidence);
        assert!(!outcome.backend_ready);
        assert_eq!(outcome.final_sequence, None);
        let (delivery_runs, hub_id, _) =
            crate::HubService::read_durable_delivery_state_readonly(&bundle_root).unwrap();
        assert_eq!(hub_id.as_deref(), Some(owner.hub_id()));
        let delivery = &delivery_runs[&(run.node_id.clone(), run.run_id.clone())];
        assert_eq!(delivery.last_contiguous_sequence, 0);
        assert!(delivery.accepted.is_empty());
        assert!(delivery
            .managed_evidence
            .as_ref()
            .unwrap()
            .frames
            .is_empty());
        assert!(!bundle_root.join(&run.node_id).join(&run.run_id).exists());
        drop(_operation);
        drop(service);
        drop(owner);

        let reopened = std::sync::Arc::new(
            crate::enrollment_invitation::HubProvisioningOwner::acquire(&config, 1_800_000_001)
                .unwrap(),
        );
        let mut recovered = crate::HubService::with_bundle_root(&bundle_root)
            .with_run_control_owner(reopened.clone())
            .unwrap();
        recovered.prepare_delivery_state_writer().unwrap();
        let reloaded = crate::hub_run_control::load(&reopened)
            .unwrap()
            .runs
            .into_iter()
            .find(|candidate| candidate.run_id == run.run_id)
            .unwrap();
        assert_eq!(reloaded.status, crate::HubRunState::CaptureFailed);
        assert_eq!(reloaded.terminal_outcome, terminal.terminal_outcome);
        assert!(recovered
            .ingested_records(&run.node_id, &run.run_id)
            .is_empty());
        assert!(!bundle_root.join(&run.node_id).join(&run.run_id).exists());
        drop(recovered);
        drop(reopened);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn missing_authoritative_delivery_recovers_as_one_empty_interruption() {
        use std::os::unix::fs::PermissionsExt;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tw-missing-delivery-recovery-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = root.join("hub.json");
        let options = crate::managed_pki::HubInitOptions::loopback(config.clone());
        crate::managed_pki::initialize_hub(&options, "missing-delivery-passphrase").unwrap();
        let owner = std::sync::Arc::new(
            crate::enrollment_invitation::HubProvisioningOwner::acquire(&config, 1_800_000_000)
                .unwrap(),
        );
        crate::enrollment_control::ensure_private_directory(
            owner.run_state_path().parent().unwrap(),
        )
        .unwrap();
        let bundle_root = root.join("bundles");
        std::fs::create_dir(&bundle_root).unwrap();
        std::fs::set_permissions(&bundle_root, std::fs::Permissions::from_mode(0o700)).unwrap();

        let make_run = |run_id: &str, state| {
            let mut run = record();
            run.run_id = run_id.into();
            run.status = state;
            run.plan = Some(passive_plan());
            run.accepted_node_model = Some(model());
            run.assignment_fingerprint = assignment_fingerprint(&run).unwrap();
            run
        };
        let runs = vec![
            make_run("run-missing-starting", crate::HubRunState::CaptureStarting),
            make_run(
                "run-missing-interrupted",
                crate::HubRunState::CaptureInterrupted,
            ),
            make_run("run-missing-cancel", crate::HubRunState::CancelRequested),
        ];
        save(
            &owner,
            &RunStore {
                schema_version: RUN_STORE_SCHEMA_VERSION,
                hub_id: owner.hub_id().to_owned(),
                runs: runs.clone(),
            },
        )
        .unwrap();

        let mut service = crate::HubService::with_bundle_root(&bundle_root)
            .with_run_control_owner(owner.clone())
            .unwrap();
        service.prepare_delivery_state_writer().unwrap();
        let recovered = load(&owner).unwrap();
        for original in &runs {
            let run = recovered
                .runs
                .iter()
                .find(|candidate| candidate.run_id == original.run_id)
                .unwrap();
            if original.status == crate::HubRunState::CancelRequested {
                assert_eq!(run.status, crate::HubRunState::CancelRequested);
                assert!(run.terminal_outcome.is_none());
            } else {
                let outcome = run.terminal_outcome.as_ref().unwrap();
                assert_eq!(run.status, crate::HubRunState::CaptureInterrupted);
                assert_eq!(outcome.source, CaptureFailureSource::Recovery);
                assert!(!outcome.accepted_evidence);
                assert_eq!(outcome.final_sequence, None);
                assert!(!outcome.delivery_drained);
                assert!(!outcome.cleanup_confirmed);
                assert!(!outcome.backend_ready);
            }
            assert!(service
                .ingested_records(&original.node_id, &original.run_id)
                .is_empty());
            assert!(!bundle_root
                .join(&original.node_id)
                .join(&original.run_id)
                .exists());
        }
        let (delivery_runs, hub_id, _) =
            crate::HubService::read_durable_delivery_state_readonly(&bundle_root).unwrap();
        assert!(delivery_runs.is_empty());
        assert_eq!(hub_id, None);
        let first_bytes = std::fs::read(owner.run_state_path()).unwrap();
        drop(service);
        drop(owner);

        let reopened = std::sync::Arc::new(
            crate::enrollment_invitation::HubProvisioningOwner::acquire(&config, 1_800_000_001)
                .unwrap(),
        );
        let mut recovered_service = crate::HubService::with_bundle_root(&bundle_root)
            .with_run_control_owner(reopened.clone())
            .unwrap();
        recovered_service.prepare_delivery_state_writer().unwrap();
        assert_eq!(
            std::fs::read(reopened.run_state_path()).unwrap(),
            first_bytes
        );
        let reopened_store = load(&reopened).unwrap();
        assert_eq!(reopened_store.runs, recovered.runs);
        let pending_cancel = reopened_store
            .runs
            .iter()
            .find(|run| run.run_id == "run-missing-cancel")
            .unwrap();
        assert_eq!(pending_cancel.status, crate::HubRunState::CancelRequested);
        assert!(pending_cancel.terminal_outcome.is_none());

        let cancellation = CaptureTerminalOutcome {
            schema_version: TERMINAL_OUTCOME_VERSION,
            node_id: pending_cancel.node_id.clone(),
            run_id: pending_cancel.run_id.clone(),
            assignment_fingerprint: pending_cancel.assignment_fingerprint.clone(),
            outcome: CaptureOutcome::Cancelled,
            classification: CaptureFailureClass::Cancellation,
            source: CaptureFailureSource::Cancellation,
            reported_at_unix: 1_800_000_003,
            accepted_evidence: false,
            backend_ready: false,
            final_sequence: None,
            delivery_drained: false,
            cleanup_confirmed: true,
            product_capture_proof: None,
            diagnostics: "authoritative cancellation completed in test".into(),
        };
        let _operation = reopened.lock_operation().unwrap();
        let cancelled = report_terminal_outcome(
            &reopened,
            &pending_cancel.node_id,
            &pending_cancel.run_id,
            &pending_cancel.assignment_fingerprint,
            cancellation,
        )
        .unwrap();
        assert_eq!(cancelled.status, crate::HubRunState::Cancelled);
        assert_eq!(
            cancelled.terminal_outcome.as_ref().unwrap().outcome,
            CaptureOutcome::Cancelled
        );
        drop(_operation);
        drop(recovered_service);
        drop(reopened);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn recovery_preserves_unowned_and_foreign_delivery_state() {
        use std::os::unix::fs::PermissionsExt;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "tw-recovery-owner-boundary-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = root.join("hub.json");
        let options = crate::managed_pki::HubInitOptions::loopback(config.clone());
        crate::managed_pki::initialize_hub(&options, "recovery-owner-boundary-passphrase").unwrap();
        let owner = std::sync::Arc::new(
            crate::enrollment_invitation::HubProvisioningOwner::acquire(&config, 1_800_000_000)
                .unwrap(),
        );
        crate::enrollment_control::ensure_private_directory(
            owner.run_state_path().parent().unwrap(),
        )
        .unwrap();
        let mut run = record();
        run.status = crate::HubRunState::CaptureStarting;
        run.plan = Some(passive_plan());
        run.accepted_node_model = Some(model());
        save(
            &owner,
            &RunStore {
                schema_version: RUN_STORE_SCHEMA_VERSION,
                hub_id: owner.hub_id().to_owned(),
                runs: vec![run],
            },
        )
        .unwrap();
        let before_run_state = std::fs::read(owner.run_state_path()).unwrap();

        let make_bundle = |name: &str, state: serde_json::Value| {
            let bundle = root.join(name);
            std::fs::create_dir(&bundle).unwrap();
            std::fs::set_permissions(&bundle, std::fs::Permissions::from_mode(0o700)).unwrap();
            let state_root = bundle.join(".traceweaver-delivery-state");
            std::fs::create_dir(&state_root).unwrap();
            std::fs::set_permissions(&state_root, std::fs::Permissions::from_mode(0o700)).unwrap();
            let state_path = state_root.join("hub-delivery-state-v1.json");
            std::fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
            std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            (bundle, state_path)
        };
        let unowned_state = serde_json::json!({
            "format_version": 1,
            "streams": [{
                "node_id": "node-legacy",
                "run_id": "run-legacy",
                "accepted": [],
                "raw_bytes": 0,
                "last_contiguous_sequence": 0,
                "state": 0,
                "final_sequence": null,
                "finalized": false
            }]
        });
        let (unowned_bundle, unowned_path) = make_bundle("unowned-bundle", unowned_state);
        let unowned_bytes = std::fs::read(&unowned_path).unwrap();
        let mut legacy_service = crate::HubService::with_bundle_root(&unowned_bundle)
            .with_run_control_owner(owner.clone())
            .unwrap();
        legacy_service.prepare_delivery_state_writer().unwrap();
        assert_eq!(
            std::fs::read(owner.run_state_path()).unwrap(),
            before_run_state
        );
        assert_eq!(std::fs::read(&unowned_path).unwrap(), unowned_bytes);
        drop(legacy_service);

        let foreign_state = serde_json::json!({
            "format_version": 2,
            "managed_hub_id": "foreign-hub",
            "streams": []
        });
        let (foreign_bundle, foreign_path) = make_bundle("foreign-bundle", foreign_state);
        let foreign_bytes = std::fs::read(&foreign_path).unwrap();
        let mut foreign_service = crate::HubService::with_bundle_root(&foreign_bundle)
            .with_run_control_owner(owner.clone())
            .unwrap();
        assert!(foreign_service.prepare_delivery_state_writer().is_err());
        assert_eq!(
            std::fs::read(owner.run_state_path()).unwrap(),
            before_run_state
        );
        assert_eq!(std::fs::read(&foreign_path).unwrap(), foreign_bytes);
        drop(foreign_service);
        drop(owner);
        std::fs::remove_dir_all(root).unwrap();
    }
}
