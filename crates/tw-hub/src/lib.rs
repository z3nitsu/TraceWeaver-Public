pub mod analyst_query;
pub mod capture_plan;
pub mod client_api;
mod correlation_query;
mod delivery_snapshot;
pub mod enrollment_control;
pub mod enrollment_invitation;
pub mod enrollment_request;
pub mod enrollment_transport;
mod frida_supervisor;
pub mod hub_run_control;
pub mod identity_config;
pub mod managed_capture;
pub mod managed_pki;
pub mod node_join;
#[cfg(target_os = "linux")]
pub mod selected_call_adapter;
pub mod storage_usage;
pub mod target_preparation;
pub use frida_supervisor::{
    AdapterDiagnostics, AdapterLimits, CaptureCancellation, CaptureFailure, CaptureFailureCode,
    CapturePullHandle, CaptureReport, MAX_ADAPTER_AGENT_BYTES, MAX_ADAPTER_CAPTURE_BYTES,
    MAX_ADAPTER_CAPTURE_FRAMES, MAX_ADAPTER_CAPTURE_TIMEOUT, MAX_ADAPTER_CONTROL_FRAME_BYTES,
    MAX_ADAPTER_CONTROL_MESSAGES, MAX_ADAPTER_CONTROL_TOTAL_BYTES, MAX_ADAPTER_QUEUE_BYTES,
    MAX_ADAPTER_QUEUE_FRAMES, MAX_ADAPTER_SHUTDOWN_GRACE, MAX_ADAPTER_STARTUP_TIMEOUT,
    MAX_ADAPTER_STDERR_TAIL_BYTES, MAX_ADAPTER_TARGET_BYTES,
};

#[allow(clippy::result_large_err)]
pub mod protocol {
    tonic::include_proto!("traceweaver.hub.v1");
}

pub mod enrollment_protocol {
    tonic::include_proto!("traceweaver.enrollment.v1");
}
use protocol::node_registry_server::{NodeRegistry, NodeRegistryServer};
use protocol::{
    CompleteRunRequest, CompleteRunResponse, DeliveryResult, DeliveryRunState, EventBatchRequest,
    EventBatchResponse, FinalizeRunRequest, FinalizeRunResponse, HeartbeatRequest,
    HeartbeatResponse, NegotiateRunRecipeRequest, NegotiateRunRecipeResponse,
    QueryVerifiedStaticMappingsRequest, QueryVerifiedStaticMappingsResponse, RegisterNodeRequest,
    RegisterNodeResponse, RegistrationCapability, ResumeRunRequest, ResumeRunResponse,
    SequencedCollectorMessage, SequencedEventBatchRequest, SequencedEventBatchResponse,
    VerifiedStaticMappingResult,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, RwLock};
use tonic::transport::{
    Certificate, Channel, ClientTlsConfig, Endpoint, Identity, ServerTlsConfig,
};
pub const HUB_NODE_PROTOCOL_VERSION: u32 = 1;
/// Current registration compatibility offer; separate from capture capabilities.
pub const CURRENT_RUN_CONTROL_VERSION_OFFERS: &[u32] = &[1];
// Old empty offers and omitted reply fields always mean immutable legacy v1.
const LEGACY_REGISTRATION_RUN_CONTROL_VERSION: u32 = 1;
const MAX_RUN_CONTROL_VERSION_OFFERS: usize = 8;

#[allow(clippy::result_large_err)]
fn select_registration_run_control_version(offered: &[u32]) -> Result<u32, tonic::Status> {
    select_registration_run_control_version_for_required(
        offered,
        LEGACY_REGISTRATION_RUN_CONTROL_VERSION,
        CURRENT_RUN_CONTROL_VERSION_OFFERS,
    )
}

#[allow(clippy::result_large_err)]
fn select_registration_run_control_version_for_required(
    offered: &[u32],
    required_version: u32,
    known_supported_versions: &[u32],
) -> Result<u32, tonic::Status> {
    let invalid =
        || tonic::Status::failed_precondition("unsupported or invalid Run-control version offer");
    let mut seen = BTreeSet::new();
    if offered.len() > MAX_RUN_CONTROL_VERSION_OFFERS
        || offered
            .iter()
            .any(|version| *version == 0 || !seen.insert(*version))
    {
        return Err(invalid());
    }
    let selected = if offered.is_empty() {
        LEGACY_REGISTRATION_RUN_CONTROL_VERSION
    } else {
        if !offered.contains(&required_version) {
            return Err(invalid());
        }
        required_version
    };
    if selected != required_version || !known_supported_versions.contains(&selected) {
        return Err(invalid());
    }
    Ok(selected)
}

/// Validated registration compatibility selection, kept outside durable Node/Run data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunControlSelection(u32);

impl RunControlSelection {
    pub const fn version(self) -> u32 {
        self.0
    }

    // Existing APIs without a selection argument retain their fixed v1 contract.
    pub(crate) const fn legacy_v1() -> Self {
        Self(LEGACY_REGISTRATION_RUN_CONTROL_VERSION)
    }
}

/// Normalize only registration's omitted selection0 to immutable legacy1.
#[allow(clippy::result_large_err)]
pub fn normalize_registration_run_control_selection(
    selected: u32,
    offered: &[u32],
) -> Result<RunControlSelection, tonic::Status> {
    let selected = if selected == 0 {
        LEGACY_REGISTRATION_RUN_CONTROL_VERSION
    } else {
        selected
    };
    let was_offered = if offered.is_empty() {
        selected == LEGACY_REGISTRATION_RUN_CONTROL_VERSION
    } else {
        offered.contains(&selected)
    };
    if !CURRENT_RUN_CONTROL_VERSION_OFFERS.contains(&selected) || !was_offered {
        return Err(tonic::Status::failed_precondition(
            "unsupported selected Run-control version",
        ));
    }
    Ok(RunControlSelection(selected))
}

/// Validate current-v1 selection without changing the raw registration reply.
#[allow(clippy::result_large_err)]
pub fn validate_registration_run_control_selection(
    selected: u32,
    offered: &[u32],
) -> Result<(), tonic::Status> {
    normalize_registration_run_control_selection(selected, offered).map(|_| ())
}

#[derive(Clone, Default)]
pub struct Registry {
    pub nodes: Arc<Mutex<BTreeMap<String, RegisteredNode>>>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredNode {
    pub node_version: String,
    pub platform: String,
    pub architecture: String,
    pub capability_model: tw_core::NodeCapabilityModel,
    /// Ephemeral NodeID-keyed compatibility selection, not software attestation.
    pub selected_run_control_version: u32,
    pub heartbeat_count: u64,
}
impl Registry {
    /// Observe bounded current model metadata for Nodes named by this ledger only.
    /// The registry lock is held only while borrowed models are counted and hashed.
    pub(crate) fn observe_run_capacity_models(
        &self,
        store: &hub_run_control::RunStore,
    ) -> Result<Vec<hub_run_control::capacity::RegistryModelObservation>, String> {
        use hub_run_control::capacity::{ObservedModelSize, RegistryModelObservation};
        store
            .validate()
            .map_err(|_| "invalid Hub Run-capacity snapshot")?;
        let node_ids: BTreeSet<String> = store.runs.iter().map(|run| run.node_id.clone()).collect();
        let nodes = self
            .nodes
            .lock()
            .map_err(|_| "Hub Node registry unavailable")?;
        let mut observations = Vec::with_capacity(node_ids.len());
        for node_id in node_ids {
            match nodes.get(&node_id) {
                None => observations.push(RegistryModelObservation::Missing { node_id }),
                Some(node)
                    if node.selected_run_control_version
                        != hub_run_control::RUN_CONTROL_VERSION =>
                {
                    observations.push(RegistryModelObservation::IncompatibleVersion {
                        node_id,
                        version: node.selected_run_control_version,
                    });
                }
                Some(node) => match ObservedModelSize::from_registered_model(
                    &node_id,
                    node.selected_run_control_version,
                    &node.capability_model,
                ) {
                    Ok(model) => observations.push(RegistryModelObservation::Available(model)),
                    Err(_) => observations.push(RegistryModelObservation::InvalidModel { node_id }),
                },
            }
        }
        Ok(observations)
    }
}

pub const MAX_EVENT_BATCH_MESSAGES: usize = 256;
pub const MAX_EVENT_BATCH_BYTES: usize = 1024 * 1024;
pub const MAX_GRPC_DECODING_MESSAGE_BYTES: usize = MAX_EVENT_BATCH_BYTES + 64 * 1024;
pub const MAX_NODE_ID_BYTES: usize = 256;
pub const MAX_NODE_VERSION_BYTES: usize = 128;
pub const MAX_PLATFORM_BYTES: usize = 32;
pub const MAX_ARCHITECTURE_BYTES: usize = 64;
pub const MAX_NODE_ADAPTERS: usize = 8;
pub const MAX_NODE_CAPABILITIES: usize = 64;
pub const MAX_CAPABILITY_NAME_BYTES: usize = 128;
pub const MAX_CAPABILITY_DETAIL_BYTES: usize = 512;
pub const MAX_RUN_ID_BYTES: usize = 256;
pub const MAX_HUB_RUN_RECORDS: usize = tw_core::DEFAULT_MAX_RECORDS;
/// Maximum retained transport deliveries for one in-memory run. A delivery
/// can resolve to evidence or a strict-ingest diagnostic, so this is bounded
/// independently of collector sequence values.
pub const MAX_HUB_TRANSPORT_DELIVERIES: usize = MAX_HUB_RUN_RECORDS;
pub const MAX_HUB_TRANSPORT_RUNS: usize = 1024;
/// Raw collector bytes are retained only for the current in-memory delivery
/// window. They are never rewritten before strict tw-ingest processing.
pub const MAX_HUB_TRANSPORT_BYTES: usize = MAX_EVENT_BATCH_BYTES * 16;
pub const MAX_TRANSPORT_SEQUENCE: u64 = MAX_HUB_TRANSPORT_DELIVERIES as u64;
pub const MAX_NODE_SESSION_ID_BYTES: usize = 256;
pub const MAX_RECIPE_TARGET_BYTES: usize = 4096;
pub const MAX_RECIPE_STRING_BYTES: u32 = 1024 * 1024;
pub const MAX_RECIPE_MEMORY_BYTES: u32 = 16 * 1024 * 1024;
pub const MAX_RECIPE_STACK_FRAMES: u32 = 256;
pub const MAX_RECIPE_TIMEOUT_SECONDS: u32 = 24 * 60 * 60;
pub const MAX_QUERY_MODULE_ID_BYTES: usize = 256;
pub const MAX_QUERY_MAPPING_RESULTS: usize = 256;
/// PEM certificate/key inputs are independently bounded before they reach the
/// TLS stack. These limits are transport controls, not evidence controls.
pub const MAX_TLS_PEM_BYTES: usize = 64 * 1024;
pub const MAX_AUTHENTICATED_NODE_BINDINGS: usize = 1024;

fn analyst_records_fingerprint(
    records: &[tw_core::TraceRecord],
    max_bytes: usize,
) -> Result<(String, usize, usize), String> {
    use std::io::Write as _;
    struct FingerprintWriter {
        digest: Sha256,
        bytes: usize,
        max_bytes: usize,
    }
    impl std::io::Write for FingerprintWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let next = self
                .bytes
                .checked_add(bytes.len())
                .ok_or_else(|| std::io::Error::other("analyst record fingerprint overflow"))?;
            if next > self.max_bytes {
                return Err(std::io::Error::other(
                    "analyst record fingerprint work budget exceeded",
                ));
            }
            self.bytes = next;
            self.digest.update(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut writer = FingerprintWriter {
        digest: Sha256::new(),
        bytes: 0,
        max_bytes,
    };
    for record in records {
        serde_json::to_writer(&mut writer, record).map_err(|error| {
            let text = error.to_string();
            if text.contains("work budget exceeded") {
                "analyst record fingerprint work budget exceeded".to_owned()
            } else {
                "cannot fingerprint accepted analyst records".to_owned()
            }
        })?;
        writer.write_all(b"\n").map_err(|error| {
            if error.to_string().contains("work budget exceeded") {
                "analyst record fingerprint work budget exceeded".to_owned()
            } else {
                "cannot fingerprint accepted analyst records".to_owned()
            }
        })?;
    }
    Ok((
        tw_core::sha256_hex(&writer.digest.finalize()),
        records.len(),
        writer.bytes,
    ))
}

fn capture_outcome_from_proto(value: i32) -> Option<hub_run_control::CaptureOutcome> {
    match protocol::CaptureOutcomeV1::try_from(value).ok()? {
        protocol::CaptureOutcomeV1::Succeeded => Some(hub_run_control::CaptureOutcome::Succeeded),
        protocol::CaptureOutcomeV1::Failed => Some(hub_run_control::CaptureOutcome::Failed),
        protocol::CaptureOutcomeV1::Cancelled => Some(hub_run_control::CaptureOutcome::Cancelled),
        protocol::CaptureOutcomeV1::Interrupted => {
            Some(hub_run_control::CaptureOutcome::Interrupted)
        }
        protocol::CaptureOutcomeV1::Unspecified => None,
    }
}

fn capture_class_from_proto(value: i32) -> Option<hub_run_control::CaptureFailureClass> {
    match protocol::CaptureFailureClassV1::try_from(value).ok()? {
        protocol::CaptureFailureClassV1::None => Some(hub_run_control::CaptureFailureClass::None),
        protocol::CaptureFailureClassV1::Startup => {
            Some(hub_run_control::CaptureFailureClass::Startup)
        }
        protocol::CaptureFailureClassV1::Readiness => {
            Some(hub_run_control::CaptureFailureClass::Readiness)
        }
        protocol::CaptureFailureClassV1::Runtime => {
            Some(hub_run_control::CaptureFailureClass::Runtime)
        }
        protocol::CaptureFailureClassV1::Protocol => {
            Some(hub_run_control::CaptureFailureClass::Protocol)
        }
        protocol::CaptureFailureClassV1::TargetCrash => {
            Some(hub_run_control::CaptureFailureClass::TargetCrash)
        }
        protocol::CaptureFailureClassV1::Cleanup => {
            Some(hub_run_control::CaptureFailureClass::Cleanup)
        }
        protocol::CaptureFailureClassV1::Timeout => {
            Some(hub_run_control::CaptureFailureClass::Timeout)
        }
        protocol::CaptureFailureClassV1::Cancellation => {
            Some(hub_run_control::CaptureFailureClass::Cancellation)
        }
        protocol::CaptureFailureClassV1::Delivery => {
            Some(hub_run_control::CaptureFailureClass::Delivery)
        }
        protocol::CaptureFailureClassV1::Spool => Some(hub_run_control::CaptureFailureClass::Spool),
        protocol::CaptureFailureClassV1::Evidence => {
            Some(hub_run_control::CaptureFailureClass::Evidence)
        }
        protocol::CaptureFailureClassV1::Ingestion => {
            Some(hub_run_control::CaptureFailureClass::Ingestion)
        }
        protocol::CaptureFailureClassV1::Interruption => {
            Some(hub_run_control::CaptureFailureClass::Interruption)
        }
        protocol::CaptureFailureClassV1::Unspecified => None,
    }
}

fn capture_source_from_proto(value: i32) -> Option<hub_run_control::CaptureFailureSource> {
    match protocol::CaptureFailureSourceV1::try_from(value).ok()? {
        protocol::CaptureFailureSourceV1::NodeAdapter => {
            Some(hub_run_control::CaptureFailureSource::NodeAdapter)
        }
        protocol::CaptureFailureSourceV1::SensorControl => {
            Some(hub_run_control::CaptureFailureSource::SensorControl)
        }
        protocol::CaptureFailureSourceV1::Target => {
            Some(hub_run_control::CaptureFailureSource::Target)
        }
        protocol::CaptureFailureSourceV1::HubDelivery => {
            Some(hub_run_control::CaptureFailureSource::HubDelivery)
        }
        protocol::CaptureFailureSourceV1::HubIngestion => {
            Some(hub_run_control::CaptureFailureSource::HubIngestion)
        }
        protocol::CaptureFailureSourceV1::NodeSpool => {
            Some(hub_run_control::CaptureFailureSource::NodeSpool)
        }
        protocol::CaptureFailureSourceV1::HubEvidence => {
            Some(hub_run_control::CaptureFailureSource::HubEvidence)
        }
        protocol::CaptureFailureSourceV1::Cancellation => {
            Some(hub_run_control::CaptureFailureSource::Cancellation)
        }
        protocol::CaptureFailureSourceV1::Recovery => {
            Some(hub_run_control::CaptureFailureSource::Recovery)
        }
        protocol::CaptureFailureSourceV1::Unspecified => None,
    }
}

fn capture_outcome_to_proto(value: hub_run_control::CaptureOutcome) -> i32 {
    match value {
        hub_run_control::CaptureOutcome::Succeeded => protocol::CaptureOutcomeV1::Succeeded as i32,
        hub_run_control::CaptureOutcome::Failed => protocol::CaptureOutcomeV1::Failed as i32,
        hub_run_control::CaptureOutcome::Cancelled => protocol::CaptureOutcomeV1::Cancelled as i32,
        hub_run_control::CaptureOutcome::Interrupted => {
            protocol::CaptureOutcomeV1::Interrupted as i32
        }
    }
}

fn capture_class_to_proto(value: hub_run_control::CaptureFailureClass) -> i32 {
    match value {
        hub_run_control::CaptureFailureClass::None => protocol::CaptureFailureClassV1::None as i32,
        hub_run_control::CaptureFailureClass::Startup => {
            protocol::CaptureFailureClassV1::Startup as i32
        }
        hub_run_control::CaptureFailureClass::Readiness => {
            protocol::CaptureFailureClassV1::Readiness as i32
        }
        hub_run_control::CaptureFailureClass::Runtime => {
            protocol::CaptureFailureClassV1::Runtime as i32
        }
        hub_run_control::CaptureFailureClass::Protocol => {
            protocol::CaptureFailureClassV1::Protocol as i32
        }
        hub_run_control::CaptureFailureClass::TargetCrash => {
            protocol::CaptureFailureClassV1::TargetCrash as i32
        }
        hub_run_control::CaptureFailureClass::Cleanup => {
            protocol::CaptureFailureClassV1::Cleanup as i32
        }
        hub_run_control::CaptureFailureClass::Timeout => {
            protocol::CaptureFailureClassV1::Timeout as i32
        }
        hub_run_control::CaptureFailureClass::Cancellation => {
            protocol::CaptureFailureClassV1::Cancellation as i32
        }
        hub_run_control::CaptureFailureClass::Delivery => {
            protocol::CaptureFailureClassV1::Delivery as i32
        }
        hub_run_control::CaptureFailureClass::Spool => {
            protocol::CaptureFailureClassV1::Spool as i32
        }
        hub_run_control::CaptureFailureClass::Evidence => {
            protocol::CaptureFailureClassV1::Evidence as i32
        }
        hub_run_control::CaptureFailureClass::Ingestion => {
            protocol::CaptureFailureClassV1::Ingestion as i32
        }
        hub_run_control::CaptureFailureClass::Interruption => {
            protocol::CaptureFailureClassV1::Interruption as i32
        }
    }
}

fn capture_source_to_proto(value: hub_run_control::CaptureFailureSource) -> i32 {
    match value {
        hub_run_control::CaptureFailureSource::NodeAdapter => {
            protocol::CaptureFailureSourceV1::NodeAdapter as i32
        }
        hub_run_control::CaptureFailureSource::SensorControl => {
            protocol::CaptureFailureSourceV1::SensorControl as i32
        }
        hub_run_control::CaptureFailureSource::Target => {
            protocol::CaptureFailureSourceV1::Target as i32
        }
        hub_run_control::CaptureFailureSource::HubDelivery => {
            protocol::CaptureFailureSourceV1::HubDelivery as i32
        }
        hub_run_control::CaptureFailureSource::HubIngestion => {
            protocol::CaptureFailureSourceV1::HubIngestion as i32
        }
        hub_run_control::CaptureFailureSource::NodeSpool => {
            protocol::CaptureFailureSourceV1::NodeSpool as i32
        }
        hub_run_control::CaptureFailureSource::HubEvidence => {
            protocol::CaptureFailureSourceV1::HubEvidence as i32
        }
        hub_run_control::CaptureFailureSource::Cancellation => {
            protocol::CaptureFailureSourceV1::Cancellation as i32
        }
        hub_run_control::CaptureFailureSource::Recovery => {
            protocol::CaptureFailureSourceV1::Recovery as i32
        }
    }
}

fn terminal_result_to_proto(
    outcome: &hub_run_control::CaptureTerminalOutcome,
) -> protocol::CaptureTerminalResultV1 {
    protocol::CaptureTerminalResultV1 {
        terminal_version: outcome.schema_version,
        outcome: capture_outcome_to_proto(outcome.outcome),
        classification: capture_class_to_proto(outcome.classification),
        source: capture_source_to_proto(outcome.source),
        reported_at_unix: outcome.reported_at_unix,
        accepted_evidence: outcome.accepted_evidence,
        backend_ready: outcome.backend_ready,
        has_final_sequence: outcome.final_sequence.is_some(),
        final_sequence: outcome.final_sequence.unwrap_or_default(),
        delivery_drained: outcome.delivery_drained,
        cleanup_confirmed: outcome.cleanup_confirmed,
        diagnostics: outcome.diagnostics.clone(),
        product_capture_proof: outcome
            .product_capture_proof
            .as_ref()
            .map(product_capture_proof_to_proto),
    }
}

pub(crate) fn product_readiness_proof_to_proto(
    value: &tw_core::ManagedProductReadinessProof,
) -> protocol::ProductReadinessProofV1 {
    protocol::ProductReadinessProofV1 {
        schema_version: value.schema_version,
        target_binding: Some(protocol::ProductTargetBindingProofV1 {
            pid: value.target_binding.pid,
            ppid: value.target_binding.ppid,
            start_time: value.target_binding.start_time,
            target_sha256: value.target_binding.target_sha256.clone(),
            binding_token_sha256: value.target_binding.binding_token_sha256.clone(),
        }),
        observation_epoch: Some(protocol::ProductObservationEpochProofV1 {
            binding_token_sha256: value.observation_epoch.binding_token_sha256.clone(),
            epoch_token_sha256: value.observation_epoch.epoch_token_sha256.clone(),
            sensor_ack_sha256: value.observation_epoch.sensor_ack_sha256.clone(),
            accepted_before_resume: value.observation_epoch.accepted_before_resume,
        }),
    }
}

pub(crate) fn product_readiness_proof_from_proto(
    value: protocol::ProductReadinessProofV1,
) -> Result<tw_core::ManagedProductReadinessProof, String> {
    let target = value
        .target_binding
        .ok_or("product readiness proof lacks target binding")?;
    let epoch = value
        .observation_epoch
        .ok_or("product readiness proof lacks accepted observation epoch")?;
    let proof = tw_core::ManagedProductReadinessProof {
        schema_version: value.schema_version,
        target_binding: tw_core::ManagedProductTargetBindingProof {
            pid: target.pid,
            ppid: target.ppid,
            start_time: target.start_time,
            target_sha256: target.target_sha256,
            binding_token_sha256: target.binding_token_sha256,
        },
        observation_epoch: tw_core::ManagedProductObservationEpochProof {
            binding_token_sha256: epoch.binding_token_sha256,
            epoch_token_sha256: epoch.epoch_token_sha256,
            sensor_ack_sha256: epoch.sensor_ack_sha256,
            accepted_before_resume: epoch.accepted_before_resume,
        },
    };
    proof.validate()?;
    Ok(proof)
}

fn product_capture_proof_to_proto(
    value: &tw_core::ManagedProductCaptureProof,
) -> protocol::ProductCaptureProofV1 {
    use protocol as p;
    use tw_core as c;
    p::ProductCaptureProofV1 {
        schema_version: value.schema_version,
        target_binding: Some(p::ProductTargetBindingProofV1 {
            pid: value.target_binding.pid,
            ppid: value.target_binding.ppid,
            start_time: value.target_binding.start_time,
            target_sha256: value.target_binding.target_sha256.clone(),
            binding_token_sha256: value.target_binding.binding_token_sha256.clone(),
        }),
        observation_epoch: value.observation_epoch.as_ref().map(|epoch| {
            p::ProductObservationEpochProofV1 {
                binding_token_sha256: epoch.binding_token_sha256.clone(),
                epoch_token_sha256: epoch.epoch_token_sha256.clone(),
                sensor_ack_sha256: epoch.sensor_ack_sha256.clone(),
                accepted_before_resume: epoch.accepted_before_resume,
            }
        }),
        observation_epoch_unavailable_reason: value
            .observation_epoch_unavailable_reason
            .map(|_| p::ProductObservationEpochUnavailableReasonV1::NotAccepted as i32)
            .unwrap_or_default(),
        terminal_status: value
            .terminal_status
            .as_ref()
            .map(|status| p::LinuxPidfdStatusProofV1 {
                schema_version: status.schema_version,
                state: match status.state {
                    c::ManagedLinuxPidfdStatusState::Known => {
                        p::LinuxPidfdStatusStateV1::Known as i32
                    }
                    c::ManagedLinuxPidfdStatusState::Unavailable => {
                        p::LinuxPidfdStatusStateV1::Unavailable as i32
                    }
                },
                provenance: match status.provenance {
                    c::ManagedLinuxPidfdStatusProvenance::ObservedBeforeCleanupIntent => {
                        p::LinuxPidfdStatusProvenanceV1::ObservedBeforeCleanupIntent as i32
                    }
                    c::ManagedLinuxPidfdStatusProvenance::ObservedAfterCleanupIntent => {
                        p::LinuxPidfdStatusProvenanceV1::ObservedAfterCleanupIntent as i32
                    }
                },
                pid: status.pid,
                ppid: status.ppid,
                start_time: status.start_time,
                pollin_observed: status.pollin_observed,
                pollhup_observed: status.pollhup_observed,
                query_count: status.query_count as u32,
                queries_stable: status.queries_stable,
                requested_mask: status.requested_mask,
                queries: status
                    .query_categories
                    .iter()
                    .zip(&status.returned_masks)
                    .zip(&status.raw_statuses)
                    .map(
                        |((category, returned_mask), raw_status)| p::LinuxPidfdQueryResultV1 {
                            category: match category {
                                c::ManagedLinuxPidfdQueryCategory::Ok => {
                                    p::LinuxPidfdQueryCategoryV1::Ok as i32
                                }
                                c::ManagedLinuxPidfdQueryCategory::AbiUnsupported => {
                                    p::LinuxPidfdQueryCategoryV1::AbiUnsupported as i32
                                }
                                c::ManagedLinuxPidfdQueryCategory::Unsupported => {
                                    p::LinuxPidfdQueryCategoryV1::Unsupported as i32
                                }
                                c::ManagedLinuxPidfdQueryCategory::InvalidRequest => {
                                    p::LinuxPidfdQueryCategoryV1::InvalidRequest as i32
                                }
                                c::ManagedLinuxPidfdQueryCategory::Permission => {
                                    p::LinuxPidfdQueryCategoryV1::Permission as i32
                                }
                                c::ManagedLinuxPidfdQueryCategory::IoctlError => {
                                    p::LinuxPidfdQueryCategoryV1::IoctlError as i32
                                }
                                c::ManagedLinuxPidfdQueryCategory::InvalidResponse => {
                                    p::LinuxPidfdQueryCategoryV1::InvalidResponse as i32
                                }
                                c::ManagedLinuxPidfdQueryCategory::MissingExit => {
                                    p::LinuxPidfdQueryCategoryV1::MissingExit as i32
                                }
                                c::ManagedLinuxPidfdQueryCategory::InvalidWaitStatus => {
                                    p::LinuxPidfdQueryCategoryV1::InvalidWaitStatus as i32
                                }
                            },
                            returned_mask: *returned_mask,
                            raw_status: *raw_status,
                        },
                    )
                    .collect(),
                kind: status
                    .kind
                    .map(|kind| match kind {
                        c::ManagedLinuxPidfdStatusKind::Exited => {
                            p::LinuxPidfdStatusKindV1::Exited as i32
                        }
                        c::ManagedLinuxPidfdStatusKind::Signaled => {
                            p::LinuxPidfdStatusKindV1::Signaled as i32
                        }
                    })
                    .unwrap_or_default(),
                exit_code: status.exit_code.map(u32::from),
                signal: status.signal.map(u32::from),
                core_dumped: status.core_dumped,
                unavailable_reason: status
                    .unavailable_reason
                    .map(|reason| match reason {
                        c::ManagedLinuxPidfdUnavailableReason::AbiUnsupported => {
                            p::LinuxPidfdUnavailableReasonV1::AbiUnsupported as i32
                        }
                        c::ManagedLinuxPidfdUnavailableReason::Unsupported => {
                            p::LinuxPidfdUnavailableReasonV1::Unsupported as i32
                        }
                        c::ManagedLinuxPidfdUnavailableReason::InvalidRequest => {
                            p::LinuxPidfdUnavailableReasonV1::InvalidRequest as i32
                        }
                        c::ManagedLinuxPidfdUnavailableReason::Permission => {
                            p::LinuxPidfdUnavailableReasonV1::Permission as i32
                        }
                        c::ManagedLinuxPidfdUnavailableReason::IoctlError => {
                            p::LinuxPidfdUnavailableReasonV1::IoctlError as i32
                        }
                        c::ManagedLinuxPidfdUnavailableReason::InvalidResponse => {
                            p::LinuxPidfdUnavailableReasonV1::InvalidResponse as i32
                        }
                        c::ManagedLinuxPidfdUnavailableReason::MissingExit => {
                            p::LinuxPidfdUnavailableReasonV1::MissingExit as i32
                        }
                        c::ManagedLinuxPidfdUnavailableReason::InvalidWaitStatus => {
                            p::LinuxPidfdUnavailableReasonV1::InvalidWaitStatus as i32
                        }
                        c::ManagedLinuxPidfdUnavailableReason::UnstableStatus => {
                            p::LinuxPidfdUnavailableReasonV1::UnstableStatus as i32
                        }
                        c::ManagedLinuxPidfdUnavailableReason::PidfdMissingPollin => {
                            p::LinuxPidfdUnavailableReasonV1::PidfdMissingPollin as i32
                        }
                        c::ManagedLinuxPidfdUnavailableReason::PidfdMissingHup => {
                            p::LinuxPidfdUnavailableReasonV1::PidfdMissingHup as i32
                        }
                    })
                    .unwrap_or_default(),
                authority: p::LinuxPidfdAuthorityV1::PidfdGetInfo as i32,
                pidfd_binding: p::LinuxPidfdBindingV1::ExactTarget as i32,
            }),
        terminal_status_unavailable_reason: value
            .terminal_status_unavailable_reason
            .map(|_| p::ProductTerminalStatusUnavailableReasonV1::ProofNotReceived as i32)
            .unwrap_or_default(),
        cleanup: Some(p::ProductCleanupProvenanceV1 {
            target_owner: p::ProductTargetOwnerV1::BridgeSpawnedTarget as i32,
            target_exit_confirmed: value.cleanup.target_exit_confirmed,
            cleanup_confirmed: value.cleanup.cleanup_confirmed,
        }),
    }
}

fn product_capture_proof_from_proto(
    value: protocol::ProductCaptureProofV1,
) -> Result<tw_core::ManagedProductCaptureProof, String> {
    use protocol as p;
    use tw_core as c;
    let target = value
        .target_binding
        .ok_or("product capture proof lacks target binding")?;
    let observation_epoch =
        value
            .observation_epoch
            .map(|epoch| c::ManagedProductObservationEpochProof {
                binding_token_sha256: epoch.binding_token_sha256,
                epoch_token_sha256: epoch.epoch_token_sha256,
                sensor_ack_sha256: epoch.sensor_ack_sha256,
                accepted_before_resume: epoch.accepted_before_resume,
            });
    let observation_epoch_unavailable_reason = match value.observation_epoch_unavailable_reason {
        0 => None,
        v if v == p::ProductObservationEpochUnavailableReasonV1::NotAccepted as i32 => {
            Some(c::ManagedProductObservationEpochUnavailableReason::NotAccepted)
        }
        _ => return Err("product capture proof has an unknown epoch-unavailable reason".into()),
    };
    let terminal_status = value
        .terminal_status
        .map(
            |status| -> Result<c::ManagedLinuxPidfdStatusProof, String> {
                if status.queries.len() > 2 {
                    return Err("product pidfd proof exceeds bounded query count".into());
                }
                let state = match p::LinuxPidfdStatusStateV1::try_from(status.state).ok() {
                    Some(p::LinuxPidfdStatusStateV1::Known) => {
                        c::ManagedLinuxPidfdStatusState::Known
                    }
                    Some(p::LinuxPidfdStatusStateV1::Unavailable) => {
                        c::ManagedLinuxPidfdStatusState::Unavailable
                    }
                    _ => return Err("product pidfd proof has an unknown state".into()),
                };
                let provenance =
                    match p::LinuxPidfdStatusProvenanceV1::try_from(status.provenance).ok() {
                        Some(p::LinuxPidfdStatusProvenanceV1::ObservedBeforeCleanupIntent) => {
                            c::ManagedLinuxPidfdStatusProvenance::ObservedBeforeCleanupIntent
                        }
                        Some(p::LinuxPidfdStatusProvenanceV1::ObservedAfterCleanupIntent) => {
                            c::ManagedLinuxPidfdStatusProvenance::ObservedAfterCleanupIntent
                        }
                        _ => return Err("product pidfd proof has unknown status provenance".into()),
                    };
                let query_categories = status
                    .queries
                    .iter()
                    .map(|query| {
                        match p::LinuxPidfdQueryCategoryV1::try_from(query.category).ok() {
                            Some(p::LinuxPidfdQueryCategoryV1::Ok) => {
                                Ok(c::ManagedLinuxPidfdQueryCategory::Ok)
                            }
                            Some(p::LinuxPidfdQueryCategoryV1::AbiUnsupported) => {
                                Ok(c::ManagedLinuxPidfdQueryCategory::AbiUnsupported)
                            }
                            Some(p::LinuxPidfdQueryCategoryV1::Unsupported) => {
                                Ok(c::ManagedLinuxPidfdQueryCategory::Unsupported)
                            }
                            Some(p::LinuxPidfdQueryCategoryV1::InvalidRequest) => {
                                Ok(c::ManagedLinuxPidfdQueryCategory::InvalidRequest)
                            }
                            Some(p::LinuxPidfdQueryCategoryV1::Permission) => {
                                Ok(c::ManagedLinuxPidfdQueryCategory::Permission)
                            }
                            Some(p::LinuxPidfdQueryCategoryV1::IoctlError) => {
                                Ok(c::ManagedLinuxPidfdQueryCategory::IoctlError)
                            }
                            Some(p::LinuxPidfdQueryCategoryV1::InvalidResponse) => {
                                Ok(c::ManagedLinuxPidfdQueryCategory::InvalidResponse)
                            }
                            Some(p::LinuxPidfdQueryCategoryV1::MissingExit) => {
                                Ok(c::ManagedLinuxPidfdQueryCategory::MissingExit)
                            }
                            Some(p::LinuxPidfdQueryCategoryV1::InvalidWaitStatus) => {
                                Ok(c::ManagedLinuxPidfdQueryCategory::InvalidWaitStatus)
                            }
                            _ => {
                                Err("product pidfd proof has an unknown query category".to_owned())
                            }
                        }
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let kind = match p::LinuxPidfdStatusKindV1::try_from(status.kind).ok() {
                    Some(p::LinuxPidfdStatusKindV1::Unspecified) => None,
                    Some(p::LinuxPidfdStatusKindV1::Exited) => {
                        Some(c::ManagedLinuxPidfdStatusKind::Exited)
                    }
                    Some(p::LinuxPidfdStatusKindV1::Signaled) => {
                        Some(c::ManagedLinuxPidfdStatusKind::Signaled)
                    }
                    None => {
                        return Err("product pidfd proof has an unknown terminal status kind".into())
                    }
                };
                let unavailable_reason = match p::LinuxPidfdUnavailableReasonV1::try_from(
                    status.unavailable_reason,
                )
                .ok()
                {
                    Some(p::LinuxPidfdUnavailableReasonV1::Unspecified) => None,
                    Some(p::LinuxPidfdUnavailableReasonV1::AbiUnsupported) => {
                        Some(c::ManagedLinuxPidfdUnavailableReason::AbiUnsupported)
                    }
                    Some(p::LinuxPidfdUnavailableReasonV1::Unsupported) => {
                        Some(c::ManagedLinuxPidfdUnavailableReason::Unsupported)
                    }
                    Some(p::LinuxPidfdUnavailableReasonV1::InvalidRequest) => {
                        Some(c::ManagedLinuxPidfdUnavailableReason::InvalidRequest)
                    }
                    Some(p::LinuxPidfdUnavailableReasonV1::Permission) => {
                        Some(c::ManagedLinuxPidfdUnavailableReason::Permission)
                    }
                    Some(p::LinuxPidfdUnavailableReasonV1::IoctlError) => {
                        Some(c::ManagedLinuxPidfdUnavailableReason::IoctlError)
                    }
                    Some(p::LinuxPidfdUnavailableReasonV1::InvalidResponse) => {
                        Some(c::ManagedLinuxPidfdUnavailableReason::InvalidResponse)
                    }
                    Some(p::LinuxPidfdUnavailableReasonV1::MissingExit) => {
                        Some(c::ManagedLinuxPidfdUnavailableReason::MissingExit)
                    }
                    Some(p::LinuxPidfdUnavailableReasonV1::InvalidWaitStatus) => {
                        Some(c::ManagedLinuxPidfdUnavailableReason::InvalidWaitStatus)
                    }
                    Some(p::LinuxPidfdUnavailableReasonV1::UnstableStatus) => {
                        Some(c::ManagedLinuxPidfdUnavailableReason::UnstableStatus)
                    }
                    Some(p::LinuxPidfdUnavailableReasonV1::PidfdMissingPollin) => {
                        Some(c::ManagedLinuxPidfdUnavailableReason::PidfdMissingPollin)
                    }
                    Some(p::LinuxPidfdUnavailableReasonV1::PidfdMissingHup) => {
                        Some(c::ManagedLinuxPidfdUnavailableReason::PidfdMissingHup)
                    }
                    None => {
                        return Err("product pidfd proof has an unknown unavailable reason".into())
                    }
                };
                let authority = p::LinuxPidfdAuthorityV1::try_from(status.authority).ok();
                let pidfd_binding = p::LinuxPidfdBindingV1::try_from(status.pidfd_binding).ok();
                if authority != Some(p::LinuxPidfdAuthorityV1::PidfdGetInfo)
                    || pidfd_binding != Some(p::LinuxPidfdBindingV1::ExactTarget)
                {
                    return Err("product pidfd proof has unknown authority or binding".into());
                }
                let query_count = usize::try_from(status.query_count)
                    .map_err(|_| "product pidfd query count overflows".to_owned())?;
                if query_count != status.queries.len()
                    || status.exit_code.is_some_and(|v| v > 255)
                    || status.signal.is_some_and(|v| v > 255)
                {
                    return Err("product pidfd proof has inconsistent bounded fields".into());
                }
                Ok(c::ManagedLinuxPidfdStatusProof {
                    schema_version: status.schema_version,
                    state,
                    provenance,
                    authority: c::ManagedLinuxPidfdAuthority::PidfdGetInfo,
                    pidfd_binding: c::ManagedLinuxPidfdBinding::ExactTarget,
                    pid: status.pid,
                    ppid: status.ppid,
                    start_time: status.start_time,
                    pollin_observed: status.pollin_observed,
                    pollhup_observed: status.pollhup_observed,
                    query_count,
                    queries_stable: status.queries_stable,
                    requested_mask: status.requested_mask,
                    query_categories,
                    returned_masks: status
                        .queries
                        .iter()
                        .map(|query| query.returned_mask)
                        .collect(),
                    raw_statuses: status
                        .queries
                        .iter()
                        .map(|query| query.raw_status)
                        .collect(),
                    kind,
                    exit_code: status.exit_code.map(|v| v as u8),
                    signal: status.signal.map(|v| v as u8),
                    core_dumped: status.core_dumped,
                    unavailable_reason,
                })
            },
        )
        .transpose()?;
    let terminal_status_unavailable_reason = match value.terminal_status_unavailable_reason {
        0 => None,
        v if v == p::ProductTerminalStatusUnavailableReasonV1::ProofNotReceived as i32 => {
            Some(c::ManagedProductTerminalStatusUnavailableReason::ProofNotReceived)
        }
        _ => return Err("product capture proof has unknown status-unavailable reason".into()),
    };
    let cleanup = value
        .cleanup
        .ok_or("product capture proof lacks cleanup provenance")?;
    if p::ProductTargetOwnerV1::try_from(cleanup.target_owner).ok()
        != Some(p::ProductTargetOwnerV1::BridgeSpawnedTarget)
    {
        return Err("product capture proof has unknown target owner".into());
    }
    let proof = c::ManagedProductCaptureProof {
        schema_version: value.schema_version,
        target_binding: c::ManagedProductTargetBindingProof {
            pid: target.pid,
            ppid: target.ppid,
            start_time: target.start_time,
            target_sha256: target.target_sha256,
            binding_token_sha256: target.binding_token_sha256,
        },
        observation_epoch,
        observation_epoch_unavailable_reason,
        terminal_status,
        terminal_status_unavailable_reason,
        cleanup: c::ManagedProductCleanupProvenance {
            target_owner: c::ManagedProductTargetOwner::BridgeSpawnedTarget,
            target_exit_confirmed: cleanup.target_exit_confirmed,
            cleanup_confirmed: cleanup.cleanup_confirmed,
        },
    };
    proof.validate()?;
    Ok(proof)
}

fn terminal_from_proto(
    value: protocol::CaptureTerminalResultV1,
    node_id: &str,
    run_id: &str,
    assignment_fingerprint: &str,
) -> Result<hub_run_control::CaptureTerminalOutcome, String> {
    let outcome = capture_outcome_from_proto(value.outcome)
        .ok_or("terminal result has an unknown outcome")?;
    let classification = capture_class_from_proto(value.classification)
        .ok_or("terminal result has an unknown failure class")?;
    let source = capture_source_from_proto(value.source)
        .ok_or("terminal result has an unknown failure source")?;
    let terminal = hub_run_control::CaptureTerminalOutcome {
        schema_version: value.terminal_version,
        node_id: node_id.to_owned(),
        run_id: run_id.to_owned(),
        assignment_fingerprint: assignment_fingerprint.to_owned(),
        outcome,
        classification,
        source,
        reported_at_unix: value.reported_at_unix,
        accepted_evidence: value.accepted_evidence,
        backend_ready: value.backend_ready,
        final_sequence: value.has_final_sequence.then_some(value.final_sequence),
        delivery_drained: value.delivery_drained,
        cleanup_confirmed: value.cleanup_confirmed,
        product_capture_proof: value
            .product_capture_proof
            .map(product_capture_proof_from_proto)
            .transpose()?,
        diagnostics: value.diagnostics,
    };
    terminal.validate()?;
    Ok(terminal)
}

fn managed_capture_evidence_present(
    records: &[tw_core::TraceRecord],
    plan: &tw_core::EffectiveCapturePlan,
    product_capture: bool,
) -> bool {
    let expects_modules = plan
        .enabled_capabilities
        .iter()
        .any(|name| name == "modules.lifecycle");
    let expects_calls = plan
        .enabled_capabilities
        .iter()
        .any(|name| name == "calls.selected");
    let has_module = records.iter().any(|record| {
        matches!(
            record,
            tw_core::TraceRecord::Lifecycle(value)
                if matches!(value.data.as_ref(), tw_core::LifecycleData::ModuleLoaded { .. })
        )
    });
    let mut entries = std::collections::BTreeSet::new();
    let mut returns = std::collections::BTreeSet::new();
    for record in records {
        if let tw_core::TraceRecord::CallObservation(value) = record {
            match value.data.as_ref() {
                tw_core::calls::CallPhase::Enter { .. } => {
                    entries.insert(value.evidence_id.0.clone());
                }
                tw_core::calls::CallPhase::Return {
                    entry_evidence_id, ..
                } => {
                    returns.insert(entry_evidence_id.0.clone());
                }
            }
        }
    }
    let has_selected_call_pair = entries.iter().any(|entry| returns.contains(entry));
    let no_call_observations = entries.is_empty() && returns.is_empty();
    let call_evidence_valid =
        !expects_calls || has_selected_call_pair || (product_capture && no_call_observations);
    (!expects_modules || has_module) && call_evidence_valid
}

fn managed_capture_any_evidence_present(records: &[tw_core::TraceRecord]) -> bool {
    records.iter().any(|record| {
        matches!(
            record,
            tw_core::TraceRecord::CallObservation(_)
                | tw_core::TraceRecord::Observation(_)
                | tw_core::TraceRecord::MemoryObservation(_)
                | tw_core::TraceRecord::Lifecycle(_)
                | tw_core::TraceRecord::VerifiedStaticMapping(_)
                | tw_core::TraceRecord::DynamicResolutionObservation(_)
                | tw_core::TraceRecord::PermissionTransitionObservation(_)
                | tw_core::TraceRecord::FileActivityObservation(_)
                | tw_core::TraceRecord::RegistryWriteObservation(_)
                | tw_core::TraceRecord::NetworkActivityObservation(_)
                | tw_core::TraceRecord::ProcessActivityObservation(_)
        )
    })
}

fn generic_backend_ready_from_durable_state(state: HubRunState) -> bool {
    matches!(
        state,
        HubRunState::Capturing | HubRunState::DeliveryPending | HubRunState::CaptureEnded
    )
}

fn committed_managed_rejection_facts(
    sessions: &BTreeMap<(String, String), HubIngestionSession>,
    transport_runs: &BTreeMap<(String, String), HubTransportRun>,
    key: &(String, String),
) -> (bool, u64) {
    let accepted_evidence = sessions
        .get(key)
        .is_some_and(|session| managed_capture_any_evidence_present(&session.records));
    let committed_sequence = transport_runs
        .get(key)
        .map(|run| run.last_contiguous_sequence)
        .unwrap_or_default();
    (accepted_evidence, committed_sequence)
}

fn validate_recovered_terminal_consistency(
    record: &hub_run_control::RunRecord,
    delivery: Option<&HubTransportRun>,
    session: Option<&HubIngestionSession>,
) -> Result<(), String> {
    let Some(terminal) = record.terminal_outcome.as_ref() else {
        return Ok(());
    };
    if session.is_none()
        && (terminal.accepted_evidence
            || terminal.delivery_drained
            || terminal.outcome == hub_run_control::CaptureOutcome::Succeeded)
    {
        return Err(
            "persisted managed terminal claim requires a recovered evidence session".into(),
        );
    }
    let actual_evidence =
        session.is_some_and(|value| managed_capture_any_evidence_present(&value.records));
    if terminal.accepted_evidence != actual_evidence {
        return Err(
            "persisted managed terminal evidence claim conflicts with recovered records".into(),
        );
    }
    let Some(session) = session else {
        return Ok(());
    };
    let Some(delivery) = delivery else {
        return Err("recovered managed evidence has no durable delivery cursor".into());
    };
    if terminal.delivery_drained
        && terminal.final_sequence != Some(delivery.last_contiguous_sequence)
    {
        return Err("persisted managed terminal drain claim conflicts with delivery cursor".into());
    }
    if terminal.outcome == hub_run_control::CaptureOutcome::Succeeded {
        let plan = record
            .plan
            .as_ref()
            .ok_or("persisted managed success has no accepted capture plan")?;
        if !managed_capture_evidence_present(
            &session.records,
            plan,
            record.capture_request.is_some(),
        ) || !terminal.delivery_drained
            || terminal.final_sequence != Some(delivery.last_contiguous_sequence)
        {
            return Err(
                "persisted managed success lacks recovered evidence or exact delivery proof".into(),
            );
        }
    }
    Ok(())
}

/// Fingerprint-indexed live bindings, with a guided-issued marker.
pub type LiveNodeAuthBindings = Arc<RwLock<BTreeMap<String, (String, bool)>>>;

/// Hub-side mutual-TLS configuration. The configured certificate fingerprints
/// bind a verified client certificate to one stable TraceWeaver Node ID.
#[derive(Clone, PartialEq, Eq)]
pub struct MtlsHubTransportConfig {
    pub server_certificate_pem: Vec<u8>,
    pub server_private_key_pem: Vec<u8>,
    pub trusted_node_ca_pem: Vec<u8>,
    pub node_certificate_sha256: BTreeMap<String, String>,
}

/// Node-side mutual-TLS configuration. `expected_server_name` is passed to
/// rustls hostname verification; no insecure hostname bypass exists.
#[derive(Clone, PartialEq, Eq)]
pub struct MtlsNodeTransportConfig {
    pub hub_ca_pem: Vec<u8>,
    pub node_certificate_pem: Vec<u8>,
    pub node_private_key_pem: Vec<u8>,
    pub expected_server_name: String,
    /// Present only for guided managed identities. It enables persisted
    /// certificate/key checks and the Hub SPKI pin on all normal mTLS paths.
    pub managed_identity: Option<node_join::ManagedNodeIdentity>,
}

fn valid_tls_pem(value: &[u8]) -> bool {
    !value.is_empty() && value.len() <= MAX_TLS_PEM_BYTES
}

impl MtlsHubTransportConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_tls_pem(&self.server_certificate_pem)
            || !valid_tls_pem(&self.server_private_key_pem)
            || !valid_tls_pem(&self.trusted_node_ca_pem)
            || self.node_certificate_sha256.len() > MAX_AUTHENTICATED_NODE_BINDINGS
            || self
                .node_certificate_sha256
                .iter()
                .any(|(fingerprint, node_id)| {
                    !valid_sha256(fingerprint)
                        || fingerprint != &fingerprint.to_ascii_lowercase()
                        || !safe_path_segment(node_id, MAX_NODE_ID_BYTES)
                })
        {
            return Err("invalid bounded mTLS Hub transport configuration".into());
        }
        Ok(())
    }
}

impl MtlsNodeTransportConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_tls_pem(&self.hub_ca_pem)
            || !valid_tls_pem(&self.node_certificate_pem)
            || !valid_tls_pem(&self.node_private_key_pem)
            || !safe_path_segment(&self.expected_server_name, 253)
        {
            return Err("invalid bounded mTLS Node transport configuration".into());
        }
        Ok(())
    }
}

#[derive(Clone)]
struct HubIngestionSession {
    ingestor: tw_ingest::Ingestor,
    records: Vec<tw_core::TraceRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubDeliveryRunState {
    Active,
    Completing,
    Completed,
    Incomplete,
}

#[derive(Debug, Clone)]
struct AcceptedDelivery {
    payload_sha256: String,
}

const DURABLE_HUB_DELIVERY_STATE_FILE: &str = "hub-delivery-state-v1.json";
const DURABLE_HUB_DELIVERY_STATE_LEGACY_VERSION: u32 = 1;
const DURABLE_HUB_DELIVERY_STATE_MANAGED_VERSION: u32 = 2;
const MANAGED_EVIDENCE_SESSION_VERSION: u32 = 1;
const MAX_DURABLE_HUB_DELIVERY_STATE_BYTES: usize = 16 * 1024 * 1024;

struct DeliveryStateWriterLock {
    _file: Option<std::fs::File>,
}

#[cfg(unix)]
impl Drop for DeliveryStateWriterLock {
    fn drop(&mut self) {
        if let Some(file) = &self._file {
            // SAFETY: this Drop runs only when the final service Arc releases
            // the guard, and file remains live for the explicit unlock call.
            unsafe {
                let _ = libc::flock(std::os::fd::AsRawFd::as_raw_fd(file), libc::LOCK_UN);
            }
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct DurableHubDeliveryState {
    format_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    managed_hub_id: Option<String>,
    streams: Vec<DurableHubDeliveryStream>,
}

#[derive(Debug, Serialize, Deserialize)]
struct DurableHubDeliveryStream {
    node_id: String,
    run_id: String,
    accepted: Vec<DurableHubAcceptedDelivery>,
    raw_bytes: usize,
    last_contiguous_sequence: u64,
    state: u8,
    final_sequence: Option<u64>,
    finalized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    managed_evidence: Option<DurableManagedEvidenceSession>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DurableManagedEvidenceSession {
    format_version: u32,
    assignment_fingerprint: String,
    plan_sha256: String,
    frames: Vec<DurableManagedEvidenceFrame>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DurableManagedEvidenceFrame {
    sequence: u64,
    payload_base64: String,
}

#[derive(Debug, Clone)]
struct ManagedEvidenceSession {
    assignment_fingerprint: String,
    plan_sha256: String,
    frames: BTreeMap<u64, Vec<u8>>,
}

#[derive(Clone)]
struct ManagedCaptureAuthority {
    state: HubRunState,
    hub_id: String,
    assignment_fingerprint: String,
    plan_sha256: String,
    product_capture: bool,
    product_readiness_proof: Option<tw_core::ManagedProductReadinessProof>,
}

const MANAGED_FINALIZATION_CHECKPOINT_VERSION: u32 = 1;
const MANAGED_FINALIZATION_CHECKPOINT_DIR: &str = ".traceweaver-finalization-v1";
const MAX_MANAGED_FINALIZATION_CHECKPOINT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ManagedPublicationState {
    Prepared,
    Published,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedFinalizationCheckpoint {
    schema_version: u32,
    node_id: String,
    run_id: String,
    assignment_fingerprint: String,
    plan_sha256: String,
    accepted_through_sequence: u64,
    accepted_state_sha256: String,
    terminal_outcome: tw_core::ManagedCaptureTerminal,
    terminal_diagnostics_sha256: String,
    content_identity: tw_core::BundleContentIdentity,
    completed: bool,
    publication: ManagedPublicationState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedFinalizationResult {
    pub node_id: String,
    pub run_id: String,
    pub bundle_directory: std::path::PathBuf,
    pub manifest: tw_core::RunManifest,
    pub content_identity: tw_core::BundleContentIdentity,
    pub completed: bool,
}

fn accepted_plan_sha256(record: &hub_run_control::RunRecord) -> Result<String, String> {
    let plan = record
        .plan
        .as_ref()
        .ok_or("managed capture Run has no accepted plan")?;
    let bytes = serde_json::to_vec(plan).map_err(|_| "cannot serialize accepted capture plan")?;
    Ok(tw_core::sha256_hex(&bytes))
}

fn analyst_declared_capabilities(
    values: &[tw_core::NodeCapability],
) -> Vec<analyst_query::AnalystDeclaredCapability> {
    values
        .iter()
        .map(|capability| analyst_query::AnalystDeclaredCapability {
            name: capability.name.clone(),
            status: capability.status,
        })
        .collect()
}

fn analyst_capture_summary(
    record: &hub_run_control::RunRecord,
    module_sha256: &str,
    module_id: &str,
    snapshot: &str,
    content_identity: Option<&str>,
) -> Result<analyst_query::AnalystCaptureSummary, analyst_query::AnalystErrorCode> {
    let mut projected = analyst_query::AnalystCaptureSummary {
        schema_version: 1,
        node_id: record.node_id.clone(),
        run_id: record.run_id.clone(),
        module_sha256: module_sha256.to_owned(),
        module_id: module_id.to_owned(),
        snapshot: snapshot.to_owned(),
        content_identity: content_identity.map(str::to_owned),
        assignment_fingerprint: record.assignment_fingerprint.clone(),
        plan_source: analyst_query::AnalystCapturePlanSource::LegacyUnavailable,
        plan_available: false,
        plan_unavailable_reason: Some(
            analyst_query::AnalystCapturePlanUnavailableReason::AcceptedPlanMissing,
        ),
        plan_sha256: None,
        requested_capabilities: record.recipe.requested_capabilities.clone(),
        declaration_snapshot_available: false,
        declared_capture_capabilities: Vec::new(),
        declared_environment_capabilities: Vec::new(),
        features: Vec::new(),
        requested_limits: None,
        effective_limits: None,
        budget_profile: None,
        limits_reduced: None,
        adapter_kind: None,
        adapter_version: None,
        collector_version: None,
        collector_sha256: None,
        runtime_version: None,
        node_platform: None,
        node_architecture: None,
        target_platform: None,
        target_architecture: None,
        target_sha256: None,
        target_mode: None,
        layers: Vec::new(),
        reasons: Vec::new(),
        sensor_activation_configurable: None,
        runtime_hook_readiness_established: None,
        execution_ready: None,
    };

    if let Some(plan) = record.plan.as_ref() {
        plan.validate()
            .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?;
        let Some(truth) = plan.capture_truth.as_ref() else {
            projected.plan_unavailable_reason =
                Some(analyst_query::AnalystCapturePlanUnavailableReason::CaptureTruthMissing);
            let encoded = serde_json::to_vec(&projected)
                .map_err(|_| analyst_query::AnalystErrorCode::InvalidResponse)?;
            if encoded.len() > analyst_query::MAX_ANALYST_CAPTURE_SUMMARY_BYTES {
                return Err(analyst_query::AnalystErrorCode::ResourceLimit);
            }
            return Ok(projected);
        };
        let node = record
            .accepted_node_model
            .as_ref()
            .ok_or(analyst_query::AnalystErrorCode::ServiceUnavailable)?;
        crate::validate_registered_node_model(node)
            .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?;
        hub_run_control::validate_recipe(&record.recipe)
            .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?;
        if truth.validate().is_err()
            || plan.requested_capabilities != record.recipe.requested_capabilities
            || truth.requested_limits.string_bytes != record.recipe.string_bytes
            || truth.requested_limits.memory_bytes != record.recipe.memory_bytes
            || truth.requested_limits.stack_frames != record.recipe.stack_frames
            || truth.requested_limits.timeout_seconds != record.recipe.timeout_seconds
            || truth.node_platform != node.platform
            || truth.node_architecture != node.architecture
            || node.node_id.0 != record.node_id
        {
            return Err(analyst_query::AnalystErrorCode::ServiceUnavailable);
        }
        let plan_sha256 = accepted_plan_sha256(record)
            .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?;
        let declaration_for = |name: &str| {
            node.capture_capabilities
                .iter()
                .find(|capability| capability.name == name)
                .map(|capability| capability.status)
        };
        projected.plan_source = analyst_query::AnalystCapturePlanSource::AcceptedRunPlan;
        projected.plan_available = true;
        projected.plan_unavailable_reason = None;
        projected.plan_sha256 = Some(plan_sha256);
        projected.requested_capabilities = plan.requested_capabilities.clone();
        projected.declaration_snapshot_available = true;
        projected.declared_capture_capabilities =
            analyst_declared_capabilities(&node.capture_capabilities);
        projected.declared_environment_capabilities =
            analyst_declared_capabilities(&node.environment_capabilities);
        projected.features = truth
            .features
            .iter()
            .map(|feature| analyst_query::AnalystCaptureFeature {
                name: feature.name.clone(),
                requested: feature.requested,
                declaration: declaration_for(&feature.name),
                sensor_supported: feature.sensor_supported,
                available: feature.available,
                enabled: feature.enabled,
                reason: feature.reason,
            })
            .collect();
        projected.requested_limits = Some(truth.requested_limits.clone());
        projected.effective_limits = Some(truth.effective_limits.clone());
        projected.budget_profile = Some(truth.budget_profile);
        projected.limits_reduced = Some(truth.requested_limits != truth.effective_limits);
        projected.adapter_kind = Some(truth.adapter_kind.clone());
        projected.adapter_version = Some(truth.adapter_version.clone());
        projected.collector_version = Some(truth.collector_version.clone());
        projected.collector_sha256 = Some(truth.collector_sha256.clone());
        projected.runtime_version = truth.runtime_version.clone();
        projected.node_platform = Some(truth.node_platform.clone());
        projected.node_architecture = Some(truth.node_architecture.clone());
        projected.target_platform = truth.target_platform.clone();
        projected.target_architecture = truth.target_architecture.clone();
        projected.target_sha256 = truth.target_sha256.clone();
        projected.target_mode = Some(truth.target_mode);
        projected.layers = truth.layers.clone();
        projected.reasons = truth.reasons.clone();
        projected.sensor_activation_configurable = Some(truth.sensor_activation_configurable);
        projected.runtime_hook_readiness_established =
            Some(truth.runtime_hook_readiness_established);
        projected.execution_ready = Some(truth.execution_ready);
    }

    let encoded = serde_json::to_vec(&projected)
        .map_err(|_| analyst_query::AnalystErrorCode::InvalidResponse)?;
    if encoded.len() > analyst_query::MAX_ANALYST_CAPTURE_SUMMARY_BYTES {
        return Err(analyst_query::AnalystErrorCode::ResourceLimit);
    }
    Ok(projected)
}

fn managed_terminal_to_core(
    value: &hub_run_control::CaptureTerminalOutcome,
) -> tw_core::ManagedCaptureTerminal {
    tw_core::ManagedCaptureTerminal {
        outcome: match value.outcome {
            hub_run_control::CaptureOutcome::Succeeded => tw_core::ManagedCaptureOutcome::Succeeded,
            hub_run_control::CaptureOutcome::Failed => tw_core::ManagedCaptureOutcome::Failed,
            hub_run_control::CaptureOutcome::Cancelled => tw_core::ManagedCaptureOutcome::Cancelled,
            hub_run_control::CaptureOutcome::Interrupted => {
                tw_core::ManagedCaptureOutcome::Interrupted
            }
        },
        classification: match value.classification {
            hub_run_control::CaptureFailureClass::None => tw_core::ManagedCaptureFailureClass::None,
            hub_run_control::CaptureFailureClass::Startup => {
                tw_core::ManagedCaptureFailureClass::Startup
            }
            hub_run_control::CaptureFailureClass::Readiness => {
                tw_core::ManagedCaptureFailureClass::Readiness
            }
            hub_run_control::CaptureFailureClass::Runtime => {
                tw_core::ManagedCaptureFailureClass::Runtime
            }
            hub_run_control::CaptureFailureClass::Protocol => {
                tw_core::ManagedCaptureFailureClass::Protocol
            }
            hub_run_control::CaptureFailureClass::TargetCrash => {
                tw_core::ManagedCaptureFailureClass::TargetCrash
            }
            hub_run_control::CaptureFailureClass::Cleanup => {
                tw_core::ManagedCaptureFailureClass::Cleanup
            }
            hub_run_control::CaptureFailureClass::Timeout => {
                tw_core::ManagedCaptureFailureClass::Timeout
            }
            hub_run_control::CaptureFailureClass::Cancellation => {
                tw_core::ManagedCaptureFailureClass::Cancellation
            }
            hub_run_control::CaptureFailureClass::Delivery => {
                tw_core::ManagedCaptureFailureClass::Delivery
            }
            hub_run_control::CaptureFailureClass::Spool => {
                tw_core::ManagedCaptureFailureClass::Spool
            }
            hub_run_control::CaptureFailureClass::Evidence => {
                tw_core::ManagedCaptureFailureClass::Evidence
            }
            hub_run_control::CaptureFailureClass::Ingestion => {
                tw_core::ManagedCaptureFailureClass::Ingestion
            }
            hub_run_control::CaptureFailureClass::Interruption => {
                tw_core::ManagedCaptureFailureClass::Interruption
            }
        },
        source: match value.source {
            hub_run_control::CaptureFailureSource::NodeAdapter => {
                tw_core::ManagedCaptureFailureSource::NodeAdapter
            }
            hub_run_control::CaptureFailureSource::SensorControl => {
                tw_core::ManagedCaptureFailureSource::SensorControl
            }
            hub_run_control::CaptureFailureSource::Target => {
                tw_core::ManagedCaptureFailureSource::Target
            }
            hub_run_control::CaptureFailureSource::HubDelivery => {
                tw_core::ManagedCaptureFailureSource::HubDelivery
            }
            hub_run_control::CaptureFailureSource::HubIngestion => {
                tw_core::ManagedCaptureFailureSource::HubIngestion
            }
            hub_run_control::CaptureFailureSource::NodeSpool => {
                tw_core::ManagedCaptureFailureSource::NodeSpool
            }
            hub_run_control::CaptureFailureSource::HubEvidence => {
                tw_core::ManagedCaptureFailureSource::HubEvidence
            }
            hub_run_control::CaptureFailureSource::Cancellation => {
                tw_core::ManagedCaptureFailureSource::Cancellation
            }
            hub_run_control::CaptureFailureSource::Recovery => {
                tw_core::ManagedCaptureFailureSource::Recovery
            }
        },
        reported_at_unix: value.reported_at_unix,
        accepted_evidence: value.accepted_evidence,
        backend_ready: value.backend_ready,
        final_sequence: value.final_sequence,
        delivery_drained: value.delivery_drained,
        cleanup_confirmed: value.cleanup_confirmed,
        product_capture_proof: value.product_capture_proof.clone(),
        // Terminal diagnostics remain in the owner-protected RunStore.  A
        // bundle is portable evidence and must not export Node-local paths,
        // secrets, or arbitrary adapter text; the checkpoint binds the full
        // original diagnostic through a digest below.
        diagnostics: String::new(),
    }
}

fn managed_provenance(
    record: &hub_run_control::RunRecord,
    terminal: &hub_run_control::CaptureTerminalOutcome,
    accepted_through_sequence: u64,
) -> Result<tw_core::ManagedCaptureProvenance, String> {
    let plan = record
        .plan
        .as_ref()
        .ok_or("managed finalization requires an accepted plan")?;
    let truth = plan
        .capture_truth
        .as_ref()
        .ok_or("managed finalization requires detailed plan truth")?;
    let product_identity = match (
        record.capture_request.as_ref(),
        record.product_planning_identity.as_ref(),
    ) {
        (Some(request), Some(planning)) => {
            let encoded_request = serde_json::to_vec(request)
                .map_err(|_| "cannot encode immutable product request identity")?;
            Some(tw_core::ManagedProductCaptureIdentity {
                schema_version: tw_core::ManagedProductCaptureIdentity::VERSION,
                profile_name: request.profile().name().to_owned(),
                profile_version: request.profile().version(),
                profile_definition_sha256: request.profile().definition_sha256().to_owned(),
                export_name: request.target().selector().export_name().to_owned(),
                abi: request.target().selector().abi(),
                request_sha256: tw_core::sha256_hex(&encoded_request),
                descriptor_sha256: planning.descriptor_sha256.clone(),
            })
        }
        (None, None) => None,
        _ => return Err("managed product provenance identity is incomplete".into()),
    };
    let schema_version = if product_identity.is_some() {
        tw_core::MANAGED_CAPTURE_PROVENANCE_VERSION
    } else {
        // Keep generic capture manifests byte-compatible with their v1 shape; the
        // v2 provenance envelope is reserved for product-only proof fields.
        tw_core::LEGACY_MANAGED_CAPTURE_PROVENANCE_VERSION
    };
    let provenance = tw_core::ManagedCaptureProvenance {
        schema_version,
        node_id: record.node_id.clone(),
        run_id: record.run_id.clone(),
        assignment_fingerprint: record.assignment_fingerprint.clone(),
        plan_sha256: accepted_plan_sha256(record)?,
        requested_target: record.recipe.target.clone(),
        requested_capabilities: plan.requested_capabilities.clone(),
        enabled_capabilities: plan.enabled_capabilities.clone(),
        unavailable_capabilities: plan.unavailable_capabilities.clone(),
        requested_limits: truth.requested_limits.clone(),
        effective_limits: truth.effective_limits.clone(),
        capture_truth: truth.clone(),
        adapter_kind: truth.adapter_kind.clone(),
        adapter_version: truth.adapter_version.clone(),
        collector_version: truth.collector_version.clone(),
        collector_sha256: truth.collector_sha256.clone(),
        runtime_version: truth.runtime_version.clone(),
        node_platform: truth.node_platform.clone(),
        node_architecture: truth.node_architecture.clone(),
        target_platform: truth.target_platform.clone(),
        target_architecture: truth.target_architecture.clone(),
        target_sha256: truth.target_sha256.clone(),
        product_identity,
        accepted_through_sequence,
        terminal_outcome: managed_terminal_to_core(terminal),
    };
    provenance.validate()?;
    Ok(provenance)
}

fn managed_accepted_state_sha256(run: &HubTransportRun) -> Result<String, String> {
    #[derive(Serialize)]
    struct AcceptedState<'a> {
        accepted: Vec<(u64, &'a str)>,
        raw_bytes: usize,
        last_contiguous_sequence: u64,
        state: HubDeliveryRunStateWire,
        final_sequence: Option<u64>,
        finalized: bool,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "snake_case")]
    enum HubDeliveryRunStateWire {
        Active,
        Completing,
        Completed,
        Incomplete,
    }
    let state = match run.state {
        HubDeliveryRunState::Active => HubDeliveryRunStateWire::Active,
        HubDeliveryRunState::Completing => HubDeliveryRunStateWire::Completing,
        HubDeliveryRunState::Completed => HubDeliveryRunStateWire::Completed,
        HubDeliveryRunState::Incomplete => HubDeliveryRunStateWire::Incomplete,
    };
    let accepted = run
        .accepted
        .iter()
        .map(|(sequence, delivery)| (*sequence, delivery.payload_sha256.as_str()))
        .collect();
    let encoded = serde_json::to_vec(&AcceptedState {
        accepted,
        raw_bytes: run.raw_bytes,
        last_contiguous_sequence: run.last_contiguous_sequence,
        state,
        final_sequence: run.final_sequence,
        finalized: run.finalized,
    })
    .map_err(|_| "cannot encode managed accepted delivery state")?;
    Ok(tw_core::sha256_hex(&encoded))
}

fn managed_finalization_error(message: impl Into<String>) -> tw_core::TraceError {
    tw_core::TraceError::Integrity(message.into())
}

fn managed_path_is_real_directory(path: &std::path::Path) -> Result<(), String> {
    let metadata = std::fs::symlink_metadata(path).map_err(|_| {
        format!(
            "managed finalization path is unavailable: {}",
            path.display()
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(format!(
            "managed finalization path is not a real directory: {}",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.uid() != unsafe { libc::geteuid() }
            || metadata.permissions().mode() & 0o022 != 0
        {
            return Err(format!(
                "managed finalization directory is not owner-protected: {}",
                path.display()
            ));
        }
    }
    Ok(())
}

fn managed_create_private_directory(path: &std::path::Path) -> Result<(), String> {
    let mut created = false;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(format!(
                "managed finalization directory is not a real directory: {}",
                path.display()
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(path).map_err(|_| {
                format!(
                    "cannot create managed finalization directory: {}",
                    path.display()
                )
            })?;
            created = true;
        }
        Err(_) => {
            return Err(format!(
                "cannot inspect managed finalization directory: {}",
                path.display()
            ));
        }
        _ => {}
    }
    if created {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(
                |_| {
                    format!(
                        "cannot protect managed finalization directory: {}",
                        path.display()
                    )
                },
            )?;
        }
    } else {
        managed_path_is_real_directory(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = std::fs::symlink_metadata(path).map_err(|_| {
                format!(
                    "cannot inspect managed finalization directory: {}",
                    path.display()
                )
            })?;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(format!(
                    "existing managed finalization directory is not private: {}",
                    path.display()
                ));
            }
        }
    }
    managed_path_is_real_directory(path)
}

fn managed_bundle_files_are_regular(path: &std::path::Path) -> Result<(), String> {
    managed_path_is_real_directory(path)?;
    for file_name in ["manifest.json", "events.jsonl"] {
        let file_path = path.join(file_name);
        let metadata = std::fs::symlink_metadata(&file_path).map_err(|_| {
            format!(
                "managed bundle file is unavailable: {}",
                file_path.display()
            )
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(format!(
                "managed bundle file is not a regular file: {}",
                file_path.display()
            ));
        }
    }
    Ok(())
}

fn analyst_bundle_file_sizes(
    path: &std::path::Path,
) -> Result<(usize, usize), analyst_query::AnalystErrorCode> {
    managed_bundle_files_are_regular(path)
        .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?;
    let manifest = std::fs::metadata(path.join(tw_core::MANIFEST_FILE))
        .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?
        .len();
    let events = std::fs::metadata(path.join(tw_core::EVENTS_FILE))
        .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?
        .len();
    let manifest =
        usize::try_from(manifest).map_err(|_| analyst_query::AnalystErrorCode::ResourceLimit)?;
    let events =
        usize::try_from(events).map_err(|_| analyst_query::AnalystErrorCode::ResourceLimit)?;
    if manifest > tw_core::DEFAULT_MAX_MANIFEST_BYTES || events > tw_core::DEFAULT_MAX_EVENTS_BYTES
    {
        return Err(analyst_query::AnalystErrorCode::ResourceLimit);
    }
    Ok((manifest, events))
}

fn analyst_charge_query_work(
    budget: &mut usize,
    bytes: usize,
) -> Result<(), analyst_query::AnalystErrorCode> {
    *budget = budget
        .checked_add(bytes)
        .ok_or(analyst_query::AnalystErrorCode::ResourceLimit)?;
    if *budget > analyst_query::MAX_ANALYST_PUBLICATION_WORK_BYTES {
        return Err(analyst_query::AnalystErrorCode::ResourceLimit);
    }
    Ok(())
}

struct AnalystDerivedBundle {
    bundle: tw_core::TraceBundle,
    suffix_start: usize,
    content_identity: String,
}

fn analyst_read_bounded_file(
    path: &std::path::Path,
    maximum: usize,
) -> Result<Vec<u8>, analyst_query::AnalystErrorCode> {
    use std::io::Read;
    let file = std::fs::File::open(path)
        .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?;
    let mut bytes = Vec::with_capacity(maximum.min(4096));
    file.take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?;
    if bytes.len() > maximum {
        return Err(analyst_query::AnalystErrorCode::ResourceLimit);
    }
    Ok(bytes)
}

fn analyst_mapping_text(
    value: &str,
    maximum: usize,
    _field: &str,
    allow_space: bool,
) -> Result<String, analyst_query::AnalystErrorCode> {
    if value.is_empty() || value.len() > maximum {
        return Err(analyst_query::AnalystErrorCode::ResourceLimit);
    }
    let safe = value.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(byte, b':' | b'_' | b'.' | b'-' | b'+')
            || (allow_space && byte == b' ')
    });
    if !safe {
        return Err(analyst_query::AnalystErrorCode::IdentityMismatch);
    }
    Ok(value.to_owned())
}

fn analyst_mapping_item(
    mapping: &tw_core::VerifiedStaticMapping,
    module_sha256: &str,
    source_content_identity: &str,
) -> Result<analyst_query::AnalystVerifiedMappingItem, analyst_query::AnalystErrorCode> {
    if mapping.schema_version != tw_core::TRACE_SCHEMA_VERSION
        || mapping.verification_basis != "exact_sha256"
        || mapping.module_id != format!("sha256:{module_sha256}")
    {
        return Err(analyst_query::AnalystErrorCode::IdentityMismatch);
    }
    Ok(analyst_query::AnalystVerifiedMappingItem {
        schema_version: mapping.schema_version,
        mapping_id: analyst_mapping_text(&mapping.mapping_id, 512, "mapping ID", false)?,
        run_id: analyst_mapping_text(
            &mapping.run_id,
            analyst_query::MAX_ANALYST_RUN_ID_BYTES,
            "Run ID",
            false,
        )?,
        evidence_id: analyst_mapping_text(
            &mapping.evidence_id.0,
            analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES,
            "evidence ID",
            false,
        )?,
        mapping_evidence_id: analyst_mapping_text(
            &mapping.mapping_evidence_id.0,
            analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES,
            "mapping evidence ID",
            false,
        )?,
        module_id: mapping.module_id.clone(),
        module_sha256: module_sha256.to_owned(),
        rva: mapping.rva,
        frame_position: mapping.frame_position,
        function_id: analyst_mapping_text(&mapping.function_id, 512, "function ID", false)?,
        mapper_backend: analyst_mapping_text(&mapping.mapper_backend, 128, "mapper backend", true)?,
        mapper_version: analyst_mapping_text(&mapping.mapper_version, 128, "mapper version", true)?,
        verification_basis: analyst_mapping_text(
            &mapping.verification_basis,
            64,
            "verification basis",
            false,
        )?,
        source_content_identity: analyst_mapping_text(
            source_content_identity,
            71,
            "source content identity",
            false,
        )?,
    })
}

fn managed_manifest_canonical_base(
    candidate: &tw_core::RunManifest,
    canonical: &tw_core::RunManifest,
) -> bool {
    candidate.schema_version == canonical.schema_version
        && candidate.protocol_version == canonical.protocol_version
        && candidate.run_id == canonical.run_id
        && candidate.created_at == canonical.created_at
        && candidate.completed == canonical.completed
        && candidate.target_path == canonical.target_path
        && candidate.target_sha256 == canonical.target_sha256
        && candidate.collector == canonical.collector
        && candidate.managed_capture == canonical.managed_capture
}

/// Reproduce the bounded accounting performed by `TraceBundleWriter` without
/// accepting the manifest's self-reported counters or module list.  Managed
/// analyst publication is a read-only view of the accepted records, so a
/// coordinated rewrite of `manifest.json` and its checkpoint must not turn a
/// structurally valid bundle into an authoritative publication.
fn managed_manifest_matches_records(
    manifest: &tw_core::RunManifest,
    records: &[tw_core::TraceRecord],
) -> bool {
    let modules = tw_core::project_module_inventory(records);
    let mut observations = 0u64;
    let mut diagnostics = 0u64;
    let mut lifecycle = 0u64;
    let mut findings = 0u64;
    let mut hypotheses = 0u64;
    let mut correlations = 0u64;
    let mut static_mappings = 0u64;
    let mut dynamic_resolutions = 0u64;
    let mut permission_transitions = 0u64;
    let mut file_activities = 0u64;
    let mut registry_writes = 0u64;
    let mut network_activities = 0u64;
    let mut process_activities = 0u64;
    for record in records {
        match record {
            tw_core::TraceRecord::CallObservation(_) => {
                observations = observations.saturating_add(1);
            }
            tw_core::TraceRecord::Observation(_) => {
                observations = observations.saturating_add(1);
            }
            tw_core::TraceRecord::MemoryObservation(_) => {
                observations = observations.saturating_add(1);
            }
            tw_core::TraceRecord::Lifecycle(_) => {
                lifecycle = lifecycle.saturating_add(1);
            }
            tw_core::TraceRecord::Diagnostic(_) => {
                diagnostics = diagnostics.saturating_add(1);
            }
            tw_core::TraceRecord::Finding(_) => findings = findings.saturating_add(1),
            tw_core::TraceRecord::Hypothesis(_) => hypotheses = hypotheses.saturating_add(1),
            tw_core::TraceRecord::Correlation(_) => correlations = correlations.saturating_add(1),
            tw_core::TraceRecord::VerifiedStaticMapping(_) => {
                static_mappings = static_mappings.saturating_add(1)
            }
            tw_core::TraceRecord::DynamicResolutionObservation(_) => {
                dynamic_resolutions = dynamic_resolutions.saturating_add(1);
            }
            tw_core::TraceRecord::PermissionTransitionObservation(_) => {
                permission_transitions = permission_transitions.saturating_add(1);
            }
            tw_core::TraceRecord::FileActivityObservation(_) => {
                file_activities = file_activities.saturating_add(1);
            }
            tw_core::TraceRecord::RegistryWriteObservation(_) => {
                registry_writes = registry_writes.saturating_add(1);
            }
            tw_core::TraceRecord::NetworkActivityObservation(_) => {
                network_activities = network_activities.saturating_add(1);
            }
            tw_core::TraceRecord::ProcessActivityObservation(_) => {
                process_activities = process_activities.saturating_add(1);
            }
        }
    }
    manifest.modules == modules
        && manifest.observation_count == observations
        && manifest.diagnostic_count == diagnostics
        && manifest.lifecycle_count == lifecycle
        && manifest.finding_count == findings
        && manifest.hypothesis_count == hypotheses
        && manifest.correlation_count == correlations
        && manifest.static_mapping_count == static_mappings
        && manifest.dynamic_resolution_count == dynamic_resolutions
        && manifest.permission_transition_count == permission_transitions
        && manifest.file_activity_count == file_activities
        && manifest.registry_write_count == registry_writes
        && manifest.network_activity_count == network_activities
        && manifest.process_activity_count == process_activities
}

fn managed_path_is_real_file(path: &std::path::Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(format!(
                    "managed finalization path is a symlink: {}",
                    path.display()
                ));
            }
            if !metadata.is_file() {
                return Err(format!(
                    "managed finalization path is not a regular file: {}",
                    path.display()
                ));
            }
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(format!(
            "cannot inspect managed finalization path: {}",
            path.display()
        )),
    }
}

fn managed_read_checkpoint(
    path: &std::path::Path,
) -> Result<Option<ManagedFinalizationCheckpoint>, String> {
    if !managed_path_is_real_file(path)? {
        return Ok(None);
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| "cannot open managed finalization checkpoint")?
    };
    #[cfg(not(unix))]
    let mut file =
        std::fs::File::open(path).map_err(|_| "cannot open managed finalization checkpoint")?;
    use std::io::Read;
    let mut bytes = Vec::new();
    file.take((MAX_MANAGED_FINALIZATION_CHECKPOINT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read managed finalization checkpoint")?;
    if bytes.len() > MAX_MANAGED_FINALIZATION_CHECKPOINT_BYTES {
        return Err("managed finalization checkpoint exceeds its bound".into());
    }
    let checkpoint = serde_json::from_slice(&bytes)
        .map_err(|_| "managed finalization checkpoint is malformed")?;
    Ok(Some(checkpoint))
}

fn managed_write_checkpoint(
    path: &std::path::Path,
    checkpoint: &ManagedFinalizationCheckpoint,
) -> Result<(), String> {
    let bytes = serde_json::to_vec(checkpoint)
        .map_err(|_| "cannot encode managed finalization checkpoint")?;
    if bytes.len() > MAX_MANAGED_FINALIZATION_CHECKPOINT_BYTES {
        return Err("managed finalization checkpoint exceeds its bound".into());
    }
    if let Some(parent) = path.parent() {
        managed_path_is_real_directory(parent)?;
    }
    if let Some(existing) = managed_read_checkpoint(path)? {
        let same_binding = existing.schema_version == checkpoint.schema_version
            && existing.node_id == checkpoint.node_id
            && existing.run_id == checkpoint.run_id
            && existing.assignment_fingerprint == checkpoint.assignment_fingerprint
            && existing.plan_sha256 == checkpoint.plan_sha256
            && existing.accepted_through_sequence == checkpoint.accepted_through_sequence
            && existing.accepted_state_sha256 == checkpoint.accepted_state_sha256
            && existing.terminal_outcome == checkpoint.terminal_outcome
            && existing.terminal_diagnostics_sha256 == checkpoint.terminal_diagnostics_sha256
            && existing.content_identity == checkpoint.content_identity
            && existing.completed == checkpoint.completed;
        if !same_binding {
            return Err(
                "managed finalization checkpoint conflicts with the requested publication".into(),
            );
        }
        if existing.publication == ManagedPublicationState::Published
            || existing.publication == checkpoint.publication
        {
            return Ok(());
        }
    }
    let parent = path
        .parent()
        .ok_or("managed finalization checkpoint has no parent")?;
    let temporary = parent.join(format!(
        ".{}.tmp-{:016x}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("checkpoint"),
        rand::random::<u64>()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temporary)
        .map_err(|_| "cannot create managed finalization checkpoint temporary")?;
    let result = (|| {
        use std::io::Write;
        file.write_all(&bytes)
            .map_err(|_| "cannot write managed finalization checkpoint")?;
        file.sync_all()
            .map_err(|_| "cannot sync managed finalization checkpoint")?;
        match std::fs::rename(&temporary, path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let existing = managed_read_checkpoint(path)
                    .map_err(|error| error.to_owned())?
                    .ok_or_else(|| {
                        "managed finalization checkpoint appeared invalidly".to_owned()
                    })?;
                if existing == *checkpoint {
                    Ok(())
                } else {
                    Err(
                        "managed finalization checkpoint conflicts with the requested publication"
                            .to_owned(),
                    )
                }
            }
            Err(_) => Err("cannot commit managed finalization checkpoint".to_owned()),
        }
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

fn managed_expected_publication(
    path: &std::path::Path,
    expected: &tw_core::TraceBundle,
    expected_identity: &tw_core::BundleContentIdentity,
    records: &[tw_core::TraceRecord],
) -> Result<(), String> {
    managed_bundle_files_are_regular(path)?;
    let (bundle, identity) = tw_core::TraceBundle::load_with_content_identity(path)
        .map_err(|_| "managed final bundle failed structural validation")?;
    if identity != *expected_identity
        || bundle.manifest != expected.manifest
        || bundle.records != records
    {
        return Err("managed final bundle conflicts with the requested publication".into());
    }
    Ok(())
}

fn managed_remove_controlled_staging(path: &std::path::Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err("managed finalization staging path is a symlink".into())
        }
        Ok(metadata) if !metadata.is_dir() => {
            Err("managed finalization staging path is not a directory".into())
        }
        Ok(_) => {
            let mut entries = Vec::new();
            let mut directory = std::fs::read_dir(path)
                .map_err(|_| "cannot inspect managed finalization staging".to_owned())?;
            for entry in directory.by_ref().take(3) {
                entries.push(
                    entry.map_err(|_| "cannot inspect managed finalization staging".to_owned())?,
                );
            }
            if entries.len() > 2 {
                return Err("managed finalization staging contains unexpected entries".into());
            }
            for entry in &entries {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name != "manifest.json" && name != "events.jsonl" {
                    return Err("managed finalization staging contains an unexpected entry".into());
                }
                let metadata = std::fs::symlink_metadata(entry.path())
                    .map_err(|_| "cannot inspect managed finalization staging entry".to_owned())?;
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err("managed finalization staging contains a non-regular entry".into());
                }
            }
            for entry in entries {
                std::fs::remove_file(entry.path())
                    .map_err(|_| "cannot remove managed finalization staging entry".to_owned())?;
            }
            std::fs::remove_dir(path)
                .map_err(|_| "cannot remove invalid managed finalization staging".into())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("cannot inspect managed finalization staging".into()),
    }
}

fn managed_publish_noreplace(
    staging: &std::path::Path,
    final_path: &std::path::Path,
) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let staging = CString::new(staging.as_os_str().as_bytes())
            .map_err(|_| "managed staging path contains an unsupported byte")?;
        let final_path = CString::new(final_path.as_os_str().as_bytes())
            .map_err(|_| "managed final path contains an unsupported byte")?;
        // SAFETY: both paths are NUL-terminated owned strings and the call
        // does not dereference user-provided pointers beyond those strings.
        let result = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                staging.as_ptr(),
                libc::AT_FDCWD,
                final_path.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if result == 0 {
            return Ok(());
        }
        Err(managed_publish_noreplace_error(
            std::io::Error::last_os_error(),
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (staging, final_path);
        Err("managed no-replace publication is unsupported on this platform".into())
    }
}

#[cfg(target_os = "linux")]
fn managed_publish_noreplace_error(error: std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::AlreadyExists {
        return "managed final bundle appeared during no-replace publication".into();
    }
    if error.kind() == std::io::ErrorKind::Unsupported
        || matches!(error.raw_os_error(), Some(code) if
            code == libc::ENOSYS || code == libc::EINVAL || code == libc::EOPNOTSUPP)
    {
        return "managed atomic no-replace publication is unsupported by this kernel or filesystem"
            .into();
    }
    "cannot atomically publish managed final bundle".into()
}

#[cfg(all(test, target_os = "linux"))]
mod managed_publish_noreplace_tests {
    use super::*;

    fn test_root(name: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "traceweaver-publish-{name}-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&root).unwrap();
        root
    }

    #[test]
    fn publishes_with_atomic_no_replace() {
        let root = test_root("success");
        let staging = root.join("staging");
        let final_path = root.join("bundle");
        std::fs::create_dir(&staging).unwrap();
        std::fs::write(staging.join("manifest.json"), b"owned staged bundle").unwrap();

        managed_publish_noreplace(&staging, &final_path).unwrap();

        assert_eq!(
            std::fs::read(final_path.join("manifest.json")).unwrap(),
            b"owned staged bundle"
        );
        assert!(!staging.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn collision_preserves_both_staging_and_existing_final_bundle() {
        let root = test_root("collision");
        let staging = root.join("staging");
        let final_path = root.join("bundle");
        std::fs::create_dir(&staging).unwrap();
        std::fs::write(staging.join("manifest.json"), b"staged").unwrap();
        std::fs::create_dir(&final_path).unwrap();
        std::fs::write(final_path.join("sentinel"), b"existing").unwrap();

        let error = managed_publish_noreplace(&staging, &final_path).unwrap_err();

        assert_eq!(
            error,
            "managed final bundle appeared during no-replace publication"
        );
        assert_eq!(
            std::fs::read(staging.join("manifest.json")).unwrap(),
            b"staged"
        );
        assert_eq!(
            std::fs::read(final_path.join("sentinel")).unwrap(),
            b"existing"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unsupported_syscall_or_filesystem_errors_remain_explicit_and_fail_closed() {
        for code in [libc::ENOSYS, libc::EINVAL, libc::EOPNOTSUPP] {
            let error = managed_publish_noreplace_error(std::io::Error::from_raw_os_error(code));
            assert_eq!(
                error,
                "managed atomic no-replace publication is unsupported by this kernel or filesystem"
            );
        }
        assert_eq!(
            managed_publish_noreplace_error(std::io::Error::from_raw_os_error(libc::EIO)),
            "cannot atomically publish managed final bundle"
        );
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct DurableHubAcceptedDelivery {
    sequence: u64,
    payload_sha256: String,
}

#[derive(Debug, Clone)]
struct HubTransportRun {
    accepted: BTreeMap<u64, AcceptedDelivery>,
    raw_bytes: usize,
    last_contiguous_sequence: u64,
    state: HubDeliveryRunState,
    final_sequence: Option<u64>,
    finalized: bool,
    managed_evidence: Option<ManagedEvidenceSession>,
}

#[derive(Clone, Debug)]
struct AnalystDeliverySnapshot {
    accepted_state_sha256: String,
    last_contiguous_sequence: u64,
}

struct AnalystCandidate {
    record: hub_run_control::RunRecord,
    delivery: Option<AnalystDeliverySnapshot>,
    session_fingerprint: Option<(String, usize)>,
    module_label: Option<String>,
    summary_module_sha256: Option<String>,
    observed_module_count: usize,
    accepted_evidence: bool,
}

type DurableTransportRuns = BTreeMap<(String, String), HubTransportRun>;

impl HubTransportRun {
    fn new() -> Self {
        Self {
            accepted: BTreeMap::new(),
            raw_bytes: 0,
            last_contiguous_sequence: 0,
            state: HubDeliveryRunState::Active,
            final_sequence: None,
            finalized: false,
            managed_evidence: None,
        }
    }

    fn next_expected_sequence(&self) -> u64 {
        self.last_contiguous_sequence.saturating_add(1)
    }
}

#[derive(Clone)]
pub struct HubService {
    pub registry: Registry,
    ingestion_sessions: Arc<Mutex<BTreeMap<(String, String), HubIngestionSession>>>,
    transport_runs: Arc<Mutex<BTreeMap<(String, String), HubTransportRun>>>,
    bundle_root: Option<std::path::PathBuf>,
    delivery_state_root: Option<std::path::PathBuf>,
    delivery_state_fault: Arc<Mutex<Option<String>>>,
    live_events: client_api::ClientLiveEventStore,
    authenticated_node_certificates: Option<Arc<BTreeMap<String, String>>>,
    live_authenticated_node_certificates: Option<LiveNodeAuthBindings>,
    run_control_owner: Option<Arc<enrollment_invitation::HubProvisioningOwner>>,
    managed_delivery_writer: Option<Arc<enrollment_invitation::ManagedDeliveryWriterLease>>,
    managed_hub_id: Arc<Mutex<Option<String>>>,
    delivery_state_writer_lock: Option<Arc<DeliveryStateWriterLock>>,
    analyst_index: Arc<Mutex<analyst_query::AnalystIndex>>,
    analyst_publications:
        Arc<Mutex<BTreeMap<(String, String), analyst_query::AnalystPublicationCache>>>,
    analyst_correlations: Arc<Mutex<correlation_query::AnalystCorrelationCache>>,
    analyst_epoch: Arc<String>,
    analyst_cursor_tokens: Arc<Mutex<BTreeSet<String>>>,
    analyst_index_fault: Arc<Mutex<Option<String>>>,
}

impl Default for HubService {
    fn default() -> Self {
        Self {
            registry: Registry::default(),
            ingestion_sessions: Arc::new(Mutex::new(BTreeMap::new())),
            transport_runs: Arc::new(Mutex::new(BTreeMap::new())),
            bundle_root: None,
            delivery_state_root: None,
            delivery_state_fault: Arc::new(Mutex::new(None)),
            live_events: client_api::ClientLiveEventStore::default(),
            live_authenticated_node_certificates: None,
            authenticated_node_certificates: None,
            run_control_owner: None,
            managed_delivery_writer: None,
            managed_hub_id: Arc::new(Mutex::new(None)),
            delivery_state_writer_lock: None,
            analyst_index: Arc::new(Mutex::new(analyst_query::AnalystIndex::default())),
            analyst_publications: Arc::new(Mutex::new(BTreeMap::new())),
            analyst_correlations: Arc::new(Mutex::new(
                correlation_query::AnalystCorrelationCache::default(),
            )),
            analyst_epoch: Arc::new(format!("{:016x}", rand::random::<u64>())),
            analyst_cursor_tokens: Arc::new(Mutex::new(BTreeSet::new())),
            analyst_index_fault: Arc::new(Mutex::new(None)),
        }
    }
}

fn bounded_nonempty(value: &str, limit: usize) -> bool {
    !value.trim().is_empty() && value.len() <= limit
}
fn safe_path_segment(value: &str, limit: usize) -> bool {
    bounded_nonempty(value, limit)
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn validate_reported_plan(
    plan: &tw_core::EffectiveCapturePlan,
    node: &tw_core::NodeCapabilityModel,
    product_capture: bool,
) -> Result<(), String> {
    let truth = plan
        .capture_truth
        .as_ref()
        .ok_or("detailed capture plan is required")?;
    if truth.node_platform != node.platform
        || truth.node_architecture != node.architecture
        || truth.execution_ready
        || truth.runtime_hook_readiness_established
        || truth.target_mode != tw_core::CaptureTargetMode::Spawn
        || truth.target_platform != Some(tw_core::NodePlatform::Linux)
        || truth.target_architecture.as_deref() != Some("x86_64")
        || truth
            .target_sha256
            .as_deref()
            .is_none_or(|sha| !valid_sha256(sha))
    {
        return Err("Run plan does not match registered Node or allowlisted target".into());
    }
    let terminal_status_name = tw_core::NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS;
    let requirements = &truth.node_capability_requirements;
    if product_capture {
        let requirement = requirements
            .as_slice()
            .first()
            .filter(|requirement| requirement.name == terminal_status_name)
            .ok_or("product Run plan lacks authoritative target-status truth")?;
        let registered = node
            .capture_capabilities
            .iter()
            .find(|capability| capability.name == terminal_status_name)
            .map(|capability| capability.status);
        if requirement.declared_status != registered
            || !requirement.available
            || registered != Some(tw_core::CapabilityStatus::Available)
            || requirement.observed_status != Some(tw_core::CapabilityStatus::Available)
        {
            return Err("product Run plan upgrades registered target-status capability".into());
        }
    } else if requirements
        .iter()
        .any(|requirement| requirement.name == terminal_status_name)
    {
        return Err("generic Run plan contains product-only target-status truth".into());
    }
    if plan.requested_capabilities.iter().any(|requested| {
        !node
            .capture_capabilities
            .iter()
            .any(|cap| cap.name == *requested && cap.status == tw_core::CapabilityStatus::Available)
            && !plan.unavailable_capabilities.contains(requested)
    }) {
        return Err("Run plan upgrades a capability absent from Node registration".into());
    }
    Ok(())
}
fn node_platform(value: &str) -> Option<tw_core::NodePlatform> {
    match value {
        "windows" => Some(tw_core::NodePlatform::Windows),
        "linux" => Some(tw_core::NodePlatform::Linux),
        "macos" => Some(tw_core::NodePlatform::Macos),
        "android" => Some(tw_core::NodePlatform::Android),
        "ios" => Some(tw_core::NodePlatform::Ios),
        "other" => Some(tw_core::NodePlatform::Other),
        _ => None,
    }
}

fn capture_adapter(value: &str) -> Option<tw_core::CaptureAdapterKind> {
    match value {
        "frida" => Some(tw_core::CaptureAdapterKind::Frida),
        "local" => Some(tw_core::CaptureAdapterKind::Local),
        "other" => Some(tw_core::CaptureAdapterKind::Other),
        _ => None,
    }
}

#[allow(clippy::result_large_err)]
fn registration_capability(
    value: RegistrationCapability,
) -> Result<tw_core::NodeCapability, tonic::Status> {
    let status = match protocol::CapabilityStatus::try_from(value.status).ok() {
        Some(protocol::CapabilityStatus::Available) => tw_core::CapabilityStatus::Available,
        Some(protocol::CapabilityStatus::Unavailable) => tw_core::CapabilityStatus::Unavailable,
        Some(protocol::CapabilityStatus::Unsupported) => tw_core::CapabilityStatus::Unsupported,
        _ => {
            return Err(tonic::Status::invalid_argument(
                "invalid Node capability status",
            ))
        }
    };
    if !bounded_nonempty(&value.name, MAX_CAPABILITY_NAME_BYTES)
        || value.detail.len() > MAX_CAPABILITY_DETAIL_BYTES
    {
        return Err(tonic::Status::invalid_argument(
            "invalid bounded Node capability",
        ));
    }
    Ok(tw_core::NodeCapability {
        name: value.name,
        status,
        detail: (!value.detail.is_empty()).then_some(value.detail),
    })
}

#[allow(clippy::result_large_err)]
fn registration_capabilities(
    values: Vec<RegistrationCapability>,
) -> Result<Vec<tw_core::NodeCapability>, tonic::Status> {
    if values.len() > MAX_NODE_CAPABILITIES {
        return Err(tonic::Status::invalid_argument(
            "too many Node capabilities",
        ));
    }
    let mut names = std::collections::BTreeSet::new();
    let mut capabilities = Vec::with_capacity(values.len());
    for value in values {
        let capability = registration_capability(value)?;
        if !names.insert(capability.name.clone()) {
            return Err(tonic::Status::invalid_argument("duplicate Node capability"));
        }
        capabilities.push(capability);
    }
    Ok(capabilities)
}

#[allow(clippy::result_large_err)]
fn registration_model(
    node_id: String,
    platform: String,
    architecture: String,
    capture_adapters: Vec<String>,
    capture_capabilities: Vec<RegistrationCapability>,
    environment_capabilities: Vec<RegistrationCapability>,
) -> Result<tw_core::NodeCapabilityModel, tonic::Status> {
    if capture_adapters.len() > MAX_NODE_ADAPTERS {
        return Err(tonic::Status::invalid_argument("too many capture adapters"));
    }
    let mut adapters = Vec::with_capacity(capture_adapters.len());
    let mut known_adapters = std::collections::BTreeSet::new();
    for adapter in capture_adapters {
        let parsed = capture_adapter(&adapter)
            .ok_or_else(|| tonic::Status::invalid_argument("invalid capture adapter"))?;
        if !known_adapters.insert(adapter) {
            return Err(tonic::Status::invalid_argument("duplicate capture adapter"));
        }
        adapters.push(parsed);
    }
    let model = tw_core::NodeCapabilityModel {
        node_id: tw_core::NodeId(node_id),
        platform: node_platform(&platform).ok_or_else(|| {
            tonic::Status::invalid_argument("invalid descriptive node registration")
        })?,
        architecture,
        adapters,
        capture_capabilities: registration_capabilities(capture_capabilities)?,
        environment_capabilities: registration_capabilities(environment_capabilities)?,
    };
    validate_registered_node_model(&model)
        .map_err(|_| tonic::Status::invalid_argument("invalid Node capability model"))?;
    Ok(model)
}

/// Validate the bounded registration snapshot shape. Reuse this for persisted
/// snapshots as core's semantic validator intentionally has looser legacy bounds.
pub(crate) fn validate_registered_node_model(
    model: &tw_core::NodeCapabilityModel,
) -> Result<(), &'static str> {
    if !bounded_nonempty(&model.node_id.0, MAX_NODE_ID_BYTES)
        || !bounded_nonempty(&model.architecture, MAX_ARCHITECTURE_BYTES)
        || model.adapters.len() > MAX_NODE_ADAPTERS
        || model.capture_capabilities.len() > MAX_NODE_CAPABILITIES
        || model.environment_capabilities.len() > MAX_NODE_CAPABILITIES
    {
        return Err("Node capability model exceeds registration bounds");
    }
    let mut adapters = Vec::with_capacity(model.adapters.len());
    for adapter in &model.adapters {
        if adapters.contains(adapter) {
            return Err("duplicate Node capture adapter");
        }
        adapters.push(adapter.clone());
    }
    for capabilities in [&model.capture_capabilities, &model.environment_capabilities] {
        let mut names = std::collections::BTreeSet::new();
        for capability in capabilities.iter() {
            if !bounded_nonempty(&capability.name, MAX_CAPABILITY_NAME_BYTES)
                || capability
                    .detail
                    .as_ref()
                    .is_some_and(|detail| detail.len() > MAX_CAPABILITY_DETAIL_BYTES)
                || !names.insert(capability.name.as_str())
            {
                return Err("invalid or duplicate Node capability");
            }
        }
    }
    model
        .validate()
        .map_err(|_| "invalid Node capability model")
}

fn proto_capability_status(value: tw_core::CapabilityStatus) -> i32 {
    match value {
        tw_core::CapabilityStatus::Available => protocol::CapabilityStatus::Available as i32,
        tw_core::CapabilityStatus::Unavailable => protocol::CapabilityStatus::Unavailable as i32,
        tw_core::CapabilityStatus::Unsupported => protocol::CapabilityStatus::Unsupported as i32,
    }
}

fn proto_capability(value: &tw_core::NodeCapability) -> RegistrationCapability {
    RegistrationCapability {
        name: value.name.clone(),
        status: proto_capability_status(value.status),
        detail: value.detail.clone().unwrap_or_default(),
    }
}

fn proto_capture_adapter(value: &tw_core::CaptureAdapterKind) -> String {
    match value {
        tw_core::CaptureAdapterKind::Frida => "frida",
        tw_core::CaptureAdapterKind::Local => "local",
        tw_core::CaptureAdapterKind::Other => "other",
    }
    .into()
}

const INVALID_NODE_CERTIFICATE_VALIDITY: &str = "client certificate validity could not be verified";

fn checked_hub_unix_seconds(seconds: Result<u64, ()>) -> Result<i64, ()> {
    i64::try_from(seconds?).map_err(|_| ())
}

fn current_hub_unix_seconds() -> Result<i64, ()> {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| ())?;
    checked_hub_unix_seconds(Ok(seconds))
}

#[allow(clippy::result_large_err)]
fn presented_node_leaf_validity(certificate_der: &[u8]) -> Result<(i64, i64), tonic::Status> {
    let invalid = || tonic::Status::unauthenticated(INVALID_NODE_CERTIFICATE_VALIDITY);
    let (remaining, certificate) =
        x509_parser::parse_x509_certificate(certificate_der).map_err(|_| invalid())?;
    if !remaining.is_empty() {
        return Err(invalid());
    }
    let validity = certificate.validity();
    Ok((
        validity.not_before.timestamp(),
        validity.not_after.timestamp(),
    ))
}

#[allow(clippy::result_large_err)]
fn validate_presented_node_leaf_validity<F>(
    not_before: i64,
    not_after: i64,
    hub_unix_seconds: F,
) -> Result<(), tonic::Status>
where
    F: FnOnce() -> Result<i64, ()>,
{
    let invalid = || tonic::Status::unauthenticated(INVALID_NODE_CERTIFICATE_VALIDITY);
    let now = hub_unix_seconds().map_err(|_| invalid())?;
    if not_before > now || not_after <= now {
        return Err(invalid());
    }
    Ok(())
}

fn has_exact_guided_node_uri_san(certificate_der: &[u8], node_id: &str) -> bool {
    let Ok((remaining, certificate)) = x509_parser::parse_x509_certificate(certificate_der) else {
        return false;
    };
    if !remaining.is_empty() {
        return false;
    }
    let expected = format!("urn:traceweaver:node:{node_id}");
    let mut san_extension_count = 0usize;
    let mut san_name_count = 0usize;
    let mut uri_san = None;
    for extension in certificate.extensions() {
        if let x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san) =
            extension.parsed_extension()
        {
            san_extension_count += 1;
            san_name_count = san_name_count.saturating_add(san.general_names.len());
            for name in &san.general_names {
                if let x509_parser::extensions::GeneralName::URI(uri) = name {
                    uri_san = Some(*uri);
                }
            }
        }
    }
    san_extension_count == 1 && san_name_count == 1 && uri_san == Some(expected.as_str())
}

impl HubService {
    fn with_authenticated_node_certificates(mut self, bindings: BTreeMap<String, String>) -> Self {
        self.authenticated_node_certificates = Some(Arc::new(bindings));
        self
    }

    fn with_live_node_auth_bindings(mut self, bindings: LiveNodeAuthBindings) -> Self {
        self.live_authenticated_node_certificates = Some(bindings);
        self
    }

    fn with_run_control_owner(
        mut self,
        owner: Arc<enrollment_invitation::HubProvisioningOwner>,
    ) -> Result<Self, String> {
        let writer = owner.claim_managed_delivery_writer()?;
        self.managed_delivery_writer = Some(writer);
        self.run_control_owner = Some(owner);
        Ok(self)
    }

    fn analyst_observe_records(
        &self,
        node_id: &str,
        run_id: &str,
        records: &[tw_core::TraceRecord],
    ) -> Result<(), String> {
        let result = self
            .analyst_index
            .lock()
            .map_err(|_| "analyst index lock is unavailable")?
            .observe_records(node_id, run_id, records)
            .map_err(|error| format!("analyst index rejected bounded records: {error}"));
        if let Err(error) = &result {
            if let Ok(mut fault) = self.analyst_index_fault.lock() {
                *fault = Some(error.clone());
            }
        }
        result
    }

    fn analyst_mark_index_initialized(&self) -> Result<(), String> {
        self.analyst_index
            .lock()
            .map_err(|_| "analyst index lock is unavailable")?
            .mark_initialized();
        Ok(())
    }

    fn ensure_analyst_index(&self) -> Result<(), analyst_query::AnalystErrorCode> {
        if self
            .analyst_index_fault
            .lock()
            .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?
            .is_some()
        {
            return Err(analyst_query::AnalystErrorCode::ResourceLimit);
        }
        let initialized = self
            .analyst_index
            .lock()
            .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?
            .initialized;
        if initialized {
            return Ok(());
        }
        // Normally recovery initializes this index while the owner lock is
        // held.  This bounded fallback keeps direct in-process HubService
        // fixtures safe without making every query replay a bundle.
        let sessions = self
            .ingestion_sessions
            .lock()
            .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?;
        let mut work = 0usize;
        for ((node_id, run_id), session) in sessions.iter() {
            work = work.saturating_add(session.records.len());
            if work > analyst_query::MAX_ANALYST_INDEX_WORK {
                return Err(analyst_query::AnalystErrorCode::ResourceLimit);
            }
            self.analyst_observe_records(node_id, run_id, &session.records)
                .map_err(|_| analyst_query::AnalystErrorCode::ResourceLimit)?;
        }
        drop(sessions);
        self.analyst_mark_index_initialized()
            .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)
    }

    fn analyst_publication_file_signature(&self, node_id: &str, run_id: &str) -> String {
        let Some(root) = &self.bundle_root else {
            return "no-root".to_owned();
        };
        let checkpoint = root
            .join(MANAGED_FINALIZATION_CHECKPOINT_DIR)
            .join(node_id)
            .join(run_id)
            .join("checkpoint.json");
        let final_path = root.join(node_id).join(run_id);
        let mut signature = String::new();
        for (kind, path) in [
            ("checkpoint", checkpoint),
            ("manifest", final_path.join("manifest.json")),
            ("events", final_path.join("events.jsonl")),
        ] {
            match std::fs::symlink_metadata(path) {
                Ok(metadata) => {
                    signature.push_str(kind);
                    signature.push_str(&format!(
                        ":{}:{}:{}:{}:{}",
                        metadata.len(),
                        metadata.file_type().is_symlink(),
                        metadata.is_file(),
                        metadata.is_dir(),
                        metadata.permissions().readonly()
                    ));
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        signature.push_str(&format!(
                            ":{}:{}:{}:{}:{}",
                            metadata.dev(),
                            metadata.ino(),
                            metadata.ctime(),
                            metadata.ctime_nsec(),
                            metadata.mtime_nsec()
                        ));
                    }
                    #[cfg(not(unix))]
                    {
                        let modified = metadata
                            .modified()
                            .ok()
                            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|duration| duration.as_nanos())
                            .unwrap_or_default();
                        signature.push(':');
                        signature.push_str(&modified.to_string());
                    }
                    signature.push(';');
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    signature.push_str(kind);
                    signature.push_str(":missing;");
                }
                Err(_) => {
                    signature.push_str(kind);
                    signature.push_str(":unreadable;");
                }
            }
        }
        signature
    }

    fn analyst_publication_binding(
        &self,
        record: &hub_run_control::RunRecord,
        delivery: &AnalystDeliverySnapshot,
        session_fingerprint: (&str, usize),
    ) -> Result<String, String> {
        let terminal = record
            .terminal_outcome
            .as_ref()
            .ok_or("managed publication has no terminal outcome")?;
        let plan_sha256 = accepted_plan_sha256(record)?;
        let binding = serde_json::to_vec(&(
            record.node_id.as_str(),
            record.run_id.as_str(),
            record.created_at_unix,
            record.target.target_id.as_str(),
            record.assignment_fingerprint.as_str(),
            plan_sha256,
            terminal,
            delivery.accepted_state_sha256.as_str(),
            delivery.last_contiguous_sequence,
            session_fingerprint.0,
            session_fingerprint.1,
        ))
        .map_err(|_| "cannot encode analyst publication binding".to_owned())?;
        Ok(tw_core::sha256_hex(&binding))
    }

    fn analyst_published_bundle(
        &self,
        record: &hub_run_control::RunRecord,
        delivery: Option<&AnalystDeliverySnapshot>,
        session_fingerprint: Option<(&str, usize)>,
        node_id: &str,
        run_id: &str,
        publication_budget: &mut usize,
    ) -> Result<Option<analyst_query::AnalystPublishedBundle>, String> {
        if delivery.is_none() || session_fingerprint.is_none() || record.terminal_outcome.is_none()
        {
            return Ok(None);
        }
        let Some(root) = &self.bundle_root else {
            return Ok(None);
        };
        let delivery_ref = delivery.ok_or("published managed bundle has no delivery")?;
        let session_fingerprint_ref =
            session_fingerprint.ok_or("published managed bundle has no evidence")?;
        let binding =
            self.analyst_publication_binding(record, delivery_ref, session_fingerprint_ref)?;
        let file_signature = self.analyst_publication_file_signature(node_id, run_id);
        if let Some(cached) = self
            .analyst_publications
            .lock()
            .map_err(|_| "analyst publication cache lock is unavailable")?
            .get(&(node_id.to_owned(), run_id.to_owned()))
            .filter(|cached| cached.binding == binding && cached.file_signature == file_signature)
            .cloned()
        {
            return Ok(cached.published);
        }
        let checkpoint_path = root
            .join(MANAGED_FINALIZATION_CHECKPOINT_DIR)
            .join(node_id)
            .join(run_id)
            .join("checkpoint.json");
        let published = match managed_read_checkpoint(&checkpoint_path)? {
            Some(checkpoint) if checkpoint.publication == ManagedPublicationState::Published => {
                let final_path = root.join(node_id).join(run_id);
                managed_bundle_files_are_regular(&final_path)?;
                let file_bytes = ["manifest.json", "events.jsonl"]
                    .into_iter()
                    .map(|name| {
                        std::fs::metadata(final_path.join(name))
                            .map(|metadata| metadata.len() as usize)
                            .map_err(|_| "cannot inspect published managed bundle size".to_owned())
                    })
                    .collect::<Result<Vec<_>, _>>()?
                    .into_iter()
                    .try_fold(0usize, |total, value| total.checked_add(value))
                    .ok_or_else(|| "analyst publication work budget overflow".to_owned())?;
                // The loader hashes the exact bytes during bounded validation.
                // Keep the existing conservative 2x charge for validation and
                // hashing work rather than reducing the publication budget.
                let bytes = file_bytes
                    .checked_mul(2)
                    .ok_or_else(|| "analyst publication work budget overflow".to_owned())?;
                *publication_budget = publication_budget
                    .checked_add(bytes)
                    .ok_or_else(|| "analyst publication work budget overflow".to_owned())?;
                if *publication_budget > analyst_query::MAX_ANALYST_PUBLICATION_WORK_BYTES {
                    return Err("analyst publication work budget exceeded".into());
                }
                let (bundle, identity) =
                    tw_core::TraceBundle::load_with_content_identity(&final_path)
                        .map_err(|_| "published managed bundle failed validation".to_owned())?;
                let provenance = bundle
                    .manifest
                    .managed_capture
                    .as_ref()
                    .ok_or("published managed bundle has no managed provenance")?;
                let Some(terminal) = record.terminal_outcome.as_ref() else {
                    return Err("published managed bundle has no authoritative terminal".into());
                };
                let Some(delivery) = delivery else {
                    return Err("published managed bundle has no authoritative delivery".into());
                };
                let Some((session_digest, session_count)) = session_fingerprint else {
                    return Err("published managed bundle has no authoritative evidence".into());
                };
                let accepted_state_sha256 = &delivery.accepted_state_sha256;
                let expected_plan_sha256 = accepted_plan_sha256(record)?;
                let expected_provenance =
                    managed_provenance(record, terminal, delivery.last_contiguous_sequence)?;
                let mut expected_manifest = tw_core::RunManifest::new(
                    record.run_id.clone(),
                    record.created_at_unix.to_string(),
                    record.target.target_id.clone(),
                    expected_provenance
                        .target_sha256
                        .clone()
                        .unwrap_or_default(),
                );
                expected_manifest.completed =
                    terminal.outcome == hub_run_control::CaptureOutcome::Succeeded;
                expected_manifest.managed_capture = Some(expected_provenance.clone());
                if checkpoint.assignment_fingerprint != record.assignment_fingerprint
                    || checkpoint.plan_sha256 != expected_plan_sha256
                    || checkpoint.accepted_through_sequence != delivery.last_contiguous_sequence
                    || checkpoint.accepted_state_sha256 != *accepted_state_sha256
                    || checkpoint.terminal_outcome != managed_terminal_to_core(terminal)
                    || provenance != &expected_provenance
                    || bundle.records.len() != session_count
                    || identity != checkpoint.content_identity
                    || bundle.manifest.run_id != run_id
                    || !bundle.manifest.completed.eq(&checkpoint.completed)
                    || provenance.node_id != node_id
                    || provenance.run_id != run_id
                    || provenance.terminal_outcome != checkpoint.terminal_outcome
                    || !managed_manifest_canonical_base(&bundle.manifest, &expected_manifest)
                    || !managed_manifest_matches_records(&bundle.manifest, &bundle.records)
                {
                    return Err("published managed bundle conflicts with its checkpoint".into());
                }
                let remaining_budget = analyst_query::MAX_ANALYST_PUBLICATION_WORK_BYTES
                    .saturating_sub(*publication_budget);
                let (bundle_digest, _, bundle_record_bytes) =
                    analyst_records_fingerprint(&bundle.records, remaining_budget)?;
                *publication_budget = publication_budget
                    .checked_add(bundle_record_bytes)
                    .ok_or_else(|| "analyst publication work budget overflow".to_owned())?;
                if bundle_digest != session_digest {
                    return Err(
                        "published managed bundle records conflict with accepted evidence".into(),
                    );
                }
                Some(analyst_query::AnalystPublishedBundle {
                    identity: identity.display(),
                    completed: bundle.manifest.completed,
                    created_at: bundle.manifest.created_at,
                    observation_count: bundle.manifest.observation_count,
                })
            }
            Some(_) => None,
            None => None,
        };
        let mut cache = self
            .analyst_publications
            .lock()
            .map_err(|_| "analyst publication cache lock is unavailable")?;
        if cache.len() >= analyst_query::MAX_ANALYST_PUBLICATION_CACHE {
            if let Some(key) = cache.keys().next().cloned() {
                cache.remove(&key);
            }
        }
        cache.insert(
            (node_id.to_owned(), run_id.to_owned()),
            analyst_query::AnalystPublicationCache {
                binding,
                file_signature,
                published: published.clone(),
            },
        );
        Ok(published)
    }

    /// Load finalized CLI-derived sibling bundles through one shared admission
    /// boundary. A source must preserve the canonical manifest and record
    /// prefix; only existing correlation, interpretation, and mapping records
    /// may appear in its non-empty suffix.
    fn analyst_finalized_derived_sources(
        &self,
        node_id: &str,
        run_id: &str,
        expected_content_identity: &str,
        unavailable: analyst_query::AnalystErrorCode,
        publication_budget: &mut usize,
    ) -> Result<
        (
            tw_core::TraceBundle,
            String,
            usize,
            Vec<AnalystDerivedBundle>,
        ),
        analyst_query::AnalystErrorCode,
    > {
        let root = self.bundle_root.as_ref().ok_or(unavailable)?;
        let node_directory = root.join(node_id);
        managed_path_is_real_directory(&node_directory)
            .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?;
        let canonical_path = node_directory.join(run_id);
        let (canonical_manifest_bytes, canonical_event_bytes) =
            analyst_bundle_file_sizes(&canonical_path)?;
        let canonical_work = canonical_manifest_bytes
            .checked_add(canonical_event_bytes)
            .and_then(|bytes| bytes.checked_mul(2))
            .ok_or(analyst_query::AnalystErrorCode::ResourceLimit)?;
        analyst_charge_query_work(publication_budget, canonical_work)?;
        let (canonical, canonical_identity) =
            tw_core::TraceBundle::load_with_content_identity(&canonical_path)
                .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?;
        if analyst_bundle_file_sizes(&canonical_path)?
            != (canonical_manifest_bytes, canonical_event_bytes)
        {
            return Err(analyst_query::AnalystErrorCode::SnapshotStale);
        }
        if canonical_identity.display() != expected_content_identity
            || canonical.manifest.run_id != run_id
            || !canonical
                .manifest
                .managed_capture
                .as_ref()
                .is_some_and(|capture| capture.node_id == node_id && capture.run_id == run_id)
            || canonical.manifest.finding_count != 0
            || canonical.manifest.hypothesis_count != 0
            || canonical.manifest.correlation_count != 0
            || canonical.manifest.static_mapping_count != 0
            || canonical.records.iter().any(|record| {
                matches!(
                    record,
                    tw_core::TraceRecord::Finding(_)
                        | tw_core::TraceRecord::Hypothesis(_)
                        | tw_core::TraceRecord::Correlation(_)
                        | tw_core::TraceRecord::VerifiedStaticMapping(_)
                )
            })
        {
            return Err(analyst_query::AnalystErrorCode::IdentityMismatch);
        }

        let mut entries = std::fs::read_dir(&node_directory)
            .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?
            .take(analyst_query::MAX_ANALYST_DERIVED_MAPPING_BUNDLES + 1)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?;
        if entries.len() > analyst_query::MAX_ANALYST_DERIVED_MAPPING_BUNDLES {
            return Err(analyst_query::AnalystErrorCode::ResourceLimit);
        }
        entries.sort_by_key(|entry| entry.file_name());

        let mut sources = Vec::new();
        for entry in entries {
            if entry.path() == canonical_path {
                continue;
            }
            let file_type = entry
                .file_type()
                .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?;
            if file_type.is_symlink() || !file_type.is_dir() {
                continue;
            }
            let candidate_path = entry.path();
            managed_path_is_real_directory(&candidate_path)
                .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?;
            let manifest_path = candidate_path.join(tw_core::MANIFEST_FILE);
            let manifest_metadata = match std::fs::symlink_metadata(&manifest_path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return Err(analyst_query::AnalystErrorCode::ServiceUnavailable),
            };
            if manifest_metadata.file_type().is_symlink() || !manifest_metadata.is_file() {
                return Err(analyst_query::AnalystErrorCode::ServiceUnavailable);
            }
            let manifest_length = usize::try_from(manifest_metadata.len())
                .map_err(|_| analyst_query::AnalystErrorCode::ResourceLimit)?;
            if manifest_length > tw_core::DEFAULT_MAX_MANIFEST_BYTES {
                return Err(analyst_query::AnalystErrorCode::ResourceLimit);
            }
            analyst_charge_query_work(publication_budget, manifest_length)?;
            let manifest_bytes = analyst_read_bounded_file(&manifest_path, manifest_length)?;
            let manifest_after = std::fs::symlink_metadata(&manifest_path)
                .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?;
            if manifest_bytes.len() != manifest_length
                || manifest_after.file_type().is_symlink()
                || !manifest_after.is_file()
                || usize::try_from(manifest_after.len())
                    .map_err(|_| analyst_query::AnalystErrorCode::ResourceLimit)?
                    != manifest_length
            {
                return Err(analyst_query::AnalystErrorCode::SnapshotStale);
            }
            let manifest: tw_core::RunManifest = serde_json::from_slice(&manifest_bytes)
                .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?;
            if manifest.run_id != run_id {
                continue;
            }

            let (candidate_manifest_bytes, candidate_event_bytes) =
                analyst_bundle_file_sizes(&candidate_path)?;
            let candidate_work = candidate_manifest_bytes
                .checked_add(candidate_event_bytes)
                .and_then(|bytes| bytes.checked_mul(2))
                .ok_or(analyst_query::AnalystErrorCode::ResourceLimit)?;
            analyst_charge_query_work(publication_budget, candidate_work)?;
            let (candidate, candidate_identity) =
                tw_core::TraceBundle::load_with_content_identity(&candidate_path)
                    .map_err(|_| analyst_query::AnalystErrorCode::ServiceUnavailable)?;
            if analyst_bundle_file_sizes(&candidate_path)?
                != (candidate_manifest_bytes, candidate_event_bytes)
            {
                return Err(analyst_query::AnalystErrorCode::SnapshotStale);
            }
            let mut comparable_manifest = candidate.manifest.clone();
            comparable_manifest.finding_count = canonical.manifest.finding_count;
            comparable_manifest.hypothesis_count = canonical.manifest.hypothesis_count;
            comparable_manifest.correlation_count = canonical.manifest.correlation_count;
            comparable_manifest.static_mapping_count = canonical.manifest.static_mapping_count;
            if comparable_manifest != canonical.manifest
                || candidate.records.len() < canonical.records.len()
                || candidate.records[..canonical.records.len()] != canonical.records
            {
                return Err(analyst_query::AnalystErrorCode::IdentityMismatch);
            }
            let suffix_start = canonical.records.len();
            let suffix = &candidate.records[suffix_start..];
            if suffix.is_empty()
                || suffix.iter().any(|record| {
                    !matches!(
                        record,
                        tw_core::TraceRecord::Correlation(_)
                            | tw_core::TraceRecord::Finding(_)
                            | tw_core::TraceRecord::Hypothesis(_)
                            | tw_core::TraceRecord::VerifiedStaticMapping(_)
                    )
                })
            {
                return Err(analyst_query::AnalystErrorCode::IdentityMismatch);
            }
            sources.push(AnalystDerivedBundle {
                bundle: candidate,
                suffix_start,
                content_identity: candidate_identity.display(),
            });
        }
        Ok((
            canonical,
            canonical_identity.display(),
            canonical_event_bytes,
            sources,
        ))
    }

    fn analyst_verified_mapping_projection(
        &self,
        query: &analyst_query::ValidatedAnalystVerifiedMappingsQuery,
        publication_budget: &mut usize,
    ) -> Result<
        (Vec<analyst_query::AnalystVerifiedMappingItem>, String),
        analyst_query::AnalystErrorCode,
    > {
        let expected_content_identity = query
            .expected_content_identity
            .as_deref()
            .ok_or(analyst_query::AnalystErrorCode::IdentityMismatch)?;
        let (canonical, canonical_identity, _canonical_event_bytes, sources) = self
            .analyst_finalized_derived_sources(
                &query.node_id,
                &query.run_id,
                expected_content_identity,
                analyst_query::AnalystErrorCode::VerifiedMappingUnavailable,
                publication_budget,
            )?;
        let targets = analyst_query::verified_mapping_targets_for_module(
            &canonical.records,
            &query.module_id,
            &query.module_sha256,
        )?;

        let mut mapped = BTreeMap::<
            String,
            (
                tw_core::VerifiedStaticMapping,
                analyst_query::AnalystVerifiedMappingItem,
            ),
        >::new();
        let mut slots = BTreeMap::<(String, Option<u32>), String>::new();
        let mapping_sources = sources
            .iter()
            .map(|source| source.content_identity.clone())
            .collect::<BTreeSet<_>>();
        let mut mapping_projection_bytes = 0usize;

        for source in sources {
            let source_content_identity = source.content_identity;
            let suffix = &source.bundle.records[source.suffix_start..];
            for record in suffix {
                let tw_core::TraceRecord::VerifiedStaticMapping(mapping) = record else {
                    continue;
                };
                if mapping.module_id != query.module_id {
                    continue;
                }
                if mapping.verification_basis != "exact_sha256"
                    || !targets.contains(&(mapping.evidence_id.0.clone(), mapping.frame_position))
                {
                    return Err(analyst_query::AnalystErrorCode::IdentityMismatch);
                }
                let item =
                    analyst_mapping_item(mapping, &query.module_sha256, &source_content_identity)?;
                let item_bytes = serde_json::to_vec(&item)
                    .map_err(|_| analyst_query::AnalystErrorCode::InvalidResponse)?
                    .len();
                if item_bytes > analyst_query::MAX_ANALYST_VERIFIED_MAPPING_ITEM_BYTES {
                    return Err(analyst_query::AnalystErrorCode::ResourceLimit);
                }
                mapping_projection_bytes = mapping_projection_bytes
                    .checked_add(item_bytes)
                    .ok_or(analyst_query::AnalystErrorCode::ResourceLimit)?;
                if mapping_projection_bytes
                    > analyst_query::MAX_ANALYST_VERIFIED_MAPPING_PROJECTION_BYTES
                {
                    return Err(analyst_query::AnalystErrorCode::ResourceLimit);
                }
                if mapped.len() >= analyst_query::MAX_ANALYST_VERIFIED_MAPPING_ITEMS
                    && !mapped.contains_key(&mapping.mapping_id)
                {
                    return Err(analyst_query::AnalystErrorCode::ResourceLimit);
                }
                let slot = (mapping.evidence_id.0.clone(), mapping.frame_position);
                if slots
                    .get(&slot)
                    .is_some_and(|existing_id| existing_id != &mapping.mapping_id)
                {
                    return Err(analyst_query::AnalystErrorCode::IdentityMismatch);
                }
                slots.insert(slot, mapping.mapping_id.clone());
                match mapped.get_mut(&mapping.mapping_id) {
                    Some((existing, existing_item)) if existing == mapping => {
                        if source_content_identity < existing_item.source_content_identity {
                            existing_item.source_content_identity = source_content_identity.clone();
                        }
                    }
                    Some(_) => return Err(analyst_query::AnalystErrorCode::IdentityMismatch),
                    None => {
                        mapped.insert(mapping.mapping_id.clone(), (mapping.clone(), item));
                    }
                }
            }
        }

        let items = mapped
            .into_values()
            .map(|(_, item)| item)
            .collect::<Vec<_>>();
        let snapshot_bytes = serde_json::to_vec(&(
            query.node_id.as_str(),
            query.run_id.as_str(),
            query.module_id.as_str(),
            query.module_sha256.as_str(),
            canonical_identity,
            mapping_sources,
            &items,
        ))
        .map_err(|_| analyst_query::AnalystErrorCode::InvalidResponse)?;
        if snapshot_bytes.len() > analyst_query::MAX_ANALYST_VERIFIED_MAPPING_PROJECTION_BYTES {
            return Err(analyst_query::AnalystErrorCode::ResourceLimit);
        }
        Ok((items, tw_core::sha256_hex(&snapshot_bytes)))
    }

    fn analyst_interpretation_projection(
        &self,
        query: &analyst_query::ValidatedAnalystInterpretationQuery,
        finding_query: bool,
        publication_budget: &mut usize,
    ) -> Result<
        (
            Vec<analyst_query::AnalystFindingItem>,
            Vec<analyst_query::AnalystHypothesisItem>,
            String,
        ),
        analyst_query::AnalystErrorCode,
    > {
        let (canonical, canonical_identity, canonical_event_bytes, sources) = self
            .analyst_finalized_derived_sources(
                &query.node_id,
                &query.run_id,
                &query.expected_content_identity,
                analyst_query::AnalystErrorCode::InterpretationUnavailable,
                publication_budget,
            )?;
        let source_identities = sources
            .iter()
            .map(|source| source.content_identity.clone())
            .collect::<BTreeSet<_>>();
        let runtime_evidence_ids = canonical
            .records
            .iter()
            .filter_map(|record| match record {
                tw_core::TraceRecord::CallObservation(value) => Some(value.evidence_id.0.clone()),
                tw_core::TraceRecord::Observation(value) => Some(value.evidence_id.0.clone()),
                tw_core::TraceRecord::MemoryObservation(value) => Some(value.evidence_id.0.clone()),
                tw_core::TraceRecord::Lifecycle(value) => Some(value.evidence_id.0.clone()),
                tw_core::TraceRecord::DynamicResolutionObservation(value) => {
                    Some(value.evidence_id.0.clone())
                }
                tw_core::TraceRecord::PermissionTransitionObservation(value) => {
                    Some(value.evidence_id.0.clone())
                }
                tw_core::TraceRecord::FileActivityObservation(value) => {
                    Some(value.evidence_id.0.clone())
                }
                tw_core::TraceRecord::RegistryWriteObservation(value) => {
                    Some(value.evidence_id.0.clone())
                }
                tw_core::TraceRecord::NetworkActivityObservation(value) => {
                    Some(value.evidence_id.0.clone())
                }
                tw_core::TraceRecord::ProcessActivityObservation(value) => {
                    Some(value.evidence_id.0.clone())
                }
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        let mut mapping_evidence_sources = BTreeMap::new();
        for mapping in sources
            .iter()
            .flat_map(|source| &source.bundle.records[source.suffix_start..])
            .filter_map(|record| match record {
                tw_core::TraceRecord::VerifiedStaticMapping(mapping) => Some(mapping),
                _ => None,
            })
        {
            match mapping_evidence_sources.get(&mapping.mapping_evidence_id.0) {
                Some(existing) if *existing != mapping => {
                    return Err(analyst_query::AnalystErrorCode::IdentityMismatch)
                }
                Some(_) => {}
                None => {
                    mapping_evidence_sources.insert(mapping.mapping_evidence_id.0.clone(), mapping);
                }
            }
        }
        let mapping_evidence_ids = mapping_evidence_sources
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>();
        if runtime_evidence_ids
            .intersection(&mapping_evidence_ids)
            .next()
            .is_some()
        {
            return Err(analyst_query::AnalystErrorCode::IdentityMismatch);
        }

        let mut findings = BTreeMap::<String, (tw_core::Finding, String)>::new();
        let mut hypotheses = BTreeMap::<String, (tw_core::Hypothesis, String)>::new();
        for source in &sources {
            for record in &source.bundle.records[source.suffix_start..] {
                if finding_query {
                    if let tw_core::TraceRecord::Finding(value) = record {
                        match findings.get_mut(&value.finding_id.0) {
                            Some((existing, source_identity)) if existing == value => {
                                if source.content_identity < *source_identity {
                                    *source_identity = source.content_identity.clone();
                                }
                            }
                            Some(_) => {
                                return Err(analyst_query::AnalystErrorCode::IdentityMismatch)
                            }
                            None => {
                                findings.insert(
                                    value.finding_id.0.clone(),
                                    (value.clone(), source.content_identity.clone()),
                                );
                            }
                        }
                    }
                } else if let tw_core::TraceRecord::Hypothesis(value) = record {
                    match hypotheses.get_mut(&value.hypothesis_id.0) {
                        Some((existing, source_identity)) if existing == value => {
                            if source.content_identity < *source_identity {
                                *source_identity = source.content_identity.clone();
                            }
                        }
                        Some(_) => return Err(analyst_query::AnalystErrorCode::IdentityMismatch),
                        None => {
                            hypotheses.insert(
                                value.hypothesis_id.0.clone(),
                                (value.clone(), source.content_identity.clone()),
                            );
                        }
                    }
                }
            }
        }
        if findings.len() > analyst_query::MAX_ANALYST_INTERPRETATION_ITEMS
            || hypotheses.len() > analyst_query::MAX_ANALYST_INTERPRETATION_ITEMS
        {
            return Err(analyst_query::AnalystErrorCode::ResourceLimit);
        }

        let mut runtime_citations = BTreeSet::new();
        let mut mapping_citations = BTreeSet::new();
        let mut validate_citations = |evidence_ids: &[tw_core::EvidenceId]| {
            if evidence_ids.is_empty()
                || evidence_ids.len() > analyst_query::MAX_ANALYST_INTERPRETATION_CITATIONS
            {
                return Err(analyst_query::AnalystErrorCode::ResourceLimit);
            }
            for evidence_id in evidence_ids {
                if evidence_id.0.is_empty()
                    || evidence_id.0.len() > analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES
                {
                    return Err(analyst_query::AnalystErrorCode::ResourceLimit);
                }
                if runtime_evidence_ids.contains(&evidence_id.0) {
                    runtime_citations.insert(evidence_id.0.clone());
                } else if mapping_evidence_ids.contains(&evidence_id.0) {
                    mapping_citations.insert(evidence_id.0.clone());
                } else {
                    return Err(analyst_query::AnalystErrorCode::IdentityMismatch);
                }
            }
            Ok(())
        };
        if finding_query {
            for (finding, _) in findings.values() {
                validate_citations(&finding.evidence_ids)?;
            }
        } else {
            for (hypothesis, _) in hypotheses.values() {
                validate_citations(&hypothesis.evidence_ids)?;
            }
        }
        let total_citations = runtime_citations
            .len()
            .checked_add(mapping_citations.len())
            .ok_or(analyst_query::AnalystErrorCode::ResourceLimit)?;
        if total_citations > analyst_query::MAX_ANALYST_INTERPRETATION_TOTAL_CITATIONS {
            return Err(analyst_query::AnalystErrorCode::ResourceLimit);
        }

        let runtime_items = if runtime_citations.is_empty() {
            Vec::new()
        } else {
            analyst_charge_query_work(publication_budget, canonical_event_bytes)?;
            analyst_query::project_evidence_for_ids(
                &canonical.records,
                &query.run_id,
                &runtime_citations,
            )?
        };
        let mapping_items = if mapping_citations.is_empty() {
            Vec::new()
        } else {
            let mapping_query = analyst_query::ValidatedAnalystVerifiedMappingsQuery {
                module_sha256: query.module_sha256.clone(),
                module_id: query.module_id.clone(),
                node_id: query.node_id.clone(),
                run_id: query.run_id.clone(),
                expected_snapshot: query.expected_snapshot.clone(),
                expected_content_identity: Some(query.expected_content_identity.clone()),
                page_size: analyst_query::DEFAULT_ANALYST_PAGE_ITEMS,
            };
            self.analyst_verified_mapping_projection(&mapping_query, publication_budget)?
                .0
        };
        let runtime_by_id = runtime_items.into_iter().fold(
            BTreeMap::<String, Vec<analyst_query::AnalystEvidenceItem>>::new(),
            |mut grouped, item| {
                grouped
                    .entry(item.evidence_id.clone())
                    .or_default()
                    .push(item);
                grouped
            },
        );
        let mappings_by_id = mapping_items.into_iter().fold(
            BTreeMap::<String, Vec<analyst_query::AnalystVerifiedMappingItem>>::new(),
            |mut grouped, item| {
                grouped
                    .entry(item.mapping_evidence_id.clone())
                    .or_default()
                    .push(item);
                grouped
            },
        );

        let mut reference_bytes = 0usize;
        let mut project_references = |evidence_ids: &[tw_core::EvidenceId]| {
            evidence_ids
                .iter()
                .map(|evidence_id| {
                    let runtime = runtime_evidence_ids.contains(&evidence_id.0);
                    let evidence_items = runtime_by_id
                        .get(&evidence_id.0)
                        .cloned()
                        .unwrap_or_default();
                    let verified_mappings = mappings_by_id
                        .get(&evidence_id.0)
                        .cloned()
                        .unwrap_or_default();
                    let resolution = if !evidence_items.is_empty() || !verified_mappings.is_empty()
                    {
                        analyst_query::AnalystEvidenceReferenceResolution::Projected
                    } else {
                        analyst_query::AnalystEvidenceReferenceResolution::ValidatedOnly
                    };
                    let reference = analyst_query::AnalystEvidenceReference {
                        evidence_id: evidence_id.0.clone(),
                        kind: if runtime {
                            analyst_query::AnalystEvidenceReferenceKind::RuntimeEvidence
                        } else {
                            analyst_query::AnalystEvidenceReferenceKind::MappingEvidence
                        },
                        resolution,
                        evidence_items,
                        verified_mappings,
                    };
                    let bytes = serde_json::to_vec(&reference)
                        .map_err(|_| analyst_query::AnalystErrorCode::InvalidResponse)?
                        .len();
                    if bytes > analyst_query::MAX_ANALYST_INTERPRETATION_ITEM_BYTES {
                        return Err(analyst_query::AnalystErrorCode::ResourceLimit);
                    }
                    reference_bytes = reference_bytes
                        .checked_add(bytes)
                        .ok_or(analyst_query::AnalystErrorCode::ResourceLimit)?;
                    if reference_bytes > analyst_query::MAX_ANALYST_INTERPRETATION_PROJECTION_BYTES
                    {
                        return Err(analyst_query::AnalystErrorCode::ResourceLimit);
                    }
                    Ok(reference)
                })
                .collect::<Result<Vec<_>, analyst_query::AnalystErrorCode>>()
        };

        let mut projection_bytes = 0usize;
        let mut finding_items = Vec::with_capacity(findings.len());
        for (finding, source_content_identity) in findings.into_values() {
            if finding.finding_id.0.len() > analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES
                || finding.run_id.len() > analyst_query::MAX_ANALYST_RUN_ID_BYTES
                || finding.claim.len() > analyst_query::MAX_ANALYST_INTERPRETATION_TEXT_BYTES
                || finding.created_at.len() > analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES
                || source_content_identity.len() > 71
            {
                return Err(analyst_query::AnalystErrorCode::ResourceLimit);
            }
            let source = match finding.source {
                tw_core::DerivationSource::Analyst { identifier } => {
                    if identifier.len() > analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES {
                        return Err(analyst_query::AnalystErrorCode::ResourceLimit);
                    }
                    analyst_query::AnalystDerivationSource::Analyst { identifier }
                }
                tw_core::DerivationSource::DeterministicRule {
                    rule_id,
                    rule_version,
                } => {
                    if rule_id.len() > analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES
                        || rule_version.len() > analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES
                    {
                        return Err(analyst_query::AnalystErrorCode::ResourceLimit);
                    }
                    analyst_query::AnalystDerivationSource::DeterministicRule {
                        rule_id,
                        rule_version,
                    }
                }
                tw_core::DerivationSource::Heuristic {
                    heuristic_id,
                    heuristic_version,
                } => {
                    if heuristic_id.len() > analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES
                        || heuristic_version.len() > analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES
                    {
                        return Err(analyst_query::AnalystErrorCode::ResourceLimit);
                    }
                    analyst_query::AnalystDerivationSource::Heuristic {
                        heuristic_id,
                        heuristic_version,
                    }
                }
                tw_core::DerivationSource::Ai { provider, model } => {
                    if provider.len() > analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES
                        || model.len() > analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES
                    {
                        return Err(analyst_query::AnalystErrorCode::ResourceLimit);
                    }
                    analyst_query::AnalystDerivationSource::Ai { provider, model }
                }
            };
            let evidence_ids = finding
                .evidence_ids
                .iter()
                .map(|evidence_id| evidence_id.0.clone())
                .collect::<Vec<_>>();
            let item = analyst_query::AnalystFindingItem {
                schema_version: finding.schema_version,
                finding_id: finding.finding_id.0,
                run_id: finding.run_id,
                claim: finding.claim,
                severity: finding.severity,
                created_at: finding.created_at,
                source,
                evidence_references: project_references(&finding.evidence_ids)?,
                evidence_ids,
                reference_completeness: analyst_query::AnalystReferenceCompleteness::Complete,
                source_content_identity,
            };
            let item_bytes = serde_json::to_vec(&item)
                .map_err(|_| analyst_query::AnalystErrorCode::InvalidResponse)?
                .len();
            if item_bytes > analyst_query::MAX_ANALYST_INTERPRETATION_ITEM_BYTES {
                return Err(analyst_query::AnalystErrorCode::ResourceLimit);
            }
            projection_bytes = projection_bytes
                .checked_add(item_bytes)
                .ok_or(analyst_query::AnalystErrorCode::ResourceLimit)?;
            if projection_bytes > analyst_query::MAX_ANALYST_INTERPRETATION_PROJECTION_BYTES {
                return Err(analyst_query::AnalystErrorCode::ResourceLimit);
            }
            finding_items.push(item);
        }

        let mut hypothesis_items = Vec::with_capacity(hypotheses.len());
        for (hypothesis, source_content_identity) in hypotheses.into_values() {
            if hypothesis.hypothesis_id.0.len() > analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES
                || hypothesis.run_id.len() > analyst_query::MAX_ANALYST_RUN_ID_BYTES
                || hypothesis.claim.len() > analyst_query::MAX_ANALYST_INTERPRETATION_TEXT_BYTES
                || hypothesis.created_at.len() > analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES
                || source_content_identity.len() > 71
            {
                return Err(analyst_query::AnalystErrorCode::ResourceLimit);
            }
            let source = match hypothesis.source {
                tw_core::DerivationSource::Analyst { identifier } => {
                    if identifier.len() > analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES {
                        return Err(analyst_query::AnalystErrorCode::ResourceLimit);
                    }
                    analyst_query::AnalystDerivationSource::Analyst { identifier }
                }
                tw_core::DerivationSource::DeterministicRule {
                    rule_id,
                    rule_version,
                } => {
                    if rule_id.len() > analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES
                        || rule_version.len() > analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES
                    {
                        return Err(analyst_query::AnalystErrorCode::ResourceLimit);
                    }
                    analyst_query::AnalystDerivationSource::DeterministicRule {
                        rule_id,
                        rule_version,
                    }
                }
                tw_core::DerivationSource::Heuristic {
                    heuristic_id,
                    heuristic_version,
                } => {
                    if heuristic_id.len() > analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES
                        || heuristic_version.len() > analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES
                    {
                        return Err(analyst_query::AnalystErrorCode::ResourceLimit);
                    }
                    analyst_query::AnalystDerivationSource::Heuristic {
                        heuristic_id,
                        heuristic_version,
                    }
                }
                tw_core::DerivationSource::Ai { provider, model } => {
                    if provider.len() > analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES
                        || model.len() > analyst_query::MAX_ANALYST_EVIDENCE_TEXT_BYTES
                    {
                        return Err(analyst_query::AnalystErrorCode::ResourceLimit);
                    }
                    analyst_query::AnalystDerivationSource::Ai { provider, model }
                }
            };
            let evidence_ids = hypothesis
                .evidence_ids
                .iter()
                .map(|evidence_id| evidence_id.0.clone())
                .collect::<Vec<_>>();
            let item = analyst_query::AnalystHypothesisItem {
                schema_version: hypothesis.schema_version,
                hypothesis_id: hypothesis.hypothesis_id.0,
                run_id: hypothesis.run_id,
                claim: hypothesis.claim,
                created_at: hypothesis.created_at,
                source,
                evidence_references: project_references(&hypothesis.evidence_ids)?,
                evidence_ids,
                reference_completeness: analyst_query::AnalystReferenceCompleteness::Complete,
                source_content_identity,
            };
            let item_bytes = serde_json::to_vec(&item)
                .map_err(|_| analyst_query::AnalystErrorCode::InvalidResponse)?
                .len();
            if item_bytes > analyst_query::MAX_ANALYST_INTERPRETATION_ITEM_BYTES {
                return Err(analyst_query::AnalystErrorCode::ResourceLimit);
            }
            projection_bytes = projection_bytes
                .checked_add(item_bytes)
                .ok_or(analyst_query::AnalystErrorCode::ResourceLimit)?;
            if projection_bytes > analyst_query::MAX_ANALYST_INTERPRETATION_PROJECTION_BYTES {
                return Err(analyst_query::AnalystErrorCode::ResourceLimit);
            }
            hypothesis_items.push(item);
        }
        projection_bytes = projection_bytes
            .checked_add(reference_bytes)
            .ok_or(analyst_query::AnalystErrorCode::ResourceLimit)?;
        if projection_bytes > analyst_query::MAX_ANALYST_INTERPRETATION_PROJECTION_BYTES {
            return Err(analyst_query::AnalystErrorCode::ResourceLimit);
        }
        let mut fingerprint_items = serde_json::to_vec(&(
            &finding_items,
            &hypothesis_items,
            &source_identities,
            &runtime_citations,
            &mapping_citations,
        ))
        .map_err(|_| analyst_query::AnalystErrorCode::InvalidResponse)?;
        if fingerprint_items.len() > analyst_query::MAX_ANALYST_INTERPRETATION_PROJECTION_BYTES {
            return Err(analyst_query::AnalystErrorCode::ResourceLimit);
        }
        fingerprint_items.extend_from_slice(canonical_identity.as_bytes());
        Ok((
            finding_items,
            hypothesis_items,
            tw_core::sha256_hex(&fingerprint_items),
        ))
    }

    pub(crate) fn analyst_query_response(
        &self,
        request: &analyst_query::AnalystQueryRequest,
        hub_id: &str,
    ) -> analyst_query::AnalystQueryResponse {
        let operation = request.operation.as_str();
        let (module_filter, page_size) = match analyst_query::validate_query_request(request) {
            Ok(value) => value,
            Err(error) => {
                return analyst_query::AnalystQueryResponse::rejected(hub_id, operation, error)
            }
        };
        if self
            .run_control_owner
            .as_ref()
            .is_none_or(|owner| owner.hub_id() != hub_id)
        {
            return analyst_query::AnalystQueryResponse::rejected(
                hub_id,
                operation,
                analyst_query::AnalystErrorCode::ServiceUnavailable,
            );
        }
        if let Err(error) = self.ensure_analyst_index() {
            return analyst_query::AnalystQueryResponse::rejected(hub_id, operation, error);
        }
        let Some(owner) = &self.run_control_owner else {
            return analyst_query::AnalystQueryResponse::rejected(
                hub_id,
                operation,
                analyst_query::AnalystErrorCode::ServiceUnavailable,
            );
        };
        let _operation = match owner.lock_operation() {
            Ok(operation) => operation,
            Err(_) => {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::ServiceUnavailable,
                )
            }
        };
        let run_store = match hub_run_control::load(owner) {
            Ok(store) => store,
            Err(_) => {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::ServiceUnavailable,
                )
            }
        };
        let index = match self.analyst_index.lock() {
            Ok(index) => index.clone(),
            Err(_) => {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::ServiceUnavailable,
                )
            }
        };
        let sessions = match self.ingestion_sessions.lock() {
            Ok(sessions) => sessions,
            Err(_) => {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::ServiceUnavailable,
                )
            }
        };
        let transport_runs = match self.transport_runs.lock() {
            Ok(runs) => runs,
            Err(_) => {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::ServiceUnavailable,
                )
            }
        };

        let is_find_modules = matches!(
            operation,
            analyst_query::ANALYST_FIND_MODULES_OPERATION | "find_modules"
        );
        let is_evidence_by_rva = operation == analyst_query::ANALYST_EVIDENCE_BY_RVA_OPERATION;
        let is_correlations_for_evidence =
            operation == analyst_query::ANALYST_CORRELATIONS_FOR_EVIDENCE_OPERATION;
        let is_verified_mappings = operation == analyst_query::ANALYST_VERIFIED_MAPPINGS_OPERATION;
        let is_interpretation_query = matches!(
            operation,
            analyst_query::ANALYST_FINDINGS_FOR_RUN_OPERATION
                | analyst_query::ANALYST_HYPOTHESES_FOR_RUN_OPERATION
        );
        let is_capture_summary =
            operation == analyst_query::ANALYST_GET_RUN_CAPTURE_SUMMARY_OPERATION;
        let is_module_runs = operation == analyst_query::ANALYST_MODULE_RUNS_OPERATION
            || is_capture_summary
            || is_evidence_by_rva
            || is_correlations_for_evidence
            || is_verified_mappings
            || is_interpretation_query;
        let is_run_summary = matches!(
            operation,
            analyst_query::ANALYST_RUN_SUMMARY_OPERATION
                | analyst_query::ANALYST_GET_RUN_SUMMARY_OPERATION
        );
        let mut summaries = Vec::new();
        let mut module_matches = BTreeMap::<String, String>::new();
        let mut candidates = Vec::<AnalystCandidate>::new();
        let requested_run_id = request.run_id.as_deref();
        let requested_node_id = request.node_id.as_deref();
        let mut publication_budget = 0usize;
        let evidence_query = if is_evidence_by_rva {
            match analyst_query::validated_evidence_query(
                request,
                module_filter.as_deref().unwrap_or_default(),
                page_size,
            ) {
                Ok(query) => Some(query),
                Err(error) => {
                    return analyst_query::AnalystQueryResponse::rejected(hub_id, operation, error)
                }
            }
        } else {
            None
        };
        let correlation_query = if is_correlations_for_evidence {
            match analyst_query::validated_correlation_query(
                request,
                module_filter.as_deref().unwrap_or_default(),
                page_size,
            ) {
                Ok(query) => Some(query),
                Err(error) => {
                    return analyst_query::AnalystQueryResponse::rejected(hub_id, operation, error)
                }
            }
        } else {
            None
        };
        let verified_mappings_query = if is_verified_mappings {
            match analyst_query::validated_verified_mappings_query(
                request,
                module_filter.as_deref().unwrap_or_default(),
                page_size,
            ) {
                Ok(query) => Some(query),
                Err(error) => {
                    return analyst_query::AnalystQueryResponse::rejected(hub_id, operation, error)
                }
            }
        } else {
            None
        };
        let interpretation_query = if is_interpretation_query {
            match analyst_query::validated_interpretation_query(
                request,
                module_filter.as_deref().unwrap_or_default(),
                page_size,
            ) {
                Ok(query) => Some(query),
                Err(error) => {
                    return analyst_query::AnalystQueryResponse::rejected(hub_id, operation, error)
                }
            }
        } else {
            None
        };
        let capture_summary_query = if is_capture_summary {
            match analyst_query::validated_capture_summary_query(
                request,
                module_filter.as_deref().unwrap_or_default(),
            ) {
                Ok(query) => Some(query),
                Err(error) => {
                    return analyst_query::AnalystQueryResponse::rejected(hub_id, operation, error)
                }
            }
        } else {
            None
        };
        let epoch = self.analyst_epoch.as_str().to_owned();
        let mut evidence_cursor = None;
        let mut evidence_offset = 0usize;
        if let Some(query) = evidence_query.as_ref() {
            if let Some(cursor_value) = request.cursor.as_deref() {
                let cursor = match analyst_query::decode_cursor(cursor_value) {
                    Ok(cursor) => cursor,
                    Err(error) => {
                        return analyst_query::AnalystQueryResponse::rejected(
                            hub_id, operation, error,
                        )
                    }
                };
                if cursor.operation != operation
                    || cursor.module_sha256 != query.module_sha256
                    || cursor.module_id.as_deref() != Some(query.module_id.as_str())
                    || cursor.node_id.as_deref() != Some(query.node_id.as_str())
                    || cursor.run_id.as_deref() != Some(query.run_id.as_str())
                    || cursor.expected_snapshot.as_deref() != Some(query.expected_snapshot.as_str())
                    || cursor.expected_content_identity != query.expected_content_identity
                    || cursor.rva_query.as_ref() != Some(&query.rva_query)
                    || cursor.evidence_filters != query.evidence_filters
                    || cursor.source_state.is_some()
                    || cursor.page_size != page_size
                    || cursor.epoch != epoch
                    || cursor.offset > analyst_query::MAX_ANALYST_EVIDENCE_QUERY_RECORDS * 2
                    || !self
                        .analyst_cursor_tokens
                        .lock()
                        .map(|tokens| tokens.contains(cursor_value))
                        .unwrap_or(false)
                {
                    return analyst_query::AnalystQueryResponse::rejected(
                        hub_id,
                        operation,
                        analyst_query::AnalystErrorCode::SnapshotStale,
                    );
                }
                evidence_offset = cursor.offset;
                evidence_cursor = Some(cursor);
            }
        }
        let mut correlation_cursor = None;
        let mut correlation_offset = 0usize;
        if let Some(query) = correlation_query.as_ref() {
            if let Some(cursor_value) = request.cursor.as_deref() {
                let cursor = match analyst_query::decode_cursor(cursor_value) {
                    Ok(cursor) => cursor,
                    Err(error) => {
                        return analyst_query::AnalystQueryResponse::rejected(
                            hub_id, operation, error,
                        )
                    }
                };
                if cursor.operation != operation
                    || cursor.module_sha256 != query.module_sha256
                    || cursor.module_id.as_deref() != Some(query.module_id.as_str())
                    || cursor.node_id.as_deref() != Some(query.node_id.as_str())
                    || cursor.run_id.as_deref() != Some(query.run_id.as_str())
                    || cursor.expected_snapshot.as_deref() != Some(query.expected_snapshot.as_str())
                    || cursor.expected_content_identity != query.expected_content_identity
                    || cursor.rva_query.is_some()
                    || cursor.evidence_ids_sha256.as_deref()
                        != Some(query.evidence_ids_sha256.as_str())
                    || cursor.derived_snapshot.as_deref().is_none()
                    || cursor.page_size != page_size
                    || cursor.epoch != epoch
                    || cursor.offset > analyst_query::MAX_ANALYST_CORRELATION_DERIVED_BYTES
                    || !self
                        .analyst_cursor_tokens
                        .lock()
                        .map(|tokens| tokens.contains(cursor_value))
                        .unwrap_or(false)
                {
                    return analyst_query::AnalystQueryResponse::rejected(
                        hub_id,
                        operation,
                        analyst_query::AnalystErrorCode::SnapshotStale,
                    );
                }
                correlation_offset = cursor.offset;
                correlation_cursor = Some(cursor);
            }
        }
        let mut mapping_cursor = None;
        let mut mapping_offset = 0usize;
        if let Some(query) = verified_mappings_query.as_ref() {
            if let Some(cursor_value) = request.cursor.as_deref() {
                let cursor = match analyst_query::decode_cursor(cursor_value) {
                    Ok(cursor) => cursor,
                    Err(error) => {
                        return analyst_query::AnalystQueryResponse::rejected(
                            hub_id, operation, error,
                        )
                    }
                };
                if cursor.operation != operation
                    || cursor.module_sha256 != query.module_sha256
                    || cursor.module_id.as_deref() != Some(query.module_id.as_str())
                    || cursor.node_id.as_deref() != Some(query.node_id.as_str())
                    || cursor.run_id.as_deref() != Some(query.run_id.as_str())
                    || cursor.expected_snapshot.as_deref() != Some(query.expected_snapshot.as_str())
                    || cursor.expected_content_identity != query.expected_content_identity
                    || cursor.rva_query.is_some()
                    || cursor.evidence_ids_sha256.is_some()
                    || cursor.derived_snapshot.is_some()
                    || cursor.mapping_snapshot.as_deref().is_none()
                    || cursor.page_size != page_size
                    || cursor.epoch != epoch
                    || cursor.offset > analyst_query::MAX_ANALYST_VERIFIED_MAPPING_ITEMS
                    || !self
                        .analyst_cursor_tokens
                        .lock()
                        .map(|tokens| tokens.contains(cursor_value))
                        .unwrap_or(false)
                {
                    return analyst_query::AnalystQueryResponse::rejected(
                        hub_id,
                        operation,
                        analyst_query::AnalystErrorCode::SnapshotStale,
                    );
                }
                mapping_offset = cursor.offset;
                mapping_cursor = Some(cursor);
            }
        }
        let mut interpretation_cursor = None;
        let mut interpretation_offset = 0usize;
        if let Some(query) = interpretation_query.as_ref() {
            if let Some(cursor_value) = request.cursor.as_deref() {
                let cursor = match analyst_query::decode_cursor(cursor_value) {
                    Ok(cursor) => cursor,
                    Err(error) => {
                        return analyst_query::AnalystQueryResponse::rejected(
                            hub_id, operation, error,
                        )
                    }
                };
                if cursor.operation != operation
                    || cursor.module_sha256 != query.module_sha256
                    || cursor.module_id.as_deref() != Some(query.module_id.as_str())
                    || cursor.node_id.as_deref() != Some(query.node_id.as_str())
                    || cursor.run_id.as_deref() != Some(query.run_id.as_str())
                    || cursor.expected_snapshot.as_deref() != Some(query.expected_snapshot.as_str())
                    || cursor.expected_content_identity.as_deref()
                        != Some(query.expected_content_identity.as_str())
                    || cursor.rva_query.is_some()
                    || cursor.evidence_ids_sha256.is_some()
                    || cursor.derived_snapshot.as_deref().is_none()
                    || cursor.mapping_snapshot.is_some()
                    || cursor.page_size != page_size
                    || cursor.epoch != epoch
                    || cursor.offset > analyst_query::MAX_ANALYST_INTERPRETATION_ITEMS
                    || !self
                        .analyst_cursor_tokens
                        .lock()
                        .map(|tokens| tokens.contains(cursor_value))
                        .unwrap_or(false)
                {
                    return analyst_query::AnalystQueryResponse::rejected(
                        hub_id,
                        operation,
                        analyst_query::AnalystErrorCode::SnapshotStale,
                    );
                }
                interpretation_offset = cursor.offset;
                interpretation_cursor = Some(cursor);
            }
        }
        for record in &run_store.runs {
            let key = (record.node_id.clone(), record.run_id.clone());
            let modules = index.modules.get(&key);
            let managed_delivery_valid = transport_runs.get(&key).and_then(|delivery| {
                let binding = delivery.managed_evidence.as_ref()?;
                let plan_sha256 = accepted_plan_sha256(record).ok()?;
                (binding.assignment_fingerprint == record.assignment_fingerprint
                    && binding.plan_sha256 == plan_sha256
                    && sessions.contains_key(&key))
                .then_some(delivery)
            });
            if (is_find_modules || is_module_runs) && managed_delivery_valid.is_none() {
                continue;
            }
            if is_run_summary
                && (requested_run_id != Some(record.run_id.as_str())
                    || requested_node_id.is_some_and(|node| node != record.node_id))
            {
                continue;
            }
            let module = module_filter
                .as_ref()
                .and_then(|hash| modules.and_then(|modules| modules.get(hash)));
            if is_find_modules {
                if let (Some(hash), Some(module)) = (module_filter.as_ref(), module) {
                    module_matches
                        .entry(hash.clone())
                        .and_modify(|label| {
                            if module.label < *label {
                                *label = module.label.clone();
                            }
                        })
                        .or_insert_with(|| module.label.clone());
                }
                continue;
            }
            if is_module_runs && module.is_none() {
                continue;
            }
            if is_run_summary && module_filter.is_some() && module.is_none() {
                continue;
            }
            let compact_delivery = if record.terminal_outcome.is_some() {
                if let Some(delivery) = managed_delivery_valid {
                    // Charge a conservative upper bound before hashing.  The
                    // digest helper serializes the accepted map into two
                    // temporary buffers; doing that before the aggregate
                    // query budget check would let a common-module query
                    // exceed the cap transiently.  Accepted payload digests
                    // are validated fixed-width SHA-256 values, and the
                    // sequence is bounded by MAX_TRANSPORT_SEQUENCE, so 128
                    // bytes per entry plus a fixed envelope is deliberately
                    // above the canonical JSON representation.
                    let accepted_state_bytes = delivery
                        .accepted
                        .len()
                        .saturating_mul(128)
                        .saturating_add(1024);
                    publication_budget = publication_budget.saturating_add(accepted_state_bytes);
                    if publication_budget > analyst_query::MAX_ANALYST_PUBLICATION_WORK_BYTES {
                        return analyst_query::AnalystQueryResponse::rejected(
                            hub_id,
                            operation,
                            analyst_query::AnalystErrorCode::ResourceLimit,
                        );
                    }
                    let accepted_state_sha256 = match managed_accepted_state_sha256(delivery) {
                        Ok(value) => value,
                        Err(_) => {
                            return analyst_query::AnalystQueryResponse::rejected(
                                hub_id,
                                operation,
                                analyst_query::AnalystErrorCode::ResourceLimit,
                            )
                        }
                    };
                    Some(AnalystDeliverySnapshot {
                        accepted_state_sha256,
                        last_contiguous_sequence: delivery.last_contiguous_sequence,
                    })
                } else {
                    None
                }
            } else {
                None
            };
            let remaining_budget = analyst_query::MAX_ANALYST_PUBLICATION_WORK_BYTES
                .saturating_sub(publication_budget);
            let session_fingerprint = (managed_delivery_valid.is_some()
                && (is_module_runs || record.terminal_outcome.is_some()))
            .then(|| {
                sessions
                    .get(&key)
                    .map(|session| analyst_records_fingerprint(&session.records, remaining_budget))
            })
            .flatten()
            .transpose();
            let session_fingerprint = match session_fingerprint {
                Ok(value) => {
                    if let Some((_, _, bytes)) = value.as_ref() {
                        publication_budget = publication_budget.saturating_add(*bytes);
                        if publication_budget > analyst_query::MAX_ANALYST_PUBLICATION_WORK_BYTES {
                            return analyst_query::AnalystQueryResponse::rejected(
                                hub_id,
                                operation,
                                analyst_query::AnalystErrorCode::ResourceLimit,
                            );
                        }
                    }
                    value.map(|(digest, count, _)| (digest, count))
                }
                Err(_) => {
                    return analyst_query::AnalystQueryResponse::rejected(
                        hub_id,
                        operation,
                        analyst_query::AnalystErrorCode::ResourceLimit,
                    )
                }
            };
            let accepted_evidence = sessions
                .get(&key)
                .is_some_and(|session| managed_capture_any_evidence_present(&session.records));
            candidates.push(AnalystCandidate {
                record: record.clone(),
                delivery: compact_delivery,
                session_fingerprint,
                module_label: module.map(|module| module.label.clone()),
                summary_module_sha256: module_filter.clone(),
                observed_module_count: modules.map_or(0, BTreeMap::len),
                accepted_evidence,
            });
        }
        let evidence_projection = if let Some(query) = evidence_query.as_ref() {
            let key = (query.node_id.clone(), query.run_id.clone());
            match sessions.get(&key) {
                Some(session) => Some(analyst_query::project_evidence_page(
                    &session.records,
                    query,
                    evidence_offset,
                )),
                None => Some(Err(analyst_query::AnalystErrorCode::ServiceUnavailable)),
            }
        } else {
            None
        };
        drop(transport_runs);
        drop(sessions);
        drop(_operation);
        let revision_fingerprints = candidates
            .iter()
            .map(|candidate| {
                (
                    candidate.record.node_id.clone(),
                    candidate.record.run_id.clone(),
                    candidate.session_fingerprint.clone(),
                )
            })
            .collect::<Vec<_>>();
        let mut requested_summary = None;
        for AnalystCandidate {
            record,
            delivery,
            session_fingerprint,
            module_label,
            summary_module_sha256,
            observed_module_count,
            accepted_evidence,
        } in candidates
        {
            let publication = if record.terminal_outcome.is_some() {
                match self.analyst_published_bundle(
                    &record,
                    delivery.as_ref(),
                    session_fingerprint
                        .as_ref()
                        .map(|(digest, count)| (digest.as_str(), *count)),
                    &record.node_id,
                    &record.run_id,
                    &mut publication_budget,
                ) {
                    Ok(publication) => publication,
                    Err(error) => {
                        return analyst_query::AnalystQueryResponse::rejected(
                            hub_id,
                            operation,
                            if error.contains("budget") {
                                analyst_query::AnalystErrorCode::ResourceLimit
                            } else {
                                analyst_query::AnalystErrorCode::ServiceUnavailable
                            },
                        )
                    }
                }
            } else {
                None
            };
            let terminal = record.terminal_outcome.as_ref();
            let summary = analyst_query::AnalystRunSummary {
                node_id: record.node_id.clone(),
                run_id: record.run_id.clone(),
                module_sha256: summary_module_sha256,
                module_label,
                created_at_unix: record.created_at_unix,
                outcome: terminal.map(|terminal| match terminal.outcome {
                    hub_run_control::CaptureOutcome::Succeeded => {
                        analyst_query::AnalystRunOutcome::Succeeded
                    }
                    hub_run_control::CaptureOutcome::Failed => {
                        analyst_query::AnalystRunOutcome::Failed
                    }
                    hub_run_control::CaptureOutcome::Cancelled => {
                        analyst_query::AnalystRunOutcome::Cancelled
                    }
                    hub_run_control::CaptureOutcome::Interrupted => {
                        analyst_query::AnalystRunOutcome::Interrupted
                    }
                }),
                accepted_evidence: terminal
                    .map(|terminal| terminal.accepted_evidence)
                    .unwrap_or(accepted_evidence),
                completed: publication.as_ref().is_some_and(|value| value.completed),
                committed: publication.is_some(),
                live: analyst_query::run_is_live(record.status, terminal.is_some()),
                final_sequence: terminal.and_then(|terminal| terminal.final_sequence),
                content_identity: publication.map(|value| value.identity),
                observed_module_count,
            };
            if is_run_summary {
                requested_summary = Some(summary);
                break;
            }
            summaries.push(summary);
        }
        summaries.sort_by(|left, right| {
            left.node_id
                .cmp(&right.node_id)
                .then_with(|| left.run_id.cmp(&right.run_id))
        });
        if summaries.len() > analyst_query::MAX_ANALYST_CANDIDATE_RUNS {
            return analyst_query::AnalystQueryResponse::rejected(
                hub_id,
                operation,
                analyst_query::AnalystErrorCode::ResourceLimit,
            );
        }
        let revision = tw_core::sha256_hex(
            &serde_json::to_vec(&(
                hub_id,
                index.generation,
                &run_store.runs,
                &summaries,
                &revision_fingerprints,
            ))
            .unwrap_or_default(),
        );
        if operation == analyst_query::ANALYST_MODULE_RUNS_OPERATION {
            match request.source_state {
                Some(analyst_query::AnalystSourceState::Active) => {
                    summaries.retain(|summary| summary.live && !summary.committed);
                }
                Some(analyst_query::AnalystSourceState::Finalized) => {
                    summaries.retain(|summary| summary.committed);
                }
                None => {}
            }
        }
        if let Some(query) = correlation_query {
            let Some(mut summary) = summaries
                .iter()
                .find(|summary| summary.node_id == query.node_id && summary.run_id == query.run_id)
                .cloned()
            else {
                let known_run = run_store
                    .runs
                    .iter()
                    .any(|record| record.node_id == query.node_id && record.run_id == query.run_id);
                let has_module = index
                    .modules
                    .get(&(query.node_id.clone(), query.run_id.clone()))
                    .is_some_and(|modules| modules.contains_key(&query.module_sha256));
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    if !known_run {
                        analyst_query::AnalystErrorCode::UnknownRun
                    } else if !has_module {
                        analyst_query::AnalystErrorCode::UnknownModule
                    } else {
                        analyst_query::AnalystErrorCode::ServiceUnavailable
                    },
                );
            };
            summary.module_sha256 = None;
            summary.module_label = None;
            if query.expected_snapshot != revision
                || correlation_cursor
                    .as_ref()
                    .is_some_and(|cursor| cursor.revision != revision)
            {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::SnapshotStale,
                );
            }
            if !summary.committed {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::CorrelationUnavailable,
                );
            }
            let Some(content_identity) = summary.content_identity.as_deref() else {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::CorrelationUnavailable,
                );
            };
            if query.expected_content_identity.as_deref() != Some(content_identity) {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::IdentityMismatch,
                );
            }
            let cache_key = correlation_query::cache_key(
                hub_id,
                &query.node_id,
                &query.run_id,
                &query.module_sha256,
                content_identity,
            );
            let cached = match self.analyst_correlations.lock() {
                Ok(cache) => cache.get(&cache_key),
                Err(_) => {
                    return analyst_query::AnalystQueryResponse::rejected(
                        hub_id,
                        operation,
                        analyst_query::AnalystErrorCode::ServiceUnavailable,
                    )
                }
            };
            let projection = if let Some(cached) = cached {
                cached
            } else {
                let expected_fingerprint = revision_fingerprints
                    .iter()
                    .find(|(node, run, _)| node == &query.node_id && run == &query.run_id)
                    .and_then(|(_, _, fingerprint)| fingerprint.clone());
                let Some((expected_fingerprint, expected_count)) = expected_fingerprint else {
                    return analyst_query::AnalystQueryResponse::rejected(
                        hub_id,
                        operation,
                        analyst_query::AnalystErrorCode::ServiceUnavailable,
                    );
                };
                let sessions = match self.ingestion_sessions.lock() {
                    Ok(sessions) => sessions,
                    Err(_) => {
                        return analyst_query::AnalystQueryResponse::rejected(
                            hub_id,
                            operation,
                            analyst_query::AnalystErrorCode::ServiceUnavailable,
                        )
                    }
                };
                let Some(session) = sessions.get(&(query.node_id.clone(), query.run_id.clone()))
                else {
                    return analyst_query::AnalystQueryResponse::rejected(
                        hub_id,
                        operation,
                        analyst_query::AnalystErrorCode::ServiceUnavailable,
                    );
                };
                let current_fingerprint = match analyst_records_fingerprint(
                    &session.records,
                    analyst_query::MAX_ANALYST_PUBLICATION_WORK_BYTES,
                ) {
                    Ok((digest, count, _)) => (digest, count),
                    Err(_) => {
                        return analyst_query::AnalystQueryResponse::rejected(
                            hub_id,
                            operation,
                            analyst_query::AnalystErrorCode::ResourceLimit,
                        )
                    }
                };
                if current_fingerprint != (expected_fingerprint, expected_count) {
                    return analyst_query::AnalystQueryResponse::rejected(
                        hub_id,
                        operation,
                        analyst_query::AnalystErrorCode::SnapshotStale,
                    );
                }
                if let Err(error) = correlation_query::validate_selected_module(
                    &session.records,
                    &query.module_id,
                    &query.module_sha256,
                ) {
                    return analyst_query::AnalystQueryResponse::rejected(hub_id, operation, error);
                }
                if let Err(error) = correlation_query::validate_requested_evidence_ids(
                    &session.records,
                    &query.run_id,
                    &query.evidence_ids,
                ) {
                    return analyst_query::AnalystQueryResponse::rejected(hub_id, operation, error);
                }
                let projection =
                    match correlation_query::derive_projection(&session.records, &query.run_id) {
                        Ok(projection) => projection,
                        Err(error) => {
                            return analyst_query::AnalystQueryResponse::rejected(
                                hub_id, operation, error,
                            )
                        }
                    };
                drop(sessions);
                match self.analyst_correlations.lock() {
                    Ok(mut cache) => match cache.insert(cache_key, projection) {
                        Ok(projection) => projection,
                        Err(error) => {
                            return analyst_query::AnalystQueryResponse::rejected(
                                hub_id, operation, error,
                            )
                        }
                    },
                    Err(_) => {
                        return analyst_query::AnalystQueryResponse::rejected(
                            hub_id,
                            operation,
                            analyst_query::AnalystErrorCode::ServiceUnavailable,
                        )
                    }
                }
            };
            if query
                .evidence_ids
                .iter()
                .any(|evidence_id| !projection.evidence_ids.contains(evidence_id))
            {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::UnknownEvidence,
                );
            }
            if correlation_cursor.as_ref().is_some_and(|cursor| {
                cursor.derived_snapshot.as_deref() != Some(&projection.derived_snapshot)
            }) {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::SnapshotStale,
                );
            }
            let selected_ids = query.evidence_ids.iter().cloned().collect::<BTreeSet<_>>();
            let matches = projection
                .items
                .iter()
                .filter(|item| item.evidence_ids.iter().any(|id| selected_ids.contains(id)))
                .collect::<Vec<_>>();
            let offset = correlation_offset;
            if offset > matches.len() {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::InvalidCursor,
                );
            }
            let byte_budget = analyst_query::MAX_ANALYST_RESPONSE_FRAME.saturating_sub(16 * 1024);
            let mut correlation_items = Vec::new();
            let mut page_bytes = 2usize;
            for item in matches.iter().skip(offset).take(page_size) {
                let item_bytes = match serde_json::to_vec(item) {
                    Ok(bytes) => bytes.len().saturating_add(1),
                    Err(_) => {
                        return analyst_query::AnalystQueryResponse::rejected(
                            hub_id,
                            operation,
                            analyst_query::AnalystErrorCode::InvalidResponse,
                        )
                    }
                };
                if page_bytes.saturating_add(item_bytes) > byte_budget {
                    if correlation_items.is_empty() {
                        return analyst_query::AnalystQueryResponse::rejected(
                            hub_id,
                            operation,
                            analyst_query::AnalystErrorCode::ResourceLimit,
                        );
                    }
                    break;
                }
                page_bytes = page_bytes.saturating_add(item_bytes);
                correlation_items.push((*item).clone());
            }
            let next_offset = offset.saturating_add(correlation_items.len());
            let has_more = next_offset < matches.len();
            let next_cursor = if has_more {
                let cursor = analyst_query::AnalystCursor {
                    version: analyst_query::ANALYST_CURSOR_VERSION,
                    operation: operation.to_owned(),
                    module_sha256: query.module_sha256.clone(),
                    node_id: Some(query.node_id.clone()),
                    run_id: Some(query.run_id.clone()),
                    module_id: Some(query.module_id.clone()),
                    expected_snapshot: Some(query.expected_snapshot.clone()),
                    expected_content_identity: query.expected_content_identity.clone(),
                    rva_query: None,
                    evidence_ids_sha256: Some(query.evidence_ids_sha256.clone()),
                    evidence_filters: None,
                    source_state: None,
                    derived_snapshot: Some(projection.derived_snapshot.clone()),
                    mapping_snapshot: None,
                    page_size,
                    epoch: epoch.clone(),
                    revision: revision.clone(),
                    offset: next_offset,
                };
                let token = match analyst_query::encode_cursor(&cursor) {
                    Ok(token) => token,
                    Err(error) => {
                        return analyst_query::AnalystQueryResponse::rejected(
                            hub_id, operation, error,
                        )
                    }
                };
                if let Ok(mut tokens) = self.analyst_cursor_tokens.lock() {
                    if tokens.len() >= analyst_query::MAX_ANALYST_CURSOR_TOKENS {
                        if let Some(oldest) = tokens.iter().next().cloned() {
                            tokens.remove(&oldest);
                        }
                    }
                    tokens.insert(token.clone());
                }
                Some(token)
            } else {
                None
            };
            return analyst_query::AnalystQueryResponse::accepted(
                hub_id,
                operation,
                analyst_query::AnalystAcceptedResponse {
                    module_sha256: Some(query.module_sha256),
                    module_id: Some(query.module_id),
                    modules: Vec::new(),
                    snapshot: revision,
                    items: Vec::new(),
                    summary: Some(summary),
                    next_cursor,
                    evidence_items: Vec::new(),
                    correlation_items,
                    derived_snapshot: Some(projection.derived_snapshot.clone()),
                    verified_mapping_items: Vec::new(),
                    mapping_snapshot: None,
                    finding_items: Vec::new(),
                    hypothesis_items: Vec::new(),
                },
            );
        }
        if is_run_summary {
            let Some(summary) = requested_summary else {
                let known_run = run_store.runs.iter().any(|record| {
                    record.run_id == request.run_id.as_deref().unwrap_or_default()
                        && request
                            .node_id
                            .as_deref()
                            .is_none_or(|node| node == record.node_id)
                });
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    if known_run {
                        analyst_query::AnalystErrorCode::UnknownModule
                    } else {
                        analyst_query::AnalystErrorCode::UnknownRun
                    },
                );
            };
            return analyst_query::AnalystQueryResponse::accepted(
                hub_id,
                operation,
                analyst_query::AnalystAcceptedResponse {
                    module_sha256: module_filter,
                    module_id: None,
                    modules: Vec::new(),
                    snapshot: revision,
                    items: Vec::new(),
                    summary: Some(summary),
                    next_cursor: None,
                    evidence_items: Vec::new(),
                    correlation_items: Vec::new(),
                    derived_snapshot: None,
                    verified_mapping_items: Vec::new(),
                    mapping_snapshot: None,
                    finding_items: Vec::new(),
                    hypothesis_items: Vec::new(),
                },
            );
        }
        if let Some(query) = capture_summary_query {
            let Some(mut summary) = summaries
                .iter()
                .find(|summary| summary.node_id == query.node_id && summary.run_id == query.run_id)
                .cloned()
            else {
                let known_run = run_store
                    .runs
                    .iter()
                    .any(|record| record.node_id == query.node_id && record.run_id == query.run_id);
                let has_module = index
                    .modules
                    .get(&(query.node_id.clone(), query.run_id.clone()))
                    .is_some_and(|modules| modules.contains_key(&query.module_sha256));
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    if !known_run {
                        analyst_query::AnalystErrorCode::UnknownRun
                    } else if !has_module {
                        analyst_query::AnalystErrorCode::UnknownModule
                    } else {
                        analyst_query::AnalystErrorCode::ServiceUnavailable
                    },
                );
            };
            // Capture summaries echo the same Run-only lifecycle context as
            // evidence and correlation queries. The selected module identity
            // is carried separately by the response envelope and DTO.
            summary.module_sha256 = None;
            summary.module_label = None;
            if query.expected_snapshot != revision {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::SnapshotStale,
                );
            }
            if (summary.committed
                && summary.content_identity.as_deref()
                    != query.expected_content_identity.as_deref())
                || (!summary.committed && query.expected_content_identity.is_some())
            {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::IdentityMismatch,
                );
            }
            let Some(record) = run_store
                .runs
                .iter()
                .find(|record| record.node_id == query.node_id && record.run_id == query.run_id)
            else {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::UnknownRun,
                );
            };
            let capture_summary = match analyst_capture_summary(
                record,
                &query.module_sha256,
                &query.module_id,
                &revision,
                summary.content_identity.as_deref(),
            ) {
                Ok(capture_summary) => capture_summary,
                Err(error) => {
                    return analyst_query::AnalystQueryResponse::rejected(hub_id, operation, error)
                }
            };
            let mut response = analyst_query::AnalystQueryResponse::accepted(
                hub_id,
                operation,
                analyst_query::AnalystAcceptedResponse {
                    module_sha256: Some(query.module_sha256),
                    module_id: Some(query.module_id),
                    modules: Vec::new(),
                    snapshot: revision,
                    items: Vec::new(),
                    summary: Some(summary),
                    next_cursor: None,
                    evidence_items: Vec::new(),
                    correlation_items: Vec::new(),
                    derived_snapshot: None,
                    verified_mapping_items: Vec::new(),
                    mapping_snapshot: None,
                    finding_items: Vec::new(),
                    hypothesis_items: Vec::new(),
                },
            );
            response.capture_summary = Some(capture_summary);
            return response;
        }
        if is_find_modules {
            let modules = module_matches
                .into_iter()
                .map(|(sha256, label)| analyst_query::AnalystModuleIdentity { sha256, label })
                .collect();
            return analyst_query::AnalystQueryResponse::accepted(
                hub_id,
                operation,
                analyst_query::AnalystAcceptedResponse {
                    module_sha256: module_filter,
                    module_id: None,
                    modules,
                    snapshot: revision,
                    items: Vec::new(),
                    summary: None,
                    next_cursor: None,
                    evidence_items: Vec::new(),
                    correlation_items: Vec::new(),
                    derived_snapshot: None,
                    verified_mapping_items: Vec::new(),
                    mapping_snapshot: None,
                    finding_items: Vec::new(),
                    hypothesis_items: Vec::new(),
                },
            );
        }
        if let Some(query) = evidence_query {
            let Some(mut summary) = summaries
                .iter()
                .find(|summary| summary.node_id == query.node_id && summary.run_id == query.run_id)
                .cloned()
            else {
                let known_run = run_store
                    .runs
                    .iter()
                    .any(|record| record.node_id == query.node_id && record.run_id == query.run_id);
                let has_module = index
                    .modules
                    .get(&(query.node_id.clone(), query.run_id.clone()))
                    .is_some_and(|modules| modules.contains_key(&query.module_sha256));
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    if !known_run {
                        analyst_query::AnalystErrorCode::UnknownRun
                    } else if !has_module {
                        analyst_query::AnalystErrorCode::UnknownModule
                    } else {
                        analyst_query::AnalystErrorCode::ServiceUnavailable
                    },
                );
            };
            // Evidence responses return a Run-only summary; SHA/label are
            // selection metadata and must not become run-scoped fields.
            summary.module_sha256 = None;
            summary.module_label = None;
            if query.expected_snapshot != revision
                || evidence_cursor
                    .as_ref()
                    .is_some_and(|cursor| cursor.revision != revision)
            {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::SnapshotStale,
                );
            }
            if (summary.committed
                && summary.content_identity.as_deref()
                    != query.expected_content_identity.as_deref())
                || (!summary.committed && query.expected_content_identity.is_some())
            {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::IdentityMismatch,
                );
            }
            let (evidence_items, has_more) = match evidence_projection {
                Some(Ok(page)) => page,
                Some(Err(error)) => {
                    return analyst_query::AnalystQueryResponse::rejected(hub_id, operation, error)
                }
                None => {
                    return analyst_query::AnalystQueryResponse::rejected(
                        hub_id,
                        operation,
                        analyst_query::AnalystErrorCode::ServiceUnavailable,
                    )
                }
            };
            let next_offset = evidence_offset.saturating_add(evidence_items.len());
            let next_cursor = if has_more {
                let cursor = analyst_query::AnalystCursor {
                    version: analyst_query::ANALYST_CURSOR_VERSION,
                    operation: operation.to_owned(),
                    module_sha256: query.module_sha256.clone(),
                    node_id: Some(query.node_id.clone()),
                    run_id: Some(query.run_id.clone()),
                    module_id: Some(query.module_id.clone()),
                    expected_snapshot: Some(query.expected_snapshot.clone()),
                    expected_content_identity: query.expected_content_identity.clone(),
                    rva_query: Some(query.rva_query.clone()),
                    evidence_ids_sha256: None,
                    evidence_filters: query.evidence_filters,
                    source_state: None,
                    derived_snapshot: None,
                    mapping_snapshot: None,
                    page_size,
                    epoch,
                    revision: revision.clone(),
                    offset: next_offset,
                };
                analyst_query::encode_cursor(&cursor).ok().inspect(|token| {
                    if let Ok(mut tokens) = self.analyst_cursor_tokens.lock() {
                        if tokens.len() >= analyst_query::MAX_ANALYST_CURSOR_TOKENS {
                            if let Some(oldest) = tokens.iter().next().cloned() {
                                tokens.remove(&oldest);
                            }
                        }
                        tokens.insert(token.clone());
                    }
                })
            } else {
                None
            };
            return analyst_query::AnalystQueryResponse::accepted(
                hub_id,
                operation,
                analyst_query::AnalystAcceptedResponse {
                    module_sha256: Some(query.module_sha256),
                    module_id: Some(query.module_id),
                    modules: Vec::new(),
                    snapshot: revision,
                    items: Vec::new(),
                    summary: Some(summary),
                    next_cursor,
                    evidence_items,
                    correlation_items: Vec::new(),
                    derived_snapshot: None,
                    verified_mapping_items: Vec::new(),
                    mapping_snapshot: None,
                    finding_items: Vec::new(),
                    hypothesis_items: Vec::new(),
                },
            );
        }
        if let Some(query) = verified_mappings_query {
            let Some(mut summary) = summaries
                .iter()
                .find(|summary| summary.node_id == query.node_id && summary.run_id == query.run_id)
                .cloned()
            else {
                let known_run = run_store
                    .runs
                    .iter()
                    .any(|record| record.node_id == query.node_id && record.run_id == query.run_id);
                let has_module = index
                    .modules
                    .get(&(query.node_id.clone(), query.run_id.clone()))
                    .is_some_and(|modules| modules.contains_key(&query.module_sha256));
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    if !known_run {
                        analyst_query::AnalystErrorCode::UnknownRun
                    } else if !has_module {
                        analyst_query::AnalystErrorCode::UnknownModule
                    } else {
                        analyst_query::AnalystErrorCode::ServiceUnavailable
                    },
                );
            };
            summary.module_sha256 = None;
            summary.module_label = None;
            if query.expected_snapshot != revision
                || mapping_cursor
                    .as_ref()
                    .is_some_and(|cursor| cursor.revision != revision)
            {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::SnapshotStale,
                );
            }
            if !summary.committed {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::VerifiedMappingUnavailable,
                );
            }
            if summary.content_identity.as_deref() != query.expected_content_identity.as_deref() {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::IdentityMismatch,
                );
            }
            let (all_items, mapping_snapshot) = match self
                .analyst_verified_mapping_projection(&query, &mut publication_budget)
            {
                Ok(value) => value,
                Err(error) => {
                    return analyst_query::AnalystQueryResponse::rejected(hub_id, operation, error)
                }
            };
            if mapping_cursor.as_ref().is_some_and(|cursor| {
                cursor.mapping_snapshot.as_deref() != Some(mapping_snapshot.as_str())
            }) {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::SnapshotStale,
                );
            }
            if mapping_offset > all_items.len() {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::InvalidCursor,
                );
            }
            let response_budget =
                analyst_query::MAX_ANALYST_RESPONSE_FRAME.saturating_sub(32 * 1024);
            let mut page = Vec::with_capacity(page_size.min(all_items.len()));
            let mut page_bytes = 2usize;
            for item in all_items.iter().skip(mapping_offset).take(page_size) {
                let bytes = match serde_json::to_vec(item) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        return analyst_query::AnalystQueryResponse::rejected(
                            hub_id,
                            operation,
                            analyst_query::AnalystErrorCode::InvalidResponse,
                        )
                    }
                };
                let item_bytes = bytes.len().saturating_add(1);
                if page_bytes.saturating_add(item_bytes) > response_budget {
                    if page.is_empty() {
                        return analyst_query::AnalystQueryResponse::rejected(
                            hub_id,
                            operation,
                            analyst_query::AnalystErrorCode::ResourceLimit,
                        );
                    }
                    break;
                }
                page_bytes = page_bytes.saturating_add(item_bytes);
                page.push(item.clone());
            }
            let next_offset = mapping_offset.saturating_add(page.len());
            let next_cursor = if next_offset < all_items.len() {
                let cursor = analyst_query::AnalystCursor {
                    version: analyst_query::ANALYST_CURSOR_VERSION,
                    operation: operation.to_owned(),
                    module_sha256: query.module_sha256.clone(),
                    node_id: Some(query.node_id.clone()),
                    run_id: Some(query.run_id.clone()),
                    module_id: Some(query.module_id.clone()),
                    expected_snapshot: Some(query.expected_snapshot.clone()),
                    expected_content_identity: query.expected_content_identity.clone(),
                    rva_query: None,
                    evidence_ids_sha256: None,
                    evidence_filters: None,
                    source_state: None,
                    derived_snapshot: None,
                    mapping_snapshot: Some(mapping_snapshot.clone()),
                    page_size,
                    epoch,
                    revision: revision.clone(),
                    offset: next_offset,
                };
                match analyst_query::encode_cursor(&cursor) {
                    Ok(token) => {
                        if let Ok(mut tokens) = self.analyst_cursor_tokens.lock() {
                            if tokens.len() >= analyst_query::MAX_ANALYST_CURSOR_TOKENS {
                                if let Some(oldest) = tokens.iter().next().cloned() {
                                    tokens.remove(&oldest);
                                }
                            }
                            tokens.insert(token.clone());
                        }
                        Some(token)
                    }
                    Err(error) => {
                        return analyst_query::AnalystQueryResponse::rejected(
                            hub_id, operation, error,
                        )
                    }
                }
            } else {
                None
            };
            return analyst_query::AnalystQueryResponse::accepted(
                hub_id,
                operation,
                analyst_query::AnalystAcceptedResponse {
                    module_sha256: Some(query.module_sha256),
                    module_id: Some(query.module_id),
                    modules: Vec::new(),
                    snapshot: revision,
                    items: Vec::new(),
                    summary: Some(summary),
                    next_cursor,
                    evidence_items: Vec::new(),
                    correlation_items: Vec::new(),
                    derived_snapshot: None,
                    verified_mapping_items: page,
                    mapping_snapshot: Some(mapping_snapshot),
                    finding_items: Vec::new(),
                    hypothesis_items: Vec::new(),
                },
            );
        }
        if let Some(query) = interpretation_query {
            let Some(mut summary) = summaries
                .iter()
                .find(|summary| summary.node_id == query.node_id && summary.run_id == query.run_id)
                .cloned()
            else {
                let known_run = run_store
                    .runs
                    .iter()
                    .any(|record| record.node_id == query.node_id && record.run_id == query.run_id);
                let has_module = index
                    .modules
                    .get(&(query.node_id.clone(), query.run_id.clone()))
                    .is_some_and(|modules| modules.contains_key(&query.module_sha256));
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    if !known_run {
                        analyst_query::AnalystErrorCode::UnknownRun
                    } else if !has_module {
                        analyst_query::AnalystErrorCode::UnknownModule
                    } else {
                        analyst_query::AnalystErrorCode::ServiceUnavailable
                    },
                );
            };
            summary.module_sha256 = None;
            summary.module_label = None;
            if query.expected_snapshot != revision
                || interpretation_cursor
                    .as_ref()
                    .is_some_and(|cursor| cursor.revision != revision)
            {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::SnapshotStale,
                );
            }
            if !summary.committed || summary.live {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::InterpretationUnavailable,
                );
            }
            if summary.content_identity.as_deref() != Some(query.expected_content_identity.as_str())
            {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::IdentityMismatch,
                );
            }
            let finding_query = operation == analyst_query::ANALYST_FINDINGS_FOR_RUN_OPERATION;
            let (all_findings, all_hypotheses, derived_snapshot) = match self
                .analyst_interpretation_projection(&query, finding_query, &mut publication_budget)
            {
                Ok(value) => value,
                Err(error) => {
                    return analyst_query::AnalystQueryResponse::rejected(hub_id, operation, error)
                }
            };
            if interpretation_cursor.as_ref().is_some_and(|cursor| {
                cursor.derived_snapshot.as_deref() != Some(derived_snapshot.as_str())
            }) {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::SnapshotStale,
                );
            }
            let total = if finding_query {
                all_findings.len()
            } else {
                all_hypotheses.len()
            };
            if interpretation_offset > total {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::InvalidCursor,
                );
            }
            let response_budget =
                analyst_query::MAX_ANALYST_RESPONSE_FRAME.saturating_sub(32 * 1024);
            let mut finding_page = Vec::new();
            let mut hypothesis_page = Vec::new();
            let mut page_bytes = 2usize;
            if finding_query {
                for item in all_findings
                    .iter()
                    .skip(interpretation_offset)
                    .take(page_size)
                {
                    let item_bytes = match serde_json::to_vec(item) {
                        Ok(bytes) => bytes.len().saturating_add(1),
                        Err(_) => {
                            return analyst_query::AnalystQueryResponse::rejected(
                                hub_id,
                                operation,
                                analyst_query::AnalystErrorCode::InvalidResponse,
                            )
                        }
                    };
                    if page_bytes.saturating_add(item_bytes) > response_budget {
                        if finding_page.is_empty() {
                            return analyst_query::AnalystQueryResponse::rejected(
                                hub_id,
                                operation,
                                analyst_query::AnalystErrorCode::ResourceLimit,
                            );
                        }
                        break;
                    }
                    page_bytes = page_bytes.saturating_add(item_bytes);
                    finding_page.push(item.clone());
                }
            } else {
                for item in all_hypotheses
                    .iter()
                    .skip(interpretation_offset)
                    .take(page_size)
                {
                    let item_bytes = match serde_json::to_vec(item) {
                        Ok(bytes) => bytes.len().saturating_add(1),
                        Err(_) => {
                            return analyst_query::AnalystQueryResponse::rejected(
                                hub_id,
                                operation,
                                analyst_query::AnalystErrorCode::InvalidResponse,
                            )
                        }
                    };
                    if page_bytes.saturating_add(item_bytes) > response_budget {
                        if hypothesis_page.is_empty() {
                            return analyst_query::AnalystQueryResponse::rejected(
                                hub_id,
                                operation,
                                analyst_query::AnalystErrorCode::ResourceLimit,
                            );
                        }
                        break;
                    }
                    page_bytes = page_bytes.saturating_add(item_bytes);
                    hypothesis_page.push(item.clone());
                }
            }
            let page_len = if finding_query {
                finding_page.len()
            } else {
                hypothesis_page.len()
            };
            let next_offset = interpretation_offset.saturating_add(page_len);
            let next_cursor = if next_offset < total {
                let cursor = analyst_query::AnalystCursor {
                    version: analyst_query::ANALYST_CURSOR_VERSION,
                    operation: operation.to_owned(),
                    module_sha256: query.module_sha256.clone(),
                    node_id: Some(query.node_id.clone()),
                    run_id: Some(query.run_id.clone()),
                    module_id: Some(query.module_id.clone()),
                    expected_snapshot: Some(query.expected_snapshot.clone()),
                    expected_content_identity: Some(query.expected_content_identity.clone()),
                    rva_query: None,
                    evidence_ids_sha256: None,
                    evidence_filters: None,
                    source_state: None,
                    derived_snapshot: Some(derived_snapshot.clone()),
                    mapping_snapshot: None,
                    page_size,
                    epoch,
                    revision: revision.clone(),
                    offset: next_offset,
                };
                match analyst_query::encode_cursor(&cursor) {
                    Ok(token) => {
                        if let Ok(mut tokens) = self.analyst_cursor_tokens.lock() {
                            if tokens.len() >= analyst_query::MAX_ANALYST_CURSOR_TOKENS {
                                if let Some(oldest) = tokens.iter().next().cloned() {
                                    tokens.remove(&oldest);
                                }
                            }
                            tokens.insert(token.clone());
                        }
                        Some(token)
                    }
                    Err(error) => {
                        return analyst_query::AnalystQueryResponse::rejected(
                            hub_id, operation, error,
                        )
                    }
                }
            } else {
                None
            };
            return analyst_query::AnalystQueryResponse::accepted(
                hub_id,
                operation,
                analyst_query::AnalystAcceptedResponse {
                    module_sha256: Some(query.module_sha256),
                    module_id: Some(query.module_id),
                    modules: Vec::new(),
                    snapshot: revision,
                    items: Vec::new(),
                    summary: Some(summary),
                    next_cursor,
                    evidence_items: Vec::new(),
                    correlation_items: Vec::new(),
                    derived_snapshot: Some(derived_snapshot),
                    verified_mapping_items: Vec::new(),
                    mapping_snapshot: None,
                    finding_items: finding_page,
                    hypothesis_items: hypothesis_page,
                },
            );
        }
        let module_sha256 = module_filter.unwrap_or_default();
        let mut offset = 0usize;
        if let Some(cursor_value) = request.cursor.as_deref() {
            let cursor = match analyst_query::decode_cursor(cursor_value) {
                Ok(cursor) => cursor,
                Err(error) => {
                    return analyst_query::AnalystQueryResponse::rejected(hub_id, operation, error)
                }
            };
            if cursor.operation != operation
                || cursor.module_sha256 != module_sha256
                || cursor.page_size != page_size
                || cursor.epoch != epoch
                || cursor.revision != revision
                || cursor.node_id.is_some()
                || cursor.run_id.is_some()
                || cursor.module_id.is_some()
                || cursor.expected_snapshot.is_some()
                || cursor.expected_content_identity.is_some()
                || cursor.rva_query.is_some()
                || cursor.evidence_ids_sha256.is_some()
                || cursor.evidence_filters.is_some()
                || cursor.source_state != request.source_state
                || cursor.derived_snapshot.is_some()
                || !self
                    .analyst_cursor_tokens
                    .lock()
                    .map(|tokens| tokens.contains(cursor_value))
                    .unwrap_or(false)
            {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::SnapshotStale,
                );
            }
            offset = cursor.offset;
            if offset > summaries.len() {
                return analyst_query::AnalystQueryResponse::rejected(
                    hub_id,
                    operation,
                    analyst_query::AnalystErrorCode::InvalidCursor,
                );
            }
        }
        let end = offset.saturating_add(page_size).min(summaries.len());
        let page = summaries[offset..end].to_vec();
        let next_cursor = if end < summaries.len() {
            let cursor = analyst_query::AnalystCursor {
                version: analyst_query::ANALYST_CURSOR_VERSION,
                operation: operation.to_owned(),
                module_sha256: module_sha256.clone(),
                node_id: None,
                run_id: None,
                module_id: None,
                expected_snapshot: None,
                expected_content_identity: None,
                rva_query: None,
                evidence_ids_sha256: None,
                evidence_filters: None,
                source_state: request.source_state,
                derived_snapshot: None,
                mapping_snapshot: None,
                page_size,
                epoch,
                revision: revision.clone(),
                offset: end,
            };
            analyst_query::encode_cursor(&cursor).ok().inspect(|token| {
                if let Ok(mut tokens) = self.analyst_cursor_tokens.lock() {
                    if tokens.len() >= analyst_query::MAX_ANALYST_CURSOR_TOKENS {
                        if let Some(oldest) = tokens.iter().next().cloned() {
                            tokens.remove(&oldest);
                        }
                    }
                    tokens.insert(token.clone());
                }
            })
        } else {
            None
        };
        analyst_query::AnalystQueryResponse::accepted(
            hub_id,
            operation,
            analyst_query::AnalystAcceptedResponse {
                module_sha256: Some(module_sha256),
                module_id: None,
                modules: Vec::new(),
                snapshot: revision,
                items: page,
                summary: None,
                next_cursor,
                evidence_items: Vec::new(),
                correlation_items: Vec::new(),
                derived_snapshot: None,
                verified_mapping_items: Vec::new(),
                mapping_snapshot: None,
                finding_items: Vec::new(),
                hypothesis_items: Vec::new(),
            },
        )
    }

    fn recover_managed_evidence_sessions(&mut self) -> Result<(), String> {
        let Some(owner) = &self.run_control_owner else {
            if self.managed_hub_id.lock().unwrap().is_some() {
                return Err("managed evidence recovery requires its authoritative owner".into());
            }
            return Ok(());
        };
        let _operation = owner.lock_operation()?;
        self.durable_delivery_state_available()
            .map_err(|_| "durable Hub delivery state is unavailable")?;
        let run_store = hub_run_control::load(owner)?;
        let runs = self
            .transport_runs
            .lock()
            .map_err(|_| "Hub delivery state lock is unavailable")?;
        let hub_binding = self
            .managed_hub_id
            .lock()
            .map_err(|_| "Hub owner binding lock is unavailable")?
            .clone();
        if hub_binding
            .as_deref()
            .is_some_and(|hub_id| hub_id != owner.hub_id())
        {
            return Err("durable evidence store belongs to another Hub owner".into());
        }
        if hub_binding.is_none() && !runs.is_empty() {
            return Err("unowned delivery state cannot be adopted for managed recovery".into());
        }
        let mut recovered = BTreeMap::new();
        for ((node_id, run_id), delivery) in runs.iter() {
            let Some(binding) = &delivery.managed_evidence else {
                continue;
            };
            let record = run_store
                .runs
                .iter()
                .find(|record| record.run_id == *run_id)
                .ok_or("managed evidence session references an unknown Run")?;
            if record.node_id != *node_id
                || record.assignment_fingerprint != binding.assignment_fingerprint
                || accepted_plan_sha256(record)? != binding.plan_sha256
                || !matches!(
                    record.status,
                    HubRunState::CaptureStarting
                        | HubRunState::Capturing
                        | HubRunState::DeliveryPending
                        | HubRunState::CaptureEnded
                        | HubRunState::CaptureFailed
                        | HubRunState::CaptureInterrupted
                        | HubRunState::CancelRequested
                        | HubRunState::Cancelled
                )
            {
                return Err(
                    "managed evidence session conflicts with authoritative Run state".into(),
                );
            }
            let mut session = HubIngestionSession {
                ingestor: tw_ingest::Ingestor::new(run_id.clone()),
                records: Vec::new(),
            };
            for (sequence, raw) in &binding.frames {
                match session.ingestor.ingest_evidence_frame(raw) {
                    Ok(records) => {
                        if session.records.len() > MAX_HUB_RUN_RECORDS.saturating_sub(records.len())
                        {
                            return Err("recovered managed evidence exceeds record bounds".into());
                        }
                        let _ = self.analyst_observe_records(node_id, run_id, &records);
                        session.records.extend(records);
                    }
                    Err(_) => {
                        return Err(format!(
                            "managed evidence frame {sequence} fails tw-ingest recovery"
                        ));
                    }
                }
            }
            validate_recovered_terminal_consistency(record, Some(delivery), Some(&session))?;
            recovered.insert((node_id.clone(), run_id.clone()), session);
        }
        drop(runs);
        for record in &run_store.runs {
            if !recovered.contains_key(&(record.node_id.clone(), record.run_id.clone())) {
                validate_recovered_terminal_consistency(record, None, None)?;
            }
            if matches!(
                record.status,
                HubRunState::CaptureStarting
                    | HubRunState::Capturing
                    | HubRunState::DeliveryPending
                    | HubRunState::CaptureEnded
                    | HubRunState::CaptureInterrupted
            ) && record.terminal_outcome.is_none()
                && !recovered.contains_key(&(record.node_id.clone(), record.run_id.clone()))
            {
                let reported_at_unix = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|_| "Hub terminal clock is before Unix epoch")?
                    .as_secs() as i64;
                let product_capture_proof = record
                    .product_readiness_proof
                    .as_ref()
                    .map(hub_run_control::product_terminal_proof_from_readiness);
                let backend_ready = if record.capture_request.is_some() {
                    product_capture_proof.is_some()
                } else {
                    generic_backend_ready_from_durable_state(record.status)
                };
                hub_run_control::report_terminal_outcome(
                    owner,
                    &record.node_id,
                    &record.run_id,
                    &record.assignment_fingerprint,
                    hub_run_control::CaptureTerminalOutcome {
                        schema_version: hub_run_control::TERMINAL_OUTCOME_VERSION,
                        node_id: record.node_id.clone(),
                        run_id: record.run_id.clone(),
                        assignment_fingerprint: record.assignment_fingerprint.clone(),
                        outcome: hub_run_control::CaptureOutcome::Interrupted,
                        classification: hub_run_control::CaptureFailureClass::Interruption,
                        source: hub_run_control::CaptureFailureSource::Recovery,
                        reported_at_unix,
                        accepted_evidence: false,
                        backend_ready,
                        final_sequence: None,
                        delivery_drained: false,
                        cleanup_confirmed: false,
                        product_capture_proof,
                        diagnostics: "managed evidence authority was missing during Hub recovery"
                            .into(),
                    },
                )?;
            }
        }
        *self
            .ingestion_sessions
            .lock()
            .map_err(|_| "Hub ingestion state lock is unavailable")? = recovered;
        let _ = self.analyst_mark_index_initialized();
        Ok(())
    }

    #[allow(clippy::result_large_err)]
    fn validate_run_control_node<T>(
        &self,
        request: &tonic::Request<T>,
        requested_node_id: &str,
    ) -> Result<u32, tonic::Status> {
        if self.authenticated_node_certificates.is_none()
            && self.live_authenticated_node_certificates.is_none()
        {
            return Err(tonic::Status::unauthenticated(
                "Run control requires an authenticated mTLS Hub service",
            ));
        }
        self.validate_authenticated_node(request, requested_node_id)?;
        self.registry
            .nodes
            .lock()
            .map_err(|_| tonic::Status::unavailable("Hub Node registry unavailable"))?
            .get(requested_node_id)
            .map(|node| node.selected_run_control_version)
            .ok_or_else(|| {
                tonic::Status::failed_precondition("Node must be registered before Run control")
            })
    }

    /// A managed capture stream is valid only for its persisted Run identity.
    /// Services without a Run-control owner retain their existing behavior.
    // Tonic's status type is intentionally preserved at this transport boundary.
    #[allow(clippy::result_large_err)]
    fn authorize_managed_capture_transport(
        &self,
        node_id: &str,
        run_id: &str,
    ) -> Result<Option<ManagedCaptureAuthority>, tonic::Status> {
        let Some(owner) = &self.run_control_owner else {
            if self.managed_hub_id.lock().unwrap().is_some() {
                return Err(tonic::Status::failed_precondition(
                    "durable delivery state belongs to a managed Hub owner",
                ));
            }
            return Ok(None);
        };
        if self.managed_hub_id.lock().unwrap().as_deref() != Some(owner.hub_id()) {
            return Err(tonic::Status::failed_precondition(
                "durable evidence store does not match the managed Hub owner",
            ));
        }
        let store = hub_run_control::load(owner)
            .map_err(|_| tonic::Status::unavailable("Hub Run state is unavailable"))?;
        let Some(record) = store.runs.iter().find(|record| record.run_id == run_id) else {
            return Err(tonic::Status::failed_precondition(
                "managed Hub service requires an assigned Run before accepting delivery",
            ));
        };
        if record.node_id != node_id {
            return Err(tonic::Status::permission_denied(
                "authenticated Node does not own this Hub Run",
            ));
        }
        if !matches!(
            record.status,
            HubRunState::CaptureStarting
                | HubRunState::Capturing
                | HubRunState::DeliveryPending
                | HubRunState::CaptureEnded
                | HubRunState::CaptureFailed
                | HubRunState::CaptureInterrupted
                | HubRunState::CancelRequested
                | HubRunState::Cancelled
        ) {
            return Err(tonic::Status::failed_precondition(
                "Hub Run has no capture data-delivery authority",
            ));
        }
        if self.delivery_state_root.is_none() {
            return Err(tonic::Status::failed_precondition(
                "durable Hub delivery state is required for managed capture delivery",
            ));
        }
        self.durable_delivery_state_available()?;
        let key = (node_id.to_owned(), run_id.to_owned());
        let plan_sha256 = accepted_plan_sha256(record)
            .map_err(|_| tonic::Status::failed_precondition("managed Run plan is unavailable"))?;
        let delivery_binding = self
            .transport_runs
            .lock()
            .map_err(|_| tonic::Status::unavailable("Hub delivery state unavailable"))?
            .get(&key)
            .and_then(|run| run.managed_evidence.as_ref())
            .map(|session| {
                session.assignment_fingerprint == record.assignment_fingerprint
                    && session.plan_sha256 == plan_sha256
            })
            .unwrap_or(false);
        let session_exists = self
            .ingestion_sessions
            .lock()
            .map_err(|_| tonic::Status::unavailable("Hub ingestion state unavailable"))?
            .contains_key(&key);
        if !delivery_binding || !session_exists {
            if !matches!(
                record.status,
                HubRunState::CaptureInterrupted | HubRunState::CaptureFailed
            ) {
                let _ = hub_run_control::report_capture_state(
                    owner,
                    node_id,
                    run_id,
                    &record.assignment_fingerprint,
                    HubRunState::CaptureInterrupted,
                );
                let reported_at_unix = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|_| tonic::Status::unavailable("Hub terminal clock is unavailable"))?
                    .as_secs() as i64;
                let product_capture_proof = record
                    .product_readiness_proof
                    .as_ref()
                    .map(hub_run_control::product_terminal_proof_from_readiness);
                let backend_ready = if record.capture_request.is_some() {
                    product_capture_proof.is_some()
                } else {
                    matches!(
                        record.status,
                        HubRunState::Capturing | HubRunState::DeliveryPending
                    )
                };
                hub_run_control::report_terminal_outcome(
                    owner,
                    node_id,
                    run_id,
                    &record.assignment_fingerprint,
                    hub_run_control::CaptureTerminalOutcome {
                        schema_version: hub_run_control::TERMINAL_OUTCOME_VERSION,
                        node_id: node_id.to_owned(),
                        run_id: run_id.to_owned(),
                        assignment_fingerprint: record.assignment_fingerprint.clone(),
                        outcome: hub_run_control::CaptureOutcome::Interrupted,
                        classification: hub_run_control::CaptureFailureClass::Interruption,
                        source: hub_run_control::CaptureFailureSource::HubEvidence,
                        reported_at_unix,
                        accepted_evidence: false,
                        backend_ready,
                        final_sequence: None,
                        delivery_drained: false,
                        cleanup_confirmed: false,
                        product_capture_proof,
                        diagnostics: "managed evidence authority was missing for capture delivery"
                            .into(),
                    },
                )
                .map_err(|_| {
                    tonic::Status::failed_precondition(
                        "managed capture recovery terminal proof conflicts with durable Run state",
                    )
                })?;
            }
            return Err(tonic::Status::failed_precondition(
                "managed capture session is missing or conflicts with authoritative Run state",
            ));
        }
        Ok(Some(ManagedCaptureAuthority {
            state: record.status,
            hub_id: owner.hub_id().to_owned(),
            assignment_fingerprint: record.assignment_fingerprint.clone(),
            plan_sha256,
            product_capture: record.capture_request.is_some(),
            product_readiness_proof: record.product_readiness_proof.clone(),
        }))
    }

    // Tonic's status type is intentionally preserved at this transport boundary.
    #[allow(clippy::result_large_err)]
    fn reject_legacy_route_for_managed_run(
        &self,
        node_id: &str,
        run_id: &str,
    ) -> Result<(), tonic::Status> {
        let Some(owner) = &self.run_control_owner else {
            if self.managed_hub_id.lock().unwrap().is_some() {
                return Err(tonic::Status::failed_precondition(
                    "durable delivery state belongs to a managed Hub owner",
                ));
            }
            return Ok(());
        };
        let _operation = owner
            .lock_operation()
            .map_err(|_| tonic::Status::unavailable("Hub owner is busy"))?;
        let store = hub_run_control::load(owner)
            .map_err(|_| tonic::Status::unavailable("Hub Run state is unavailable"))?;
        if let Some(record) = store.runs.iter().find(|record| record.run_id == run_id) {
            if record.node_id != node_id {
                return Err(tonic::Status::permission_denied(
                    "authenticated Node does not own this Hub Run",
                ));
            }
            return Err(tonic::Status::failed_precondition(
                "managed Hub Runs cannot use legacy delivery, completion, or finalization",
            ));
        }
        Err(tonic::Status::failed_precondition(
            "managed Hub service requires a known Run before accepting delivery",
        ))
    }

    #[allow(clippy::result_large_err)]
    fn lookup_authenticated_node_binding(
        &self,
        fingerprint: &str,
    ) -> Result<(String, bool), tonic::Status> {
        if let Some(bindings) = &self.live_authenticated_node_certificates {
            return bindings
                .read()
                .map_err(|_| tonic::Status::unavailable("Hub trust state unavailable"))?
                .get(fingerprint)
                .cloned()
                .ok_or_else(|| {
                    tonic::Status::permission_denied(
                        "client certificate is not configured for a Node",
                    )
                });
        }
        let node_id = self
            .authenticated_node_certificates
            .as_ref()
            .and_then(|bindings| bindings.get(fingerprint))
            .cloned()
            .ok_or_else(|| {
                tonic::Status::permission_denied("client certificate is not configured for a Node")
            })?;
        Ok((node_id, false))
    }

    #[allow(clippy::result_large_err)]
    fn validate_authenticated_node_der<F>(
        &self,
        certificate_der: &[u8],
        requested_node_id: &str,
        hub_unix_seconds: F,
    ) -> Result<(), tonic::Status>
    where
        F: FnOnce() -> Result<i64, ()>,
    {
        let fingerprint = tw_core::sha256_hex(certificate_der);
        let (authenticated_node_id, guided_issued) =
            self.lookup_authenticated_node_binding(&fingerprint)?;
        if authenticated_node_id != requested_node_id {
            return Err(tonic::Status::permission_denied(
                "protocol Node identity conflicts with authenticated certificate identity",
            ));
        }
        let (not_before, not_after) = presented_node_leaf_validity(certificate_der)?;
        if guided_issued && !has_exact_guided_node_uri_san(certificate_der, &authenticated_node_id)
        {
            return Err(tonic::Status::permission_denied(
                "guided certificate Node URI does not match the authenticated identity",
            ));
        }
        validate_presented_node_leaf_validity(not_before, not_after, hub_unix_seconds)?;
        Ok(())
    }

    #[allow(clippy::result_large_err)]
    fn validate_authenticated_node<T>(
        &self,
        request: &tonic::Request<T>,
        requested_node_id: &str,
    ) -> Result<(), tonic::Status> {
        if self.authenticated_node_certificates.is_none()
            && self.live_authenticated_node_certificates.is_none()
        {
            return Ok(());
        }
        let certificates = request.peer_certs().ok_or_else(|| {
            tonic::Status::unauthenticated("mutual TLS client certificate is required")
        })?;
        let certificate = certificates.first().ok_or_else(|| {
            tonic::Status::unauthenticated("mutual TLS client certificate is required")
        })?;
        self.validate_authenticated_node_der(
            certificate.as_ref(),
            requested_node_id,
            current_hub_unix_seconds,
        )
    }

    pub fn with_bundle_root(bundle_root: impl Into<std::path::PathBuf>) -> Self {
        let bundle_root = bundle_root.into();
        let delivery_state_root = bundle_root.join(".traceweaver-delivery-state");
        let service = Self {
            bundle_root: Some(bundle_root),
            delivery_state_root: Some(delivery_state_root.clone()),
            ..Self::default()
        };
        match service.load_durable_delivery_state() {
            Ok((runs, managed_hub_id)) => {
                *service.transport_runs.lock().unwrap() = runs;
                *service.managed_hub_id.lock().unwrap() = managed_hub_id;
            }
            Err(error) => *service.delivery_state_fault.lock().unwrap() = Some(error),
        }
        service
    }

    fn delivery_state_path(&self) -> Option<std::path::PathBuf> {
        self.delivery_state_root
            .as_ref()
            .map(|root| root.join(DURABLE_HUB_DELIVERY_STATE_FILE))
    }

    fn acquire_delivery_state_writer_lock(
        &self,
    ) -> Result<Option<DeliveryStateWriterLock>, std::io::Error> {
        let Some(root) = &self.delivery_state_root else {
            return Ok(None);
        };
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
            std::fs::create_dir_all(root)?;
            let managed =
                self.run_control_owner.is_some() || self.managed_hub_id.lock().unwrap().is_some();
            let root_metadata = std::fs::symlink_metadata(root)?;
            let parent = root.parent().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid delivery root")
            })?;
            let parent_metadata = std::fs::symlink_metadata(parent)?;
            if root_metadata.file_type().is_symlink()
                || !root_metadata.is_dir()
                || parent_metadata.file_type().is_symlink()
                || !parent_metadata.is_dir()
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Hub delivery root and parent must be real directories",
                ));
            }
            if managed
                && (root_metadata.uid() != unsafe { libc::geteuid() }
                    || parent_metadata.uid() != unsafe { libc::geteuid() }
                    || root_metadata.permissions().mode() & 0o022 != 0
                    || parent_metadata.permissions().mode() & 0o022 != 0)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "managed Hub delivery root and parent must be locally owned and not group/other writable",
                ));
            }
            let path = root.join("hub-delivery-state-v1.lock");
            let mut options = std::fs::OpenOptions::new();
            options
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
            let file = options.open(&path)?;
            let metadata = file.metadata()?;
            if !metadata.is_file()
                || metadata.permissions().mode() & 0o077 != 0
                || metadata.uid() != unsafe { libc::geteuid() }
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Hub delivery writer lock must be an owner-private regular file",
                ));
            }
            // SAFETY: flock only observes the live descriptor, which remains
            // owned by the returned guard for the complete server lifetime.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(Some(DeliveryStateWriterLock { _file: Some(file) }))
        }
        #[cfg(not(unix))]
        {
            if self.run_control_owner.is_some() || self.managed_hub_id.lock().unwrap().is_some() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "managed Hub delivery locking is unsupported on this platform",
                ));
            }
            std::fs::create_dir_all(root)?;
            Ok(Some(DeliveryStateWriterLock { _file: None }))
        }
    }

    fn reload_delivery_state_after_writer_lock(&mut self) -> Result<(), String> {
        if let Some(root) = &self.delivery_state_root {
            match self.load_durable_delivery_state() {
                Ok((runs, managed_hub_id)) => {
                    *self
                        .transport_runs
                        .lock()
                        .map_err(|_| "Hub delivery state lock is unavailable")? = runs;
                    *self
                        .managed_hub_id
                        .lock()
                        .map_err(|_| "Hub owner binding lock is unavailable")? = managed_hub_id;
                }
                Err(error) => {
                    *self
                        .delivery_state_fault
                        .lock()
                        .map_err(|_| "Hub delivery fault lock is unavailable")? =
                        Some(error.clone());
                    return Err(error);
                }
            }
            let _ = root;
        }
        let owner_bound = self.run_control_owner.is_some();
        let managed_hub_id_present = self
            .managed_hub_id
            .lock()
            .map_err(|_| "Hub owner binding lock is unavailable")?
            .is_some();
        let delivery_state_empty = self
            .transport_runs
            .lock()
            .map_err(|_| "Hub delivery state lock is unavailable")?
            .is_empty();
        if owner_bound && (managed_hub_id_present || delivery_state_empty) {
            self.recover_managed_evidence_sessions()?;
        }
        Ok(())
    }

    fn prepare_delivery_state_writer(&mut self) -> Result<(), std::io::Error> {
        if self.delivery_state_writer_lock.is_none() {
            self.delivery_state_writer_lock =
                self.acquire_delivery_state_writer_lock()?.map(Arc::new);
        }
        self.reload_delivery_state_after_writer_lock()
            .map_err(std::io::Error::other)
    }

    #[allow(clippy::result_large_err)]
    fn durable_delivery_state_available(&self) -> Result<(), tonic::Status> {
        if let Some(error) = self.delivery_state_fault.lock().unwrap().as_ref() {
            return Err(tonic::Status::failed_precondition(format!(
                "durable Hub delivery state is unavailable: {error}"
            )));
        }
        Ok(())
    }

    fn load_durable_delivery_state(
        &self,
    ) -> Result<(DurableTransportRuns, Option<String>), String> {
        let Some(path) = self.delivery_state_path() else {
            return Ok((BTreeMap::new(), None));
        };
        let Some(root) = path.parent() else {
            return Err("invalid durable Hub state path".into());
        };
        std::fs::create_dir_all(root).map_err(|_| "creating durable Hub state directory failed")?;
        if !path.exists() {
            return Ok((BTreeMap::new(), None));
        }
        let bytes = Self::read_bounded_durable_delivery_state(&path)?;
        Self::decode_durable_delivery_state(&bytes)
    }

    fn decode_durable_delivery_state(
        bytes: &[u8],
    ) -> Result<(DurableTransportRuns, Option<String>), String> {
        let state: DurableHubDeliveryState =
            serde_json::from_slice(bytes).map_err(|_| "durable Hub delivery state is corrupt")?;
        if state.streams.len() > MAX_HUB_TRANSPORT_RUNS
            || state
                .managed_hub_id
                .as_ref()
                .is_some_and(|hub_id| !safe_path_segment(hub_id, MAX_NODE_ID_BYTES))
        {
            return Err("unsupported or over-limit durable Hub delivery state".into());
        }
        let state_is_managed = state.managed_hub_id.is_some();
        if (state_is_managed && state.format_version != DURABLE_HUB_DELIVERY_STATE_MANAGED_VERSION)
            || (!state_is_managed
                && state.format_version != DURABLE_HUB_DELIVERY_STATE_LEGACY_VERSION)
        {
            return Err("durable Hub delivery state version does not match its ownership".into());
        }
        if state.managed_hub_id.is_none()
            && state
                .streams
                .iter()
                .any(|stream| stream.managed_evidence.is_some())
        {
            return Err("managed evidence stream has no durable Hub owner binding".into());
        }
        if state.managed_hub_id.is_some()
            && state
                .streams
                .iter()
                .any(|stream| stream.managed_evidence.is_none())
        {
            return Err("managed Hub delivery state contains an unbound legacy stream".into());
        }
        let mut runs = BTreeMap::new();
        for stream in state.streams {
            if stream.managed_evidence.is_some()
                && (stream.state != 0 || stream.final_sequence.is_some() || stream.finalized)
            {
                return Err(
                    "managed evidence stream has incompatible legacy completion state".into(),
                );
            }
            if !bounded_nonempty(&stream.node_id, MAX_NODE_ID_BYTES)
                || !bounded_nonempty(&stream.run_id, MAX_RUN_ID_BYTES)
                || stream.accepted.len() > MAX_HUB_TRANSPORT_DELIVERIES
                || stream.last_contiguous_sequence > MAX_TRANSPORT_SEQUENCE
                || stream.raw_bytes > MAX_HUB_TRANSPORT_BYTES
            {
                return Err("durable Hub delivery stream is invalid".into());
            }
            let mut accepted = BTreeMap::new();
            for item in stream.accepted {
                if item.sequence == 0
                    || item.sequence > MAX_TRANSPORT_SEQUENCE
                    || !valid_sha256(&item.payload_sha256)
                    || accepted
                        .insert(
                            item.sequence,
                            AcceptedDelivery {
                                payload_sha256: item.payload_sha256,
                            },
                        )
                        .is_some()
                {
                    return Err("durable Hub accepted delivery is invalid".into());
                }
            }
            if accepted.len() as u64 != stream.last_contiguous_sequence
                || accepted
                    .keys()
                    .copied()
                    .enumerate()
                    .any(|(index, sequence)| sequence != (index as u64).saturating_add(1))
            {
                return Err("durable Hub delivery cursor is not contiguous".into());
            }
            let managed_evidence = stream
                .managed_evidence
                .map(|session| -> Result<ManagedEvidenceSession, String> {
                    if session.format_version != MANAGED_EVIDENCE_SESSION_VERSION
                        || !valid_sha256(&session.assignment_fingerprint)
                        || !valid_sha256(&session.plan_sha256)
                        || session.frames.len() != accepted.len()
                        || session.frames.len() > MAX_HUB_TRANSPORT_DELIVERIES
                    {
                        return Err("durable managed evidence session is invalid".into());
                    }
                    let mut frames = BTreeMap::new();
                    let mut frame_bytes = 0usize;
                    for frame in session.frames {
                        let raw = base64::Engine::decode(
                            &base64::engine::general_purpose::STANDARD,
                            frame.payload_base64.as_bytes(),
                        )
                        .map_err(|_| "durable managed evidence frame encoding is invalid")?;
                        let Some(delivery) = accepted.get(&frame.sequence) else {
                            return Err("managed evidence frame has no accepted delivery".into());
                        };
                        if tw_core::sha256_hex(&raw) != delivery.payload_sha256 {
                            return Err(
                                "managed evidence frame digest conflicts with delivery".into()
                            );
                        }
                        frame_bytes = frame_bytes
                            .checked_add(raw.len())
                            .ok_or("durable managed evidence byte count overflow")?;
                        if frame_bytes > MAX_HUB_TRANSPORT_BYTES
                            || frames.insert(frame.sequence, raw).is_some()
                        {
                            return Err("durable managed evidence frames exceed bounds".into());
                        }
                    }
                    if frame_bytes != stream.raw_bytes
                        || frames.keys().copied().ne(accepted.keys().copied())
                    {
                        return Err(
                            "durable managed evidence frame sequence is inconsistent".into()
                        );
                    }
                    Ok(ManagedEvidenceSession {
                        assignment_fingerprint: session.assignment_fingerprint,
                        plan_sha256: session.plan_sha256,
                        frames,
                    })
                })
                .transpose()?;
            let state = match stream.state {
                0 => HubDeliveryRunState::Active,
                1 => HubDeliveryRunState::Completing,
                2 => HubDeliveryRunState::Completed,
                3 => HubDeliveryRunState::Incomplete,
                _ => return Err("durable Hub delivery run state is invalid".into()),
            };
            if runs
                .insert(
                    (stream.node_id, stream.run_id),
                    HubTransportRun {
                        accepted,
                        raw_bytes: stream.raw_bytes,
                        last_contiguous_sequence: stream.last_contiguous_sequence,
                        state,
                        final_sequence: stream.final_sequence,
                        finalized: stream.finalized,
                        managed_evidence,
                    },
                )
                .is_some()
            {
                return Err("duplicate durable Hub delivery stream".into());
            }
        }
        Ok((runs, state.managed_hub_id))
    }

    fn read_durable_delivery_state_readonly(
        bundle_root: &std::path::Path,
    ) -> Result<(DurableTransportRuns, Option<String>, String), String> {
        fn empty() -> (DurableTransportRuns, Option<String>, String) {
            (BTreeMap::new(), None, tw_core::sha256_hex(b""))
        }
        managed_path_is_real_directory(bundle_root)
            .map_err(|_| "managed bundle root must be an owner-protected real directory")?;
        let state_root = bundle_root.join(".traceweaver-delivery-state");
        match std::fs::symlink_metadata(&state_root) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(empty()),
            Err(_) => return Err("cannot inspect durable Hub delivery root".into()),
            Ok(_) => managed_path_is_real_directory(&state_root).map_err(|_| {
                "durable Hub delivery root must be an owner-protected real directory"
            })?,
        }
        let path = state_root.join(DURABLE_HUB_DELIVERY_STATE_FILE);
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(empty()),
            Err(_) => return Err("cannot inspect durable Hub delivery state".into()),
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                return Err("durable Hub delivery state must be a regular file".into());
            }
            Ok(_) => {}
        }
        crate::identity_config::validate_owner_private_state_path(&path)?;
        let bytes = Self::read_bounded_durable_delivery_state(&path)?;
        let digest = tw_core::sha256_hex(&bytes);
        let (runs, managed_hub_id) = Self::decode_durable_delivery_state(&bytes)?;
        Ok((runs, managed_hub_id, digest))
    }

    fn read_bounded_durable_delivery_state(path: &std::path::Path) -> Result<Vec<u8>, String> {
        use std::io::Read;
        let mut file =
            std::fs::File::open(path).map_err(|_| "opening durable Hub delivery state failed")?;
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let count = file
                .read(&mut chunk)
                .map_err(|_| "reading durable Hub delivery state failed")?;
            if count == 0 {
                return Ok(bytes);
            }
            let length = bytes
                .len()
                .checked_add(count)
                .ok_or("durable Hub delivery state byte overflow")?;
            if length > MAX_DURABLE_HUB_DELIVERY_STATE_BYTES {
                return Err("durable Hub delivery state exceeds configured bound".into());
            }
            bytes.extend_from_slice(&chunk[..count]);
        }
    }

    fn persist_durable_delivery_state(
        &self,
        runs: &BTreeMap<(String, String), HubTransportRun>,
    ) -> Result<(), String> {
        let Some(path) = self.delivery_state_path() else {
            return Ok(());
        };
        let managed_hub_id = self.managed_hub_id.lock().unwrap().clone();
        let bytes = Self::serialize_durable_delivery_state(runs, managed_hub_id.as_deref())?;
        self.replace_durable_delivery_state(&path, &bytes)
    }

    fn serialize_durable_delivery_state(
        runs: &BTreeMap<(String, String), HubTransportRun>,
        managed_hub_id: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        let encoded_len = delivery_snapshot::encoded_len(runs, managed_hub_id)
            .map_err(|_| "serializing durable Hub delivery state failed")?;
        if encoded_len > MAX_DURABLE_HUB_DELIVERY_STATE_BYTES {
            return Err("durable Hub delivery state exceeds configured bound".into());
        }
        let bytes = delivery_snapshot::serialize(runs, managed_hub_id)
            .map_err(|_| "serializing durable Hub delivery state failed")?;
        if bytes.len() > MAX_DURABLE_HUB_DELIVERY_STATE_BYTES {
            return Err("durable Hub delivery state exceeds configured bound".into());
        }
        Ok(bytes)
    }

    fn replace_durable_delivery_state(
        &self,
        path: &std::path::Path,
        bytes: &[u8],
    ) -> Result<(), String> {
        let root = path.parent().ok_or("invalid durable Hub state path")?;
        std::fs::create_dir_all(root).map_err(|_| "creating durable Hub state directory failed")?;
        let temp = root.join(format!(
            "hub-delivery-state-v1.json.tmp-{:016x}",
            rand::random::<u64>()
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        use std::io::Write;
        let mut file = options
            .open(&temp)
            .map_err(|_| "creating durable Hub state temporary file failed")?;
        let write_result = (|| {
            file.write_all(bytes)
                .map_err(|_| "writing durable Hub delivery state failed")?;
            file.sync_all()
                .map_err(|_| "syncing durable Hub delivery state failed")?;
            std::fs::rename(&temp, path)
                .map_err(|_| "committing durable Hub delivery state failed")?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        write_result
    }

    #[allow(clippy::result_large_err)]
    fn persist_or_fault(
        &self,
        runs: &BTreeMap<(String, String), HubTransportRun>,
    ) -> Result<(), tonic::Status> {
        if let Err(error) = self.persist_durable_delivery_state(runs) {
            *self.delivery_state_fault.lock().unwrap() = Some(error);
            return Err(tonic::Status::unavailable(
                "durable Hub delivery state persistence failed",
            ));
        }
        Ok(())
    }

    // Preserve tonic status codes so handlers can distinguish bounded capacity
    // refusal from durable persistence failure without a parallel error map.
    #[allow(clippy::result_large_err)]
    fn persist_managed_candidate(
        &self,
        runs: &BTreeMap<(String, String), HubTransportRun>,
        hub_id: &str,
    ) -> Result<(), tonic::Status> {
        let path = self.delivery_state_path().ok_or_else(|| {
            tonic::Status::failed_precondition(
                "durable Hub delivery state is required for managed evidence",
            )
        })?;
        let bytes =
            Self::serialize_durable_delivery_state(runs, Some(hub_id)).map_err(|error| {
                if error.contains("exceeds configured bound") {
                    tonic::Status::resource_exhausted(
                        "durable Hub evidence snapshot capacity would be exceeded",
                    )
                } else {
                    tonic::Status::internal("managed Hub evidence snapshot could not be encoded")
                }
            })?;
        if let Err(error) = self.replace_durable_delivery_state(&path, &bytes) {
            *self.delivery_state_fault.lock().unwrap() = Some(error);
            return Err(tonic::Status::unavailable(
                "durable Hub evidence snapshot persistence failed",
            ));
        }
        Ok(())
    }

    // Claim handlers forward these precise protocol statuses directly.
    #[allow(clippy::result_large_err)]
    fn create_managed_evidence_session(
        &self,
        record: &hub_run_control::RunRecord,
        hub_id: &str,
    ) -> Result<(), tonic::Status> {
        if self.delivery_state_root.is_none() {
            return Err(tonic::Status::failed_precondition(
                "durable Hub delivery state is required before capture can start",
            ));
        }
        let plan_sha256 = accepted_plan_sha256(record)
            .map_err(|_| tonic::Status::failed_precondition("accepted Run plan is unavailable"))?;
        let key = (record.node_id.clone(), record.run_id.clone());
        let mut sessions = self
            .ingestion_sessions
            .lock()
            .map_err(|_| tonic::Status::unavailable("Hub ingestion state unavailable"))?;
        let mut runs = self
            .transport_runs
            .lock()
            .map_err(|_| tonic::Status::unavailable("Hub delivery state unavailable"))?;
        let current_hub_id = self.managed_hub_id.lock().unwrap().clone();
        if sessions.contains_key(&key)
            || current_hub_id
                .as_ref()
                .is_some_and(|existing| existing != hub_id)
            || (current_hub_id.is_none() && !runs.is_empty())
        {
            return Err(tonic::Status::failed_precondition(
                "managed evidence session cannot adopt existing or foreign delivery state",
            ));
        }
        let mut candidate = runs.clone();
        let transport = candidate
            .entry(key.clone())
            .or_insert_with(HubTransportRun::new);
        if transport.managed_evidence.is_some()
            || !transport.accepted.is_empty()
            || transport.raw_bytes != 0
        {
            return Err(tonic::Status::failed_precondition(
                "managed Run conflicts with pre-existing transport state",
            ));
        }
        transport.managed_evidence = Some(ManagedEvidenceSession {
            assignment_fingerprint: record.assignment_fingerprint.clone(),
            plan_sha256,
            frames: BTreeMap::new(),
        });
        self.persist_managed_candidate(&candidate, hub_id)?;
        *runs = candidate;
        *self.managed_hub_id.lock().unwrap() = Some(hub_id.to_owned());
        sessions.insert(
            key,
            HubIngestionSession {
                ingestor: tw_ingest::Ingestor::new(record.run_id.clone()),
                records: Vec::new(),
            },
        );
        Ok(())
    }

    #[allow(clippy::result_large_err)]
    fn ingest_event_batch(&self, value: EventBatchRequest) -> Result<usize, tonic::Status> {
        if self.run_control_owner.is_none() && self.managed_hub_id.lock().unwrap().is_some() {
            return Err(tonic::Status::failed_precondition(
                "durable delivery state belongs to a managed Hub owner",
            ));
        }
        if value.protocol_version != HUB_NODE_PROTOCOL_VERSION
            || !bounded_nonempty(&value.node_id, MAX_NODE_ID_BYTES)
            || !bounded_nonempty(&value.run_id, MAX_RUN_ID_BYTES)
            || value.collector_messages.len() > MAX_EVENT_BATCH_MESSAGES
        {
            return Err(tonic::Status::invalid_argument(
                "invalid bounded provisional event batch",
            ));
        }
        let batch_bytes = value
            .collector_messages
            .iter()
            .try_fold(0usize, |total, message| {
                if message.len() > MAX_ADAPTER_LINE_BYTES {
                    return None;
                }
                total.checked_add(message.len())
            });
        if !matches!(batch_bytes, Some(total) if total <= MAX_EVENT_BATCH_BYTES) {
            return Err(tonic::Status::invalid_argument(
                "invalid bounded provisional event batch",
            ));
        }
        if !self
            .registry
            .nodes
            .lock()
            .unwrap()
            .contains_key(&value.node_id)
        {
            return Err(tonic::Status::failed_precondition(
                "Node must be registered before submitting events",
            ));
        }

        let key = (value.node_id, value.run_id.clone());
        // Once a run has entered the sequenced transport path, legacy batches
        // cannot bypass its cursor or completion declaration. This preserves
        // EventBatch compatibility for untouched runs without mixing cursors.
        if self.transport_runs.lock().unwrap().contains_key(&key) {
            return Err(tonic::Status::failed_precondition(
                "run is managed by the sequenced transport protocol",
            ));
        }
        let mut sessions = self.ingestion_sessions.lock().unwrap();
        let session = sessions.entry(key).or_insert_with(|| HubIngestionSession {
            ingestor: tw_ingest::Ingestor::new(value.run_id),
            records: Vec::new(),
        });
        // tw-ingest produces at most one evidence record plus one mapping diagnostic per
        // collector message. Reserve this bounded worst case before mutating session state.
        let required_capacity = value.collector_messages.len().saturating_mul(2);
        if session.records.len() > MAX_HUB_RUN_RECORDS.saturating_sub(required_capacity) {
            return Err(tonic::Status::resource_exhausted(
                "Hub run record limit would be exceeded",
            ));
        }
        for message in &value.collector_messages {
            session.records.extend(session.ingestor.ingest(message));
        }
        Ok(value.collector_messages.len())
    }

    #[allow(clippy::result_large_err)]
    fn validate_transport_identity(
        protocol_version: u32,
        node_id: &str,
        run_id: &str,
    ) -> Result<(), tonic::Status> {
        if protocol_version != HUB_NODE_PROTOCOL_VERSION {
            return Err(tonic::Status::failed_precondition(
                "unsupported TraceWeaver Hub/Node protocol version",
            ));
        }
        if !bounded_nonempty(node_id, MAX_NODE_ID_BYTES)
            || !bounded_nonempty(run_id, MAX_RUN_ID_BYTES)
        {
            return Err(tonic::Status::invalid_argument(
                "invalid bounded transport identity",
            ));
        }
        Ok(())
    }

    fn delivery_run_state(value: HubDeliveryRunState) -> DeliveryRunState {
        match value {
            HubDeliveryRunState::Active => DeliveryRunState::Active,
            HubDeliveryRunState::Completing => DeliveryRunState::Completing,
            HubDeliveryRunState::Completed => DeliveryRunState::Completed,
            HubDeliveryRunState::Incomplete => DeliveryRunState::Incomplete,
        }
    }

    fn delivery_result(value: DeliveryResult) -> DeliveryResult {
        value
    }

    fn sequenced_response(
        result: DeliveryResult,
        run: &HubTransportRun,
        received_sequence: u64,
        accepted_messages: usize,
        detail: impl Into<String>,
    ) -> SequencedEventBatchResponse {
        let through_sequence = run.last_contiguous_sequence;
        SequencedEventBatchResponse {
            accepted_protocol_version: HUB_NODE_PROTOCOL_VERSION,
            result: Self::delivery_result(result) as i32,
            through_sequence,
            next_expected_sequence: run.next_expected_sequence(),
            received_sequence,
            accepted_messages: accepted_messages as u32,
            detail: detail.into(),
            last_contiguous_accepted_sequence: through_sequence,
        }
    }

    fn empty_sequenced_response(
        result: DeliveryResult,
        received_sequence: u64,
        detail: impl Into<String>,
    ) -> SequencedEventBatchResponse {
        let run = HubTransportRun::new();
        Self::sequenced_response(result, &run, received_sequence, 0, detail)
    }

    #[allow(clippy::result_large_err)]
    fn validate_sequenced_deliveries(
        deliveries: &[SequencedCollectorMessage],
    ) -> Result<Vec<(u64, String, Vec<u8>)>, tonic::Status> {
        if deliveries.is_empty() || deliveries.len() > MAX_EVENT_BATCH_MESSAGES {
            return Err(tonic::Status::invalid_argument(
                "invalid bounded sequenced event batch",
            ));
        }
        let mut total_bytes = 0usize;
        let mut previous_sequence = 0;
        let mut validated = Vec::with_capacity(deliveries.len());
        for delivery in deliveries {
            if delivery.stream_sequence == 0
                || delivery.stream_sequence > MAX_TRANSPORT_SEQUENCE
                || (previous_sequence != 0 && delivery.stream_sequence <= previous_sequence)
                || delivery.collector_message.len() > MAX_ADAPTER_LINE_BYTES
                || !valid_sha256(&delivery.payload_sha256)
            {
                return Err(tonic::Status::invalid_argument(
                    "invalid bounded sequenced event delivery",
                ));
            }
            let computed = tw_core::sha256_hex(&delivery.collector_message);
            if !computed.eq_ignore_ascii_case(&delivery.payload_sha256) {
                return Err(tonic::Status::invalid_argument(
                    "sequenced delivery payload SHA-256 does not match raw collector bytes",
                ));
            }
            total_bytes = total_bytes
                .checked_add(delivery.collector_message.len())
                .filter(|bytes| *bytes <= MAX_EVENT_BATCH_BYTES)
                .ok_or_else(|| {
                    tonic::Status::invalid_argument(
                        "sequenced event batch exceeds bounded payload bytes",
                    )
                })?;
            previous_sequence = delivery.stream_sequence;
            validated.push((
                delivery.stream_sequence,
                computed,
                delivery.collector_message.clone(),
            ));
        }
        Ok(validated)
    }

    #[allow(clippy::result_large_err)]
    #[cfg(test)]
    fn submit_sequenced_event_batch(
        &self,
        value: SequencedEventBatchRequest,
    ) -> Result<SequencedEventBatchResponse, tonic::Status> {
        self.submit_sequenced_event_batch_with_capture_state(value, false, None)
    }

    #[allow(clippy::result_large_err)]
    fn submit_sequenced_event_batch_with_capture_state(
        &self,
        value: SequencedEventBatchRequest,
        managed_capture_terminal: bool,
        managed_authority: Option<&ManagedCaptureAuthority>,
    ) -> Result<SequencedEventBatchResponse, tonic::Status> {
        self.durable_delivery_state_available()?;
        Self::validate_transport_identity(value.protocol_version, &value.node_id, &value.run_id)?;
        let validated = Self::validate_sequenced_deliveries(&value.deliveries)?;
        if !self
            .registry
            .nodes
            .lock()
            .unwrap()
            .contains_key(&value.node_id)
        {
            return Err(tonic::Status::failed_precondition(
                "Node must be registered before submitting sequenced events",
            ));
        }

        let key = (value.node_id, value.run_id.clone());
        // Keep the session and transport cursor under one lock order. A malformed
        // envelope and a digest mismatch are fully validated above, before either
        // map can be changed.
        let mut sessions_live = self.ingestion_sessions.lock().unwrap();
        let mut transport_runs_live = self.transport_runs.lock().unwrap();
        let mut sessions = sessions_live.clone();
        let mut transport_runs = transport_runs_live.clone();
        if let Some(authority) = managed_authority {
            if self.managed_hub_id.lock().unwrap().as_deref() != Some(authority.hub_id.as_str()) {
                return Err(tonic::Status::failed_precondition(
                    "managed evidence store belongs to another Hub",
                ));
            }
            let binding = transport_runs
                .get(&key)
                .and_then(|run| run.managed_evidence.as_ref())
                .ok_or_else(|| {
                    tonic::Status::failed_precondition(
                        "managed evidence session was not created by the Run claim",
                    )
                })?;
            if binding.assignment_fingerprint != authority.assignment_fingerprint
                || binding.plan_sha256 != authority.plan_sha256
            {
                return Err(tonic::Status::failed_precondition(
                    "managed evidence session conflicts with the accepted Run plan",
                ));
            }
        } else if self.managed_hub_id.lock().unwrap().is_some() {
            return Err(tonic::Status::failed_precondition(
                "managed delivery state requires the managed Hub owner",
            ));
        }
        if let Some(run) = transport_runs.get(&key) {
            if run.finalized || matches!(run.state, HubDeliveryRunState::Completed) {
                return Err(tonic::Status::failed_precondition(
                    "completed run is sealed and rejects new deliveries",
                ));
            }
            if matches!(run.state, HubDeliveryRunState::Incomplete) {
                return Err(tonic::Status::failed_precondition(
                    "incomplete run rejects new deliveries",
                ));
            }
        }

        // Resolve duplicate/conflict decisions and capacity before ingesting the
        // first new message. A conflict never partially mutates the new payload.
        let mut new_count = 0usize;
        let mut new_bytes = 0usize;
        let mut expected = transport_runs
            .get(&key)
            .map(HubTransportRun::next_expected_sequence)
            .unwrap_or(1);
        for (sequence, digest, raw) in &validated {
            if let Some(run) = transport_runs.get(&key) {
                if let Some(existing) = run.accepted.get(sequence) {
                    if existing.payload_sha256 != *digest {
                        return Err(tonic::Status::already_exists(
                            "DeliveryConflict: stream sequence was reused with a different payload digest",
                        ));
                    }
                    continue;
                }
            }
            if managed_capture_terminal {
                return Err(tonic::Status::failed_precondition(
                    "completed managed capture rejects new delivery suffixes",
                ));
            }
            if let Some(run) = transport_runs.get(&key) {
                if matches!(run.state, HubDeliveryRunState::Completing)
                    && run
                        .final_sequence
                        .is_some_and(|final_sequence| *sequence > final_sequence)
                {
                    return Err(tonic::Status::invalid_argument(
                        "delivery is beyond the declared final sequence",
                    ));
                }
            }
            if *sequence > expected {
                break;
            }
            if *sequence < expected {
                return Err(tonic::Status::failed_precondition(
                    "transport cursor is missing an accepted delivery",
                ));
            }
            new_count = new_count.saturating_add(1);
            new_bytes = new_bytes.checked_add(raw.len()).ok_or_else(|| {
                tonic::Status::resource_exhausted("transport byte limit overflow")
            })?;
            expected = expected.saturating_add(1);
        }
        let existing_count = transport_runs
            .get(&key)
            .map(|run| run.accepted.len())
            .unwrap_or_default();
        if existing_count.saturating_add(new_count) > MAX_HUB_TRANSPORT_DELIVERIES {
            return Err(tonic::Status::resource_exhausted(
                "Hub transport delivery limit would be exceeded",
            ));
        }
        let existing_bytes = transport_runs
            .get(&key)
            .map(|run| run.raw_bytes)
            .unwrap_or_default();
        if existing_bytes.saturating_add(new_bytes) > MAX_HUB_TRANSPORT_BYTES {
            return Err(tonic::Status::resource_exhausted(
                "Hub transport byte limit would be exceeded",
            ));
        }
        if let Some(session) = sessions.get(&key) {
            if session.records.len()
                > MAX_HUB_RUN_RECORDS.saturating_sub(new_count.saturating_mul(2))
            {
                return Err(tonic::Status::resource_exhausted(
                    "Hub run record limit would be exceeded",
                ));
            }
        } else if new_count.saturating_mul(2) > MAX_HUB_RUN_RECORDS {
            return Err(tonic::Status::resource_exhausted(
                "Hub run record limit would be exceeded",
            ));
        }

        // A batch that starts above the cursor is an explicit gap and must not
        // create a phantom run/session. Earlier contiguous entries in a batch
        // are accepted; the first missing sequence terminates this pass.
        if !transport_runs.contains_key(&key) && validated[0].0 > 1 {
            return Ok(Self::empty_sequenced_response(
                DeliveryResult::Gap,
                validated[0].0,
                "Gap: delivery is ahead of the next expected contiguous sequence",
            ));
        }
        if !transport_runs.contains_key(&key) {
            if transport_runs.len() >= MAX_HUB_TRANSPORT_RUNS {
                return Err(tonic::Status::resource_exhausted(
                    "Hub transport run limit would be exceeded",
                ));
            }
            transport_runs.insert(key.clone(), HubTransportRun::new());
        }
        let run = transport_runs
            .get_mut(&key)
            .expect("transport run inserted above");
        let mut accepted_messages = 0usize;
        let mut saw_duplicate = false;
        let mut gap_sequence = None;
        let mut analyst_records = Vec::new();
        for (sequence, digest, raw) in validated {
            if let Some(existing) = run.accepted.get(&sequence) {
                // The preflight above already checked conflicts. Identical
                // retransmission is a no-op and never re-enters tw-ingest.
                debug_assert_eq!(existing.payload_sha256, digest);
                saw_duplicate = true;
                continue;
            }
            if sequence > run.next_expected_sequence() {
                gap_sequence = Some(sequence);
                break;
            }
            if sequence < run.next_expected_sequence() {
                return Err(tonic::Status::failed_precondition(
                    "transport cursor is missing an accepted delivery",
                ));
            }
            if matches!(run.state, HubDeliveryRunState::Completing)
                && run
                    .final_sequence
                    .is_some_and(|final_sequence| sequence > final_sequence)
            {
                return Err(tonic::Status::invalid_argument(
                    "delivery is beyond the declared final sequence",
                ));
            }
            let session = if managed_authority.is_some() {
                sessions.get_mut(&key).ok_or_else(|| {
                    tonic::Status::failed_precondition(
                        "managed ingestion session was not restored from accepted evidence",
                    )
                })?
            } else {
                sessions
                    .entry(key.clone())
                    .or_insert_with(|| HubIngestionSession {
                        ingestor: tw_ingest::Ingestor::new(key.1.clone()),
                        records: Vec::new(),
                    })
            };
            let records = if let Some(authority) = managed_authority {
                match session.ingestor.ingest_evidence_frame(&raw) {
                    Ok(records) => records,
                    Err(_) => {
                        // The candidate maps may contain earlier entries from this
                        // uncommitted batch. A terminal rejection must describe only
                        // the last persisted session and delivery cursor.
                        let (accepted_evidence, cursor) = committed_managed_rejection_facts(
                            &sessions_live,
                            &transport_runs_live,
                            &key,
                        );
                        drop(transport_runs_live);
                        drop(sessions_live);
                        if let Some(owner) = &self.run_control_owner {
                            let reported_at_unix = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|duration| duration.as_secs() as i64)
                                .unwrap_or(1);
                            let product_capture_proof = authority
                                .product_readiness_proof
                                .as_ref()
                                .map(hub_run_control::product_terminal_proof_from_readiness);
                            let backend_ready = if authority.product_capture {
                                product_capture_proof.is_some()
                            } else {
                                generic_backend_ready_from_durable_state(authority.state)
                            };
                            let terminal = hub_run_control::CaptureTerminalOutcome {
                                schema_version: hub_run_control::TERMINAL_OUTCOME_VERSION,
                                node_id: key.0.clone(),
                                run_id: key.1.clone(),
                                assignment_fingerprint: managed_authority
                                    .map(|authority| authority.assignment_fingerprint.clone())
                                    .unwrap_or_default(),
                                outcome: hub_run_control::CaptureOutcome::Failed,
                                classification: hub_run_control::CaptureFailureClass::Ingestion,
                                source: hub_run_control::CaptureFailureSource::HubIngestion,
                                reported_at_unix,
                                accepted_evidence,
                                backend_ready,
                                final_sequence: (cursor > 0).then_some(cursor),
                                delivery_drained: false,
                                cleanup_confirmed: false,
                                product_capture_proof,
                                diagnostics:
                                    "collector frame was rejected by bounded tw-ingest validation"
                                        .into(),
                            };
                            let terminal_fingerprint = terminal.assignment_fingerprint.clone();
                            hub_run_control::report_terminal_outcome(
                                owner,
                                &key.0,
                                &key.1,
                                &terminal_fingerprint,
                                terminal,
                            )
                            .map_err(|_| {
                                tonic::Status::failed_precondition(
                                    "managed ingestion rejection terminal proof conflicts with durable Run state",
                                )
                            })?;
                        }
                        return Err(tonic::Status::invalid_argument(
                            "collector frame was rejected by bounded tw-ingest validation",
                        ));
                    }
                }
            } else {
                session.ingestor.ingest(&raw)
            };
            if managed_authority.is_some() {
                let evidence = run.managed_evidence.as_mut().ok_or_else(|| {
                    tonic::Status::failed_precondition(
                        "managed evidence session is missing from transport state",
                    )
                })?;
                if evidence.frames.insert(sequence, raw.clone()).is_some() {
                    return Err(tonic::Status::already_exists(
                        "managed evidence frame already exists for this sequence",
                    ));
                }
            }
            analyst_records.extend(records.iter().cloned());
            session.records.extend(records);
            run.raw_bytes = run.raw_bytes.saturating_add(raw.len());
            run.accepted.insert(
                sequence,
                AcceptedDelivery {
                    payload_sha256: digest,
                },
            );
            run.last_contiguous_sequence = sequence;
            if matches!(run.state, HubDeliveryRunState::Completing)
                && run.final_sequence == Some(sequence)
            {
                run.state = HubDeliveryRunState::Completed;
            }
            accepted_messages = accepted_messages.saturating_add(1);
        }
        let result = if gap_sequence.is_some() {
            DeliveryResult::Gap
        } else if accepted_messages > 0 {
            DeliveryResult::Accepted
        } else if saw_duplicate {
            DeliveryResult::Duplicate
        } else {
            DeliveryResult::Accepted
        };
        let received_sequence = gap_sequence.unwrap_or_default();
        let response = Self::sequenced_response(
            result,
            run,
            received_sequence,
            accepted_messages,
            if gap_sequence.is_some() {
                "Gap: delivery is ahead of the next expected contiguous sequence"
            } else if saw_duplicate && accepted_messages == 0 {
                "identical retransmission acknowledged idempotently"
            } else {
                "sequenced deliveries logically accepted"
            },
        );
        if let Some(authority) = managed_authority {
            self.persist_managed_candidate(&transport_runs, &authority.hub_id)?;
        } else {
            self.persist_or_fault(&transport_runs)?;
        }
        *sessions_live = sessions;
        *transport_runs_live = transport_runs;
        if !analyst_records.is_empty() {
            let _ = self.analyst_observe_records(&key.0, &key.1, &analyst_records);
        }
        Ok(response)
    }

    #[allow(clippy::result_large_err)]
    fn resume_run(&self, value: ResumeRunRequest) -> Result<ResumeRunResponse, tonic::Status> {
        self.durable_delivery_state_available()?;
        if self.run_control_owner.is_none() && self.managed_hub_id.lock().unwrap().is_some() {
            return Err(tonic::Status::failed_precondition(
                "durable delivery state belongs to a managed Hub owner",
            ));
        }
        Self::validate_transport_identity(value.protocol_version, &value.node_id, &value.run_id)?;
        if !bounded_nonempty(&value.node_session_id, MAX_NODE_SESSION_ID_BYTES)
            || value.local_through_sequence > MAX_TRANSPORT_SEQUENCE
        {
            return Err(tonic::Status::invalid_argument(
                "invalid bounded run resume request",
            ));
        }
        if !self
            .registry
            .nodes
            .lock()
            .unwrap()
            .contains_key(&value.node_id)
        {
            return Err(tonic::Status::failed_precondition(
                "Node must be registered before resuming a run",
            ));
        }
        let key = (value.node_id.clone(), value.run_id.clone());
        let mut runs = self.transport_runs.lock().unwrap();
        if !runs.contains_key(&key) {
            if runs.len() >= MAX_HUB_TRANSPORT_RUNS {
                return Err(tonic::Status::resource_exhausted(
                    "Hub transport run limit would be exceeded",
                ));
            }
            runs.insert(key.clone(), HubTransportRun::new());
        }
        let run = runs.get(&key).expect("transport run inserted above");
        if run.finalized || matches!(run.state, HubDeliveryRunState::Completed) {
            return Err(tonic::Status::failed_precondition(
                "completed run is sealed and rejects resume",
            ));
        }
        if matches!(run.state, HubDeliveryRunState::Incomplete) {
            return Err(tonic::Status::failed_precondition(
                "incomplete run rejects resume",
            ));
        }
        Ok(ResumeRunResponse {
            accepted_protocol_version: HUB_NODE_PROTOCOL_VERSION,
            node_id: key.0,
            run_id: key.1,
            last_contiguous_accepted_sequence: run.last_contiguous_sequence,
            next_expected_sequence: run.next_expected_sequence(),
            state: Self::delivery_run_state(run.state) as i32,
            final_sequence: run.final_sequence.unwrap_or_default(),
            has_final_sequence: run.final_sequence.is_some(),
        })
    }

    #[allow(clippy::result_large_err)]
    fn complete_run(
        &self,
        value: CompleteRunRequest,
    ) -> Result<CompleteRunResponse, tonic::Status> {
        self.durable_delivery_state_available()?;
        if self.run_control_owner.is_none() && self.managed_hub_id.lock().unwrap().is_some() {
            return Err(tonic::Status::failed_precondition(
                "durable delivery state belongs to a managed Hub owner",
            ));
        }
        Self::validate_transport_identity(value.protocol_version, &value.node_id, &value.run_id)?;
        if value.final_sequence == 0 || value.final_sequence > MAX_TRANSPORT_SEQUENCE {
            return Err(tonic::Status::invalid_argument(
                "invalid bounded final transport sequence",
            ));
        }
        if !self
            .registry
            .nodes
            .lock()
            .unwrap()
            .contains_key(&value.node_id)
        {
            return Err(tonic::Status::failed_precondition(
                "Node must be registered before completing a run",
            ));
        }
        let key = (value.node_id.clone(), value.run_id.clone());
        let mut runs = self.transport_runs.lock().unwrap();
        if !runs.contains_key(&key) {
            if runs.len() >= MAX_HUB_TRANSPORT_RUNS {
                return Err(tonic::Status::resource_exhausted(
                    "Hub transport run limit would be exceeded",
                ));
            }
            runs.insert(key.clone(), HubTransportRun::new());
        }
        let run = runs.get_mut(&key).expect("transport run inserted above");
        if run.finalized || matches!(run.state, HubDeliveryRunState::Completed) {
            return Err(tonic::Status::failed_precondition(
                "completed run is sealed and rejects completion",
            ));
        }
        if matches!(run.state, HubDeliveryRunState::Incomplete) {
            return Err(tonic::Status::failed_precondition(
                "incomplete run rejects completion",
            ));
        }
        if let Some(previous) = run.final_sequence {
            if previous != value.final_sequence {
                return Err(tonic::Status::invalid_argument(
                    "declared final sequence conflicts with the existing run declaration",
                ));
            }
        } else {
            if value.final_sequence < run.last_contiguous_sequence {
                return Err(tonic::Status::invalid_argument(
                    "declared final sequence is behind the authoritative cursor",
                ));
            }
            run.final_sequence = Some(value.final_sequence);
        }
        run.state = HubDeliveryRunState::Completing;
        let (result, detail) = if run.last_contiguous_sequence == value.final_sequence {
            (
                DeliveryResult::Accepted,
                "contiguous final delivery is ready for immutable finalization",
            )
        } else {
            (
                DeliveryResult::Gap,
                "Gap: completion waits for contiguous delivery through final sequence",
            )
        };
        let response = CompleteRunResponse {
            accepted_protocol_version: HUB_NODE_PROTOCOL_VERSION,
            node_id: key.0,
            run_id: key.1,
            result: result as i32,
            state: Self::delivery_run_state(run.state) as i32,
            last_contiguous_accepted_sequence: run.last_contiguous_sequence,
            next_expected_sequence: run.next_expected_sequence(),
            final_sequence: value.final_sequence,
            detail: detail.into(),
        };
        self.persist_or_fault(&runs)?;
        Ok(response)
    }

    #[allow(clippy::result_large_err)]
    fn query_verified_static_mappings(
        &self,
        request: QueryVerifiedStaticMappingsRequest,
    ) -> Result<QueryVerifiedStaticMappingsResponse, tonic::Status> {
        if request.protocol_version != HUB_NODE_PROTOCOL_VERSION {
            return Err(tonic::Status::failed_precondition(
                "unsupported TraceWeaver Hub/Node protocol version",
            ));
        }
        if !safe_path_segment(&request.node_id, MAX_NODE_ID_BYTES)
            || !safe_path_segment(&request.run_id, MAX_RUN_ID_BYTES)
            || !bounded_nonempty(&request.module_id, MAX_QUERY_MODULE_ID_BYTES)
        {
            return Err(tonic::Status::invalid_argument(
                "invalid bounded mapping query",
            ));
        }
        let root = self.bundle_root.as_ref().ok_or_else(|| {
            tonic::Status::failed_precondition("Hub bundle root is not configured")
        })?;
        let bundle = tw_core::TraceBundle::load(root.join(&request.node_id).join(&request.run_id))
            .map_err(|_| {
                tonic::Status::failed_precondition("Hub bundle is unavailable or invalid")
            })?;
        let mut mappings = Vec::new();
        for record in bundle.records {
            if let tw_core::TraceRecord::VerifiedStaticMapping(mapping) = record {
                if mapping.module_id == request.module_id && mapping.rva.0 == request.rva {
                    if mappings.len() == MAX_QUERY_MAPPING_RESULTS {
                        return Err(tonic::Status::resource_exhausted(
                            "mapping query result limit exceeded",
                        ));
                    }
                    mappings.push(VerifiedStaticMappingResult {
                        mapping_id: mapping.mapping_id,
                        evidence_id: mapping.evidence_id.0,
                        mapping_evidence_id: mapping.mapping_evidence_id.0,
                        function_id: mapping.function_id,
                        mapper_backend: mapping.mapper_backend,
                        mapper_version: mapping.mapper_version,
                        verification_basis: mapping.verification_basis,
                        frame_position: mapping.frame_position.unwrap_or_default(),
                        has_frame_position: mapping.frame_position.is_some(),
                    });
                }
            }
        }
        Ok(QueryVerifiedStaticMappingsResponse {
            accepted_protocol_version: HUB_NODE_PROTOCOL_VERSION,
            mappings,
        })
    }

    #[allow(clippy::result_large_err)]
    fn negotiate_remote_recipe(
        &self,
        request: NegotiateRunRecipeRequest,
    ) -> Result<NegotiateRunRecipeResponse, tonic::Status> {
        if request.protocol_version != HUB_NODE_PROTOCOL_VERSION {
            return Err(tonic::Status::failed_precondition(
                "unsupported TraceWeaver Hub/Node protocol version",
            ));
        }
        if !bounded_nonempty(&request.node_id, MAX_NODE_ID_BYTES)
            || !bounded_nonempty(&request.target, MAX_RECIPE_TARGET_BYTES)
            || request.requested_capabilities.len() > MAX_NODE_CAPABILITIES
            || request
                .requested_capabilities
                .iter()
                .any(|capability| !bounded_nonempty(capability, MAX_CAPABILITY_NAME_BYTES))
            || request.string_bytes > MAX_RECIPE_STRING_BYTES
            || request.memory_bytes > MAX_RECIPE_MEMORY_BYTES
            || request.stack_frames > MAX_RECIPE_STACK_FRAMES
            || request.timeout_seconds > MAX_RECIPE_TIMEOUT_SECONDS
        {
            return Err(tonic::Status::invalid_argument(
                "invalid bounded run recipe negotiation",
            ));
        }
        let node = self
            .registry
            .nodes
            .lock()
            .unwrap()
            .get(&request.node_id)
            .cloned()
            .ok_or_else(|| {
                tonic::Status::failed_precondition(
                    "Node must be registered before recipe negotiation",
                )
            })?;
        let recipe = tw_core::AnalysisRecipe {
            target: request.target,
            requested_capabilities: request.requested_capabilities,
            string_bytes: request.string_bytes,
            memory_bytes: request.memory_bytes,
            stack_frames: request.stack_frames,
            timeout_seconds: request.timeout_seconds,
        };
        let plan = recipe.negotiate(&node.capability_model).map_err(|_| {
            tonic::Status::invalid_argument("invalid bounded run recipe negotiation")
        })?;
        Ok(NegotiateRunRecipeResponse {
            accepted_protocol_version: HUB_NODE_PROTOCOL_VERSION,
            requested_capabilities: plan.requested_capabilities,
            enabled_capabilities: plan.enabled_capabilities,
            unavailable_capabilities: plan.unavailable_capabilities,
            string_bytes: plan.string_bytes,
            memory_bytes: plan.memory_bytes,
            stack_frames: plan.stack_frames,
            timeout_seconds: plan.timeout_seconds,
        })
    }

    pub fn ingested_records(&self, node_id: &str, run_id: &str) -> Vec<tw_core::TraceRecord> {
        self.ingestion_sessions
            .lock()
            .unwrap()
            .get(&(node_id.to_owned(), run_id.to_owned()))
            .map(|session| session.records.clone())
            .unwrap_or_default()
    }

    /// Publish the immutable managed capture bundle from the Hub's accepted
    /// evidence/session state.  This deliberately leaves the lifecycle Run,
    /// delivery stream, and evidence session untouched: finalization is a
    /// separate publication checkpoint, not a legacy transport completion.
    pub fn finalize_managed_run(
        &self,
        node_id: &str,
        run_id: &str,
    ) -> Result<ManagedFinalizationResult, tw_core::TraceError> {
        if !safe_path_segment(node_id, MAX_NODE_ID_BYTES)
            || !safe_path_segment(run_id, MAX_RUN_ID_BYTES)
        {
            return Err(managed_finalization_error(
                "managed finalization requires bounded Node and Run identities",
            ));
        }
        let owner = self.run_control_owner.as_ref().ok_or_else(|| {
            managed_finalization_error("managed finalization requires the authoritative Hub owner")
        })?;
        if self.managed_delivery_writer.is_none() {
            return Err(managed_finalization_error(
                "managed finalization requires the canonical delivery writer",
            ));
        }
        if let Some(bound_hub_id) = self.managed_hub_id.lock().unwrap().as_deref() {
            if bound_hub_id != owner.hub_id() {
                return Err(managed_finalization_error(
                    "managed delivery state belongs to another Hub owner",
                ));
            }
        }
        self.durable_delivery_state_available()
            .map_err(|status| managed_finalization_error(status.message().to_owned()))?;
        let _owner_operation = owner
            .lock_operation()
            .map_err(|_| managed_finalization_error("Hub owner is busy"))?;
        let run_store = hub_run_control::load(owner).map_err(managed_finalization_error)?;
        let record = run_store
            .runs
            .iter()
            .find(|record| record.node_id == node_id && record.run_id == run_id)
            .cloned()
            .ok_or_else(|| managed_finalization_error("managed Run is unknown to the owner"))?;
        let terminal = record.terminal_outcome.clone().ok_or_else(|| {
            managed_finalization_error("managed Run has no immutable terminal outcome")
        })?;
        if !matches!(
            record.status,
            HubRunState::CaptureEnded
                | HubRunState::CaptureFailed
                | HubRunState::CaptureInterrupted
                | HubRunState::Cancelled
        ) {
            return Err(managed_finalization_error(
                "managed Run is not in a terminal capture state",
            ));
        }
        terminal.validate().map_err(managed_finalization_error)?;
        let key = (node_id.to_owned(), run_id.to_owned());
        let (delivery, session) = {
            // Match the normal sequenced-ingestion lock order and clone the
            // accepted snapshot before any filesystem operation.  Terminal
            // state fences future delivery, so this snapshot is stable after
            // the owner operation releases.
            let sessions = self.ingestion_sessions.lock().map_err(|_| {
                managed_finalization_error("Hub evidence session lock is unavailable")
            })?;
            let transport_runs = self.transport_runs.lock().map_err(|_| {
                managed_finalization_error("Hub delivery state lock is unavailable")
            })?;
            let session = sessions.get(&key).cloned().ok_or_else(|| {
                managed_finalization_error("managed Run has no retained evidence session")
            })?;
            let delivery = transport_runs.get(&key).cloned().ok_or_else(|| {
                managed_finalization_error("managed Run has no durable delivery stream")
            })?;
            (delivery, session)
        };
        let binding = delivery.managed_evidence.as_ref().ok_or_else(|| {
            managed_finalization_error("managed Run has no managed evidence binding")
        })?;
        if binding.assignment_fingerprint != record.assignment_fingerprint
            || binding.plan_sha256
                != accepted_plan_sha256(&record).map_err(managed_finalization_error)?
        {
            return Err(managed_finalization_error(
                "managed evidence binding conflicts with the authoritative Run",
            ));
        }
        if delivery.finalized {
            return Err(managed_finalization_error(
                "managed delivery stream has an incompatible legacy finalized marker",
            ));
        }
        validate_recovered_terminal_consistency(&record, Some(&delivery), Some(&session))
            .map_err(managed_finalization_error)?;
        let actual_evidence = managed_capture_any_evidence_present(&session.records);
        if actual_evidence != terminal.accepted_evidence {
            return Err(managed_finalization_error(
                "terminal evidence claim conflicts with the accepted evidence session",
            ));
        }
        if terminal.outcome == hub_run_control::CaptureOutcome::Succeeded {
            let plan = record.plan.as_ref().ok_or_else(|| {
                managed_finalization_error("managed success has no accepted capture plan")
            })?;
            if !managed_capture_evidence_present(
                &session.records,
                plan,
                record.capture_request.is_some(),
            ) || !terminal.delivery_drained
                || terminal.final_sequence != Some(delivery.last_contiguous_sequence)
            {
                return Err(managed_finalization_error(
                    "managed success lacks required evidence or exact accepted cursor proof",
                ));
            }
        }
        if terminal.delivery_drained
            && terminal.final_sequence != Some(delivery.last_contiguous_sequence)
        {
            return Err(managed_finalization_error(
                "managed terminal drain claim conflicts with accepted delivery cursor",
            ));
        }
        let accepted_state_sha256 =
            managed_accepted_state_sha256(&delivery).map_err(managed_finalization_error)?;
        let accepted_through_sequence = delivery.last_contiguous_sequence;
        let provenance = managed_provenance(&record, &terminal, accepted_through_sequence)
            .map_err(managed_finalization_error)?;
        let completed = terminal.outcome == hub_run_control::CaptureOutcome::Succeeded;
        let target_sha256 = provenance.target_sha256.clone().unwrap_or_default();
        let mut manifest = tw_core::RunManifest::new(
            record.run_id.clone(),
            record.created_at_unix.to_string(),
            record.target.target_id.clone(),
            target_sha256,
        );
        manifest.completed = completed;
        manifest.managed_capture = Some(provenance.clone());

        let bundle_root = self.bundle_root.as_ref().ok_or_else(|| {
            managed_finalization_error("managed finalization requires a configured bundle root")
        })?;
        managed_path_is_real_directory(bundle_root).map_err(managed_finalization_error)?;
        let checkpoint_root = bundle_root.join(MANAGED_FINALIZATION_CHECKPOINT_DIR);
        managed_create_private_directory(&checkpoint_root).map_err(managed_finalization_error)?;
        let checkpoint_node_root = checkpoint_root.join(node_id);
        let checkpoint_run_root = checkpoint_node_root.join(run_id);
        managed_create_private_directory(&checkpoint_node_root)
            .map_err(managed_finalization_error)?;
        managed_create_private_directory(&checkpoint_run_root)
            .map_err(managed_finalization_error)?;
        let checkpoint_path = checkpoint_run_root.join("checkpoint.json");
        let staging_path = checkpoint_run_root.join("staging");
        let final_parent = bundle_root.join(node_id);
        managed_create_private_directory(&final_parent).map_err(managed_finalization_error)?;
        let final_path = final_parent.join(run_id);
        let existing_checkpoint =
            managed_read_checkpoint(&checkpoint_path).map_err(managed_finalization_error)?;
        if let Some(checkpoint) = &existing_checkpoint {
            if checkpoint.schema_version != MANAGED_FINALIZATION_CHECKPOINT_VERSION
                || checkpoint.node_id != node_id
                || checkpoint.run_id != run_id
                || checkpoint.assignment_fingerprint != record.assignment_fingerprint
                || checkpoint.plan_sha256
                    != accepted_plan_sha256(&record).map_err(managed_finalization_error)?
                || checkpoint.accepted_through_sequence != accepted_through_sequence
                || checkpoint.accepted_state_sha256 != accepted_state_sha256
                || checkpoint.terminal_outcome != provenance.terminal_outcome
                || checkpoint.terminal_diagnostics_sha256
                    != tw_core::sha256_hex(terminal.diagnostics.as_bytes())
                || checkpoint.completed != completed
            {
                return Err(managed_finalization_error(
                    "managed finalization checkpoint conflicts with authoritative state",
                ));
            }
        }

        // A checkpoint with an existing final path still has to be checked
        // against a freshly generated canonical bundle.  In particular, the
        // checkpoint content identity can have been changed together with a
        // mutated manifest.modules list.  Rebuild only the controlled staging
        // directory (never the published path), then compare the final path
        // with the TraceBundleWriter-produced manifest and identity below.
        let checkpoint_final_present = if let Some(checkpoint) = &existing_checkpoint {
            match std::fs::symlink_metadata(&final_path) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() || !metadata.is_dir() {
                        return Err(managed_finalization_error(
                            "managed final bundle path conflicts with its checkpoint",
                        ));
                    }
                    managed_bundle_files_are_regular(&final_path)
                        .map_err(managed_finalization_error)?;
                    true
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    if checkpoint.publication == ManagedPublicationState::Published {
                        return Err(managed_finalization_error(
                            "published managed finalization checkpoint has no final bundle",
                        ));
                    }
                    false
                }
                Err(_) => {
                    return Err(managed_finalization_error(
                        "cannot inspect managed final bundle path during checkpoint recovery",
                    ));
                }
            }
        } else {
            false
        };
        // A Prepared checkpoint without a final publication is recoverable
        // only from the exact staged bytes it recorded. Validate those bytes
        // before removing them; then regenerate canonical writer output below
        // and require its identity to match the checkpoint. This catches a
        // coordinated mutation of manifest.modules and checkpoint identity.
        let checkpoint_stage_validated = if !checkpoint_final_present {
            if let Some(checkpoint) = &existing_checkpoint {
                match std::fs::symlink_metadata(&staging_path) {
                    Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                        return Err(managed_finalization_error(
                            "managed finalization staging path is not a real directory",
                        ));
                    }
                    Ok(_) => {
                        managed_bundle_files_are_regular(&staging_path)
                            .map_err(managed_finalization_error)?;
                        let (bundle, identity) =
                            tw_core::TraceBundle::load_with_content_identity(&staging_path)
                                .map_err(|_| {
                                    managed_finalization_error(
                                        "managed finalization staging failed checkpoint recovery",
                                    )
                                })?;
                        if identity != checkpoint.content_identity
                            || !managed_manifest_canonical_base(&bundle.manifest, &manifest)
                            || bundle.manifest.managed_capture != Some(provenance.clone())
                            || bundle.manifest.run_id != run_id
                            || bundle.manifest.completed != completed
                            || bundle.records != session.records
                        {
                            return Err(managed_finalization_error(
                                "managed finalization staging conflicts with its checkpoint",
                            ));
                        }
                        true
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                    Err(_) => {
                        return Err(managed_finalization_error(
                            "cannot inspect managed finalization staging",
                        ));
                    }
                }
            } else {
                false
            }
        } else {
            false
        };
        if checkpoint_final_present || checkpoint_stage_validated || existing_checkpoint.is_none() {
            // Existing staging is disposable only when its directory shape is
            // controlled.  An uncheckpointed stage is always rebuilt through
            // TraceBundleWriter as well, so semantically equivalent but
            // differently serialized manifests/events cannot become a
            // nondeterministic publication.  Unknown entries, symlinks, and
            // non-regular files fail closed instead of being recursively
            // removed.
            managed_remove_controlled_staging(&staging_path).map_err(managed_finalization_error)?;
        }

        let staged_bundle = match std::fs::symlink_metadata(&staging_path) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return Err(managed_finalization_error(
                    "managed finalization staging path is not a real directory",
                ));
            }
            Ok(_) => match managed_bundle_files_are_regular(&staging_path).and_then(|()| {
                tw_core::TraceBundle::load_with_content_identity(&staging_path)
                    .map_err(|error| error.to_string())
            }) {
                Ok((bundle, identity))
                    if managed_manifest_canonical_base(&bundle.manifest, &manifest)
                        && bundle.manifest.managed_capture == Some(provenance.clone())
                        && bundle.manifest.run_id == run_id
                        && bundle.manifest.completed == completed
                        && bundle.records == session.records =>
                {
                    Some((bundle, identity))
                }
                Ok(_) | Err(_) if existing_checkpoint.is_some() => {
                    return Err(managed_finalization_error(
                        "managed finalization staging conflicts with its checkpoint",
                    ));
                }
                Ok(_) | Err(_) => {
                    managed_remove_controlled_staging(&staging_path)
                        .map_err(managed_finalization_error)?;
                    None
                }
            },
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && existing_checkpoint.is_some()
                    && !checkpoint_final_present
                    && !checkpoint_stage_validated =>
            {
                return Err(managed_finalization_error(
                    "managed finalization checkpoint has no valid staging publication",
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => {
                return Err(managed_finalization_error(
                    "cannot inspect managed finalization staging",
                ));
            }
        };
        let (staged_bundle, staged_identity) = if let Some(staged_bundle) = staged_bundle {
            staged_bundle
        } else {
            let _ = std::fs::remove_file(staging_path.join("manifest.json"));
            let _ = std::fs::remove_file(staging_path.join("events.jsonl"));
            let saved = persist_run(&staging_path, &session.records, manifest.clone())
                .map_err(|error| managed_finalization_error(error.to_string()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&staging_path, std::fs::Permissions::from_mode(0o700))
                    .map_err(|_| managed_finalization_error("cannot protect managed staging"))?;
            }
            managed_bundle_files_are_regular(&staging_path).map_err(managed_finalization_error)?;
            let (bundle, identity) =
                tw_core::TraceBundle::load_with_content_identity(&staging_path)
                    .map_err(|error| managed_finalization_error(error.to_string()))?;
            if saved != bundle.manifest
                || !managed_manifest_canonical_base(&bundle.manifest, &manifest)
                || bundle.manifest.managed_capture != Some(provenance.clone())
                || bundle.records != session.records
            {
                return Err(managed_finalization_error(
                    "managed staging publication differs from its canonical snapshot",
                ));
            }
            (bundle, identity)
        };
        let checkpoint = ManagedFinalizationCheckpoint {
            schema_version: MANAGED_FINALIZATION_CHECKPOINT_VERSION,
            node_id: node_id.to_owned(),
            run_id: run_id.to_owned(),
            assignment_fingerprint: record.assignment_fingerprint.clone(),
            plan_sha256: accepted_plan_sha256(&record).map_err(managed_finalization_error)?,
            accepted_through_sequence,
            accepted_state_sha256,
            terminal_outcome: provenance.terminal_outcome.clone(),
            terminal_diagnostics_sha256: tw_core::sha256_hex(terminal.diagnostics.as_bytes()),
            content_identity: staged_identity.clone(),
            completed,
            publication: ManagedPublicationState::Prepared,
        };
        if let Some(existing) = &existing_checkpoint {
            if existing.content_identity != staged_identity {
                return Err(managed_finalization_error(
                    "managed finalization checkpoint content identity conflicts",
                ));
            }
        }
        managed_write_checkpoint(&checkpoint_path, &checkpoint)
            .map_err(managed_finalization_error)?;

        match std::fs::symlink_metadata(&final_path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(managed_finalization_error(
                    "managed final bundle path is a symlink",
                ));
            }
            Ok(metadata) if metadata.is_dir() => {
                managed_expected_publication(
                    &final_path,
                    &staged_bundle,
                    &staged_identity,
                    &session.records,
                )
                .map_err(managed_finalization_error)?;
                managed_remove_controlled_staging(&staging_path)
                    .map_err(managed_finalization_error)?;
            }
            Ok(_) => {
                return Err(managed_finalization_error(
                    "managed final bundle path is not a directory",
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if existing_checkpoint.as_ref().is_some_and(|checkpoint| {
                    checkpoint.publication == ManagedPublicationState::Published
                }) {
                    return Err(managed_finalization_error(
                        "published managed finalization checkpoint has no final bundle",
                    ));
                }
                managed_publish_noreplace(&staging_path, &final_path)
                    .map_err(managed_finalization_error)?;
            }
            Err(_) => {
                return Err(managed_finalization_error(
                    "cannot inspect managed final bundle path",
                ));
            }
        }
        managed_expected_publication(
            &final_path,
            &staged_bundle,
            &staged_identity,
            &session.records,
        )
        .map_err(managed_finalization_error)?;
        let published_checkpoint = ManagedFinalizationCheckpoint {
            publication: ManagedPublicationState::Published,
            ..checkpoint
        };
        managed_write_checkpoint(&checkpoint_path, &published_checkpoint)
            .map_err(managed_finalization_error)?;
        let (published, content_identity) =
            tw_core::TraceBundle::load_with_content_identity(&final_path)
                .map_err(|error| managed_finalization_error(error.to_string()))?;
        Ok(ManagedFinalizationResult {
            node_id: node_id.to_owned(),
            run_id: run_id.to_owned(),
            bundle_directory: final_path,
            manifest: published.manifest,
            content_identity,
            completed,
        })
    }

    /// Read the existing canonical managed-publication checkpoint and, when
    /// published, verify its receipt against the final bundle. This operation
    /// never creates or repairs a checkpoint and never finalizes a Run.
    pub fn inspect_managed_publication(
        &self,
        record: &hub_run_control::RunRecord,
    ) -> Result<hub_run_control::PublicationReview, String> {
        if !safe_path_segment(&record.node_id, MAX_NODE_ID_BYTES)
            || !safe_path_segment(&record.run_id, MAX_RUN_ID_BYTES)
        {
            return Err("managed publication review requires bounded Run identities".into());
        }
        let Some(bundle_root) = &self.bundle_root else {
            return Ok(hub_run_control::PublicationReview::service_unavailable());
        };
        let checkpoint_root = bundle_root.join(MANAGED_FINALIZATION_CHECKPOINT_DIR);
        let checkpoint_node_root = checkpoint_root.join(&record.node_id);
        let checkpoint_run_root = checkpoint_node_root.join(&record.run_id);
        for path in [
            bundle_root.as_path(),
            checkpoint_root.as_path(),
            checkpoint_node_root.as_path(),
            checkpoint_run_root.as_path(),
        ] {
            match std::fs::symlink_metadata(path) {
                Ok(_) => managed_path_is_real_directory(path)?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(hub_run_control::PublicationReview::no_receipt());
                }
                Err(_) => return Err("cannot inspect managed publication receipt".into()),
            }
        }
        let checkpoint_path = checkpoint_run_root.join("checkpoint.json");
        let Some(checkpoint) = managed_read_checkpoint(&checkpoint_path)? else {
            return Ok(hub_run_control::PublicationReview::no_receipt());
        };
        let terminal = record
            .terminal_outcome
            .as_ref()
            .ok_or("managed publication checkpoint has no authoritative Run outcome")?;
        terminal.validate()?;
        let expected_plan_sha256 = accepted_plan_sha256(record)?;
        let expected_provenance =
            managed_provenance(record, terminal, checkpoint.accepted_through_sequence)?;
        let expected_completed = terminal.outcome == hub_run_control::CaptureOutcome::Succeeded;
        let key = (record.node_id.clone(), record.run_id.clone());
        let (delivery_snapshot, session_fingerprint, delivery_work_bytes, session_work_bytes) = {
            // Use the normal ingestion lock order and retain only bounded
            // digests/cursors before reading the publication files.
            let sessions = self
                .ingestion_sessions
                .lock()
                .map_err(|_| "Hub evidence session lock is unavailable")?;
            let transport_runs = self
                .transport_runs
                .lock()
                .map_err(|_| "Hub delivery state lock is unavailable")?;
            let session = sessions
                .get(&key)
                .ok_or("managed publication has no authoritative evidence session")?;
            let delivery = transport_runs
                .get(&key)
                .ok_or("managed publication has no authoritative delivery stream")?;
            let binding = delivery
                .managed_evidence
                .as_ref()
                .ok_or("managed publication has no authoritative evidence binding")?;
            if binding.assignment_fingerprint != record.assignment_fingerprint
                || binding.plan_sha256 != expected_plan_sha256
            {
                return Err(
                    "managed publication conflicts with its authoritative evidence binding".into(),
                );
            }
            validate_recovered_terminal_consistency(record, Some(delivery), Some(session))?;
            let delivery_work_bytes = delivery
                .accepted
                .len()
                .saturating_mul(128)
                .saturating_add(1024);
            if delivery_work_bytes > analyst_query::MAX_ANALYST_PUBLICATION_WORK_BYTES {
                return Err("managed publication review work budget exceeded".into());
            }
            let (session_digest, session_count, session_work_bytes) = analyst_records_fingerprint(
                &session.records,
                analyst_query::MAX_ANALYST_PUBLICATION_WORK_BYTES - delivery_work_bytes,
            )?;
            if delivery_work_bytes.saturating_add(session_work_bytes)
                > analyst_query::MAX_ANALYST_PUBLICATION_WORK_BYTES
            {
                return Err("managed publication review work budget exceeded".into());
            }
            let accepted_state_sha256 = managed_accepted_state_sha256(delivery)?;
            (
                AnalystDeliverySnapshot {
                    accepted_state_sha256,
                    last_contiguous_sequence: delivery.last_contiguous_sequence,
                },
                (session_digest, session_count),
                delivery_work_bytes,
                session_work_bytes,
            )
        };
        if checkpoint.schema_version != MANAGED_FINALIZATION_CHECKPOINT_VERSION
            || checkpoint.node_id != record.node_id
            || checkpoint.run_id != record.run_id
            || checkpoint.assignment_fingerprint != record.assignment_fingerprint
            || checkpoint.plan_sha256 != expected_plan_sha256
            || checkpoint.accepted_through_sequence != delivery_snapshot.last_contiguous_sequence
            || checkpoint.accepted_state_sha256 != delivery_snapshot.accepted_state_sha256
            || checkpoint.terminal_outcome != expected_provenance.terminal_outcome
            || checkpoint.terminal_diagnostics_sha256
                != tw_core::sha256_hex(terminal.diagnostics.as_bytes())
            || checkpoint.completed != expected_completed
            || !valid_sha256(&checkpoint.accepted_state_sha256)
        {
            return Err(
                "managed publication checkpoint conflicts with the authoritative Run".into(),
            );
        }
        match checkpoint.publication {
            ManagedPublicationState::Prepared => Ok(hub_run_control::PublicationReview {
                state: hub_run_control::PublicationReviewState::Prepared,
                completed: Some(checkpoint.completed),
                content_identity: None,
            }),
            ManagedPublicationState::Published => {
                let final_parent = bundle_root.join(&record.node_id);
                managed_path_is_real_directory(&final_parent)?;
                let final_path = final_parent.join(&record.run_id);
                managed_path_is_real_directory(&final_path)?;
                managed_bundle_files_are_regular(&final_path)?;
                let file_bytes = ["manifest.json", "events.jsonl"]
                    .into_iter()
                    .map(|name| {
                        std::fs::metadata(final_path.join(name))
                            .map(|metadata| metadata.len() as usize)
                            .map_err(|_| "cannot inspect published managed bundle size")
                    })
                    .collect::<Result<Vec<_>, _>>()?
                    .into_iter()
                    .try_fold(0usize, |total, value| total.checked_add(value))
                    .ok_or("managed publication review work budget overflow")?;
                let bundle_work_bytes = file_bytes
                    .checked_mul(2)
                    .ok_or("managed publication review work budget overflow")?;
                let total_work_bytes = delivery_work_bytes
                    .checked_add(session_work_bytes)
                    .and_then(|value| value.checked_add(bundle_work_bytes))
                    .ok_or("managed publication review work budget overflow")?;
                if total_work_bytes > analyst_query::MAX_ANALYST_PUBLICATION_WORK_BYTES {
                    return Err("managed publication review work budget exceeded".into());
                }
                let (bundle, identity) =
                    tw_core::TraceBundle::load_with_content_identity(&final_path)
                        .map_err(|_| "published managed bundle failed validation")?;
                let target_sha256 = expected_provenance
                    .target_sha256
                    .clone()
                    .unwrap_or_default();
                let mut expected_manifest = tw_core::RunManifest::new(
                    record.run_id.clone(),
                    record.created_at_unix.to_string(),
                    record.target.target_id.clone(),
                    target_sha256,
                );
                expected_manifest.completed = expected_completed;
                expected_manifest.managed_capture = Some(expected_provenance.clone());
                if identity != checkpoint.content_identity
                    || !managed_manifest_canonical_base(&bundle.manifest, &expected_manifest)
                    || !managed_manifest_matches_records(&bundle.manifest, &bundle.records)
                    || bundle.records.len() != session_fingerprint.1
                {
                    return Err(
                        "published managed bundle conflicts with its canonical receipt".into(),
                    );
                }
                let record_budget = analyst_query::MAX_ANALYST_PUBLICATION_WORK_BYTES
                    .saturating_sub(delivery_work_bytes)
                    .saturating_sub(session_work_bytes)
                    .saturating_sub(bundle_work_bytes);
                let (bundle_digest, bundle_count, _) =
                    analyst_records_fingerprint(&bundle.records, record_budget)?;
                if (bundle_digest, bundle_count) != session_fingerprint {
                    return Err(
                        "published managed bundle records conflict with accepted evidence".into(),
                    );
                }
                Ok(hub_run_control::PublicationReview {
                    state: hub_run_control::PublicationReviewState::Published,
                    completed: Some(checkpoint.completed),
                    content_identity: Some(identity),
                })
            }
        }
    }

    #[allow(clippy::result_large_err)]
    fn finalize_remote_run(
        &self,
        request: FinalizeRunRequest,
    ) -> Result<FinalizeRunResponse, tonic::Status> {
        self.reject_legacy_route_for_managed_run(&request.node_id, &request.run_id)?;
        if request.protocol_version != HUB_NODE_PROTOCOL_VERSION
            || !safe_path_segment(&request.node_id, MAX_NODE_ID_BYTES)
            || !safe_path_segment(&request.run_id, MAX_RUN_ID_BYTES)
            || !bounded_nonempty(&request.created_at, 128)
            || !bounded_nonempty(&request.target_path, 4096)
            || !valid_sha256(&request.target_sha256)
        {
            return Err(tonic::Status::invalid_argument(
                "invalid bounded run finalization metadata",
            ));
        }
        if !self
            .registry
            .nodes
            .lock()
            .unwrap()
            .contains_key(&request.node_id)
        {
            return Err(tonic::Status::failed_precondition(
                "Node must be registered before finalization",
            ));
        }
        let root = self.bundle_root.as_ref().ok_or_else(|| {
            tonic::Status::failed_precondition("Hub bundle root is not configured")
        })?;
        let directory = root.join(&request.node_id).join(&request.run_id);
        let manifest = tw_core::RunManifest::new(
            request.run_id.clone(),
            request.created_at,
            request.target_path,
            request.target_sha256,
        );
        self.finalize_ingested_run(&request.node_id, &request.run_id, &directory, manifest)
            .map_err(|_| tonic::Status::failed_precondition("Hub run cannot be finalized"))?;
        Ok(FinalizeRunResponse {
            accepted_protocol_version: HUB_NODE_PROTOCOL_VERSION,
            run_id: request.run_id,
            bundle_directory: directory.to_string_lossy().into_owned(),
        })
    }

    pub fn finalize_ingested_run(
        &self,
        node_id: &str,
        run_id: &str,
        directory: impl AsRef<std::path::Path>,
        mut manifest: tw_core::RunManifest,
    ) -> Result<tw_core::RunManifest, tw_core::TraceError> {
        if self.run_control_owner.is_none() && self.managed_hub_id.lock().unwrap().is_some() {
            return Err(tw_core::TraceError::Integrity(
                "managed Hub delivery state requires its authoritative owner".into(),
            ));
        }
        if let Some(owner) = &self.run_control_owner {
            let store = hub_run_control::load(owner).map_err(tw_core::TraceError::Integrity)?;
            if store
                .runs
                .iter()
                .any(|record| record.node_id == node_id && record.run_id == run_id)
            {
                return Err(tw_core::TraceError::Integrity(
                    "managed Hub Run finalization is deferred".into(),
                ));
            }
        }
        if manifest.run_id != run_id {
            return Err(tw_core::TraceError::Integrity(format!(
                "manifest run {} does not match Hub run {run_id}",
                manifest.run_id
            )));
        }
        // Hold the per-Hub session and transport maps while immutable persistence
        // completes so a concurrent batch cannot be accepted into a session that
        // is being terminally finalized.
        let key = (node_id.to_owned(), run_id.to_owned());
        let mut sessions = self.ingestion_sessions.lock().unwrap();
        let mut transport_runs = self.transport_runs.lock().unwrap();
        if let Some(run) = transport_runs.get(&key) {
            if run.finalized {
                return Err(tw_core::TraceError::Integrity(format!(
                    "Hub run {node_id}/{run_id} has already been finalized"
                )));
            }
            if !matches!(run.state, HubDeliveryRunState::Completed) {
                return Err(tw_core::TraceError::Integrity(format!(
                    "Hub transport run {node_id}/{run_id} is not contiguously completed"
                )));
            }
        } else if transport_runs.len() >= MAX_HUB_TRANSPORT_RUNS {
            return Err(tw_core::TraceError::Integrity(
                "Hub transport run limit would be exceeded".into(),
            ));
        }
        let records = sessions
            .get(&key)
            .map(|session| session.records.clone())
            .ok_or_else(|| {
                tw_core::TraceError::Integrity(format!(
                    "no ingested Hub session exists for Node {node_id} run {run_id}"
                ))
            })?;
        manifest.completed = true;
        let saved = persist_run(directory, &records, manifest)?;
        if let Some(run) = transport_runs.get_mut(&key) {
            run.state = HubDeliveryRunState::Completed;
            run.finalized = true;
        } else {
            let mut run = HubTransportRun::new();
            run.state = HubDeliveryRunState::Completed;
            run.finalized = true;
            transport_runs.insert(key.clone(), run);
        }
        self.persist_durable_delivery_state(&transport_runs)
            .map_err(tw_core::TraceError::Integrity)?;
        sessions.remove(&key);
        drop(transport_runs);
        drop(sessions);
        self.live_events.publish_run_completed(node_id, run_id);
        Ok(saved)
    }
}

/// Validate all selected-Node Run history for a stopped-Hub disable without
/// invoking owner startup, migration writes, delivery-writer setup or recovery
/// interruption. A returned digest binds the canonical Run/delivery/publication
/// view used by the caller's confirmation token.
pub(crate) fn validate_node_history_for_disable(
    run_state_path: &std::path::Path,
    bundle_root: &std::path::Path,
    hub_id: &str,
    node_id: &str,
) -> Result<String, String> {
    let run_store = hub_run_control::read_store_for_disable(run_state_path, hub_id)?;
    let selected_runs = run_store
        .runs
        .iter()
        .filter(|record| record.node_id == node_id)
        .collect::<Vec<_>>();
    if selected_runs.iter().any(|record| {
        !matches!(
            record.status,
            HubRunState::CaptureEnded
                | HubRunState::CaptureFailed
                | HubRunState::CaptureInterrupted
                | HubRunState::Cancelled
        ) || record.terminal_outcome.is_none()
    }) {
        return Err("selected Node has an unfinished or uncheckpointed Run".into());
    }
    let service = HubService {
        bundle_root: Some(bundle_root.to_path_buf()),
        delivery_state_root: Some(bundle_root.join(".traceweaver-delivery-state")),
        ..HubService::default()
    };
    let (delivery_runs, delivery_hub_id, delivery_sha256) =
        HubService::read_durable_delivery_state_readonly(bundle_root)?;
    if delivery_hub_id
        .as_deref()
        .is_some_and(|owner_hub_id| owner_hub_id != hub_id)
    {
        return Err("durable delivery state belongs to another Hub".into());
    }
    let has_delivery_streams = !delivery_runs.is_empty();
    if (has_delivery_streams || !selected_runs.is_empty())
        && delivery_hub_id.as_deref() != Some(hub_id)
    {
        return Err("selected Node history lacks a matching managed Hub delivery binding".into());
    }
    *service
        .transport_runs
        .lock()
        .map_err(|_| "Hub delivery state lock is unavailable")? = delivery_runs;
    *service
        .managed_hub_id
        .lock()
        .map_err(|_| "Hub owner binding lock is unavailable")? = delivery_hub_id.clone();

    let selected_run_ids = selected_runs
        .iter()
        .map(|record| record.run_id.as_str())
        .collect::<BTreeSet<_>>();
    for node_root in [
        bundle_root.join(node_id),
        bundle_root
            .join(MANAGED_FINALIZATION_CHECKPOINT_DIR)
            .join(node_id),
    ] {
        match std::fs::symlink_metadata(&node_root) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err("cannot inspect selected Node bundle history".into()),
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return Err("selected Node history path must be a real directory".into());
            }
            Ok(_) => {}
        }
        let entries = std::fs::read_dir(&node_root)
            .map_err(|_| "cannot read selected Node bundle history")?;
        let mut count = 0usize;
        for entry in entries {
            let entry = entry.map_err(|_| "cannot read selected Node bundle history")?;
            count = count.saturating_add(1);
            if count > hub_run_control::MAX_RUNS {
                return Err("selected Node bundle history exceeds its bound".into());
            }
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| "selected Node history contains a non-UTF-8 Run ID")?;
            if !safe_path_segment(&name, MAX_RUN_ID_BYTES)
                || !selected_run_ids.contains(name.as_str())
            {
                return Err("selected Node has orphan bundle or publication history".into());
            }
            let metadata = std::fs::symlink_metadata(entry.path())
                .map_err(|_| "cannot inspect selected Node bundle history")?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err("selected Node Run history must be a real directory".into());
            }
        }
    }

    let mut run_digest = Sha256::new();
    run_digest.update(b"TraceWeaver selected-Node Run history v1\0");
    run_digest.update(hub_id.as_bytes());
    run_digest.update([0]);
    run_digest.update(node_id.as_bytes());
    let run_store_bytes =
        serde_json::to_vec(&run_store).map_err(|_| "cannot encode bounded Run history")?;
    run_digest.update((run_store_bytes.len() as u64).to_be_bytes());
    run_digest.update(run_store_bytes);
    run_digest.update(delivery_sha256.as_bytes());

    let delivery_snapshot = service
        .transport_runs
        .lock()
        .map_err(|_| "Hub delivery state lock is unavailable")?
        .clone();
    for ((stream_node_id, run_id), delivery) in &delivery_snapshot {
        if stream_node_id != node_id {
            continue;
        }
        let record = selected_runs
            .iter()
            .copied()
            .find(|record| record.run_id == *run_id)
            .ok_or("selected Node has an orphan durable delivery stream")?;
        if !matches!(
            record.status,
            HubRunState::CaptureEnded
                | HubRunState::CaptureFailed
                | HubRunState::CaptureInterrupted
                | HubRunState::Cancelled
        ) {
            return Err("selected Node has an unfinished durable Run".into());
        }
        let binding = delivery
            .managed_evidence
            .as_ref()
            .ok_or("selected Node delivery stream has no managed evidence binding")?;
        if binding.assignment_fingerprint != record.assignment_fingerprint
            || accepted_plan_sha256(record)? != binding.plan_sha256
        {
            return Err("selected Node delivery stream conflicts with its Run".into());
        }
        let mut session = HubIngestionSession {
            ingestor: tw_ingest::Ingestor::new(run_id.clone()),
            records: Vec::new(),
        };
        for (sequence, raw) in &binding.frames {
            let records = session
                .ingestor
                .ingest_evidence_frame(raw)
                .map_err(|_| format!("managed evidence frame {sequence} fails recovery"))?;
            if session.records.len() > MAX_HUB_RUN_RECORDS.saturating_sub(records.len()) {
                return Err("recovered managed evidence exceeds record bounds".into());
            }
            session.records.extend(records);
        }
        validate_recovered_terminal_consistency(record, Some(delivery), Some(&session))?;
        service
            .ingestion_sessions
            .lock()
            .map_err(|_| "Hub evidence session lock is unavailable")?
            .insert((node_id.to_owned(), run_id.clone()), session);
    }

    for record in selected_runs {
        if !matches!(
            record.status,
            HubRunState::CaptureEnded
                | HubRunState::CaptureFailed
                | HubRunState::CaptureInterrupted
                | HubRunState::Cancelled
        ) || record.terminal_outcome.is_none()
        {
            return Err("selected Node has an unfinished or uncheckpointed Run".into());
        }
        let publication = service.inspect_managed_publication(record)?;
        if publication.state != hub_run_control::PublicationReviewState::Published {
            return Err("selected Node has an unpublished or unverified Run".into());
        }
        let bytes =
            serde_json::to_vec(&publication).map_err(|_| "cannot encode publication review")?;
        run_digest.update((bytes.len() as u64).to_be_bytes());
        run_digest.update(bytes);
    }
    Ok(run_digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

#[tonic::async_trait]
impl NodeRegistry for HubService {
    async fn acquire_assigned_run(
        &self,
        request: tonic::Request<protocol::AcquireAssignedRunRequest>,
    ) -> Result<tonic::Response<protocol::AcquireAssignedRunResponse>, tonic::Status> {
        let node_id = request.get_ref().node_id.clone();
        let selected_run_control_version = self.validate_run_control_node(&request, &node_id)?;
        let request = request.into_inner();
        if request.protocol_version != HUB_NODE_PROTOCOL_VERSION
            || request.control_version != selected_run_control_version
            || selected_run_control_version != hub_run_control::RUN_CONTROL_VERSION
            || !bounded_nonempty(&request.node_id, MAX_NODE_ID_BYTES)
            || request.requested_run_id.len() > MAX_RUN_ID_BYTES
        {
            return Err(tonic::Status::failed_precondition(
                "unsupported or invalid Run-control acquisition",
            ));
        }
        let owner = self.run_control_owner.as_ref().ok_or_else(|| {
            tonic::Status::failed_precondition("managed Hub Run control is unavailable")
        })?;
        if self
            .managed_hub_id
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|existing| existing != owner.hub_id())
        {
            return Err(tonic::Status::failed_precondition(
                "managed evidence store belongs to another Hub",
            ));
        }
        let _operation = owner
            .lock_operation()
            .map_err(|_| tonic::Status::unavailable("Hub owner is busy"))?;
        let assignment = match if request.requested_run_id.is_empty() {
            hub_run_control::find_assignment(owner, &request.node_id)
        } else {
            hub_run_control::find_assignment_by_id(
                owner,
                &request.node_id,
                &request.requested_run_id,
            )
        } {
            Ok(assignment) => assignment,
            Err(_) => {
                return Err(tonic::Status::unavailable("Hub Run state is unavailable"));
            }
        };
        if !request.requested_run_id.is_empty()
            && assignment
                .as_ref()
                .is_some_and(|run| run.capture_request.is_none())
        {
            return Err(tonic::Status::failed_precondition(
                "exact product acquisition cannot select a legacy Run",
            ));
        }
        let mut response = protocol::AcquireAssignedRunResponse {
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            control_version: selected_run_control_version,
            ..Default::default()
        };
        if let Some(run) = assignment {
            response.has_assignment = true;
            response.state = serde_json::to_value(run.status)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned();
            response.run_id = run.run_id;
            response.node_id = run.node_id;
            response.target_id = run.target.target_id;
            response.assignment_fingerprint = run.assignment_fingerprint;
            response.recipe_target = run.recipe.target;
            response.requested_capabilities = run.recipe.requested_capabilities;
            response.string_bytes = run.recipe.string_bytes;
            response.memory_bytes = run.recipe.memory_bytes;
            response.stack_frames = run.recipe.stack_frames;
            response.timeout_seconds = run.recipe.timeout_seconds;
            response.created_at_unix = run.created_at_unix;
            response.stored_plan = run.plan.as_ref().map(hub_run_control::plan_to_proto);
            response.stored_terminal = run.terminal_outcome.as_ref().map(terminal_result_to_proto);
            response.product_readiness_proof = run
                .product_readiness_proof
                .as_ref()
                .map(product_readiness_proof_to_proto);
            response.stored_rejection = match run.result_reason {
                Some(hub_run_control::RejectionReason::LocalPolicyMismatch) => {
                    protocol::RunPlanningReason::LocalPolicyMismatch as i32
                }
                Some(hub_run_control::RejectionReason::InvalidAssignment) => {
                    protocol::RunPlanningReason::InvalidAssignment as i32
                }
                Some(hub_run_control::RejectionReason::TargetSha256Mismatch) => {
                    protocol::RunPlanningReason::TargetSha256Mismatch as i32
                }
                Some(hub_run_control::RejectionReason::UnsupportedPlan) => {
                    protocol::RunPlanningReason::UnsupportedPlan as i32
                }
                Some(hub_run_control::RejectionReason::RuntimeUnavailable) => {
                    protocol::RunPlanningReason::RuntimeUnavailable as i32
                }
                None => protocol::RunPlanningReason::Unspecified as i32,
            };
            if let Some(capture_request) = &run.capture_request {
                response.product_envelope_version = 1;
                response.product_capture_request_json = serde_json::to_vec(capture_request)
                    .map_err(|_| tonic::Status::internal("cannot encode product Run request"))?;
                if let Some(identity) = &run.product_planning_identity {
                    response.product_planning_identity_json = serde_json::to_vec(identity)
                        .map_err(|_| {
                            tonic::Status::internal("cannot encode product planning identity")
                        })?;
                }
                if let Some(authorization) = &run.execution_authorization {
                    response.product_execution_authorization_json =
                        serde_json::to_vec(authorization).map_err(|_| {
                            tonic::Status::internal("cannot encode product execution authorization")
                        })?;
                }
                if let Some(node_model) = &run.accepted_node_model {
                    let encoded = serde_json::to_vec(node_model).map_err(|_| {
                        tonic::Status::internal("cannot encode accepted Node capability snapshot")
                    })?;
                    if encoded.len() > hub_run_control::MAX_PRODUCT_NODE_MODEL_ENVELOPE_BYTES {
                        return Err(tonic::Status::internal(
                            "accepted Node capability snapshot exceeds its bound",
                        ));
                    }
                    response.product_accepted_node_model_json = encoded;
                }
            }
        }
        Ok(tonic::Response::new(response))
    }

    async fn report_run_planning_result(
        &self,
        request: tonic::Request<protocol::ReportRunPlanningResultRequest>,
    ) -> Result<tonic::Response<protocol::ReportRunPlanningResultResponse>, tonic::Status> {
        let node_id = request.get_ref().node_id.clone();
        let selected_run_control_version = self.validate_run_control_node(&request, &node_id)?;
        let request = request.into_inner();
        if request.protocol_version != HUB_NODE_PROTOCOL_VERSION
            || request.control_version != selected_run_control_version
            || selected_run_control_version != hub_run_control::RUN_CONTROL_VERSION
            || !bounded_nonempty(&request.run_id, MAX_RUN_ID_BYTES)
            || !valid_sha256(&request.assignment_fingerprint)
        {
            return Err(tonic::Status::failed_precondition(
                "unsupported or invalid Run planning result",
            ));
        }
        let owner = self.run_control_owner.as_ref().ok_or_else(|| {
            tonic::Status::failed_precondition("managed Hub Run control is unavailable")
        })?;
        let _operation = owner
            .lock_operation()
            .map_err(|_| tonic::Status::unavailable("Hub owner is busy"))?;
        let registered = self
            .registry
            .nodes
            .lock()
            .map_err(|_| tonic::Status::unavailable("Hub Node registry unavailable"))?
            .get(&node_id)
            .cloned()
            .ok_or_else(|| {
                tonic::Status::failed_precondition("Node must be registered before Run control")
            })?;
        let product_record = hub_run_control::load(owner)
            .map_err(|_| tonic::Status::unavailable("Hub Run state is unavailable"))?
            .runs
            .into_iter()
            .find(|run| run.node_id == node_id && run.run_id == request.run_id);
        let is_product = product_record
            .as_ref()
            .is_some_and(|run| run.capture_request.is_some());
        let result = match protocol::RunPlanningDisposition::try_from(request.disposition).ok() {
            Some(protocol::RunPlanningDisposition::Accepted)
                if request.reason == protocol::RunPlanningReason::Unspecified as i32 =>
            {
                let value = request.plan.ok_or_else(|| {
                    tonic::Status::invalid_argument(
                        "accepted Run result requires an effective plan",
                    )
                })?;
                let plan = hub_run_control::plan_from_proto(value).map_err(|_| {
                    tonic::Status::invalid_argument("invalid effective capture plan")
                })?;
                validate_reported_plan(&plan, &registered.capability_model, is_product)
                    .map_err(tonic::Status::invalid_argument)?;
                Ok(plan)
            }
            Some(protocol::RunPlanningDisposition::Rejected) if request.plan.is_none() => {
                let reason = match protocol::RunPlanningReason::try_from(request.reason).ok() {
                    Some(protocol::RunPlanningReason::LocalPolicyMismatch) => {
                        hub_run_control::RejectionReason::LocalPolicyMismatch
                    }
                    Some(protocol::RunPlanningReason::InvalidAssignment) => {
                        hub_run_control::RejectionReason::InvalidAssignment
                    }
                    Some(protocol::RunPlanningReason::TargetSha256Mismatch) => {
                        hub_run_control::RejectionReason::TargetSha256Mismatch
                    }
                    Some(protocol::RunPlanningReason::UnsupportedPlan) => {
                        hub_run_control::RejectionReason::UnsupportedPlan
                    }
                    Some(protocol::RunPlanningReason::RuntimeUnavailable) => {
                        hub_run_control::RejectionReason::RuntimeUnavailable
                    }
                    _ => {
                        return Err(tonic::Status::invalid_argument(
                            "Run rejection requires a recognized reason",
                        ))
                    }
                };
                Err(reason)
            }
            _ => {
                return Err(tonic::Status::invalid_argument(
                    "contradictory Run planning disposition",
                ))
            }
        };
        let product_identity = if request.product_planning_identity_json.is_empty() {
            None
        } else {
            if request.product_planning_identity_json.len() > 16 * 1024 {
                return Err(tonic::Status::invalid_argument(
                    "product planning identity exceeds its bound",
                ));
            }
            Some(
                serde_json::from_slice::<hub_run_control::ProductPlanningIdentity>(
                    &request.product_planning_identity_json,
                )
                .map_err(|_| {
                    tonic::Status::invalid_argument("invalid product planning identity")
                })?,
            )
        };
        if !is_product && product_identity.is_some() {
            return Err(tonic::Status::invalid_argument(
                "legacy Run cannot carry product planning identity",
            ));
        }
        let run_result = if is_product {
            hub_run_control::record_product_result(
                owner,
                &node_id,
                &request.run_id,
                &request.assignment_fingerprint,
                &registered.capability_model,
                result,
                product_identity,
            )
        } else {
            hub_run_control::record_result(
                owner,
                &node_id,
                &request.run_id,
                &request.assignment_fingerprint,
                &registered.capability_model,
                result,
            )
        };
        let run = run_result.map_err(|_| {
            tonic::Status::failed_precondition(
                "Run assignment or result conflicts with durable Hub state",
            )
        })?;
        Ok(tonic::Response::new(
            protocol::ReportRunPlanningResultResponse {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                control_version: selected_run_control_version,
                run_id: run.run_id,
                assignment_fingerprint: run.assignment_fingerprint,
                state: serde_json::to_value(run.status)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_owned(),
            },
        ))
    }

    async fn claim_run_capture(
        &self,
        request: tonic::Request<protocol::ClaimRunCaptureRequest>,
    ) -> Result<tonic::Response<protocol::ClaimRunCaptureResponse>, tonic::Status> {
        let node_id = request.get_ref().node_id.clone();
        let selected_run_control_version = self.validate_run_control_node(&request, &node_id)?;
        let request = request.into_inner();
        if request.protocol_version != HUB_NODE_PROTOCOL_VERSION
            || request.control_version != selected_run_control_version
            || selected_run_control_version != hub_run_control::RUN_CONTROL_VERSION
            || !bounded_nonempty(&request.run_id, MAX_RUN_ID_BYTES)
            || !valid_sha256(&request.assignment_fingerprint)
        {
            return Err(tonic::Status::failed_precondition(
                "unsupported or invalid Run capture claim",
            ));
        }
        if self.delivery_state_root.is_none() {
            return Err(tonic::Status::failed_precondition(
                "durable Hub delivery state is required before capture can start",
            ));
        }
        self.durable_delivery_state_available()?;
        let owner = self.run_control_owner.as_ref().ok_or_else(|| {
            tonic::Status::failed_precondition("managed Hub Run control is unavailable")
        })?;
        let _operation = owner
            .lock_operation()
            .map_err(|_| tonic::Status::unavailable("Hub owner is busy"))?;
        let current_node = self
            .registry
            .nodes
            .lock()
            .map_err(|_| tonic::Status::unavailable("Hub Node registry unavailable"))?
            .get(&node_id)
            .cloned()
            .ok_or_else(|| {
                tonic::Status::failed_precondition("Node must be registered before capture")
            })?;
        let record = hub_run_control::validate_capture_identity(
            owner,
            &node_id,
            &request.run_id,
            &request.assignment_fingerprint,
        )
        .map_err(|_| tonic::Status::failed_precondition("Run capture identity is invalid"))?;
        if record.accepted_node_model.as_ref() != Some(&current_node.capability_model) {
            return Err(tonic::Status::failed_precondition(
                "Node capability registration changed after Run acceptance",
            ));
        }
        let claimed = hub_run_control::claim_capture(
            owner,
            &node_id,
            &request.run_id,
            &request.assignment_fingerprint,
        )
        .map_err(|_| {
            tonic::Status::failed_precondition(
                "Run capture is not eligible or its one-shot claim was already consumed",
            )
        })?;
        if let Err(error) = self.create_managed_evidence_session(&claimed, owner.hub_id()) {
            let _ = hub_run_control::report_capture_state(
                owner,
                &node_id,
                &claimed.run_id,
                &claimed.assignment_fingerprint,
                HubRunState::CaptureFailed,
            );
            let reported_at_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs() as i64)
                .unwrap_or(claimed.created_at_unix);
            let _ = hub_run_control::report_terminal_outcome(
                owner,
                &node_id,
                &claimed.run_id,
                &claimed.assignment_fingerprint,
                hub_run_control::CaptureTerminalOutcome {
                    schema_version: hub_run_control::TERMINAL_OUTCOME_VERSION,
                    node_id: node_id.clone(),
                    run_id: claimed.run_id.clone(),
                    assignment_fingerprint: claimed.assignment_fingerprint.clone(),
                    outcome: hub_run_control::CaptureOutcome::Failed,
                    classification: hub_run_control::CaptureFailureClass::Evidence,
                    source: hub_run_control::CaptureFailureSource::HubEvidence,
                    reported_at_unix,
                    accepted_evidence: false,
                    backend_ready: false,
                    final_sequence: None,
                    delivery_drained: false,
                    cleanup_confirmed: false,
                    product_capture_proof: None,
                    diagnostics: "managed evidence session could not be durably established".into(),
                },
            );
            return Err(error);
        }
        Ok(tonic::Response::new(protocol::ClaimRunCaptureResponse {
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            control_version: selected_run_control_version,
            node_id: claimed.node_id,
            run_id: claimed.run_id,
            assignment_fingerprint: claimed.assignment_fingerprint,
            state: "capture_starting".into(),
        }))
    }

    async fn get_run_capture_state(
        &self,
        request: tonic::Request<protocol::GetRunCaptureStateRequest>,
    ) -> Result<tonic::Response<protocol::GetRunCaptureStateResponse>, tonic::Status> {
        let node_id = request.get_ref().node_id.clone();
        let selected_run_control_version = self.validate_run_control_node(&request, &node_id)?;
        let request = request.into_inner();
        if request.protocol_version != HUB_NODE_PROTOCOL_VERSION
            || request.control_version != selected_run_control_version
            || selected_run_control_version != hub_run_control::RUN_CONTROL_VERSION
            || !bounded_nonempty(&request.run_id, MAX_RUN_ID_BYTES)
            || !valid_sha256(&request.assignment_fingerprint)
        {
            return Err(tonic::Status::failed_precondition(
                "unsupported or invalid Run capture state query",
            ));
        }
        let owner = self.run_control_owner.as_ref().ok_or_else(|| {
            tonic::Status::failed_precondition("managed Hub Run control is unavailable")
        })?;
        let _operation = owner
            .lock_operation()
            .map_err(|_| tonic::Status::unavailable("Hub owner is busy"))?;
        let record = hub_run_control::validate_capture_identity(
            owner,
            &node_id,
            &request.run_id,
            &request.assignment_fingerprint,
        )
        .map_err(|_| tonic::Status::failed_precondition("Run capture identity is invalid"))?;
        Ok(tonic::Response::new(protocol::GetRunCaptureStateResponse {
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            control_version: selected_run_control_version,
            node_id: record.node_id,
            run_id: record.run_id,
            assignment_fingerprint: record.assignment_fingerprint,
            state: serde_json::to_value(record.status)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned(),
            stored_terminal: record
                .terminal_outcome
                .as_ref()
                .map(terminal_result_to_proto),
            product_readiness_proof: record
                .product_readiness_proof
                .as_ref()
                .map(product_readiness_proof_to_proto),
        }))
    }

    async fn report_run_capture_lifecycle(
        &self,
        request: tonic::Request<protocol::ReportRunCaptureLifecycleRequest>,
    ) -> Result<tonic::Response<protocol::ReportRunCaptureLifecycleResponse>, tonic::Status> {
        let node_id = request.get_ref().node_id.clone();
        let selected_run_control_version = self.validate_run_control_node(&request, &node_id)?;
        let request = request.into_inner();
        if request.protocol_version != HUB_NODE_PROTOCOL_VERSION
            || request.control_version != selected_run_control_version
            || selected_run_control_version != hub_run_control::RUN_CONTROL_VERSION
            || !bounded_nonempty(&request.run_id, MAX_RUN_ID_BYTES)
            || !valid_sha256(&request.assignment_fingerprint)
        {
            return Err(tonic::Status::failed_precondition(
                "unsupported or invalid Run capture lifecycle report",
            ));
        }
        let next = match protocol::CaptureLifecycleEventV1::try_from(request.event).ok() {
            Some(protocol::CaptureLifecycleEventV1::BackendReady)
                if request.reason == protocol::CaptureLifecycleReasonV1::Unspecified as i32 =>
            {
                HubRunState::Capturing
            }
            Some(protocol::CaptureLifecycleEventV1::DeliveryPending)
                if request.reason == protocol::CaptureLifecycleReasonV1::DeliveryFailure as i32 =>
            {
                HubRunState::DeliveryPending
            }
            Some(protocol::CaptureLifecycleEventV1::CaptureEnded)
                if request.reason == protocol::CaptureLifecycleReasonV1::Unspecified as i32 =>
            {
                HubRunState::CaptureEnded
            }
            Some(protocol::CaptureLifecycleEventV1::Failed)
                if matches!(
                    protocol::CaptureLifecycleReasonV1::try_from(request.reason).ok(),
                    Some(
                        protocol::CaptureLifecycleReasonV1::BackendFailure
                            | protocol::CaptureLifecycleReasonV1::DeliveryFailure
                            | protocol::CaptureLifecycleReasonV1::PolicyChanged
                            | protocol::CaptureLifecycleReasonV1::ResourceLimit
                            | protocol::CaptureLifecycleReasonV1::CleanupFailure
                    )
                ) =>
            {
                HubRunState::CaptureFailed
            }
            Some(protocol::CaptureLifecycleEventV1::Interrupted)
                if request.reason == protocol::CaptureLifecycleReasonV1::ProcessRestart as i32 =>
            {
                HubRunState::CaptureInterrupted
            }
            Some(protocol::CaptureLifecycleEventV1::Cancelled)
                if request.reason == protocol::CaptureLifecycleReasonV1::Cancelled as i32 =>
            {
                HubRunState::Cancelled
            }
            _ => {
                return Err(tonic::Status::invalid_argument(
                    "invalid Run capture lifecycle event or reason",
                ))
            }
        };
        let readiness = request
            .product_readiness_proof
            .map(product_readiness_proof_from_proto)
            .transpose()
            .map_err(tonic::Status::invalid_argument)?;
        let owner = self.run_control_owner.as_ref().ok_or_else(|| {
            tonic::Status::failed_precondition("managed Hub Run control is unavailable")
        })?;
        let _operation = owner
            .lock_operation()
            .map_err(|_| tonic::Status::unavailable("Hub owner is busy"))?;
        let current = hub_run_control::validate_capture_identity(
            owner,
            &node_id,
            &request.run_id,
            &request.assignment_fingerprint,
        )
        .map_err(|_| {
            tonic::Status::failed_precondition(
                "Run capture lifecycle identity conflicts with durable Hub state",
            )
        })?;
        let product_capture = current.capture_request.is_some();
        let backend_ready_event = next == HubRunState::Capturing;
        if backend_ready_event {
            if product_capture != readiness.is_some() {
                return Err(tonic::Status::failed_precondition(
                    "product BackendReady requires its accepted target and epoch proof",
                ));
            }
        } else if readiness.is_some() {
            return Err(tonic::Status::invalid_argument(
                "product readiness proof is valid only with BackendReady",
            ));
        }
        let record = hub_run_control::report_capture_state_with_product_readiness(
            owner,
            &node_id,
            &request.run_id,
            &request.assignment_fingerprint,
            next,
            readiness,
        )
        .map_err(|_| {
            tonic::Status::failed_precondition(
                "Run capture lifecycle transition conflicts with durable Hub state",
            )
        })?;
        Ok(tonic::Response::new(
            protocol::ReportRunCaptureLifecycleResponse {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                control_version: selected_run_control_version,
                node_id: record.node_id,
                run_id: record.run_id,
                assignment_fingerprint: record.assignment_fingerprint,
                state: serde_json::to_value(record.status)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_owned(),
            },
        ))
    }

    async fn report_run_capture_terminal(
        &self,
        request: tonic::Request<protocol::ReportRunCaptureTerminalRequest>,
    ) -> Result<tonic::Response<protocol::ReportRunCaptureTerminalResponse>, tonic::Status> {
        let node_id = request.get_ref().node_id.clone();
        let selected_run_control_version = self.validate_run_control_node(&request, &node_id)?;
        let request = request.into_inner();
        if request.protocol_version != HUB_NODE_PROTOCOL_VERSION
            || request.control_version != selected_run_control_version
            || selected_run_control_version != hub_run_control::RUN_CONTROL_VERSION
            || request.terminal_version != hub_run_control::TERMINAL_OUTCOME_VERSION
            || !bounded_nonempty(&request.run_id, MAX_RUN_ID_BYTES)
            || !valid_sha256(&request.assignment_fingerprint)
            || request.reported_at_unix <= 0
            || request.diagnostics.len() > hub_run_control::MAX_TERMINAL_DIAGNOSTIC_BYTES
            || request
                .diagnostics
                .chars()
                .any(|character| character == '\0')
            || (request.has_final_sequence
                && (request.final_sequence == 0 || request.final_sequence > MAX_TRANSPORT_SEQUENCE))
        {
            return Err(tonic::Status::failed_precondition(
                "unsupported or invalid managed capture terminal report",
            ));
        }
        let outcome = capture_outcome_from_proto(request.outcome)
            .ok_or_else(|| tonic::Status::invalid_argument("unknown managed capture outcome"))?;
        let classification = capture_class_from_proto(request.classification).ok_or_else(|| {
            tonic::Status::invalid_argument("unknown managed capture failure class")
        })?;
        let source = capture_source_from_proto(request.source).ok_or_else(|| {
            tonic::Status::invalid_argument("unknown managed capture failure source")
        })?;
        let product_capture_proof = request
            .product_capture_proof
            .map(product_capture_proof_from_proto)
            .transpose()
            .map_err(tonic::Status::invalid_argument)?;
        let owner = self.run_control_owner.as_ref().ok_or_else(|| {
            tonic::Status::failed_precondition("managed Hub Run control is unavailable")
        })?;
        let _operation = owner
            .lock_operation()
            .map_err(|_| tonic::Status::unavailable("Hub owner is busy"))?;
        let record = hub_run_control::validate_capture_identity(
            owner,
            &node_id,
            &request.run_id,
            &request.assignment_fingerprint,
        )
        .map_err(|_| tonic::Status::failed_precondition("Run capture identity is invalid"))?;
        let plan = record
            .plan
            .as_ref()
            .ok_or_else(|| tonic::Status::failed_precondition("managed Run plan is unavailable"))?;
        let product_capture = record.capture_request.is_some();
        if product_capture_proof.is_some() && !product_capture {
            return Err(tonic::Status::invalid_argument(
                "generic capture terminal cannot contain product proof",
            ));
        }
        if let Some(proof) = &product_capture_proof {
            let plan_target_sha = plan
                .capture_truth
                .as_ref()
                .and_then(|truth| truth.target_sha256.as_deref())
                .ok_or_else(|| {
                    tonic::Status::failed_precondition("product capture plan lacks target identity")
                })?;
            if !plan_target_sha.eq_ignore_ascii_case(&proof.target_binding.target_sha256) {
                return Err(tonic::Status::failed_precondition(
                    "product terminal proof does not match planned target identity",
                ));
            }
            if request.backend_ready && proof.observation_epoch.is_none() {
                return Err(tonic::Status::failed_precondition(
                    "product backend readiness lacks accepted observation epoch proof",
                ));
            }
        } else if product_capture
            && (outcome == hub_run_control::CaptureOutcome::Succeeded || request.backend_ready)
        {
            return Err(tonic::Status::failed_precondition(
                "product terminal lacks durable target and observation proof",
            ));
        }
        let key = (node_id.clone(), request.run_id.clone());
        // The Hub derives evidence presence from accepted typed records. The
        // Node boolean is only a consistency claim and never creates proof.
        let accepted_evidence = self
            .ingestion_sessions
            .lock()
            .map_err(|_| tonic::Status::unavailable("Hub ingestion state unavailable"))?
            .get(&key)
            .is_some_and(|session| managed_capture_any_evidence_present(&session.records));
        let (cursor, session_binding_valid) = {
            let runs = self
                .transport_runs
                .lock()
                .map_err(|_| tonic::Status::unavailable("Hub delivery state unavailable"))?;
            let run = runs.get(&key);
            let plan_sha256 = accepted_plan_sha256(&record).map_err(|_| {
                tonic::Status::failed_precondition("managed Run plan is unavailable")
            })?;
            (
                run.map(|value| value.last_contiguous_sequence)
                    .unwrap_or_default(),
                run.and_then(|value| value.managed_evidence.as_ref())
                    .is_some_and(|binding| {
                        binding.assignment_fingerprint == request.assignment_fingerprint
                            && binding.plan_sha256 == plan_sha256
                    }),
            )
        };
        let required_evidence = self
            .ingestion_sessions
            .lock()
            .map_err(|_| tonic::Status::unavailable("Hub ingestion state unavailable"))?
            .get(&key)
            .is_some_and(|session| {
                managed_capture_evidence_present(
                    &session.records,
                    plan,
                    record.capture_request.is_some(),
                )
            });
        if !session_binding_valid && outcome == hub_run_control::CaptureOutcome::Succeeded {
            return Err(tonic::Status::failed_precondition(
                "managed evidence session is not authoritative",
            ));
        }
        let final_sequence = request.has_final_sequence.then_some(request.final_sequence);
        let delivery_drained =
            request.delivery_drained && final_sequence.is_some_and(|sequence| sequence == cursor);
        if outcome == hub_run_control::CaptureOutcome::Succeeded
            && (!accepted_evidence
                || !required_evidence
                || !delivery_drained
                || !request.backend_ready
                || !matches!(
                    record.status,
                    HubRunState::Capturing
                        | HubRunState::DeliveryPending
                        | HubRunState::CaptureEnded
                ))
        {
            return Err(tonic::Status::failed_precondition(
                "managed capture success lacks Hub-verified evidence or delivery proof",
            ));
        }
        let terminal = hub_run_control::CaptureTerminalOutcome {
            schema_version: request.terminal_version,
            node_id: node_id.clone(),
            run_id: request.run_id.clone(),
            assignment_fingerprint: request.assignment_fingerprint.clone(),
            outcome,
            classification,
            source,
            reported_at_unix: request.reported_at_unix,
            accepted_evidence,
            backend_ready: request.backend_ready,
            final_sequence,
            delivery_drained,
            cleanup_confirmed: request.cleanup_confirmed,
            product_capture_proof,
            diagnostics: request.diagnostics,
        };
        terminal
            .validate()
            .map_err(tonic::Status::invalid_argument)?;
        let record = hub_run_control::report_terminal_outcome(
            owner,
            &node_id,
            &terminal.run_id,
            &terminal.assignment_fingerprint,
            terminal.clone(),
        )
        .map_err(tonic::Status::failed_precondition)?;
        Ok(tonic::Response::new(
            protocol::ReportRunCaptureTerminalResponse {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                control_version: selected_run_control_version,
                terminal_version: terminal.schema_version,
                node_id: record.node_id,
                run_id: record.run_id,
                assignment_fingerprint: record.assignment_fingerprint,
                state: serde_json::to_value(record.status)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_owned(),
                outcome: capture_outcome_to_proto(
                    record
                        .terminal_outcome
                        .as_ref()
                        .expect("terminal report stores outcome")
                        .outcome,
                ),
                reported_at_unix: record
                    .terminal_outcome
                    .as_ref()
                    .expect("terminal report stores outcome")
                    .reported_at_unix,
            },
        ))
    }

    async fn submit_event_batch(
        &self,
        request: tonic::Request<EventBatchRequest>,
    ) -> Result<tonic::Response<EventBatchResponse>, tonic::Status> {
        let node_id = request.get_ref().node_id.clone();
        let run_id = request.get_ref().run_id.clone();
        self.validate_authenticated_node(&request, &node_id)?;
        self.reject_legacy_route_for_managed_run(&node_id, &run_id)?;
        let accepted_messages = self.ingest_event_batch(request.into_inner())?;
        Ok(tonic::Response::new(EventBatchResponse {
            accepted_protocol_version: HUB_NODE_PROTOCOL_VERSION,
            accepted_messages: accepted_messages as u32,
        }))
    }

    async fn submit_sequenced_event_batch(
        &self,
        request: tonic::Request<SequencedEventBatchRequest>,
    ) -> Result<tonic::Response<SequencedEventBatchResponse>, tonic::Status> {
        let node_id = request.get_ref().node_id.clone();
        let run_id = request.get_ref().run_id.clone();
        self.validate_authenticated_node(&request, &node_id)?;
        let _owner_operation = if let Some(owner) = &self.run_control_owner {
            Some(
                owner
                    .lock_operation()
                    .map_err(|_| tonic::Status::unavailable("Hub owner is busy"))?,
            )
        } else {
            None
        };
        let capture_state = self.authorize_managed_capture_transport(&node_id, &run_id)?;
        let terminal = capture_state.as_ref().is_some_and(|authority| {
            matches!(
                authority.state,
                HubRunState::CaptureEnded
                    | HubRunState::CaptureFailed
                    | HubRunState::CaptureInterrupted
                    | HubRunState::CancelRequested
                    | HubRunState::Cancelled
            )
        });
        Ok(tonic::Response::new(
            self.submit_sequenced_event_batch_with_capture_state(
                request.into_inner(),
                terminal,
                capture_state.as_ref(),
            )?,
        ))
    }

    async fn resume_run(
        &self,
        request: tonic::Request<ResumeRunRequest>,
    ) -> Result<tonic::Response<ResumeRunResponse>, tonic::Status> {
        let node_id = request.get_ref().node_id.clone();
        let run_id = request.get_ref().run_id.clone();
        self.validate_authenticated_node(&request, &node_id)?;
        let _owner_operation = if let Some(owner) = &self.run_control_owner {
            Some(
                owner
                    .lock_operation()
                    .map_err(|_| tonic::Status::unavailable("Hub owner is busy"))?,
            )
        } else {
            None
        };
        self.authorize_managed_capture_transport(&node_id, &run_id)?;
        Ok(tonic::Response::new(self.resume_run(request.into_inner())?))
    }

    async fn complete_run(
        &self,
        request: tonic::Request<CompleteRunRequest>,
    ) -> Result<tonic::Response<CompleteRunResponse>, tonic::Status> {
        let node_id = request.get_ref().node_id.clone();
        let run_id = request.get_ref().run_id.clone();
        self.validate_authenticated_node(&request, &node_id)?;
        self.reject_legacy_route_for_managed_run(&node_id, &run_id)?;
        Ok(tonic::Response::new(
            self.complete_run(request.into_inner())?,
        ))
    }

    async fn finalize_run(
        &self,
        request: tonic::Request<FinalizeRunRequest>,
    ) -> Result<tonic::Response<FinalizeRunResponse>, tonic::Status> {
        self.validate_authenticated_node(&request, &request.get_ref().node_id)?;
        Ok(tonic::Response::new(
            self.finalize_remote_run(request.into_inner())?,
        ))
    }
    async fn negotiate_run_recipe(
        &self,
        request: tonic::Request<NegotiateRunRecipeRequest>,
    ) -> Result<tonic::Response<NegotiateRunRecipeResponse>, tonic::Status> {
        self.validate_authenticated_node(&request, &request.get_ref().node_id)?;
        Ok(tonic::Response::new(
            self.negotiate_remote_recipe(request.into_inner())?,
        ))
    }

    async fn query_verified_static_mappings(
        &self,
        request: tonic::Request<QueryVerifiedStaticMappingsRequest>,
    ) -> Result<tonic::Response<QueryVerifiedStaticMappingsResponse>, tonic::Status> {
        self.validate_authenticated_node(&request, &request.get_ref().node_id)?;
        Ok(tonic::Response::new(
            self.query_verified_static_mappings(request.into_inner())?,
        ))
    }

    async fn heartbeat(
        &self,
        request: tonic::Request<HeartbeatRequest>,
    ) -> Result<tonic::Response<HeartbeatResponse>, tonic::Status> {
        self.validate_authenticated_node(&request, &request.get_ref().node_id)?;
        let request = request.into_inner();
        if request.protocol_version != HUB_NODE_PROTOCOL_VERSION {
            return Err(tonic::Status::failed_precondition(
                "unsupported TraceWeaver Hub/Node protocol version",
            ));
        }
        if !bounded_nonempty(&request.node_id, MAX_NODE_ID_BYTES) {
            return Err(tonic::Status::invalid_argument("invalid Node heartbeat"));
        }
        let mut nodes = self.registry.nodes.lock().unwrap();
        let node = nodes.get_mut(&request.node_id).ok_or_else(|| {
            tonic::Status::failed_precondition("Node must be registered before heartbeat")
        })?;
        node.heartbeat_count = node.heartbeat_count.saturating_add(1);
        Ok(tonic::Response::new(HeartbeatResponse {
            accepted_protocol_version: HUB_NODE_PROTOCOL_VERSION,
            node_id: request.node_id,
            state: "registered".into(),
        }))
    }
    async fn register_node(
        &self,
        request: tonic::Request<RegisterNodeRequest>,
    ) -> Result<tonic::Response<RegisterNodeResponse>, tonic::Status> {
        self.validate_authenticated_node(&request, &request.get_ref().node_id)?;
        let request = request.into_inner();
        if request.protocol_version != HUB_NODE_PROTOCOL_VERSION {
            return Err(tonic::Status::failed_precondition(
                "unsupported TraceWeaver Hub/Node protocol version",
            ));
        }
        if !bounded_nonempty(&request.node_id, MAX_NODE_ID_BYTES)
            || !bounded_nonempty(&request.node_version, MAX_NODE_VERSION_BYTES)
            || request.platform.len() > MAX_PLATFORM_BYTES
            || request.architecture.len() > MAX_ARCHITECTURE_BYTES
            || !matches!(
                request.platform.as_str(),
                "windows" | "linux" | "macos" | "android" | "ios" | "other"
            )
            || !bounded_nonempty(&request.architecture, MAX_ARCHITECTURE_BYTES)
        {
            return Err(tonic::Status::invalid_argument(
                "invalid descriptive node registration",
            ));
        }
        let node_id = request.node_id.clone();
        let platform = request.platform.clone();
        let architecture = request.architecture.clone();
        let capability_model = registration_model(
            request.node_id,
            request.platform,
            request.architecture,
            request.capture_adapters,
            request.capture_capabilities,
            request.environment_capabilities,
        )?;
        let selected_run_control_version =
            select_registration_run_control_version(&request.supported_run_control_versions)?;
        self.registry.nodes.lock().unwrap().insert(
            node_id.clone(),
            RegisteredNode {
                node_version: request.node_version,
                platform,
                architecture,
                capability_model,
                selected_run_control_version,
                heartbeat_count: 0,
            },
        );
        Ok(tonic::Response::new(RegisterNodeResponse {
            selected_run_control_version,
            accepted_protocol_version: HUB_NODE_PROTOCOL_VERSION,
            node_id,
            state: "registered".into(),
        }))
    }
}
pub async fn serve(
    address: std::net::SocketAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    serve_with_service(address, HubService::default()).await
}

pub async fn serve_with_bundle_root(
    address: std::net::SocketAddr,
    root: impl Into<std::path::PathBuf>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    serve_with_service(address, HubService::with_bundle_root(root)).await
}

/// Runs the independent gRPC Hub and loopback Client API against one shared
/// in-memory Hub state for local development.
pub async fn serve_embedded(
    grpc_address: std::net::SocketAddr,
    client_address: std::net::SocketAddr,
    root: impl Into<std::path::PathBuf>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if !grpc_address.ip().is_loopback() || !client_address.ip().is_loopback() {
        return Err("embedded development servers must bind to loopback".into());
    }
    let service = HubService::with_bundle_root(root);
    let grpc_service = service.clone();
    let grpc = async move { serve_with_service(grpc_address, grpc_service).await };
    let client = async move {
        client_api::serve_client_api_with_hub(client_address, service)
            .await
            .map_err(|error| -> Box<dyn std::error::Error + Send + Sync> { Box::new(error) })
    };
    tokio::try_join!(grpc, client)?;
    Ok(())
}

pub async fn serve_with_service(
    address: std::net::SocketAddr,
    service: HubService,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    serve_with_service_until(address, service, std::future::pending()).await
}

async fn serve_with_service_until<F>(
    address: std::net::SocketAddr,
    mut service: HubService,
    shutdown: F,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    F: std::future::Future<Output = ()> + Send,
{
    validate_plaintext_grpc_bind_address(address)?;
    service.prepare_delivery_state_writer()?;
    tonic::transport::Server::builder()
        .add_service(
            NodeRegistryServer::new(service)
                .max_decoding_message_size(MAX_GRPC_DECODING_MESSAGE_BYTES),
        )
        .serve_with_shutdown(address, shutdown)
        .await?;
    Ok(())
}

fn validate_plaintext_grpc_bind_address(
    address: std::net::SocketAddr,
) -> Result<(), std::io::Error> {
    if address.ip().is_loopback() {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "plaintext Hub/Node gRPC must bind to a loopback address",
        ))
    }
}

/// Serves Hub/Node gRPC over mandatory mutual TLS. The certificate map binds
/// each verified client leaf certificate fingerprint to exactly one Node ID;
/// every Node-bearing RPC validates that binding before protocol processing.
pub async fn serve_mtls_with_service(
    address: std::net::SocketAddr,
    mut service: HubService,
    config: MtlsHubTransportConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    config.validate().map_err(std::io::Error::other)?;
    crate::enrollment_transport::ensure_rustls_provider().map_err(std::io::Error::other)?;
    service.prepare_delivery_state_writer()?;
    let bindings = config.node_certificate_sha256.clone();
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(
            config.server_certificate_pem,
            config.server_private_key_pem,
        ))
        .client_ca_root(Certificate::from_pem(config.trusted_node_ca_pem));
    tonic::transport::Server::builder()
        .tls_config(tls)?
        .add_service(
            NodeRegistryServer::new(service.with_authenticated_node_certificates(bindings))
                .max_decoding_message_size(MAX_GRPC_DECODING_MESSAGE_BYTES),
        )
        .serve(address)
        .await?;
    Ok(())
}

/// Serves Hub/Node gRPC over mandatory mutual TLS with an owner-published live auth map.
pub async fn serve_mtls_with_live_auth_bindings(
    address: std::net::SocketAddr,
    service: HubService,
    config: MtlsHubTransportConfig,
    bindings: LiveNodeAuthBindings,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    serve_mtls_with_live_auth_bindings_until(
        address,
        service,
        config,
        bindings,
        std::future::pending(),
    )
    .await
}

async fn serve_mtls_with_live_auth_bindings_until<F>(
    address: std::net::SocketAddr,
    mut service: HubService,
    config: MtlsHubTransportConfig,
    bindings: LiveNodeAuthBindings,
    shutdown: F,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    F: std::future::Future<Output = ()> + Send,
{
    config.validate().map_err(std::io::Error::other)?;
    crate::enrollment_transport::ensure_rustls_provider().map_err(std::io::Error::other)?;
    service.prepare_delivery_state_writer()?;
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(
            config.server_certificate_pem,
            config.server_private_key_pem,
        ))
        .client_ca_root(Certificate::from_pem(config.trusted_node_ca_pem));
    tonic::transport::Server::builder()
        .tls_config(tls)?
        .add_service(
            NodeRegistryServer::new(service.with_live_node_auth_bindings(bindings))
                .max_decoding_message_size(MAX_GRPC_DECODING_MESSAGE_BYTES),
        )
        .serve_with_shutdown(address, shutdown)
        .await?;
    Ok(())
}

/// plaintext fallback and always applies certificate and server-name checks.
#[allow(clippy::result_large_err)]
pub async fn connect_mtls_node_registry_client(
    endpoint: String,
    config: &MtlsNodeTransportConfig,
) -> Result<protocol::node_registry_client::NodeRegistryClient<Channel>, tonic::Status> {
    config.validate().map_err(tonic::Status::invalid_argument)?;
    if let Some(managed) = &config.managed_identity {
        crate::node_join::validate_managed_node_pem_material(
            &managed.node_id,
            &managed.metadata,
            &config.hub_ca_pem,
            &config.node_certificate_pem,
            &config.node_private_key_pem,
        )
        .map_err(tonic::Status::failed_precondition)?;
        let channel = crate::enrollment_transport::connect_managed_mtls_channel(
            &endpoint,
            &config.expected_server_name,
            &managed.metadata.hub_server_spki_sha256,
            &config.hub_ca_pem,
            &config.node_certificate_pem,
            &config.node_private_key_pem,
        )
        .await
        .map_err(tonic::Status::failed_precondition)?;
        return Ok(
            protocol::node_registry_client::NodeRegistryClient::new(channel)
                .max_decoding_message_size(MAX_GRPC_DECODING_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_DECODING_MESSAGE_BYTES),
        );
    }
    crate::enrollment_transport::ensure_rustls_provider()
        .map_err(tonic::Status::failed_precondition)?;
    let tls = ClientTlsConfig::new()
        .domain_name(config.expected_server_name.clone())
        .ca_certificate(Certificate::from_pem(config.hub_ca_pem.clone()))
        .identity(Identity::from_pem(
            config.node_certificate_pem.clone(),
            config.node_private_key_pem.clone(),
        ));
    let endpoint = Endpoint::from_shared(endpoint)
        .map_err(|error| tonic::Status::invalid_argument(error.to_string()))?;
    if endpoint.uri().scheme_str() != Some("https") {
        return Err(tonic::Status::invalid_argument(
            "mTLS Node endpoint must use https",
        ));
    }
    let endpoint = endpoint
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(30))
        .tls_config(tls)
        .map_err(|error| tonic::Status::invalid_argument(error.to_string()))?;
    let channel = endpoint
        .connect()
        .await
        .map_err(|error| tonic::Status::unavailable(error.to_string()))?;
    Ok(
        protocol::node_registry_client::NodeRegistryClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_DECODING_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_DECODING_MESSAGE_BYTES),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineSpool {
    limit: usize,
    bytes: usize,
    batches: std::collections::VecDeque<Vec<Vec<u8>>>,
}
impl OfflineSpool {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            bytes: 0,
            batches: std::collections::VecDeque::new(),
        }
    }
    pub fn push(&mut self, batch: Vec<Vec<u8>>) -> Result<(), &'static str> {
        let size: usize = batch.iter().map(Vec::len).sum();
        if size > self.limit.saturating_sub(self.bytes) {
            return Err("offline spool limit exceeded");
        }
        self.bytes += size;
        self.batches.push_back(batch);
        Ok(())
    }
    fn restore_front(&mut self, batch: Vec<Vec<u8>>) {
        self.bytes += batch.iter().map(Vec::len).sum::<usize>();
        self.batches.push_front(batch);
    }
    pub fn pop(&mut self) -> Option<Vec<Vec<u8>>> {
        let batch = self.batches.pop_front()?;
        self.bytes -= batch.iter().map(Vec::len).sum::<usize>();
        Some(batch)
    }
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

pub const DURABLE_NODE_SPOOL_FORMAT_VERSION: u32 = 1;
const DURABLE_NODE_SPOOL_STATE_FILE: &str = "node-spool-v1.json";
const DURABLE_NODE_SPOOL_TEMP_FILE: &str = "node-spool-v1.json.tmp";
/// JSON decimal-array and metadata framing adds bounded overhead to opaque payload bytes.
const DURABLE_NODE_SPOOL_METADATA_ALLOWANCE: usize = 1024 * 1024;
const DURABLE_NODE_SPOOL_SERIALIZED_BYTES_PER_RAW_BYTE: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurableNodeSpoolLimits {
    pub max_bytes: usize,
    pub max_entries: usize,
    pub max_entry_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableNodeSpoolEntry {
    pub node_id: String,
    pub run_id: String,
    pub stream_sequence: u64,
    pub payload_sha256: String,
    /// Exact opaque collector-protocol bytes. The Node does not parse them as
    /// evidence; tw-ingest at the Hub remains the semantic validation boundary.
    pub collector_message: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
struct DurableNodeSpoolState {
    format_version: u32,
    entries: Vec<DurableNodeSpoolEntry>,
    acknowledgements: Vec<DurableNodeSpoolAcknowledgement>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DurableNodeSpoolAcknowledgement {
    node_id: String,
    run_id: String,
    through: u64,
}

pub struct DurableNodeSpool {
    directory: std::path::PathBuf,
    limits: DurableNodeSpoolLimits,
    state: DurableNodeSpoolState,
}

impl DurableNodeSpool {
    pub fn open(
        directory: impl Into<std::path::PathBuf>,
        limits: DurableNodeSpoolLimits,
    ) -> Result<Self, String> {
        if limits.max_bytes == 0 || limits.max_entries == 0 || limits.max_entry_bytes == 0 {
            return Err("durable Node spool limits must be nonzero".into());
        }
        let directory = directory.into();
        std::fs::create_dir_all(&directory)
            .map_err(|_| "creating durable Node spool directory failed")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| "restricting durable Node spool directory failed")?;
        }
        if std::fs::symlink_metadata(&directory)
            .map_err(|_| "inspecting durable Node spool directory failed")?
            .file_type()
            .is_symlink()
        {
            return Err("durable Node spool directory must not be a symlink".into());
        }
        let temp = directory.join(DURABLE_NODE_SPOOL_TEMP_FILE);
        if temp.exists() {
            return Err("incomplete durable Node spool update requires operator recovery".into());
        }
        let path = directory.join(DURABLE_NODE_SPOOL_STATE_FILE);
        let state = if path.exists() {
            if std::fs::symlink_metadata(&path)
                .map_err(|_| "inspecting durable Node spool state failed")?
                .file_type()
                .is_symlink()
            {
                return Err("durable Node spool state must not be a symlink".into());
            }
            let maximum = Self::serialized_state_limit(limits)?;
            let bytes = Self::read_bounded(&path, maximum)?;
            serde_json::from_slice::<DurableNodeSpoolState>(&bytes)
                .map_err(|_| "durable Node spool state is corrupt")?
        } else {
            DurableNodeSpoolState {
                format_version: DURABLE_NODE_SPOOL_FORMAT_VERSION,
                entries: Vec::new(),
                acknowledgements: Vec::new(),
            }
        };
        if state.format_version != DURABLE_NODE_SPOOL_FORMAT_VERSION {
            return Err("unsupported durable Node spool format version".into());
        }
        let spool = Self {
            directory,
            limits,
            state,
        };
        spool.validate()?;
        Ok(spool)
    }
    fn serialized_state_limit(limits: DurableNodeSpoolLimits) -> Result<usize, String> {
        let per_entry_metadata = MAX_NODE_ID_BYTES
            .checked_add(MAX_RUN_ID_BYTES)
            .and_then(|value| value.checked_add(256))
            .ok_or("durable Node spool state bound overflow")?;
        limits
            .max_bytes
            .checked_mul(DURABLE_NODE_SPOOL_SERIALIZED_BYTES_PER_RAW_BYTE)
            .and_then(|value| {
                value.checked_add(limits.max_entries.checked_mul(per_entry_metadata)?)
            })
            .and_then(|value| value.checked_add(DURABLE_NODE_SPOOL_METADATA_ALLOWANCE))
            .ok_or("durable Node spool state bound overflow".into())
    }

    fn read_bounded(path: &std::path::Path, maximum: usize) -> Result<Vec<u8>, String> {
        use std::io::Read;
        let mut file =
            std::fs::File::open(path).map_err(|_| "opening durable Node spool state failed")?;
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let read = file
                .read(&mut chunk)
                .map_err(|_| "reading durable Node spool state failed")?;
            if read == 0 {
                return Ok(bytes);
            }
            let next = bytes
                .len()
                .checked_add(read)
                .ok_or("durable Node spool state byte overflow")?;
            if next > maximum {
                return Err("durable Node spool state exceeds configured bound".into());
            }
            bytes.extend_from_slice(&chunk[..read]);
        }
    }
    fn acknowledged_through(&self, node_id: &str, run_id: &str) -> u64 {
        self.state
            .acknowledgements
            .iter()
            .find(|acknowledgement| {
                acknowledgement.node_id == node_id && acknowledgement.run_id == run_id
            })
            .map(|acknowledgement| acknowledgement.through)
            .unwrap_or(0)
    }
    fn validate(&self) -> Result<(), String> {
        if self.state.entries.len() > self.limits.max_entries {
            return Err("durable Node spool entry limit exceeded".into());
        }
        let mut bytes = 0usize;
        let mut previous = BTreeMap::<(String, String), u64>::new();
        if self.state.acknowledgements.len() > self.limits.max_entries {
            return Err("durable Node spool acknowledgement limit exceeded".into());
        }
        for acknowledgement in &self.state.acknowledgements {
            if !bounded_nonempty(&acknowledgement.node_id, MAX_NODE_ID_BYTES)
                || !bounded_nonempty(&acknowledgement.run_id, MAX_RUN_ID_BYTES)
                || acknowledgement.through == 0
                || acknowledgement.through > MAX_TRANSPORT_SEQUENCE
                || !self.state.entries.iter().any(|entry| {
                    entry.node_id == acknowledgement.node_id
                        && entry.run_id == acknowledgement.run_id
                })
            {
                return Err("durable Node spool acknowledgement is corrupt or stale".into());
            }
        }
        for entry in &self.state.entries {
            if !bounded_nonempty(&entry.node_id, MAX_NODE_ID_BYTES)
                || !bounded_nonempty(&entry.run_id, MAX_RUN_ID_BYTES)
                || entry.stream_sequence == 0
                || entry.stream_sequence > MAX_TRANSPORT_SEQUENCE
                || !valid_sha256(&entry.payload_sha256)
                || entry.collector_message.len() > self.limits.max_entry_bytes
                || tw_core::sha256_hex(&entry.collector_message) != entry.payload_sha256
            {
                return Err("durable Node spool entry is corrupt or invalid".into());
            }
            bytes = bytes
                .checked_add(entry.collector_message.len())
                .ok_or("durable Node spool byte overflow")?;
            if entry.stream_sequence <= self.acknowledged_through(&entry.node_id, &entry.run_id) {
                return Err("durable Node spool entry is already acknowledged".into());
            }
            if previous
                .insert(
                    (entry.node_id.clone(), entry.run_id.clone()),
                    entry.stream_sequence,
                )
                .is_some_and(|last| entry.stream_sequence <= last)
            {
                return Err("durable Node spool order is invalid".into());
            }
        }
        if bytes > self.limits.max_bytes {
            return Err("durable Node spool byte limit exceeded".into());
        }
        Ok(())
    }
    fn persist(&self) -> Result<(), String> {
        let bytes =
            serde_json::to_vec(&self.state).map_err(|_| "serializing durable Node spool failed")?;
        let maximum = Self::serialized_state_limit(self.limits)?;
        if bytes.len() > maximum {
            return Err("durable Node spool serialized state exceeds configured bound".into());
        }
        let temp = self.directory.join(DURABLE_NODE_SPOOL_TEMP_FILE);
        let path = self.directory.join(DURABLE_NODE_SPOOL_STATE_FILE);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temp)
            .map_err(|_| "creating durable Node spool temporary state failed")?;
        use std::io::Write;
        file.write_all(&bytes)
            .map_err(|_| "writing durable Node spool state failed")?;
        file.sync_all()
            .map_err(|_| "syncing durable Node spool state failed")?;
        std::fs::rename(temp, path).map_err(|_| "committing durable Node spool state failed")?;
        Ok(())
    }
    pub fn enqueue(&mut self, entry: DurableNodeSpoolEntry) -> Result<(), String> {
        let mut next = DurableNodeSpoolState {
            format_version: self.state.format_version,
            entries: self.state.entries.clone(),
            acknowledgements: self.state.acknowledgements.clone(),
        };
        next.entries.push(entry);
        let candidate = Self {
            directory: self.directory.clone(),
            limits: self.limits,
            state: next,
        };
        candidate.validate()?;
        candidate.persist()?;
        self.state = candidate.state;
        Ok(())
    }
    pub fn acknowledge(&mut self, node_id: &str, run_id: &str, through: u64) -> Result<(), String> {
        if !bounded_nonempty(node_id, MAX_NODE_ID_BYTES)
            || !bounded_nonempty(run_id, MAX_RUN_ID_BYTES)
            || through > MAX_TRANSPORT_SEQUENCE
        {
            return Err("invalid durable Node spool acknowledgement".into());
        }
        let old = self.acknowledged_through(node_id, run_id);
        if through < old {
            return Err("durable Node spool acknowledgement moved backwards".into());
        }
        let mut next = DurableNodeSpoolState {
            format_version: self.state.format_version,
            entries: self
                .state
                .entries
                .iter()
                .filter(|e| {
                    !(e.node_id == node_id && e.run_id == run_id && e.stream_sequence <= through)
                })
                .cloned()
                .collect(),
            acknowledgements: self.state.acknowledgements.clone(),
        };
        next.acknowledgements.retain(|acknowledgement| {
            acknowledgement.node_id != node_id || acknowledgement.run_id != run_id
        });
        if through > 0
            && next
                .entries
                .iter()
                .any(|entry| entry.node_id == node_id && entry.run_id == run_id)
        {
            if next.acknowledgements.len() >= self.limits.max_entries {
                return Err("durable Node spool acknowledgement limit exceeded".into());
            }
            next.acknowledgements.push(DurableNodeSpoolAcknowledgement {
                node_id: node_id.into(),
                run_id: run_id.into(),
                through,
            });
            next.acknowledgements.sort_by(|left, right| {
                (&left.node_id, &left.run_id).cmp(&(&right.node_id, &right.run_id))
            });
        }
        let candidate = Self {
            directory: self.directory.clone(),
            limits: self.limits,
            state: next,
        };
        candidate.validate()?;
        candidate.persist()?;
        self.state = candidate.state;
        Ok(())
    }
    pub fn entries(&self) -> &[DurableNodeSpoolEntry] {
        &self.state.entries
    }
}

pub const MAX_ADAPTER_LINE_BYTES: usize = 16 * 1024;
pub const MAX_ADAPTER_PATH_BYTES: usize = 4096;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FridaCaptureRequest {
    pub target: std::path::PathBuf,
    pub agent: std::path::PathBuf,
    pub target_sha256: String,
    pub run_id: String,
}
impl FridaCaptureRequest {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.target.as_os_str().is_empty()
            || self.agent.as_os_str().is_empty()
            || self.target.as_os_str().len() > MAX_ADAPTER_PATH_BYTES
            || self.agent.as_os_str().len() > MAX_ADAPTER_PATH_BYTES
            || !valid_sha256(&self.target_sha256)
            || !safe_path_segment(&self.run_id, MAX_RUN_ID_BYTES)
        {
            return Err("invalid bounded Frida capture request");
        }
        Ok(())
    }
    pub(crate) fn bridge_arguments(&self) -> Vec<String> {
        vec![
            "--target".into(),
            self.target.to_string_lossy().into_owned(),
            "--agent".into(),
            self.agent.to_string_lossy().into_owned(),
            "--sha256".into(),
            self.target_sha256.clone(),
            "--run-id".into(),
            self.run_id.clone(),
        ]
    }
}
pub trait CaptureAdapter {
    fn capture(&self, request: &FridaCaptureRequest) -> Result<Vec<Vec<u8>>, String>;
}
#[derive(Clone)]
pub struct PythonBridgeBackend {
    pub python: String,
    pub bridge: std::path::PathBuf,
}
#[derive(Clone)]
pub struct FridaAdapter {
    pub backend: PythonBridgeBackend,
}
impl CaptureAdapter for FridaAdapter {
    fn capture(&self, request: &FridaCaptureRequest) -> Result<Vec<Vec<u8>>, String> {
        let mut messages = Vec::new();
        self.capture_stream(request, |frame| {
            messages.push(frame.to_vec());
            Ok(())
        })
        .map_err(|failure| failure.to_string())?;
        Ok(messages)
    }
}

pub const EMBEDDED_HUB_LISTEN_ADDRESS: &str = "127.0.0.1:50051";
pub fn embedded_hub_address() -> std::net::SocketAddr {
    EMBEDDED_HUB_LISTEN_ADDRESS
        .parse()
        .expect("valid loopback embedded address")
}

pub fn persist_run(
    directory: impl AsRef<std::path::Path>,
    records: &[tw_core::TraceRecord],
    manifest: tw_core::RunManifest,
) -> Result<tw_core::RunManifest, tw_core::TraceError> {
    let mut writer = tw_core::TraceBundleWriter::create(directory)?;
    for record in records {
        writer.append(record)?;
    }
    writer.finish_with_completion(manifest.clone(), manifest.completed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubRunState {
    Created,
    Assigned,
    Accepted,
    Rejected,
    CaptureStarting,
    Capturing,
    DeliveryPending,
    CaptureEnded,
    CaptureFailed,
    CaptureInterrupted,
    CancelRequested,
    Cancelled,
    Active,
    Completed,
    Aborted,
}
pub fn transition_run(state: HubRunState, next: HubRunState) -> Result<HubRunState, &'static str> {
    if matches!(
        (state, next),
        (
            HubRunState::Created,
            HubRunState::Assigned
                | HubRunState::Cancelled
                | HubRunState::Active
                | HubRunState::Aborted
        ) | (
            HubRunState::Assigned,
            HubRunState::Accepted | HubRunState::Rejected | HubRunState::Cancelled
        ) | (HubRunState::Accepted, HubRunState::Cancelled)
            | (HubRunState::Accepted, HubRunState::CaptureStarting)
            | (HubRunState::CaptureStarting, HubRunState::Capturing)
            | (HubRunState::CaptureStarting, HubRunState::CaptureFailed)
            | (
                HubRunState::CaptureStarting,
                HubRunState::CaptureInterrupted
            )
            | (HubRunState::CaptureStarting, HubRunState::CancelRequested)
            | (HubRunState::Capturing, HubRunState::DeliveryPending)
            | (HubRunState::Capturing, HubRunState::CaptureEnded)
            | (HubRunState::Capturing, HubRunState::CaptureFailed)
            | (HubRunState::Capturing, HubRunState::CaptureInterrupted)
            | (HubRunState::Capturing, HubRunState::CancelRequested)
            | (HubRunState::DeliveryPending, HubRunState::CaptureEnded)
            | (HubRunState::DeliveryPending, HubRunState::CaptureFailed)
            | (
                HubRunState::DeliveryPending,
                HubRunState::CaptureInterrupted
            )
            | (HubRunState::DeliveryPending, HubRunState::CancelRequested)
            | (HubRunState::CaptureEnded, HubRunState::CaptureInterrupted)
            | (
                HubRunState::CancelRequested,
                HubRunState::Cancelled
                    | HubRunState::CaptureFailed
                    | HubRunState::CaptureInterrupted
            )
            | (
                HubRunState::Active,
                HubRunState::Completed | HubRunState::Aborted
            )
    ) {
        Ok(next)
    } else {
        Err("invalid Hub run transition")
    }
}

#[allow(clippy::result_large_err)]
pub fn bounded_event_batch_request(
    node_id: String,
    run_id: String,
    collector_messages: Vec<Vec<u8>>,
) -> Result<EventBatchRequest, tonic::Status> {
    let batch_bytes = collector_messages
        .iter()
        .try_fold(0usize, |total, message| {
            if message.len() > MAX_ADAPTER_LINE_BYTES {
                return None;
            }
            total.checked_add(message.len())
        });
    if !bounded_nonempty(&node_id, MAX_NODE_ID_BYTES)
        || !bounded_nonempty(&run_id, MAX_RUN_ID_BYTES)
        || collector_messages.len() > MAX_EVENT_BATCH_MESSAGES
        || !matches!(batch_bytes, Some(total) if total <= MAX_EVENT_BATCH_BYTES)
    {
        return Err(tonic::Status::invalid_argument(
            "invalid bounded provisional event batch",
        ));
    }
    Ok(EventBatchRequest {
        protocol_version: HUB_NODE_PROTOCOL_VERSION,
        node_id,
        run_id,
        collector_messages,
    })
}

pub fn bounded_collector_batches(messages: Vec<Vec<u8>>) -> Result<Vec<Vec<Vec<u8>>>, String> {
    let mut batches = Vec::new();
    let mut current = Vec::new();
    let mut bytes = 0usize;
    for message in messages {
        if message.len() > MAX_ADAPTER_LINE_BYTES {
            return Err("bridge collector line exceeds adapter bound".into());
        }
        if !current.is_empty()
            && (current.len() == MAX_EVENT_BATCH_MESSAGES
                || bytes + message.len() > MAX_EVENT_BATCH_BYTES)
        {
            batches.push(std::mem::take(&mut current));
            bytes = 0;
        }
        bytes += message.len();
        current.push(message);
    }
    if !current.is_empty() {
        batches.push(current);
    }
    Ok(batches)
}

#[allow(clippy::result_large_err)]
pub async fn forward_adapter_capture<A: CaptureAdapter>(
    adapter: &A,
    request: &FridaCaptureRequest,
    endpoint: String,
    node_id: String,
) -> Result<u32, String> {
    request.validate().map_err(str::to_owned)?;
    let messages = adapter.capture(request)?;
    let mut accepted = 0u32;
    for batch in bounded_collector_batches(messages)? {
        let response = submit_event_batch_client(
            endpoint.clone(),
            node_id.clone(),
            request.run_id.clone(),
            batch,
        )
        .await
        .map_err(|e| e.to_string())?;
        accepted = accepted.saturating_add(response.accepted_messages);
    }
    Ok(accepted)
}
#[allow(clippy::result_large_err)]
pub async fn flush_offline_spool(
    spool: &mut OfflineSpool,
    endpoint: String,
    node_id: String,
    run_id: String,
) -> Result<u32, String> {
    let mut accepted = 0u32;
    while let Some(batch) = spool.pop() {
        match submit_event_batch_client(
            endpoint.clone(),
            node_id.clone(),
            run_id.clone(),
            batch.clone(),
        )
        .await
        {
            Ok(response) => accepted = accepted.saturating_add(response.accepted_messages),
            Err(error) => {
                spool.restore_front(batch);
                return Err(error.to_string());
            }
        }
    }
    Ok(accepted)
}
#[allow(clippy::result_large_err)]
pub async fn submit_event_batch_client(
    endpoint: String,
    node_id: String,
    run_id: String,
    collector_messages: Vec<Vec<u8>>,
) -> Result<EventBatchResponse, tonic::Status> {
    let request = bounded_event_batch_request(node_id, run_id, collector_messages)?;
    let mut client = protocol::node_registry_client::NodeRegistryClient::connect(endpoint)
        .await
        .map_err(|error| tonic::Status::unavailable(error.to_string()))?;
    Ok(client.submit_event_batch(request).await?.into_inner())
}
#[allow(clippy::result_large_err)]
async fn resume_run_with_client(
    client: &mut protocol::node_registry_client::NodeRegistryClient<Channel>,
    node_id: String,
    run_id: String,
    node_session_id: String,
    local_through_sequence: u64,
) -> Result<ResumeRunResponse, tonic::Status> {
    if !bounded_nonempty(&node_id, MAX_NODE_ID_BYTES)
        || !bounded_nonempty(&run_id, MAX_RUN_ID_BYTES)
        || !bounded_nonempty(&node_session_id, MAX_NODE_SESSION_ID_BYTES)
        || local_through_sequence > MAX_TRANSPORT_SEQUENCE
    {
        return Err(tonic::Status::invalid_argument(
            "invalid bounded run resume request",
        ));
    }
    Ok(client
        .resume_run(ResumeRunRequest {
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            node_id,
            run_id,
            node_session_id,
            local_through_sequence,
        })
        .await?
        .into_inner())
}

#[allow(clippy::result_large_err)]
pub async fn resume_run_client(
    endpoint: String,
    node_id: String,
    run_id: String,
    node_session_id: String,
    local_through_sequence: u64,
) -> Result<ResumeRunResponse, tonic::Status> {
    let mut client = protocol::node_registry_client::NodeRegistryClient::connect(endpoint)
        .await
        .map_err(|error| tonic::Status::unavailable(error.to_string()))?;
    resume_run_with_client(
        &mut client,
        node_id,
        run_id,
        node_session_id,
        local_through_sequence,
    )
    .await
}

/// Resumes a Node delivery stream through the existing authenticated mTLS
/// transport. This is the same bounded protobuf request as the plaintext
/// helper, but never falls back to plaintext.
#[allow(clippy::result_large_err)]
pub async fn resume_run_mtls_client(
    endpoint: String,
    config: &MtlsNodeTransportConfig,
    node_id: String,
    run_id: String,
    node_session_id: String,
    local_through_sequence: u64,
) -> Result<ResumeRunResponse, tonic::Status> {
    let mut client = connect_mtls_node_registry_client(endpoint, config).await?;
    resume_run_with_client(
        &mut client,
        node_id,
        run_id,
        node_session_id,
        local_through_sequence,
    )
    .await
}

#[allow(clippy::result_large_err)]
async fn submit_sequenced_spool_entry_with_client(
    client: &mut protocol::node_registry_client::NodeRegistryClient<Channel>,
    entry: &DurableNodeSpoolEntry,
) -> Result<SequencedEventBatchResponse, tonic::Status> {
    if !bounded_nonempty(&entry.node_id, MAX_NODE_ID_BYTES)
        || !bounded_nonempty(&entry.run_id, MAX_RUN_ID_BYTES)
        || entry.stream_sequence == 0
        || entry.stream_sequence > MAX_TRANSPORT_SEQUENCE
        || entry.collector_message.len() > MAX_ADAPTER_LINE_BYTES
        || !valid_sha256(&entry.payload_sha256)
        || tw_core::sha256_hex(&entry.collector_message) != entry.payload_sha256
    {
        return Err(tonic::Status::invalid_argument(
            "invalid bounded durable spool delivery",
        ));
    }
    Ok(client
        .submit_sequenced_event_batch(SequencedEventBatchRequest {
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            node_id: entry.node_id.clone(),
            run_id: entry.run_id.clone(),
            deliveries: vec![SequencedCollectorMessage {
                stream_sequence: entry.stream_sequence,
                collector_message: entry.collector_message.clone(),
                payload_sha256: entry.payload_sha256.clone(),
            }],
        })
        .await?
        .into_inner())
}

#[allow(clippy::result_large_err)]
pub async fn submit_sequenced_spool_entry_client(
    endpoint: String,
    entry: &DurableNodeSpoolEntry,
) -> Result<SequencedEventBatchResponse, tonic::Status> {
    let mut client = protocol::node_registry_client::NodeRegistryClient::connect(endpoint)
        .await
        .map_err(|error| tonic::Status::unavailable(error.to_string()))?;
    submit_sequenced_spool_entry_with_client(&mut client, entry).await
}

/// Delivers one durable Node-spool entry through the existing authenticated
/// mTLS transport. The payload and transport identity are validated exactly as
/// in the normal sequenced-delivery helper.
#[allow(clippy::result_large_err)]
pub async fn submit_sequenced_spool_entry_mtls_client(
    endpoint: String,
    config: &MtlsNodeTransportConfig,
    entry: &DurableNodeSpoolEntry,
) -> Result<SequencedEventBatchResponse, tonic::Status> {
    let mut client = connect_mtls_node_registry_client(endpoint, config).await?;
    submit_sequenced_spool_entry_with_client(&mut client, entry).await
}

fn validate_resume_response(
    response: &ResumeRunResponse,
    entry: &DurableNodeSpoolEntry,
) -> Result<(), String> {
    if response.accepted_protocol_version != HUB_NODE_PROTOCOL_VERSION
        || response.node_id != entry.node_id
        || response.run_id != entry.run_id
        || response.last_contiguous_accepted_sequence > MAX_TRANSPORT_SEQUENCE
        || response.next_expected_sequence
            != response.last_contiguous_accepted_sequence.saturating_add(1)
    {
        return Err("invalid Hub resume response for durable Node spool".into());
    }
    Ok(())
}

fn validate_delivery_response(
    response: &SequencedEventBatchResponse,
    entry: &DurableNodeSpoolEntry,
) -> Result<(), String> {
    if response.accepted_protocol_version != HUB_NODE_PROTOCOL_VERSION
        || response.through_sequence > MAX_TRANSPORT_SEQUENCE
        || response.last_contiguous_accepted_sequence != response.through_sequence
        || response.next_expected_sequence != response.through_sequence.saturating_add(1)
        || !matches!(
            response.result,
            value if value == DeliveryResult::Accepted as i32
                || value == DeliveryResult::Duplicate as i32
                || value == DeliveryResult::Gap as i32
        )
    {
        return Err("invalid Hub delivery response for durable Node spool".into());
    }
    if response.result != DeliveryResult::Gap as i32
        && response.through_sequence < entry.stream_sequence
    {
        return Err("Hub delivery response did not acknowledge the retained sequence".into());
    }
    Ok(())
}

/// Replays one retained FIFO entry at a time through the established sequenced
/// gRPC path. An entry is retired only after a Hub cumulative ACK has been
/// durably recorded in the Node spool. Transport failure leaves it untouched.
pub async fn flush_durable_node_spool(
    spool: &mut DurableNodeSpool,
    endpoint: String,
    node_session_id: String,
) -> Result<u32, String> {
    let mut accepted = 0u32;
    while let Some(entry) = spool.entries().first().cloned() {
        let resume = resume_run_client(
            endpoint.clone(),
            entry.node_id.clone(),
            entry.run_id.clone(),
            node_session_id.clone(),
            0,
        )
        .await
        .map_err(|error| error.to_string())?;
        validate_resume_response(&resume, &entry)?;
        spool.acknowledge(
            &entry.node_id,
            &entry.run_id,
            resume.last_contiguous_accepted_sequence,
        )?;
        if !spool.entries().iter().any(|candidate| {
            candidate.node_id == entry.node_id
                && candidate.run_id == entry.run_id
                && candidate.stream_sequence == entry.stream_sequence
        }) {
            continue;
        }
        let response = submit_sequenced_spool_entry_client(endpoint.clone(), &entry)
            .await
            .map_err(|error| error.to_string())?;
        validate_delivery_response(&response, &entry)?;
        spool.acknowledge(&entry.node_id, &entry.run_id, response.through_sequence)?;
        if response.result == DeliveryResult::Gap as i32 {
            return Err("Hub reported a delivery gap while replaying durable Node spool".into());
        }
        accepted = accepted.saturating_add(response.accepted_messages);
    }
    Ok(accepted)
}

/// Replays durable Node-spool entries through the existing mTLS transport.
/// Resume and delivery both authenticate each new disposable connection; an
/// entry remains retained until the existing durable acknowledgement operation
/// succeeds.
pub async fn flush_durable_node_spool_mtls(
    spool: &mut DurableNodeSpool,
    endpoint: String,
    config: &MtlsNodeTransportConfig,
    node_session_id: String,
) -> Result<u32, String> {
    let mut accepted = 0u32;
    while let Some(entry) = spool.entries().first().cloned() {
        let resume = resume_run_mtls_client(
            endpoint.clone(),
            config,
            entry.node_id.clone(),
            entry.run_id.clone(),
            node_session_id.clone(),
            0,
        )
        .await
        .map_err(|error| error.to_string())?;
        validate_resume_response(&resume, &entry)?;
        spool.acknowledge(
            &entry.node_id,
            &entry.run_id,
            resume.last_contiguous_accepted_sequence,
        )?;
        if !spool.entries().iter().any(|candidate| {
            candidate.node_id == entry.node_id
                && candidate.run_id == entry.run_id
                && candidate.stream_sequence == entry.stream_sequence
        }) {
            continue;
        }
        let response = submit_sequenced_spool_entry_mtls_client(endpoint.clone(), config, &entry)
            .await
            .map_err(|error| error.to_string())?;
        validate_delivery_response(&response, &entry)?;
        spool.acknowledge(&entry.node_id, &entry.run_id, response.through_sequence)?;
        if response.result == DeliveryResult::Gap as i32 {
            return Err("Hub reported a delivery gap while replaying durable Node spool".into());
        }
        accepted = accepted.saturating_add(response.accepted_messages);
    }
    Ok(accepted)
}

#[allow(clippy::result_large_err)]
pub async fn finalize_run_client(
    endpoint: String,
    node_id: String,
    run_id: String,
    created_at: String,
    target_path: String,
    target_sha256: String,
) -> Result<FinalizeRunResponse, tonic::Status> {
    if !safe_path_segment(&node_id, MAX_NODE_ID_BYTES)
        || !safe_path_segment(&run_id, MAX_RUN_ID_BYTES)
        || !bounded_nonempty(&created_at, 128)
        || !bounded_nonempty(&target_path, 4096)
        || !valid_sha256(&target_sha256)
    {
        return Err(tonic::Status::invalid_argument(
            "invalid bounded run finalization metadata",
        ));
    }
    let mut client = protocol::node_registry_client::NodeRegistryClient::connect(endpoint)
        .await
        .map_err(|error| tonic::Status::unavailable(error.to_string()))?;
    Ok(client
        .finalize_run(FinalizeRunRequest {
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            node_id,
            run_id,
            created_at,
            target_path,
            target_sha256,
        })
        .await?
        .into_inner())
}
#[allow(clippy::result_large_err)]
pub async fn heartbeat_client(
    endpoint: String,
    node_id: String,
) -> Result<HeartbeatResponse, tonic::Status> {
    if !bounded_nonempty(&node_id, MAX_NODE_ID_BYTES) {
        return Err(tonic::Status::invalid_argument("invalid Node heartbeat"));
    }
    let mut client = protocol::node_registry_client::NodeRegistryClient::connect(endpoint)
        .await
        .map_err(|error| tonic::Status::unavailable(error.to_string()))?;
    Ok(client
        .heartbeat(HeartbeatRequest {
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            node_id,
        })
        .await?
        .into_inner())
}
#[allow(clippy::result_large_err)]
pub async fn query_verified_static_mappings_client(
    endpoint: String,
    node_id: String,
    run_id: String,
    module_id: String,
    rva: u64,
) -> Result<QueryVerifiedStaticMappingsResponse, tonic::Status> {
    if !safe_path_segment(&node_id, MAX_NODE_ID_BYTES)
        || !safe_path_segment(&run_id, MAX_RUN_ID_BYTES)
        || !bounded_nonempty(&module_id, MAX_QUERY_MODULE_ID_BYTES)
    {
        return Err(tonic::Status::invalid_argument(
            "invalid bounded mapping query",
        ));
    }
    let mut client = protocol::node_registry_client::NodeRegistryClient::connect(endpoint)
        .await
        .map_err(|error| tonic::Status::unavailable(error.to_string()))?;
    Ok(client
        .query_verified_static_mappings(QueryVerifiedStaticMappingsRequest {
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            node_id,
            run_id,
            module_id,
            rva,
        })
        .await?
        .into_inner())
}

#[allow(clippy::result_large_err)]
pub async fn register_node_client(
    endpoint: String,
    node_id: String,
    node_version: String,
    platform: String,
    architecture: String,
) -> Result<RegisterNodeResponse, tonic::Status> {
    let mut client = protocol::node_registry_client::NodeRegistryClient::connect(endpoint)
        .await
        .map_err(|error| tonic::Status::unavailable(error.to_string()))?;
    let response = client
        .register_node(RegisterNodeRequest {
            supported_run_control_versions: CURRENT_RUN_CONTROL_VERSION_OFFERS.to_vec(),
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            node_id,
            node_version,
            platform,
            architecture,
            capture_adapters: Vec::new(),
            capture_capabilities: Vec::new(),
            environment_capabilities: Vec::new(),
        })
        .await?
        .into_inner();
    validate_registration_run_control_selection(
        response.selected_run_control_version,
        CURRENT_RUN_CONTROL_VERSION_OFFERS,
    )?;
    Ok(response)
}
#[allow(clippy::result_large_err)]
pub async fn negotiate_run_recipe_client(
    endpoint: String,
    node_id: String,
    recipe: tw_core::AnalysisRecipe,
) -> Result<NegotiateRunRecipeResponse, tonic::Status> {
    if !bounded_nonempty(&node_id, MAX_NODE_ID_BYTES)
        || !bounded_nonempty(&recipe.target, MAX_RECIPE_TARGET_BYTES)
        || recipe.requested_capabilities.len() > MAX_NODE_CAPABILITIES
        || recipe
            .requested_capabilities
            .iter()
            .any(|capability| !bounded_nonempty(capability, MAX_CAPABILITY_NAME_BYTES))
        || recipe.string_bytes > MAX_RECIPE_STRING_BYTES
        || recipe.memory_bytes > MAX_RECIPE_MEMORY_BYTES
        || recipe.stack_frames > MAX_RECIPE_STACK_FRAMES
        || recipe.timeout_seconds > MAX_RECIPE_TIMEOUT_SECONDS
    {
        return Err(tonic::Status::invalid_argument(
            "invalid bounded run recipe negotiation",
        ));
    }
    let mut client = protocol::node_registry_client::NodeRegistryClient::connect(endpoint)
        .await
        .map_err(|error| tonic::Status::unavailable(error.to_string()))?;
    Ok(client
        .negotiate_run_recipe(NegotiateRunRecipeRequest {
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            node_id,
            target: recipe.target,
            requested_capabilities: recipe.requested_capabilities,
            string_bytes: recipe.string_bytes,
            memory_bytes: recipe.memory_bytes,
            stack_frames: recipe.stack_frames,
            timeout_seconds: recipe.timeout_seconds,
        })
        .await?
        .into_inner())
}

#[allow(clippy::result_large_err)]
pub async fn register_node_capability_model_client(
    endpoint: String,
    node_version: String,
    model: &tw_core::NodeCapabilityModel,
) -> Result<RegisterNodeResponse, tonic::Status> {
    model
        .validate()
        .map_err(|_| tonic::Status::invalid_argument("invalid Node capability model"))?;
    let mut client = protocol::node_registry_client::NodeRegistryClient::connect(endpoint)
        .await
        .map_err(|error| tonic::Status::unavailable(error.to_string()))?;
    let response = client
        .register_node(RegisterNodeRequest {
            supported_run_control_versions: CURRENT_RUN_CONTROL_VERSION_OFFERS.to_vec(),
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            node_id: model.node_id.0.clone(),
            node_version,
            platform: match model.platform {
                tw_core::NodePlatform::Windows => "windows",
                tw_core::NodePlatform::Linux => "linux",
                tw_core::NodePlatform::Macos => "macos",
                tw_core::NodePlatform::Android => "android",
                tw_core::NodePlatform::Ios => "ios",
                tw_core::NodePlatform::Other => "other",
            }
            .into(),
            architecture: model.architecture.clone(),
            capture_adapters: model.adapters.iter().map(proto_capture_adapter).collect(),
            capture_capabilities: model
                .capture_capabilities
                .iter()
                .map(proto_capability)
                .collect(),
            environment_capabilities: model
                .environment_capabilities
                .iter()
                .map(proto_capability)
                .collect(),
        })
        .await?
        .into_inner();
    validate_registration_run_control_selection(
        response.selected_run_control_version,
        CURRENT_RUN_CONTROL_VERSION_OFFERS,
    )?;
    Ok(response)
}

#[derive(Clone, Copy)]
enum ManagedHubStartupStage {
    ProvisioningStateLoad,
    DeliveryRecovery,
    #[cfg(unix)]
    AnalystSocketBind,
}

#[derive(Clone, Copy)]
enum ManagedHubStartupProgress {
    Started,
    Completed,
    Failed,
}

impl ManagedHubStartupStage {
    fn marker(self, progress: ManagedHubStartupProgress) -> &'static str {
        use ManagedHubStartupProgress::{Completed, Failed, Started};
        match (self, progress) {
            (Self::ProvisioningStateLoad, Started) => {
                "managed_hub_startup provisioning_state_load started"
            }
            (Self::ProvisioningStateLoad, Completed) => {
                "managed_hub_startup provisioning_state_load completed"
            }
            (Self::ProvisioningStateLoad, Failed) => {
                "managed_hub_startup provisioning_state_load failed"
            }
            (Self::DeliveryRecovery, Started) => "managed_hub_startup delivery_recovery started",
            (Self::DeliveryRecovery, Completed) => {
                "managed_hub_startup delivery_recovery completed"
            }
            (Self::DeliveryRecovery, Failed) => "managed_hub_startup delivery_recovery failed",
            #[cfg(unix)]
            (Self::AnalystSocketBind, Started) => "managed_hub_startup analyst_socket_bind started",
            #[cfg(unix)]
            (Self::AnalystSocketBind, Completed) => {
                "managed_hub_startup analyst_socket_bind completed"
            }
            #[cfg(unix)]
            (Self::AnalystSocketBind, Failed) => "managed_hub_startup analyst_socket_bind failed",
        }
    }

    fn emit(self, progress: ManagedHubStartupProgress) {
        use std::io::Write;
        // Diagnostics must not turn a stderr write failure into a startup failure.
        let _ = writeln!(std::io::stderr().lock(), "{}", self.marker(progress));
    }

    fn started(self) {
        self.emit(ManagedHubStartupProgress::Started);
    }

    fn finish<T, E>(self, result: Result<T, E>) -> Result<T, E> {
        let progress = if result.is_ok() {
            ManagedHubStartupProgress::Completed
        } else {
            ManagedHubStartupProgress::Failed
        };
        self.emit(progress);
        result
    }
}

/// Runs a managed Hub as the single owner of provisioning state, live issued
/// trust, and the protected local enrollment control endpoint.
pub async fn serve_managed_hub_with_owner(
    address: std::net::SocketAddr,
    service: HubService,
    config: MtlsHubTransportConfig,
    config_path: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    serve_managed_hub_with_owner_until(
        address,
        service,
        config,
        config_path,
        tokio::signal::ctrl_c(),
    )
    .await
}

async fn serve_managed_hub_with_owner_until<F>(
    address: std::net::SocketAddr,
    service: HubService,
    config: MtlsHubTransportConfig,
    config_path: &std::path::Path,
    shutdown: F,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    F: std::future::Future<Output = std::io::Result<()>> + Send,
{
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let now = i64::try_from(now).map_err(std::io::Error::other)?;
    ManagedHubStartupStage::ProvisioningStateLoad.started();
    let (owner, service) = ManagedHubStartupStage::ProvisioningStateLoad.finish((|| {
        let owner = std::sync::Arc::new(
            enrollment_invitation::HubProvisioningOwner::acquire_with_preflight(
                config_path,
                now,
                |run_state_path, hub_id| {
                    #[cfg(unix)]
                    enrollment_control::ensure_private_directory(
                        run_state_path
                            .parent()
                            .ok_or("Hub Run state path has no parent")?,
                    )?;
                    hub_run_control::validate_startup_store(run_state_path, hub_id)
                },
            )
            .map_err(std::io::Error::other)?,
        );
        hub_run_control::load(&owner).map_err(std::io::Error::other)?;
        let service = service
            .with_run_control_owner(owner.clone())
            .map_err(std::io::Error::other)?;
        Ok::<_, std::io::Error>((owner, service))
    })())?;
    // Recover the durable managed evidence and initialize the read-side index
    // before exposing the protected analyst socket.  The analyst listener and
    // Node transport share these Arc-backed maps, but only this owner path
    // performs the single authoritative recovery pass.
    let mut service = service;
    ManagedHubStartupStage::DeliveryRecovery.started();
    ManagedHubStartupStage::DeliveryRecovery.finish(service.prepare_delivery_state_writer())?;
    let bindings = owner.live_bindings();
    #[cfg(unix)]
    {
        // Bind the analyst endpoint before starting either managed transport.
        // A protection/path failure must abort startup rather than silently
        // running an authenticated Node-only service without the boundary.
        ManagedHubStartupStage::AnalystSocketBind.started();
        let analyst_listener = ManagedHubStartupStage::AnalystSocketBind
            .finish(analyst_query::bind_analyst_listener(&owner).await)
            .map_err(std::io::Error::other)?;
        let control_owner = owner.clone();
        let control_service = service.clone();
        tokio::select! {
            result = enrollment_control::serve_owner_with_service(control_owner, Some(control_service)) => {
                result.map_err(std::io::Error::other).map_err(Into::into)
            }
            result = analyst_query::serve_analyst_listener_with_service(analyst_listener, Some(service.clone())) => {
                result.map_err(std::io::Error::other).map_err(Into::into)
            }
            result = serve_mtls_with_live_auth_bindings(address, service, config, bindings) => result,
            signal_result = shutdown => {
                signal_result.map_err(|error| -> Box<dyn std::error::Error + Send + Sync> {
                    Box::new(error)
                })
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (address, service, config, bindings, owner, shutdown);
        Err(
            std::io::Error::other("managed analyst control requires Unix peer authentication")
                .into(),
        )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, SanType};
    use tokio::time::{sleep, timeout};
    use tower::ServiceExt;
    #[test]
    fn managed_hub_startup_markers_are_fixed_secret_free_vocabulary() {
        use ManagedHubStartupProgress::{Completed, Failed, Started};
        use ManagedHubStartupStage::{DeliveryRecovery, ProvisioningStateLoad};
        let expected = [
            (ProvisioningStateLoad, "provisioning_state_load"),
            (DeliveryRecovery, "delivery_recovery"),
            #[cfg(unix)]
            (
                ManagedHubStartupStage::AnalystSocketBind,
                "analyst_socket_bind",
            ),
        ];
        for (stage, name) in expected {
            for (progress, status) in [
                (Started, "started"),
                (Completed, "completed"),
                (Failed, "failed"),
            ] {
                let marker: &'static str = stage.marker(progress);
                assert_eq!(marker, format!("managed_hub_startup {name} {status}"));
                assert_eq!(marker.split_whitespace().count(), 3);
                assert!(!marker.contains(['\n', '\r']));
            }
        }
    }

    #[test]
    fn managed_hub_startup_result_preserves_caller_data_without_formatting_it() {
        // This type deliberately has no Display/Debug implementation: diagnostics
        // cannot inspect or format the caller's result or error.
        struct CallerData(&'static str);
        let error = CallerData("private caller error /secret/config token=hidden");
        let result = ManagedHubStartupStage::ProvisioningStateLoad.finish::<(), _>(Err(error));
        match result {
            Err(original) => assert_eq!(
                original.0,
                "private caller error /secret/config token=hidden"
            ),
            Ok(()) => panic!("startup error was not preserved"),
        }
        let value = CallerData("private caller success");
        let result = ManagedHubStartupStage::DeliveryRecovery.finish::<_, ()>(Ok(value));
        match result {
            Ok(original) => assert_eq!(original.0, "private caller success"),
            Err(()) => panic!("startup success was not preserved"),
        }
    }

    const SMOKE_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
    const SMOKE_READ_LIMIT: usize = 1024 * 1024;

    // Synthetic proposal qualification only; these values are not production
    // offers, persisted profile values, or an active fence.
    const PROPOSAL_CONTROL_VERSION: u32 = 2;
    const PROPOSAL_HUB_STORE_SCHEMA: u32 = 3;
    const PROPOSAL_NODE_CACHE_SCHEMA: u32 = 2;
    const PROPOSAL_POLICY_ID: &str = "proposal-only-capacity-policy";
    const PROPOSAL_HUB_ID: &str = "proposal-only-hub";

    #[derive(Clone, Copy)]
    struct ProposalEnvelope {
        state: &'static str,
        policy_id: &'static str,
        control_version: u32,
        schema_version: u32,
        hub_id: &'static str,
    }

    fn proposal_hub() -> ProposalEnvelope {
        ProposalEnvelope {
            state: "active",
            policy_id: PROPOSAL_POLICY_ID,
            control_version: PROPOSAL_CONTROL_VERSION,
            schema_version: PROPOSAL_HUB_STORE_SCHEMA,
            hub_id: PROPOSAL_HUB_ID,
        }
    }

    fn proposal_node() -> ProposalEnvelope {
        ProposalEnvelope {
            state: "active",
            policy_id: PROPOSAL_POLICY_ID,
            control_version: PROPOSAL_CONTROL_VERSION,
            schema_version: PROPOSAL_NODE_CACHE_SCHEMA,
            hub_id: PROPOSAL_HUB_ID,
        }
    }

    fn proposal_preflight(
        hub: ProposalEnvelope,
        node_cache: ProposalEnvelope,
        readiness: impl FnOnce(),
    ) -> Result<(), &'static str> {
        if hub.state != "active" || node_cache.state != "active" {
            return Err("proposal profile is not active");
        }
        if hub.policy_id != PROPOSAL_POLICY_ID || node_cache.policy_id != PROPOSAL_POLICY_ID {
            return Err("proposal profile is unknown or mismatched");
        }
        if hub.control_version != PROPOSAL_CONTROL_VERSION
            || node_cache.control_version != PROPOSAL_CONTROL_VERSION
        {
            return Err("proposal control version is mismatched");
        }
        if hub.schema_version != PROPOSAL_HUB_STORE_SCHEMA
            || node_cache.schema_version != PROPOSAL_NODE_CACHE_SCHEMA
        {
            return Err("proposal schema is mismatched");
        }
        if hub.hub_id != PROPOSAL_HUB_ID
            || node_cache.hub_id != PROPOSAL_HUB_ID
            || hub.hub_id != node_cache.hub_id
        {
            return Err("proposal Hub binding is mismatched");
        }
        readiness();
        Ok(())
    }

    #[allow(clippy::result_large_err)]
    fn proposal_selection_preflight(
        offered: &[u32],
        known_supported_versions: &[u32],
        eligible: impl FnOnce(u32),
    ) -> Result<(), tonic::Status> {
        let selected = select_registration_run_control_version_for_required(
            offered,
            PROPOSAL_CONTROL_VERSION,
            known_supported_versions,
        )?;
        eligible(selected);
        Ok(())
    }

    mod delivery_capacity_qualification {
        include!("delivery_capacity_qualification_tests.rs");
    }

    mod analyst_query_tests {
        include!("analyst_query_tests.rs");
    }

    mod mtls_expiry_tests {
        include!("mtls_expiry_tests.rs");
    }

    #[cfg(unix)]
    mod disable_history_tests {
        include!("disable_history_tests.rs");
    }

    fn test_mtls_configs(node_id: &str) -> (MtlsHubTransportConfig, MtlsNodeTransportConfig) {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();

        let server_key = KeyPair::generate().unwrap();
        let server = CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .signed_by(&server_key, &ca, &ca_key)
            .unwrap();

        let node_key = KeyPair::generate().unwrap();
        let node = CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .signed_by(&node_key, &ca, &ca_key)
            .unwrap();
        let mut bindings = BTreeMap::new();
        bindings.insert(tw_core::sha256_hex(node.der().as_ref()), node_id.into());
        (
            MtlsHubTransportConfig {
                server_certificate_pem: server.pem().into_bytes(),
                server_private_key_pem: server_key.serialize_pem().into_bytes(),
                trusted_node_ca_pem: ca.pem().into_bytes(),
                node_certificate_sha256: bindings,
            },
            MtlsNodeTransportConfig {
                hub_ca_pem: ca.pem().into_bytes(),
                node_certificate_pem: node.pem().into_bytes(),
                node_private_key_pem: node_key.serialize_pem().into_bytes(),
                expected_server_name: "localhost".into(),
                managed_identity: None,
            },
        )
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn managed_hub_shutdown_drops_owner_and_analyst_socket_guards() {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};

        let root = std::env::temp_dir().join(format!(
            "tw-hub-graceful-shutdown-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config_path = root.join("hub.json");
        let probe = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = probe.local_addr().unwrap();
        let enrollment_probe = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let enrollment_address = enrollment_probe.local_addr().unwrap();
        assert_ne!(address.port(), enrollment_address.port());
        drop(enrollment_probe);
        drop(probe);
        let mut init = managed_pki::HubInitOptions::loopback(config_path.clone());
        init.listen_address = address;
        init.enrollment_listen_address = Some(enrollment_address);
        managed_pki::initialize_hub(&init, "test-secret-passphrase").unwrap();
        let bootstrap = managed_pki::enrollment_bootstrap_info(&config_path).unwrap();
        let owner_socket = bootstrap.paths.operator_socket;
        let analyst_socket = bootstrap
            .paths
            .operator_control_directory
            .join(analyst_query::ANALYST_SOCKET_DIRECTORY)
            .join(analyst_query::ANALYST_SOCKET_NAME);
        let (mut tls_config, _) = test_mtls_configs("shutdown-test-node");
        tls_config.node_certificate_sha256.clear();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let shutdown = async move {
            shutdown_rx
                .await
                .map_err(|_| std::io::Error::other("test shutdown sender dropped"))?;
            Ok(())
        };
        let server_config_path = config_path.clone();
        let server = tokio::spawn(async move {
            serve_managed_hub_with_owner_until(
                address,
                HubService::default(),
                tls_config,
                &server_config_path,
                shutdown,
            )
            .await
        });
        timeout(std::time::Duration::from_secs(3), async {
            loop {
                if owner_socket.exists() && analyst_socket.exists() {
                    break;
                }
                sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("managed owner and analyst listeners did not bind");
        for socket in [&owner_socket, &analyst_socket] {
            let metadata = std::fs::symlink_metadata(socket).unwrap();
            assert!(metadata.file_type().is_socket());
            assert_eq!(metadata.permissions().mode() & 0o077, 0);
        }

        shutdown_tx.send(()).unwrap();
        let result = timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("managed Hub did not unwind after shutdown")
            .unwrap();
        assert!(
            result.is_ok(),
            "managed Hub shutdown returned an error: {result:?}"
        );
        assert!(
            !owner_socket.exists(),
            "owner socket guard did not remove its socket"
        );
        assert!(
            !analyst_socket.exists(),
            "analyst socket guard did not remove its socket"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    async fn wait_for_loopback_listener(address: std::net::SocketAddr) -> Result<(), String> {
        let deadline = std::time::Instant::now() + SMOKE_IO_TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(format!("timed out waiting for listener {address}"));
            }
            let attempt = timeout(
                remaining.min(std::time::Duration::from_millis(250)),
                tokio::net::TcpStream::connect(address),
            )
            .await;
            if let Ok(Ok(stream)) = attempt {
                drop(stream);
                return Ok(());
            }
            sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    #[test]
    fn product_zero_call_success_requires_module_lifecycle_but_legacy_still_requires_calls() {
        let plan = tw_core::EffectiveCapturePlan {
            requested_capabilities: vec!["calls.selected".into(), "modules.lifecycle".into()],
            enabled_capabilities: vec!["calls.selected".into(), "modules.lifecycle".into()],
            unavailable_capabilities: Vec::new(),
            string_bytes: 1,
            memory_bytes: 1,
            stack_frames: 1,
            timeout_seconds: 1,
            capture_truth: None,
        };
        let module = tw_core::ModuleInfo {
            module_id: "main".into(),
            name: "fixture".into(),
            path: "/node/fixture".into(),
            base_address: tw_core::HexAddress(0x400000),
            size: 4096,
            sha256: Some("a".repeat(64)),
        };
        let lifecycle = tw_core::TraceRecord::Lifecycle(tw_core::LifecycleObservation {
            schema_version: 1,
            event_id: tw_core::EventId("event-1".into()),
            evidence_id: tw_core::EvidenceId("evidence-1".into()),
            run_id: "run-product".into(),
            sequence: 1,
            observed_at: "2026-10-08T00:00:00Z".into(),
            source: tw_core::ObservationSource {
                backend: "frida".into(),
                agent_version: "sensor".into(),
                protocol_version: 1,
            },
            data: Box::new(tw_core::LifecycleData::ModuleLoaded {
                process_id: 7,
                module_instance_id: "main-instance".into(),
                module,
            }),
        });
        assert!(managed_capture_evidence_present(
            std::slice::from_ref(&lifecycle),
            &plan,
            true
        ));
        assert!(!managed_capture_evidence_present(
            std::slice::from_ref(&lifecycle),
            &plan,
            false
        ));
        assert!(!managed_capture_evidence_present(&[], &plan, true));
    }

    #[test]
    fn product_terminal_proof_round_trips_over_typed_protobuf_and_generic_v1_stays_empty() {
        use tw_core as c;
        let proof = c::ManagedProductCaptureProof {
            schema_version: c::ManagedProductCaptureProof::VERSION,
            target_binding: c::ManagedProductTargetBindingProof {
                pid: 4242,
                ppid: 12,
                start_time: 9876,
                target_sha256: "a".repeat(64),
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
        let terminal = hub_run_control::CaptureTerminalOutcome {
            schema_version: hub_run_control::TERMINAL_OUTCOME_VERSION,
            node_id: "node-test".into(),
            run_id: "run-product".into(),
            assignment_fingerprint: "e".repeat(64),
            outcome: hub_run_control::CaptureOutcome::Succeeded,
            classification: hub_run_control::CaptureFailureClass::None,
            source: hub_run_control::CaptureFailureSource::NodeAdapter,
            reported_at_unix: 1_800_000_000,
            accepted_evidence: true,
            backend_ready: true,
            final_sequence: Some(2),
            delivery_drained: true,
            cleanup_confirmed: true,
            product_capture_proof: Some(proof.clone()),
            diagnostics: String::new(),
        };
        terminal.validate().unwrap();
        let wire = terminal_result_to_proto(&terminal);
        let decoded = terminal_from_proto(
            wire,
            &terminal.node_id,
            &terminal.run_id,
            &terminal.assignment_fingerprint,
        )
        .unwrap();
        assert_eq!(decoded, terminal);
        let persisted = serde_json::to_vec(&terminal).unwrap();
        assert_eq!(
            serde_json::from_slice::<hub_run_control::CaptureTerminalOutcome>(&persisted).unwrap(),
            terminal
        );

        let mut unaccepted_epoch = terminal_result_to_proto(&terminal);
        let product_proof = unaccepted_epoch.product_capture_proof.as_mut().unwrap();
        product_proof.observation_epoch = None;
        product_proof.observation_epoch_unavailable_reason =
            protocol::ProductObservationEpochUnavailableReasonV1::NotAccepted as i32;
        assert!(terminal_from_proto(
            unaccepted_epoch,
            &terminal.node_id,
            &terminal.run_id,
            &terminal.assignment_fingerprint,
        )
        .is_err());

        let mut cleanup_mismatch = terminal_result_to_proto(&terminal);
        cleanup_mismatch
            .product_capture_proof
            .as_mut()
            .unwrap()
            .cleanup
            .as_mut()
            .unwrap()
            .cleanup_confirmed = false;
        assert!(terminal_from_proto(
            cleanup_mismatch,
            &terminal.node_id,
            &terminal.run_id,
            &terminal.assignment_fingerprint,
        )
        .is_err());

        let mut cleanup_without_exit = terminal_result_to_proto(&terminal);
        let cleanup = cleanup_without_exit
            .product_capture_proof
            .as_mut()
            .unwrap()
            .cleanup
            .as_mut()
            .unwrap();
        cleanup.target_exit_confirmed = false;
        assert!(terminal_from_proto(
            cleanup_without_exit,
            &terminal.node_id,
            &terminal.run_id,
            &terminal.assignment_fingerprint,
        )
        .is_err());

        let mut malformed = product_capture_proof_to_proto(&proof);
        malformed.terminal_status.as_mut().unwrap().queries[0].category =
            protocol::LinuxPidfdQueryCategoryV1::Unspecified as i32;
        assert!(product_capture_proof_from_proto(malformed).is_err());

        let mut generic = terminal;
        generic.node_id = "node-generic".into();
        generic.product_capture_proof = None;
        let generic_wire = terminal_result_to_proto(&generic);
        assert!(generic_wire.product_capture_proof.is_none());
        assert_eq!(
            terminal_from_proto(
                generic_wire,
                &generic.node_id,
                &generic.run_id,
                &generic.assignment_fingerprint,
            )
            .unwrap(),
            generic
        );
    }

    fn response_header_end(bytes: &[u8]) -> Option<usize> {
        bytes
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|position| position + 4)
    }

    fn response_header_value<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
        headers.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then_some(value.trim())
        })
    }

    fn decode_chunked_prefix(raw: &[u8]) -> Result<Vec<u8>, String> {
        let mut decoded = Vec::new();
        let mut cursor = 0;
        loop {
            let Some(line_offset) = raw[cursor..]
                .windows(2)
                .position(|window| window == b"\r\n")
            else {
                return Ok(decoded);
            };
            let line_end = cursor + line_offset;
            let size = std::str::from_utf8(&raw[cursor..line_end])
                .map_err(|_| "invalid HTTP chunk-size encoding".to_owned())?
                .split(';')
                .next()
                .unwrap_or_default()
                .trim();
            let size = usize::from_str_radix(size, 16)
                .map_err(|_| "invalid HTTP chunk-size value".to_owned())?;
            let data_start = line_end + 2;
            let data_end = data_start.saturating_add(size);
            if data_end.saturating_add(2) > raw.len() {
                return Ok(decoded);
            }
            if &raw[data_end..data_end + 2] != b"\r\n" {
                return Err("HTTP chunk omitted its terminator".into());
            }
            if decoded.len().saturating_add(size) > SMOKE_READ_LIMIT {
                return Err("HTTP body exceeded smoke-test bound".into());
            }
            decoded.extend_from_slice(&raw[data_start..data_end]);
            cursor = data_end + 2;
            if size == 0 {
                return Ok(decoded);
            }
        }
    }

    fn tcp_http_get(
        address: std::net::SocketAddr,
        path: &str,
        accept: &str,
        stop_after_sse_event: bool,
    ) -> Result<Vec<u8>, String> {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect_timeout(&address, SMOKE_IO_TIMEOUT)
            .map_err(|error| format!("connecting to {address}: {error}"))?;
        stream
            .set_read_timeout(Some(SMOKE_IO_TIMEOUT))
            .map_err(|error| format!("setting HTTP read timeout: {error}"))?;
        stream
            .set_write_timeout(Some(SMOKE_IO_TIMEOUT))
            .map_err(|error| format!("setting HTTP write timeout: {error}"))?;
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: {address}\r\nAccept: {accept}\r\nConnection: close\r\n\r\n"
        )
        .map_err(|error| format!("writing HTTP request: {error}"))?;

        let mut response = Vec::new();
        let mut chunk = [0_u8; 4096];
        let header_end = loop {
            if response.len() > SMOKE_READ_LIMIT {
                return Err("HTTP response exceeded smoke-test bound".into());
            }
            if let Some(end) = response_header_end(&response) {
                break end;
            }
            let count = stream
                .read(&mut chunk)
                .map_err(|error| format!("reading HTTP response headers: {error}"))?;
            if count == 0 {
                return Err("HTTP server closed before response headers".into());
            }
            response.extend_from_slice(&chunk[..count]);
        };
        let headers = String::from_utf8(response[..header_end].to_vec())
            .map_err(|_| "HTTP response headers were not UTF-8".to_owned())?;
        if !headers.starts_with("HTTP/1.1 200 ") {
            return Err(format!(
                "unexpected HTTP status: {}",
                headers.lines().next().unwrap_or("")
            ));
        }
        let mut body = response[header_end..].to_vec();
        if body.len() > SMOKE_READ_LIMIT {
            return Err("HTTP body exceeded smoke-test bound".into());
        }
        let chunked = response_header_value(&headers, "transfer-encoding")
            .map(|value| {
                value
                    .split(',')
                    .any(|encoding| encoding.trim().eq_ignore_ascii_case("chunked"))
            })
            .unwrap_or(false);
        let content_length = response_header_value(&headers, "content-length")
            .map(|value| value.parse::<usize>())
            .transpose()
            .map_err(|_| "invalid HTTP Content-Length".to_owned())?;
        loop {
            let decoded = if chunked {
                decode_chunked_prefix(&body)?
            } else {
                body.clone()
            };
            if decoded.len() > SMOKE_READ_LIMIT {
                return Err("HTTP body exceeded smoke-test bound".into());
            }
            let complete = content_length.is_some_and(|length| decoded.len() >= length);
            let sse_event =
                stop_after_sse_event && decoded.windows(2).any(|window| window == b"\n\n");
            if complete || sse_event {
                let length = content_length.unwrap_or(decoded.len());
                return Ok(decoded[..length.min(decoded.len())].to_vec());
            }
            let count = stream
                .read(&mut chunk)
                .map_err(|error| format!("reading HTTP body: {error}"))?;
            if count == 0 {
                if stop_after_sse_event {
                    return Err("SSE server closed before a completion event".into());
                }
                return Err("HTTP server closed before the declared body length".into());
            }
            if body.len().saturating_add(count) > SMOKE_READ_LIMIT {
                return Err("HTTP body exceeded smoke-test bound".into());
            }
            body.extend_from_slice(&chunk[..count]);
        }
    }

    async fn http_json_get(
        address: std::net::SocketAddr,
        path: String,
    ) -> Result<serde_json::Value, String> {
        let body = tokio::task::spawn_blocking(move || {
            tcp_http_get(address, &path, "application/json", false)
        })
        .await
        .map_err(|error| format!("HTTP client task failed: {error}"))??;
        serde_json::from_slice(&body).map_err(|error| format!("parsing JSON response: {error}"))
    }

    async fn http_sse_event(
        address: std::net::SocketAddr,
    ) -> Result<(String, String, serde_json::Value), String> {
        let body = tokio::task::spawn_blocking(move || {
            tcp_http_get(address, "/api/v1/events", "text/event-stream", true)
        })
        .await
        .map_err(|error| format!("SSE client task failed: {error}"))??;
        let event_end = body
            .windows(2)
            .position(|window| window == b"\n\n")
            .ok_or_else(|| "SSE response omitted an event boundary".to_owned())?
            + 2;
        let event = String::from_utf8(body[..event_end].to_vec())
            .map_err(|_| "SSE event was not UTF-8".to_owned())?;
        let mut id = None;
        let mut kind = None;
        let mut data = String::new();
        for line in event.lines() {
            if let Some(value) = line.strip_prefix("id: ") {
                id = Some(value.to_owned());
            } else if let Some(value) = line.strip_prefix("event: ") {
                kind = Some(value.to_owned());
            } else if let Some(value) = line.strip_prefix("data: ") {
                data.push_str(value);
            }
        }
        let id = id.ok_or_else(|| "SSE completion event omitted id".to_owned())?;
        let kind = kind.ok_or_else(|| "SSE completion event omitted type".to_owned())?;
        let payload = serde_json::from_str(&data)
            .map_err(|error| format!("parsing SSE JSON payload: {error}"))?;
        Ok((id, kind, payload))
    }
    fn collector_event(payload: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "protocol_version": 2,
            "message_type": "traceweaver.event",
            "payload": payload,
        }))
        .unwrap()
    }

    async fn register_test_node(service: &HubService) {
        service
            .register_node(tonic::Request::new(RegisterNodeRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                node_version: "0.1".into(),
                platform: "linux".into(),
                architecture: "x64".into(),
                ..Default::default()
            }))
            .await
            .unwrap();
    }
    fn registration_capability(
        name: &str,
        status: protocol::CapabilityStatus,
        detail: &str,
    ) -> RegistrationCapability {
        RegistrationCapability {
            name: name.into(),
            status: status as i32,
            detail: detail.into(),
        }
    }

    #[test]
    fn cohort_fencing_f1_legacy_offer_refuses_future_required_control() {
        use std::cell::Cell;

        let eligible_callbacks = Cell::new(0);
        assert!(
            proposal_selection_preflight(&[], &[PROPOSAL_CONTROL_VERSION], |_| {
                eligible_callbacks.set(eligible_callbacks.get() + 1)
            })
            .is_err()
        );
        assert_eq!(eligible_callbacks.get(), 0);
        assert!(
            proposal_selection_preflight(&[1], &[PROPOSAL_CONTROL_VERSION], |_| {
                eligible_callbacks.set(eligible_callbacks.get() + 1)
            })
            .is_err()
        );
        assert_eq!(eligible_callbacks.get(), 0);
        assert!(
            proposal_selection_preflight(&[], &[1, PROPOSAL_CONTROL_VERSION], |_| {
                eligible_callbacks.set(eligible_callbacks.get() + 1)
            })
            .is_err()
        );
        assert_eq!(eligible_callbacks.get(), 0);
        proposal_selection_preflight(
            &[PROPOSAL_CONTROL_VERSION],
            &[PROPOSAL_CONTROL_VERSION],
            |selected| {
                assert_eq!(selected, PROPOSAL_CONTROL_VERSION);
                eligible_callbacks.set(eligible_callbacks.get() + 1);
            },
        )
        .unwrap();
        assert_eq!(eligible_callbacks.get(), 1);

        assert_eq!(select_registration_run_control_version(&[]).unwrap(), 1);
        assert_eq!(select_registration_run_control_version(&[1]).unwrap(), 1);
        assert_eq!(
            normalize_registration_run_control_selection(0, &[])
                .unwrap()
                .version(),
            1
        );
        println!(
            r#"{{"case":"cohort_fencing_f1_legacy_offer_refuses_future_required_control","scope":"proposal_model_only","legacy_refusals":3,"eligible_callbacks":{},"empty_selection":1,"omitted_selection":1}}"#,
            eligible_callbacks.get()
        );
    }

    #[test]
    fn cohort_fencing_f2_upgraded_cache_refuses_legacy_hub_selection() {
        use std::cell::Cell;

        let legacy_selection = normalize_registration_run_control_selection(0, &[])
            .unwrap()
            .version();
        let mut legacy_hub_selection = proposal_hub();
        legacy_hub_selection.control_version = legacy_selection;
        let upgraded_cache = proposal_node();
        assert_eq!(upgraded_cache.control_version, PROPOSAL_CONTROL_VERSION);
        assert_eq!(legacy_hub_selection.control_version, 1);

        let planning_callbacks = Cell::new(0);
        let paths = [
            "planning",
            "cache_write",
            "accepted_execute",
            "delivery_resume",
        ];
        for path in paths {
            let before = planning_callbacks.get();
            assert_eq!(
                proposal_preflight(legacy_hub_selection, upgraded_cache, || {
                    planning_callbacks.set(planning_callbacks.get() + 1)
                }),
                Err("proposal control version is mismatched"),
                "{path}"
            );
            assert_eq!(planning_callbacks.get(), before, "{path}");
        }
        println!(
            r#"{{"case":"cohort_fencing_f2_upgraded_cache_refuses_legacy_hub_selection","scope":"proposal_model_only","legacy_selection":{},"refused_paths":{},"callbacks":{}}}"#,
            legacy_selection,
            paths.len(),
            planning_callbacks.get()
        );
    }

    #[test]
    fn cohort_fencing_f3_invalid_envelope_refuses_before_readiness_callback() {
        use std::cell::Cell;

        let valid_hub = proposal_hub();
        let valid_node = proposal_node();
        let readiness_callbacks = Cell::new(0);
        proposal_preflight(valid_hub, valid_node, || {
            readiness_callbacks.set(readiness_callbacks.get() + 1)
        })
        .unwrap();
        assert_eq!(readiness_callbacks.get(), 1);

        let mut pending = valid_hub;
        pending.state = "pending";
        let mut unknown = valid_hub;
        unknown.policy_id = "unknown-policy";
        let mut unknown_state = valid_hub;
        unknown_state.state = "unknown";
        let mut hub_schema = valid_hub;
        hub_schema.schema_version = 2;
        let mut cache_schema = valid_node;
        cache_schema.schema_version = 1;
        let mut profile_mismatch = valid_node;
        profile_mismatch.policy_id = "other-policy";
        let mut control_mismatch = valid_node;
        control_mismatch.control_version = 1;
        let mut hub_binding = valid_node;
        hub_binding.hub_id = "different-hub";
        let mut same_wrong_hub = valid_hub;
        same_wrong_hub.hub_id = "same-wrong-hub";
        let mut same_wrong_node = valid_node;
        same_wrong_node.hub_id = "same-wrong-hub";
        let mut empty_hub = valid_hub;
        empty_hub.hub_id = "";
        let mut empty_node = valid_node;
        empty_node.hub_id = "";
        let invalid_cases = [
            ("pending", pending, valid_node),
            ("unknown_profile", unknown, valid_node),
            ("unknown_state", unknown_state, valid_node),
            ("hub_schema", hub_schema, valid_node),
            ("cache_schema", valid_hub, cache_schema),
            ("profile_mismatch", valid_hub, profile_mismatch),
            ("control_mismatch", valid_hub, control_mismatch),
            ("hub_binding", valid_hub, hub_binding),
            ("same_wrong_hub_binding", same_wrong_hub, same_wrong_node),
            ("empty_hub_binding", empty_hub, empty_node),
        ];
        for (case, hub, node_cache) in invalid_cases {
            let before = readiness_callbacks.get();
            assert!(
                proposal_preflight(hub, node_cache, || {
                    readiness_callbacks.set(readiness_callbacks.get() + 1)
                })
                .is_err(),
                "{case}"
            );
            assert_eq!(readiness_callbacks.get(), before, "{case}");
        }
        println!(
            r#"{{"case":"cohort_fencing_f3_invalid_envelope_refuses_before_readiness_callback","scope":"proposal_model_only","refused_cases":{},"valid_readiness_callbacks":{},"callbacks_after_refusals":{}}}"#,
            invalid_cases.len(),
            1,
            readiness_callbacks.get()
        );
    }

    #[test]
    fn registration_run_control_v1_positive_selection_and_legacy_defaults() {
        assert_eq!(select_registration_run_control_version(&[]).unwrap(), 1);
        assert_eq!(select_registration_run_control_version(&[1]).unwrap(), 1);
        validate_registration_run_control_selection(0, &[1]).unwrap();
        validate_registration_run_control_selection(1, &[1]).unwrap();
        validate_registration_run_control_selection(0, &[]).unwrap();
        assert_eq!(
            normalize_registration_run_control_selection(0, &[1])
                .unwrap()
                .version(),
            1
        );
        assert_eq!(
            normalize_registration_run_control_selection(1, &[1]).unwrap(),
            normalize_registration_run_control_selection(0, &[]).unwrap()
        );
    }

    #[test]
    fn registration_run_control_v1_positive_codec_preserves_legacy_messages() {
        use prost::Message;

        #[derive(Clone, PartialEq, Message)]
        struct LegacyRequest {
            #[prost(uint32, tag = "1")]
            protocol_version: u32,
            #[prost(string, tag = "2")]
            node_id: String,
            #[prost(string, tag = "3")]
            node_version: String,
            #[prost(string, tag = "4")]
            platform: String,
            #[prost(string, tag = "5")]
            architecture: String,
            #[prost(string, repeated, tag = "6")]
            capture_adapters: Vec<String>,
            #[prost(message, repeated, tag = "7")]
            capture_capabilities: Vec<RegistrationCapability>,
            #[prost(message, repeated, tag = "8")]
            environment_capabilities: Vec<RegistrationCapability>,
        }
        #[derive(Clone, PartialEq, Message)]
        struct LegacyResponse {
            #[prost(uint32, tag = "1")]
            accepted_protocol_version: u32,
            #[prost(string, tag = "2")]
            node_id: String,
            #[prost(string, tag = "3")]
            state: String,
        }

        let mut current = capability_registration_request();
        let legacy = LegacyRequest {
            protocol_version: current.protocol_version,
            node_id: current.node_id.clone(),
            node_version: current.node_version.clone(),
            platform: current.platform.clone(),
            architecture: current.architecture.clone(),
            capture_adapters: current.capture_adapters.clone(),
            capture_capabilities: current.capture_capabilities.clone(),
            environment_capabilities: current.environment_capabilities.clone(),
        };
        let old_bytes = legacy.encode_to_vec();
        let decoded = RegisterNodeRequest::decode(old_bytes.as_slice()).unwrap();
        assert!(decoded.supported_run_control_versions.is_empty());
        assert_eq!(decoded, current);
        assert_eq!(current.encode_to_vec(), old_bytes);
        current.supported_run_control_versions = vec![1];
        let new_bytes = current.encode_to_vec();
        assert_eq!(
            RegisterNodeRequest::decode(new_bytes.as_slice()).unwrap(),
            current
        );
        assert_eq!(LegacyRequest::decode(new_bytes.as_slice()).unwrap(), legacy);

        let legacy_reply = LegacyResponse {
            accepted_protocol_version: 1,
            node_id: current.node_id,
            state: "registered".into(),
        };
        let old_reply_bytes = legacy_reply.encode_to_vec();
        let mut reply = RegisterNodeResponse::decode(old_reply_bytes.as_slice()).unwrap();
        assert_eq!(reply.selected_run_control_version, 0);
        validate_registration_run_control_selection(
            reply.selected_run_control_version,
            &current.supported_run_control_versions,
        )
        .unwrap();
        assert_eq!(reply.encode_to_vec(), old_reply_bytes);
        reply.selected_run_control_version = 1;
        let new_reply_bytes = reply.encode_to_vec();
        assert_eq!(
            RegisterNodeResponse::decode(new_reply_bytes.as_slice()).unwrap(),
            reply
        );
        assert_eq!(
            LegacyResponse::decode(new_reply_bytes.as_slice()).unwrap(),
            legacy_reply
        );
        validate_registration_run_control_selection(
            reply.selected_run_control_version,
            &current.supported_run_control_versions,
        )
        .unwrap();
    }

    #[test]
    fn registration_run_control_v1_positive_offer_keeps_model_identity() {
        let make_model = |request: RegisterNodeRequest| {
            registration_model(
                request.node_id,
                request.platform,
                request.architecture,
                request.capture_adapters,
                request.capture_capabilities,
                request.environment_capabilities,
            )
            .unwrap()
        };
        let legacy = capability_registration_request();
        let baseline_model = make_model(legacy.clone());
        let baseline_bytes = serde_json::to_vec(&baseline_model).unwrap();
        let mut explicit = legacy;
        explicit.supported_run_control_versions = vec![1];
        let selected =
            select_registration_run_control_version(&explicit.supported_run_control_versions)
                .unwrap();
        validate_registration_run_control_selection(
            selected,
            &explicit.supported_run_control_versions,
        )
        .unwrap();
        let current_model = make_model(explicit);
        assert_eq!(current_model, baseline_model);
        assert_eq!(serde_json::to_vec(&current_model).unwrap(), baseline_bytes);
        let selection = normalize_registration_run_control_selection(
            selected,
            CURRENT_RUN_CONTROL_VERSION_OFFERS,
        )
        .unwrap();
        let empty_assignment = protocol::AcquireAssignedRunResponse {
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            control_version: selection.version(),
            ..Default::default()
        };
        assert!(hub_run_control::decode_assignment_with_selection(
            empty_assignment.clone(),
            &current_model.node_id.0,
            selection,
        )
        .unwrap()
        .is_none());
        assert!(hub_run_control::decode_product_assignment_with_selection(
            empty_assignment.clone(),
            &current_model.node_id.0,
            "run-selection",
            &current_model,
            selection,
        )
        .unwrap()
        .is_none());
        assert!(
            hub_run_control::decode_product_assignment_for_delivery_resume_with_selection(
                empty_assignment,
                &current_model.node_id.0,
                "run-selection",
                &current_model,
                selection,
            )
            .unwrap()
            .is_none()
        );
    }

    fn capability_registration_request() -> RegisterNodeRequest {
        RegisterNodeRequest {
            supported_run_control_versions: Vec::new(),
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            node_id: "node-capability".into(),
            node_version: "0.1".into(),
            platform: "linux".into(),
            architecture: "x64".into(),
            capture_adapters: vec!["frida".into()],
            capture_capabilities: vec![registration_capability(
                "files.write",
                protocol::CapabilityStatus::Available,
                "fixture-bounded",
            )],
            environment_capabilities: vec![registration_capability(
                "vm.snapshot",
                protocol::CapabilityStatus::Unsupported,
                "",
            )],
        }
    }

    fn recipe_request(node_id: &str) -> NegotiateRunRecipeRequest {
        NegotiateRunRecipeRequest {
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            node_id: node_id.into(),
            target: "fixture.exe".into(),
            requested_capabilities: vec![
                "unknown.capture".into(),
                "files.write".into(),
                "files.write".into(),
            ],
            string_bytes: 1024,
            memory_bytes: 4096,
            stack_frames: 16,
            timeout_seconds: 60,
        }
    }

    #[tokio::test]
    async fn registered_capabilities_negotiate_a_deterministic_effective_recipe() {
        let service = HubService::default();
        let registration = service
            .register_node(tonic::Request::new(capability_registration_request()))
            .await
            .unwrap()
            .into_inner();
        let registered = service.registry.nodes.lock().unwrap()["node-capability"].clone();
        assert_eq!(registration.selected_run_control_version, 1);
        assert_eq!(
            registered.selected_run_control_version,
            registration.selected_run_control_version
        );
        let response = service
            .negotiate_run_recipe(tonic::Request::new(recipe_request("node-capability")))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            response.accepted_protocol_version,
            HUB_NODE_PROTOCOL_VERSION
        );
        assert_eq!(
            response.requested_capabilities,
            vec!["files.write", "unknown.capture"]
        );
        assert_eq!(response.enabled_capabilities, vec!["files.write"]);
        assert_eq!(response.unavailable_capabilities, vec!["unknown.capture"]);
        assert_eq!(response.string_bytes, 1024);
        assert_eq!(response.memory_bytes, 4096);
        assert_eq!(response.stack_frames, 16);
        assert_eq!(response.timeout_seconds, 60);
    }

    #[tokio::test]
    async fn recipe_negotiation_requires_registration_and_rejects_transport_bounds() {
        let service = HubService::default();
        assert_eq!(
            service
                .negotiate_run_recipe(tonic::Request::new(recipe_request("missing-node")))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );
        service
            .register_node(tonic::Request::new(capability_registration_request()))
            .await
            .unwrap();
        let mut oversized = recipe_request("node-capability");
        oversized.target = "x".repeat(MAX_RECIPE_TARGET_BYTES + 1);
        assert_eq!(
            service
                .negotiate_run_recipe(tonic::Request::new(oversized))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let mut unsupported = recipe_request("node-capability");
        unsupported.protocol_version += 1;
        assert_eq!(
            service
                .negotiate_run_recipe(tonic::Request::new(unsupported))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );
    }

    #[tokio::test]
    async fn recipe_client_negotiates_through_loopback_grpc() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let server = tokio::spawn(serve(address));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let endpoint = format!("http://{address}");
        let model = tw_core::NodeCapabilityModel {
            node_id: tw_core::NodeId("node-recipe-client".into()),
            platform: tw_core::NodePlatform::Linux,
            architecture: "x64".into(),
            adapters: vec![tw_core::CaptureAdapterKind::Frida],
            capture_capabilities: vec![tw_core::NodeCapability {
                name: "files.write".into(),
                status: tw_core::CapabilityStatus::Available,
                detail: None,
            }],
            environment_capabilities: Vec::new(),
        };
        register_node_capability_model_client(endpoint.clone(), "0.1".into(), &model)
            .await
            .unwrap();
        let response = negotiate_run_recipe_client(
            endpoint,
            model.node_id.0.clone(),
            tw_core::AnalysisRecipe {
                target: "fixture.exe".into(),
                requested_capabilities: vec!["files.write".into()],
                string_bytes: 0,
                memory_bytes: 0,
                stack_frames: 0,
                timeout_seconds: 0,
            },
        )
        .await
        .unwrap();
        assert_eq!(response.enabled_capabilities, vec!["files.write"]);
        server.abort();
    }

    #[tokio::test]
    async fn verified_mapping_query_loads_only_existing_persisted_bundle_data() {
        let root =
            std::env::temp_dir().join(format!("traceweaver-mapping-query-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let directory = root.join("node-query").join("run-query");
        persist_run(
            &directory,
            &[],
            tw_core::RunManifest::new(
                "run-query".into(),
                "2026-09-15T12:00:00Z".into(),
                "fixture.exe".into(),
                "a".repeat(64),
            ),
        )
        .unwrap();
        let service = HubService::with_bundle_root(&root);
        let response = service
            .query_verified_static_mappings(QueryVerifiedStaticMappingsRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-query".into(),
                run_id: "run-query".into(),
                module_id: "sha256:fixture".into(),
                rva: 0,
            })
            .unwrap();
        assert_eq!(
            response.accepted_protocol_version,
            HUB_NODE_PROTOCOL_VERSION
        );
        assert!(response.mappings.is_empty());
        assert_eq!(
            service
                .query_verified_static_mappings(QueryVerifiedStaticMappingsRequest {
                    module_id: " ".into(),
                    ..Default::default()
                })
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn verified_mapping_query_client_round_trips_a_persisted_mapping_over_loopback() {
        let root = std::env::temp_dir().join(format!(
            "traceweaver-mapping-query-client-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let node_id = "node-query-client";
        let run_id = "run-query-client";
        let module = tw_core::ModuleInfo {
            module_id: "sha256:fixture".into(),
            name: "fixture.exe".into(),
            path: "C:\\fixture.exe".into(),
            base_address: tw_core::HexAddress(0x0001_4000_0000),
            size: 0x4000,
            sha256: Some("fixture".into()),
        };
        let evidence_id = tw_core::EvidenceId("evidence:run-query-client:1".into());
        let observation = tw_core::RuntimeObservation {
            schema_version: tw_core::TRACE_SCHEMA_VERSION,
            event_id: tw_core::EventId("event:run-query-client:1".into()),
            evidence_id: evidence_id.clone(),
            run_id: run_id.into(),
            sequence: 1,
            observed_at: "2026-09-15T12:00:00Z".into(),
            source: tw_core::ObservationSource {
                backend: "test".into(),
                agent_version: "1".into(),
                protocol_version: tw_core::COLLECTOR_PROTOCOL_VERSION,
            },
            kind: tw_core::ObservationKind::StringTransformed,
            module: module.clone(),
            location: tw_core::AddressNormalizer::normalize_in_module(
                &module,
                tw_core::HexAddress(0x0001_4000_1829),
            ),
            process_id: Some(42),
            thread_id: 7,
            call_stack: None,
            data: Box::new(tw_core::StringTransformation {
                transformed_string: "TRACEWEAVER".into(),
                truncated: false,
                capture: Some(tw_core::CaptureMetadata {
                    requested_length: tw_core::RequestedLength::Known { bytes: 11 },
                    captured_length: 11,
                    truncated: false,
                    redaction: tw_core::Redaction::None,
                    availability: tw_core::DataAvailability::Captured,
                }),
            }),
        };
        let mapping = tw_core::VerifiedStaticMapping {
            schema_version: tw_core::TRACE_SCHEMA_VERSION,
            mapping_id: "mapping:run-query-client:1".into(),
            run_id: run_id.into(),
            evidence_id,
            mapping_evidence_id: tw_core::EvidenceId(
                "evidence:run-query-client:1:verified-static-mapping".into(),
            ),
            module_id: module.module_id.clone(),
            rva: tw_core::HexAddress(0x1829),
            frame_position: None,
            function_id: "function:sha256:fixture+rva:0x1800".into(),
            mapper_backend: "test-mapper".into(),
            mapper_version: "1".into(),
            verification_basis: "exact_sha256".into(),
        };
        let directory = root.join(node_id).join(run_id);
        persist_run(
            &directory,
            &[
                tw_core::TraceRecord::Observation(observation),
                tw_core::TraceRecord::VerifiedStaticMapping(mapping),
            ],
            tw_core::RunManifest::new(
                run_id.into(),
                "2026-09-15T12:00:00Z".into(),
                "fixture.exe".into(),
                "a".repeat(64),
            ),
        )
        .unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let server_root = root.clone();
        let server = tokio::spawn(serve_with_bundle_root(address, server_root));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        let response = query_verified_static_mappings_client(
            format!("http://{address}"),
            node_id.into(),
            run_id.into(),
            module.module_id,
            0x1829,
        )
        .await
        .unwrap();
        assert_eq!(
            response.accepted_protocol_version,
            HUB_NODE_PROTOCOL_VERSION
        );
        assert_eq!(response.mappings.len(), 1);
        assert_eq!(
            response.mappings[0].mapping_id,
            "mapping:run-query-client:1"
        );
        assert_eq!(
            response.mappings[0].function_id,
            "function:sha256:fixture+rva:0x1800"
        );
        assert!(!response.mappings[0].has_frame_position);

        let invalid = query_verified_static_mappings_client(
            format!("http://{address}"),
            node_id.into(),
            run_id.into(),
            " ".into(),
            0,
        )
        .await
        .unwrap_err();
        assert_eq!(invalid.code(), tonic::Code::InvalidArgument);
        server.abort();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn embedded_loopback_composes_registration_negotiation_ingestion_and_replay() {
        assert_eq!(
            embedded_hub_address().ip(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        );
        let root = std::env::temp_dir().join(format!(
            "traceweaver-embedded-recipe-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let server = tokio::spawn(serve_with_bundle_root(address, root.clone()));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let endpoint = format!("http://{address}");
        let model = tw_core::NodeCapabilityModel {
            node_id: tw_core::NodeId("node-embedded".into()),
            platform: tw_core::NodePlatform::Linux,
            architecture: "x64".into(),
            adapters: vec![tw_core::CaptureAdapterKind::Local],
            capture_capabilities: vec![tw_core::NodeCapability {
                name: "files.write".into(),
                status: tw_core::CapabilityStatus::Available,
                detail: Some("fixture-only".into()),
            }],
            environment_capabilities: Vec::new(),
        };
        register_node_capability_model_client(endpoint.clone(), "0.1".into(), &model)
            .await
            .unwrap();
        let plan = negotiate_run_recipe_client(
            endpoint.clone(),
            model.node_id.0.clone(),
            tw_core::AnalysisRecipe {
                target: "fixture.exe".into(),
                requested_capabilities: vec!["files.write".into(), "network.connect".into()],
                string_bytes: 1024,
                memory_bytes: 4096,
                stack_frames: 16,
                timeout_seconds: 60,
            },
        )
        .await
        .unwrap();
        assert_eq!(plan.enabled_capabilities, vec!["files.write"]);
        assert_eq!(plan.unavailable_capabilities, vec!["network.connect"]);
        let event = collector_event(serde_json::json!({
            "event_type": "session_started", "sequence": 1,
            "observed_at": "2026-09-15T12:00:00Z", "agent_version": "embedded-test",
            "process_id": 42, "executable_path": "fixture.exe"
        }));
        submit_event_batch_client(
            endpoint.clone(),
            model.node_id.0.clone(),
            "run-embedded".into(),
            vec![event],
        )
        .await
        .unwrap();
        finalize_run_client(
            endpoint,
            model.node_id.0.clone(),
            "run-embedded".into(),
            "2026-09-15T12:00:00Z".into(),
            "fixture.exe".into(),
            "a".repeat(64),
        )
        .await
        .unwrap();
        let bundle =
            tw_core::TraceBundle::load(root.join("node-embedded").join("run-embedded")).unwrap();
        assert!(bundle.manifest.completed);
        assert_eq!(bundle.records.len(), 1);
        assert_eq!(bundle.manifest.lifecycle_count, 1);
        server.abort();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn embedded_end_to_end_demo_exposes_shared_finalized_state_to_clients() {
        let root = std::env::temp_dir().join(format!(
            "traceweaver-embedded-e2e-demo-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let node_id = "node-e2e-demo";
        let run_id = "run-e2e-demo";
        let target_sha256 = "a".repeat(64);
        let module = serde_json::json!({
            "name": "tw-e2e-fixture.exe",
            "path": "C:\\traceweaver\\tw-e2e-fixture.exe",
            "base_address": "0x140000000",
            "size": 8192,
            "sha256": target_sha256.clone(),
        });
        let service = HubService::with_bundle_root(&root);
        let grpc_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let grpc_address = grpc_listener.local_addr().unwrap();
        drop(grpc_listener);
        let server = tokio::spawn(serve_with_service(grpc_address, service.clone()));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let endpoint = format!("http://{grpc_address}");
        let model = tw_core::NodeCapabilityModel {
            node_id: tw_core::NodeId(node_id.into()),
            platform: tw_core::NodePlatform::Linux,
            architecture: "x64".into(),
            adapters: vec![tw_core::CaptureAdapterKind::Local],
            capture_capabilities: vec![tw_core::NodeCapability {
                name: "fixture.capture".into(),
                status: tw_core::CapabilityStatus::Available,
                detail: Some("deterministic benign fixture".into()),
            }],
            environment_capabilities: Vec::new(),
        };
        let registration =
            register_node_capability_model_client(endpoint.clone(), "0.1-e2e".into(), &model)
                .await
                .unwrap();
        assert_eq!(
            registration.accepted_protocol_version,
            HUB_NODE_PROTOCOL_VERSION
        );

        let event = collector_event(serde_json::json!({
            "event_type": "string_transformed",
            "sequence": 1,
            "observed_at": "2026-09-15T12:00:00Z",
            "agent_version": "embedded-e2e-fixture",
            "runtime_address": "0x140001234",
            "process_id": 42,
            "thread_id": 7,
            "transformed_string": "TRACEWEAVER_E2E_OK",
            "truncated": false,
            "requested_length": {"status": "known", "bytes": 18},
            "captured_length": 18,
            "redaction": {"status": "none"},
            "availability": {"status": "captured"},
            "module": module,
        }));
        submit_event_batch_client(endpoint.clone(), node_id.into(), run_id.into(), vec![event])
            .await
            .unwrap();

        let observation = service
            .ingested_records(node_id, run_id)
            .into_iter()
            .find_map(|record| match record {
                tw_core::TraceRecord::Observation(value) => Some(value),
                _ => None,
            })
            .expect("the benign collector event should produce an observation");
        let mapping = tw_core::VerifiedStaticMapping {
            schema_version: tw_core::TRACE_SCHEMA_VERSION,
            mapping_id: format!("mapping:{run_id}:1"),
            run_id: run_id.into(),
            evidence_id: observation.evidence_id.clone(),
            mapping_evidence_id: tw_core::EvidenceId(format!(
                "evidence:{run_id}:1:verified-static-mapping"
            )),
            module_id: observation.module.module_id.clone(),
            rva: tw_core::HexAddress(0x1234),
            frame_position: None,
            function_id: "function:tw-e2e-fixture+rva:0x1200".into(),
            mapper_backend: "embedded-e2e-fixture".into(),
            mapper_version: "1".into(),
            verification_basis: "exact_sha256".into(),
        };
        service
            .ingestion_sessions
            .lock()
            .unwrap()
            .get_mut(&(node_id.into(), run_id.into()))
            .expect("ingestion session should remain open before finalization")
            .records
            .push(tw_core::TraceRecord::VerifiedStaticMapping(mapping));

        finalize_run_client(
            endpoint,
            node_id.into(),
            run_id.into(),
            "2026-09-15T12:00:00Z".into(),
            "tw-e2e-fixture.exe".into(),
            target_sha256.clone(),
        )
        .await
        .unwrap();

        let app = client_api::client_api_router_for_hub(service.clone());
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/binaries/{target_sha256}/runs"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let discovered: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(discovered["runs"].as_array().unwrap().len(), 1);
        assert_eq!(discovered["runs"][0]["node_id"], node_id);
        assert_eq!(discovered["runs"][0]["run_id"], run_id);
        assert_eq!(discovered["runs"][0]["completed"], true);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/runs/{node_id}/{run_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let detail: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(detail["completed"], true);
        assert_eq!(detail["record_count"], 2);
        assert_eq!(detail["target_sha256"], target_sha256);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/runs/{node_id}/{run_id}/report"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(report["run"]["completed"], true);
        assert_eq!(report["inventory"]["runtime_observations"], 1);
        assert_eq!(report["static_mapping_coverage"]["verified_mappings"], 1);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/runs/{node_id}/{run_id}/mappings?module_sha256={target_sha256}"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let mappings: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(mappings["mappings"].as_array().unwrap().len(), 1);
        assert_eq!(mappings["mappings"][0]["rva"], "0x1234");

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/events")
                    .header("last-event-id", "0")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-type"], "text/event-stream");
        let retained = service.live_events.retained_for_test();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].kind, "traceweaver.run.completed");
        assert_eq!(retained[0].node_id, node_id);
        assert_eq!(retained[0].run_id, run_id);

        server.abort();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn embedded_loopback_exposes_active_ingestion_sessions_over_http() {
        let root = std::env::temp_dir().join(format!(
            "traceweaver-embedded-session-observability-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let grpc_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let grpc_address = grpc_listener.local_addr().unwrap();
        let client_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client_address = client_listener.local_addr().unwrap();
        drop(grpc_listener);
        drop(client_listener);

        let server = tokio::spawn(serve_embedded(grpc_address, client_address, root.clone()));
        let result = async {
            wait_for_loopback_listener(grpc_address).await?;
            wait_for_loopback_listener(client_address).await?;

            let node_id = "node-session-observability";
            let run_id = "run-session-observability";
            let endpoint = format!("http://{grpc_address}");
            register_node_client(
                endpoint.clone(),
                node_id.into(),
                "0.1-session-smoke".into(),
                "linux".into(),
                "x64".into(),
            )
            .await
            .map_err(|error| format!("registering Node: {error}"))?;
            let event = collector_event(serde_json::json!({
                "event_type": "session_started",
                "sequence": 1,
                "observed_at": "2026-09-16T12:00:00Z",
                "agent_version": "session-observability-smoke",
                "process_id": 42,
                "executable_path": "fixture.exe"
            }));
            let accepted = submit_event_batch_client(
                endpoint.clone(),
                node_id.into(),
                run_id.into(),
                vec![event],
            )
            .await
            .map_err(|error| format!("submitting collector observation: {error}"))?;
            if accepted.accepted_protocol_version != HUB_NODE_PROTOCOL_VERSION
                || accepted.accepted_messages != 1
            {
                return Err("unexpected event-batch response".into());
            }

            let active = http_json_get(client_address, "/api/v1/sessions".into()).await?;
            if active["api_version"] != client_api::CLIENT_API_VERSION
                || active["sessions"]
                    != serde_json::json!([{
                        "node_id": node_id,
                        "run_id": run_id,
                        "record_count": 1
                    }])
            {
                return Err("HTTP active-session projection did not match gRPC ingestion".into());
            }

            finalize_run_client(
                endpoint,
                node_id.into(),
                run_id.into(),
                "2026-09-16T12:00:00Z".into(),
                "fixture.exe".into(),
                "a".repeat(64),
            )
            .await
            .map_err(|error| format!("finalizing run: {error}"))?;
            let finalized = http_json_get(client_address, "/api/v1/sessions".into()).await?;
            if finalized["api_version"] != client_api::CLIENT_API_VERSION
                || finalized["sessions"] != serde_json::json!([])
            {
                return Err("finalized run remained in active-session projection".into());
            }
            Ok::<(), String>(())
        }
        .await;

        server.abort();
        let server_result = server.await;
        assert!(
            server_result.is_err(),
            "embedded server should be cancelled during cleanup"
        );
        assert!(
            std::fs::remove_dir_all(&root).is_ok(),
            "smoke-test temporary data should be removed"
        );
        result.unwrap();
    }

    #[tokio::test]
    async fn embedded_loopback_smoke_exercises_real_grpc_http_and_retained_sse() {
        let root = std::env::temp_dir().join(format!(
            "traceweaver-embedded-loopback-smoke-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let grpc_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let grpc_address = grpc_listener.local_addr().unwrap();
        let client_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client_address = client_listener.local_addr().unwrap();
        drop(grpc_listener);
        drop(client_listener);

        let server = tokio::spawn(serve_embedded(grpc_address, client_address, root.clone()));
        let result = async {
            wait_for_loopback_listener(grpc_address).await?;
            wait_for_loopback_listener(client_address).await?;

            let node_id = "node-loopback-smoke";
            let run_id = "run-loopback-smoke";
            let target_sha256 = "a".repeat(64);
            let endpoint = format!("http://{grpc_address}");
            let registration = register_node_client(
                endpoint.clone(),
                node_id.into(),
                "0.1-smoke".into(),
                "linux".into(),
                "x64".into(),
            )
            .await
            .map_err(|error| format!("registering Node: {error}"))?;
            if registration.accepted_protocol_version != HUB_NODE_PROTOCOL_VERSION
                || registration.node_id != node_id
                || registration.state != "registered"
            {
                return Err("unexpected Node registration response".into());
            }

            let event = collector_event(serde_json::json!({
                "event_type": "session_started",
                "sequence": 1,
                "observed_at": "2026-09-15T12:00:00Z",
                "agent_version": "loopback-smoke",
                "process_id": 42,
                "executable_path": "fixture.exe"
            }));
            let accepted = submit_event_batch_client(
                endpoint.clone(),
                node_id.into(),
                run_id.into(),
                vec![event],
            )
            .await
            .map_err(|error| format!("submitting collector observation: {error}"))?;
            if accepted.accepted_protocol_version != HUB_NODE_PROTOCOL_VERSION
                || accepted.accepted_messages != 1
            {
                return Err("unexpected event-batch response".into());
            }

            let finalized = finalize_run_client(
                endpoint,
                node_id.into(),
                run_id.into(),
                "2026-09-15T12:00:00Z".into(),
                "fixture.exe".into(),
                target_sha256.clone(),
            )
            .await
            .map_err(|error| format!("finalizing run: {error}"))?;
            if finalized.accepted_protocol_version != HUB_NODE_PROTOCOL_VERSION
                || finalized.run_id != run_id
            {
                return Err("unexpected finalization response".into());
            }

            let discovered = http_json_get(
                client_address,
                format!("/api/v1/binaries/{target_sha256}/runs"),
            )
            .await?;
            if discovered["api_version"] != client_api::CLIENT_API_VERSION
                || discovered["binary_sha256"] != target_sha256
                || discovered["runs"]
                    .as_array()
                    .is_none_or(|runs| runs.len() != 1)
                || discovered["runs"][0]["node_id"] != node_id
                || discovered["runs"][0]["run_id"] != run_id
                || discovered["runs"][0]["completed"] != true
                || discovered["runs"][0]["record_count"] != 1
            {
                return Err("HTTP discovery did not expose the finalized run".into());
            }

            let (event_id, event_type, payload) = http_sse_event(client_address).await?;
            if event_id != "1"
                || event_type != "traceweaver.run.completed"
                || payload["api_version"] != client_api::CLIENT_API_VERSION
                || payload["event_id"] != event_id
                || payload["kind"] != event_type
                || payload["node_id"] != node_id
                || payload["run_id"] != run_id
            {
                return Err("SSE completion payload did not match the finalized run".into());
            }
            Ok::<(), String>(())
        }
        .await;

        server.abort();
        let server_result = server.await;
        assert!(
            server_result.is_err(),
            "embedded server should be cancelled during smoke-test cleanup"
        );
        assert!(
            std::fs::remove_dir_all(&root).is_ok(),
            "smoke-test temporary data should be removed"
        );
        result.unwrap();
    }

    #[tokio::test]
    async fn registration_maps_bounded_capabilities_into_portable_node_state() {
        let service = HubService::default();
        let response = service
            .register_node(tonic::Request::new(capability_registration_request()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            response.accepted_protocol_version,
            HUB_NODE_PROTOCOL_VERSION
        );
        let registered = service.registry.nodes.lock().unwrap()["node-capability"].clone();
        assert_eq!(
            registered.capability_model.adapters,
            vec![tw_core::CaptureAdapterKind::Frida]
        );
        assert_eq!(
            registered.capability_model.capture_capabilities,
            vec![tw_core::NodeCapability {
                name: "files.write".into(),
                status: tw_core::CapabilityStatus::Available,
                detail: Some("fixture-bounded".into()),
            }]
        );
        assert_eq!(
            registered.capability_model.environment_capabilities,
            vec![tw_core::NodeCapability {
                name: "vm.snapshot".into(),
                status: tw_core::CapabilityStatus::Unsupported,
                detail: None,
            }]
        );
    }

    #[tokio::test]
    async fn invalid_or_duplicate_registration_capabilities_do_not_enter_registry() {
        let service = HubService::default();
        let mut invalid = capability_registration_request();
        invalid.capture_capabilities[0].status = 99;
        assert_eq!(
            service
                .register_node(tonic::Request::new(invalid))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert!(service.registry.nodes.lock().unwrap().is_empty());

        let mut duplicate = capability_registration_request();
        duplicate
            .capture_capabilities
            .push(duplicate.capture_capabilities[0].clone());
        assert_eq!(
            service
                .register_node(tonic::Request::new(duplicate))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert!(service.registry.nodes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn capability_model_client_registration_round_trips_over_loopback() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let server = tokio::spawn(serve(address));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let model = tw_core::NodeCapabilityModel {
            node_id: tw_core::NodeId("node-model".into()),
            platform: tw_core::NodePlatform::Linux,
            architecture: "x64".into(),
            adapters: vec![tw_core::CaptureAdapterKind::Local],
            capture_capabilities: vec![tw_core::NodeCapability {
                name: "network.connect".into(),
                status: tw_core::CapabilityStatus::Unavailable,
                detail: Some("adapter unavailable".into()),
            }],
            environment_capabilities: Vec::new(),
        };
        let response = register_node_capability_model_client(
            format!("http://{address}"),
            "0.1".into(),
            &model,
        )
        .await
        .unwrap();
        assert_eq!(
            response.accepted_protocol_version,
            HUB_NODE_PROTOCOL_VERSION
        );
        assert_eq!(response.node_id, model.node_id.0);
        server.abort();
    }
    #[tokio::test]
    async fn failed_spool_flush_restores_the_front_batch_without_loss() {
        let mut spool = OfflineSpool::new(8);
        spool.push(vec![vec![1, 2]]).unwrap();
        assert!(flush_offline_spool(
            &mut spool,
            "http://127.0.0.1:1".into(),
            "node-a".into(),
            "run-a".into()
        )
        .await
        .is_err());
        assert_eq!(spool.bytes(), 2);
        assert_eq!(spool.pop(), Some(vec![vec![1, 2]]));
    }
    #[tokio::test]
    async fn spool_recovery_flushes_retained_batch_through_loopback_hub() {
        let mut spool = OfflineSpool::new(16 * 1024);
        let event = collector_event(serde_json::json!({
            "event_type":"session_started", "sequence":1, "observed_at":"2026-09-15T12:00:00Z",
            "agent_version":"bridge-spool", "process_id":42, "executable_path":"fixture.exe"
        }));
        spool.push(vec![event]).unwrap();
        assert!(flush_offline_spool(
            &mut spool,
            "http://127.0.0.1:1".into(),
            "node-spool".into(),
            "run-spool".into()
        )
        .await
        .is_err());
        assert!(spool.bytes() > 0);
        let root =
            std::env::temp_dir().join(format!("traceweaver-spool-recovery-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let server = tokio::spawn(serve_with_bundle_root(address, root.clone()));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let endpoint = format!("http://{address}");
        register_node_client(
            endpoint.clone(),
            "node-spool".into(),
            "0.1".into(),
            "linux".into(),
            "x64".into(),
        )
        .await
        .unwrap();
        assert_eq!(
            flush_offline_spool(
                &mut spool,
                endpoint.clone(),
                "node-spool".into(),
                "run-spool".into()
            )
            .await
            .unwrap(),
            1
        );
        assert_eq!(spool.bytes(), 0);
        finalize_run_client(
            endpoint,
            "node-spool".into(),
            "run-spool".into(),
            "2026-09-15T12:00:00Z".into(),
            "fixture.exe".into(),
            "a".repeat(64),
        )
        .await
        .unwrap();
        assert_eq!(
            tw_core::TraceBundle::load(root.join("node-spool").join("run-spool"))
                .unwrap()
                .records
                .len(),
            1
        );
        server.abort();
        std::fs::remove_dir_all(&root).unwrap();
    }
    #[test]
    fn collector_batches_preserve_order_and_enforce_transport_bounds() {
        let messages = vec![vec![1; MAX_ADAPTER_LINE_BYTES]; 65];
        let batches = bounded_collector_batches(messages).unwrap();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].len(), 64);
        assert_eq!(batches[1].len(), 1);
        assert!(bounded_collector_batches(vec![vec![0; MAX_ADAPTER_LINE_BYTES + 1]]).is_err());
    }
    #[test]
    fn frida_adapter_request_preserves_existing_bridge_arguments() {
        let request = FridaCaptureRequest {
            target: "fixture.exe".into(),
            agent: "agent.js".into(),
            target_sha256: "a".repeat(64),
            run_id: "run-a".into(),
        };
        request.validate().unwrap();
        assert_eq!(
            request.bridge_arguments(),
            vec![
                "--target",
                "fixture.exe",
                "--agent",
                "agent.js",
                "--sha256",
                &"a".repeat(64),
                "--run-id",
                "run-a",
            ]
        );
        assert!(FridaCaptureRequest {
            run_id: "../bad".into(),
            ..request
        }
        .validate()
        .is_err());
    }
    #[tokio::test]
    async fn configured_finalization_rpc_persists_a_registered_node_run() {
        let root = std::env::temp_dir().join(format!("traceweaver-hub-rpc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let service = HubService::with_bundle_root(&root);
        register_test_node(&service).await;
        let event = collector_event(serde_json::json!({
            "event_type": "session_started", "sequence": 1,
            "observed_at": "2026-09-15T12:00:00Z", "agent_version": "bridge-0.1.0",
            "process_id": 42, "executable_path": "C:\\fixture.exe"
        }));
        service
            .submit_event_batch(tonic::Request::new(EventBatchRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                run_id: "run-a".into(),
                collector_messages: vec![event],
            }))
            .await
            .unwrap();
        let response = service
            .finalize_run(tonic::Request::new(FinalizeRunRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                run_id: "run-a".into(),
                created_at: "2026-09-15T12:00:00Z".into(),
                target_path: "C:\\fixture.exe".into(),
                target_sha256: "a".repeat(64),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.run_id, "run-a");
        assert_eq!(
            tw_core::TraceBundle::load(root.join("node-a").join("run-a"))
                .unwrap()
                .records
                .len(),
            1
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn finalization_rpc_rejects_unconfigured_or_unsafe_output_paths() {
        let service = HubService::default();
        register_test_node(&service).await;
        let rejected = service
            .finalize_run(tonic::Request::new(FinalizeRunRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                run_id: "../run".into(),
                created_at: "now".into(),
                target_path: "fixture".into(),
                target_sha256: "a".repeat(64),
            }))
            .await
            .unwrap_err();
        assert_eq!(rejected.code(), tonic::Code::InvalidArgument);
    }
    #[tokio::test]
    async fn heartbeat_requires_registration_and_increments_deterministically() {
        let service = HubService::default();
        assert_eq!(
            service
                .heartbeat(tonic::Request::new(HeartbeatRequest {
                    protocol_version: HUB_NODE_PROTOCOL_VERSION,
                    node_id: "node-a".into(),
                }))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );
        register_test_node(&service).await;
        service
            .heartbeat(tonic::Request::new(HeartbeatRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
            }))
            .await
            .unwrap();
        assert_eq!(
            service.registry.nodes.lock().unwrap()["node-a"].heartbeat_count,
            1
        );
    }
    #[tokio::test]
    async fn transport_metadata_and_session_keys_are_bounded_before_state_changes() {
        let service = HubService::default();
        let rejected = service
            .register_node(tonic::Request::new(RegisterNodeRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "n".repeat(MAX_NODE_ID_BYTES + 1),
                node_version: "0.1".into(),
                platform: "linux".into(),
                architecture: "x64".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(rejected.code(), tonic::Code::InvalidArgument);
        assert!(service.registry.nodes.lock().unwrap().is_empty());
        register_test_node(&service).await;
        let batch = service
            .submit_event_batch(tonic::Request::new(EventBatchRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                run_id: "r".repeat(MAX_RUN_ID_BYTES + 1),
                collector_messages: Vec::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(batch.code(), tonic::Code::InvalidArgument);
        assert!(service.ingested_records("node-a", "run-a").is_empty());
    }
    #[test]
    fn node_client_builds_only_bounded_event_batch_requests() {
        let request =
            bounded_event_batch_request("node-a".into(), "run-a".into(), vec![b"{}".to_vec()])
                .unwrap();
        assert_eq!(request.protocol_version, HUB_NODE_PROTOCOL_VERSION);
        assert_eq!(request.collector_messages, vec![b"{}".to_vec()]);
        assert_eq!(
            bounded_event_batch_request("".into(), "run-a".into(), Vec::new())
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            bounded_event_batch_request(
                "node-a".into(),
                "run-a".into(),
                vec![vec![0; MAX_ADAPTER_LINE_BYTES + 1]],
            )
            .unwrap_err()
            .code(),
            tonic::Code::InvalidArgument
        );
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn subprocess_bridge_double_forwards_through_loopback_hub() {
        let root = std::env::temp_dir().join(format!(
            "traceweaver-subprocess-loopback-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let bridge = root.join("bridge_double.py");
        let target = root.join("fixture.exe");
        let agent = root.join("agent.js");
        std::fs::write(&target, b"fixture").unwrap();
        std::fs::write(&agent, b"// fixture").unwrap();
        std::fs::write(&bridge, r#"import json, socket
control=socket.socket(fileno=3)
run_id=None
import sys
args=sys.argv
run_id=args[args.index('--run-id')+1]
def send(value):
 value['run_id']=run_id
 control.sendall((json.dumps(value,separators=(',',':'))+'\n').encode())
send({'type':'ready','pid':42,'session_id':'fake-session','target_exit':'unknown'})
print(json.dumps({"protocol_version":2,"message_type":"traceweaver.event","payload":{"event_type":"session_started","sequence":1,"observed_at":"2026-09-15T12:00:00Z","agent_version":"bridge-double","process_id":42,"executable_path":"fixture.exe"}}))
send({'type':'finished','pid':42,'session_id':'fake-session','detached':True,'crashed':False,'reason':'process-terminated','target_exit':'confirmed','cleanup_confirmed':True})
"#).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let server_root = root.clone();
        let server = tokio::spawn(serve_with_bundle_root(address, server_root));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let endpoint = format!("http://{address}");
        register_node_client(
            endpoint.clone(),
            "node-double".into(),
            "0.1".into(),
            "linux".into(),
            "x64".into(),
        )
        .await
        .unwrap();
        let adapter = FridaAdapter {
            backend: PythonBridgeBackend {
                python: "python3".into(),
                bridge: bridge.clone(),
            },
        };
        let request = FridaCaptureRequest {
            target: target.clone(),
            agent: agent.clone(),
            target_sha256: "a".repeat(64),
            run_id: "run-double".into(),
        };
        assert_eq!(
            forward_adapter_capture(&adapter, &request, endpoint.clone(), "node-double".into())
                .await
                .unwrap(),
            1
        );
        finalize_run_client(
            endpoint,
            "node-double".into(),
            "run-double".into(),
            "2026-09-15T12:00:00Z".into(),
            "fixture.exe".into(),
            "a".repeat(64),
        )
        .await
        .unwrap();
        let bundle =
            tw_core::TraceBundle::load(root.join("node-double").join("run-double")).unwrap();
        assert_eq!(bundle.records.len(), 1);
        assert_eq!(bundle.manifest.lifecycle_count, 1);
        server.abort();
        std::fs::remove_dir_all(&root).unwrap();
    }
    #[tokio::test]
    async fn node_client_submits_a_bounded_batch_over_loopback_grpc() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let root =
            std::env::temp_dir().join(format!("traceweaver-loopback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let server_root = root.clone();
        let server = tokio::spawn(serve_with_bundle_root(address, server_root));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let endpoint = format!("http://{address}");
        let registration = register_node_client(
            endpoint.clone(),
            "node-client".into(),
            "0.1".into(),
            "linux".into(),
            "x64".into(),
        )
        .await
        .unwrap();
        assert_eq!(
            registration.accepted_protocol_version,
            HUB_NODE_PROTOCOL_VERSION
        );
        let response = submit_event_batch_client(
            endpoint.clone(),
            "node-client".into(),
            "run-client".into(),
            vec![b"{}".to_vec()],
        )
        .await
        .unwrap();
        assert_eq!(response.accepted_messages, 1);
        let heartbeat = heartbeat_client(endpoint.clone(), "node-client".into())
            .await
            .unwrap();
        assert_eq!(
            heartbeat.accepted_protocol_version,
            HUB_NODE_PROTOCOL_VERSION
        );
        let finalization = finalize_run_client(
            endpoint,
            "node-client".into(),
            "run-client".into(),
            "2026-09-15T12:00:00Z".into(),
            "fixture.exe".into(),
            "a".repeat(64),
        )
        .await
        .unwrap();
        assert_eq!(finalization.run_id, "run-client");
        assert_eq!(
            tw_core::TraceBundle::load(root.join("node-client").join("run-client"))
                .unwrap()
                .records
                .len(),
            1
        );
        std::fs::remove_dir_all(&root).unwrap();
        server.abort();
    }
    #[tokio::test]
    async fn registration_validates_and_is_deterministic() {
        let service = HubService::default();
        let request = RegisterNodeRequest {
            protocol_version: 1,
            node_id: "node-a".into(),
            node_version: "0.1".into(),
            platform: "linux".into(),
            architecture: "x64".into(),
            ..Default::default()
        };
        let response = service
            .register_node(tonic::Request::new(request))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.accepted_protocol_version, 1);
        assert!(service
            .registry
            .nodes
            .lock()
            .unwrap()
            .contains_key("node-a"));
        assert!(service
            .register_node(tonic::Request::new(RegisterNodeRequest {
                protocol_version: 2,
                ..Default::default()
            }))
            .await
            .is_err());
        assert_eq!(service.registry.nodes.lock().unwrap().len(), 1);
        let mut spool = OfflineSpool::new(4);
        spool.push(vec![vec![1, 2]]).unwrap();
        assert_eq!(spool.pop(), Some(vec![vec![1, 2]]));
        assert!(spool.push(vec![vec![0; 5]]).is_err());
        let batch = service
            .submit_event_batch(tonic::Request::new(EventBatchRequest {
                protocol_version: 1,
                node_id: "node-a".into(),
                run_id: "run".into(),
                collector_messages: vec![b"{}".to_vec()],
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(batch.accepted_messages, 1);
    }
    #[tokio::test]
    async fn batches_share_bounded_ingestion_state_per_node_run() {
        let service = HubService::default();
        register_test_node(&service).await;
        let started = collector_event(serde_json::json!({
            "event_type": "session_started", "sequence": 1,
            "observed_at": "2026-09-15T12:00:00Z", "agent_version": "bridge-0.1.0",
            "process_id": 42, "executable_path": "C:\\fixture.exe"
        }));
        let duplicate = started.clone();
        let ended = collector_event(serde_json::json!({
            "event_type": "session_ended", "sequence": 2,
            "observed_at": "2026-09-15T12:00:01Z", "agent_version": "bridge-0.1.0",
            "process_id": 42, "reason": "process-terminated"
        }));
        for message in [started, duplicate, ended] {
            service
                .submit_event_batch(tonic::Request::new(EventBatchRequest {
                    protocol_version: HUB_NODE_PROTOCOL_VERSION,
                    node_id: "node-a".into(),
                    run_id: "run-a".into(),
                    collector_messages: vec![message],
                }))
                .await
                .unwrap();
        }
        let records = service.ingested_records("node-a", "run-a");
        assert_eq!(records.len(), 3);
        assert!(
            matches!(&records[0], tw_core::TraceRecord::Lifecycle(record) if record.sequence == 1)
        );
        assert!(
            matches!(&records[1], tw_core::TraceRecord::Diagnostic(record) if record.code == "duplicate_sequence")
        );
        assert!(
            matches!(&records[2], tw_core::TraceRecord::Lifecycle(record) if record.sequence == 2)
        );
    }

    #[tokio::test]
    async fn finalization_persists_only_the_existing_ingested_run() {
        let service = HubService::default();
        register_test_node(&service).await;
        let started = collector_event(serde_json::json!({
            "event_type": "session_started", "sequence": 1,
            "observed_at": "2026-09-15T12:00:00Z", "agent_version": "bridge-0.1.0",
            "process_id": 42, "executable_path": "C:\\fixture.exe"
        }));
        service
            .submit_event_batch(tonic::Request::new(EventBatchRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                run_id: "run-a".into(),
                collector_messages: vec![started],
            }))
            .await
            .unwrap();
        let directory = std::env::temp_dir().join(format!(
            "traceweaver-hub-finalization-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        let manifest = tw_core::RunManifest::new(
            "run-a".into(),
            "2026-09-15T12:00:00Z".into(),
            "C:\\fixture.exe".into(),
            "a".repeat(64),
        );
        // The embedded server gives gRPC and Client API handlers cloned HubService
        // values. Verify that finalization publishes into the shared event store
        // visible through that independently held clone.
        let client_hub = service.clone();
        let saved = service
            .finalize_ingested_run("node-a", "run-a", &directory, manifest)
            .unwrap();
        assert!(saved.completed);
        assert_eq!(saved.lifecycle_count, 1);
        let loaded = tw_core::TraceBundle::load(&directory).unwrap();
        assert_eq!(loaded.records.len(), 1);
        assert!(service.ingested_records("node-a", "run-a").is_empty());
        let events = client_hub.live_events.retained_for_test();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "traceweaver.run.completed");
        assert_eq!(events[0].node_id, "node-a");
        assert_eq!(events[0].run_id, "run-a");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn finalization_rejects_missing_sessions_and_manifest_run_mismatches() {
        let service = HubService::default();
        let directory = std::env::temp_dir().join(format!(
            "traceweaver-hub-finalization-missing-{}",
            std::process::id()
        ));
        let mismatch = service.finalize_ingested_run(
            "node-a",
            "run-a",
            &directory,
            tw_core::RunManifest::new(
                "other-run".into(),
                "2026-09-15T12:00:00Z".into(),
                "fixture".into(),
                "a".repeat(64),
            ),
        );
        assert!(matches!(mismatch, Err(tw_core::TraceError::Integrity(_))));
        let missing = service.finalize_ingested_run(
            "node-a",
            "run-a",
            &directory,
            tw_core::RunManifest::new(
                "run-a".into(),
                "2026-09-15T12:00:00Z".into(),
                "fixture".into(),
                "a".repeat(64),
            ),
        );
        assert!(matches!(missing, Err(tw_core::TraceError::Integrity(_))));
    }
    fn sequenced_delivery(sequence: u64, collector_message: Vec<u8>) -> SequencedCollectorMessage {
        SequencedCollectorMessage {
            stream_sequence: sequence,
            payload_sha256: tw_core::sha256_hex(&collector_message),
            collector_message,
        }
    }

    #[tokio::test]
    async fn sequenced_delivery_ack_gap_duplicate_conflict_and_resume_are_deterministic() {
        let service = HubService::default();
        register_test_node(&service).await;
        let message = collector_event(serde_json::json!({
            "event_type":"session_started", "sequence":1,
            "observed_at":"2026-09-16T00:00:00Z", "agent_version":"ack-test",
            "process_id":42, "executable_path":"fixture.exe"
        }));
        let request = SequencedEventBatchRequest {
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            node_id: "node-a".into(),
            run_id: "run-ack".into(),
            deliveries: vec![sequenced_delivery(1, message.clone())],
        };
        let accepted = service
            .submit_sequenced_event_batch(request.clone())
            .unwrap();
        assert_eq!(accepted.result, DeliveryResult::Accepted as i32);
        assert_eq!(
            (accepted.through_sequence, accepted.next_expected_sequence),
            (1, 2)
        );
        assert_eq!(service.ingested_records("node-a", "run-ack").len(), 1);
        let duplicate = service.submit_sequenced_event_batch(request).unwrap();
        assert_eq!(duplicate.result, DeliveryResult::Duplicate as i32);
        assert_eq!(service.ingested_records("node-a", "run-ack").len(), 1);
        let gap = service
            .submit_sequenced_event_batch(SequencedEventBatchRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                run_id: "run-ack".into(),
                deliveries: vec![sequenced_delivery(3, message.clone())],
            })
            .unwrap();
        assert_eq!(gap.result, DeliveryResult::Gap as i32);
        assert_eq!(gap.through_sequence, 1);
        let resume = service
            .resume_run(ResumeRunRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                run_id: "run-ack".into(),
                node_session_id: "session-2".into(),
                local_through_sequence: 0,
            })
            .unwrap();
        assert_eq!(
            (
                resume.last_contiguous_accepted_sequence,
                resume.next_expected_sequence
            ),
            (1, 2)
        );
        let conflict = service
            .submit_sequenced_event_batch(SequencedEventBatchRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                run_id: "run-ack".into(),
                deliveries: vec![sequenced_delivery(1, b"different".to_vec())],
            })
            .unwrap_err();
        assert_eq!(conflict.code(), tonic::Code::AlreadyExists);
        assert_eq!(service.ingested_records("node-a", "run-ack").len(), 1);
    }

    fn durable_entry(node: &str, run: &str, sequence: u64, bytes: &[u8]) -> DurableNodeSpoolEntry {
        DurableNodeSpoolEntry {
            node_id: node.into(),
            run_id: run.into(),
            stream_sequence: sequence,
            payload_sha256: tw_core::sha256_hex(bytes),
            collector_message: bytes.to_vec(),
        }
    }
    fn spool_limits() -> DurableNodeSpoolLimits {
        DurableNodeSpoolLimits {
            max_bytes: 64,
            max_entries: 3,
            max_entry_bytes: 32,
        }
    }
    #[test]
    fn durable_node_spool_recovers_fifo_and_scoped_acknowledgements() {
        let path = std::env::temp_dir().join(format!("tw-durable-spool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        let mut spool = DurableNodeSpool::open(&path, spool_limits()).unwrap();
        spool
            .enqueue(durable_entry("node", "run-a", 1, b"one"))
            .unwrap();
        spool
            .enqueue(durable_entry("node", "run-a", 2, b"two"))
            .unwrap();
        spool
            .enqueue(durable_entry("node", "run-b", 1, b"three"))
            .unwrap();
        drop(spool);
        let mut reopened = DurableNodeSpool::open(&path, spool_limits()).unwrap();
        assert_eq!(
            reopened
                .entries()
                .iter()
                .map(|e| (e.run_id.as_str(), e.stream_sequence))
                .collect::<Vec<_>>(),
            vec![("run-a", 1), ("run-a", 2), ("run-b", 1)]
        );
        reopened.acknowledge("node", "run-a", 1).unwrap();
        drop(reopened);
        let reopened = DurableNodeSpool::open(&path, spool_limits()).unwrap();
        assert_eq!(
            reopened
                .entries()
                .iter()
                .map(|e| (e.run_id.as_str(), e.stream_sequence))
                .collect::<Vec<_>>(),
            vec![("run-a", 2), ("run-b", 1)]
        );
        std::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn durable_node_spool_rejects_bounds_and_corruption_without_discarding_entries() {
        let path =
            std::env::temp_dir().join(format!("tw-durable-spool-bounds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        let mut spool = DurableNodeSpool::open(&path, spool_limits()).unwrap();
        spool
            .enqueue(durable_entry("node", "run", 1, b"one"))
            .unwrap();
        assert!(spool
            .enqueue(durable_entry("node", "run", 2, &[0; 33]))
            .is_err());
        assert_eq!(spool.entries().len(), 1);
        drop(spool);
        std::fs::write(path.join("node-spool-v1.json"), b"{").unwrap();
        assert!(DurableNodeSpool::open(&path, spool_limits()).is_err());
        std::fs::remove_dir_all(path).unwrap();
    }

    #[tokio::test]
    async fn durable_node_spool_replays_only_after_hub_acknowledgement() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let service = HubService::default();
        let server = tokio::spawn(serve_with_service(address, service.clone()));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        register_node_client(
            format!("http://{address}"),
            "node-durable".into(),
            "test".into(),
            "linux".into(),
            "x64".into(),
        )
        .await
        .unwrap();
        let path =
            std::env::temp_dir().join(format!("tw-durable-spool-replay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        let mut spool = DurableNodeSpool::open(
            &path,
            DurableNodeSpoolLimits {
                max_bytes: 16 * 1024,
                max_entries: 3,
                max_entry_bytes: MAX_ADAPTER_LINE_BYTES,
            },
        )
        .unwrap();
        let event = collector_event(serde_json::json!({
            "event_type":"session_started", "sequence":1,
            "observed_at":"2026-09-16T00:00:00Z", "agent_version":"spool-test",
            "process_id":42, "executable_path":"fixture.exe"
        }));
        spool
            .enqueue(durable_entry("node-durable", "run-durable", 1, &event))
            .unwrap();
        assert_eq!(
            flush_durable_node_spool(
                &mut spool,
                format!("http://{address}"),
                "durable-session".into(),
            )
            .await
            .unwrap(),
            1
        );
        assert!(spool.entries().is_empty());
        assert_eq!(
            service
                .ingested_records("node-durable", "run-durable")
                .len(),
            1
        );
        server.abort();
        let _ = std::fs::remove_dir_all(&path);
    }

    #[test]
    fn durable_node_spool_rejects_incomplete_update_and_nonmonotonic_ack() {
        let path = std::env::temp_dir().join(format!(
            "tw-durable-spool-incomplete-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        let mut spool = DurableNodeSpool::open(&path, spool_limits()).unwrap();
        spool
            .enqueue(durable_entry("node", "run", 1, b"one"))
            .unwrap();
        spool
            .enqueue(durable_entry("node", "run", 2, b"two"))
            .unwrap();
        spool.acknowledge("node", "run", 1).unwrap();
        assert!(spool.acknowledge("node", "run", 0).is_err());
        drop(spool);
        std::fs::write(path.join(DURABLE_NODE_SPOOL_TEMP_FILE), b"partial").unwrap();
        assert!(DurableNodeSpool::open(&path, spool_limits()).is_err());
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[tokio::test]
    async fn durable_hub_delivery_state_recovers_ack_and_duplicate_conflict() {
        let root = std::env::temp_dir().join(format!("tw-durable-hub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let first = HubService::with_bundle_root(&root);
        register_test_node(&first).await;
        let message = collector_event(serde_json::json!({
            "event_type":"session_started", "sequence":1,
            "observed_at":"2026-09-16T00:00:00Z", "agent_version":"durable-hub",
            "process_id":42, "executable_path":"fixture.exe"
        }));
        let accepted = first
            .submit_sequenced_event_batch(SequencedEventBatchRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                run_id: "durable-run".into(),
                deliveries: vec![sequenced_delivery(1, message.clone())],
            })
            .unwrap();
        assert_eq!(accepted.through_sequence, 1);
        drop(first);
        let recovered = HubService::with_bundle_root(&root);
        register_test_node(&recovered).await;
        let resume = recovered
            .resume_run(ResumeRunRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                run_id: "durable-run".into(),
                node_session_id: "restart".into(),
                local_through_sequence: 0,
            })
            .unwrap();
        assert_eq!(resume.last_contiguous_accepted_sequence, 1);
        let duplicate = recovered
            .submit_sequenced_event_batch(SequencedEventBatchRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                run_id: "durable-run".into(),
                deliveries: vec![sequenced_delivery(1, message)],
            })
            .unwrap();
        assert_eq!(duplicate.result, DeliveryResult::Duplicate as i32);
        let conflict = recovered.submit_sequenced_event_batch(SequencedEventBatchRequest {
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            node_id: "node-a".into(),
            run_id: "durable-run".into(),
            deliveries: vec![sequenced_delivery(1, b"different".to_vec())],
        });
        assert_eq!(conflict.unwrap_err().code(), tonic::Code::AlreadyExists);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn durable_hub_delivery_state_rejects_corruption_and_isolates_streams() {
        let root =
            std::env::temp_dir().join(format!("tw-durable-hub-corrupt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let first = HubService::with_bundle_root(&root);
        register_test_node(&first).await;
        for (run_id, sequence) in [("run-a", 1u64), ("run-b", 1u64)] {
            first
                .submit_sequenced_event_batch(SequencedEventBatchRequest {
                    protocol_version: HUB_NODE_PROTOCOL_VERSION,
                    node_id: "node-a".into(),
                    run_id: run_id.into(),
                    deliveries: vec![sequenced_delivery(
                        sequence,
                        format!("{{}}-{run_id}").into_bytes(),
                    )],
                })
                .unwrap();
        }
        drop(first);
        let recovered = HubService::with_bundle_root(&root);
        register_test_node(&recovered).await;
        for run_id in ["run-a", "run-b"] {
            assert_eq!(
                recovered
                    .resume_run(ResumeRunRequest {
                        protocol_version: HUB_NODE_PROTOCOL_VERSION,
                        node_id: "node-a".into(),
                        run_id: run_id.into(),
                        node_session_id: "restarted".into(),
                        local_through_sequence: 0
                    })
                    .unwrap()
                    .last_contiguous_accepted_sequence,
                1
            );
        }
        drop(recovered);
        let state = root
            .join(".traceweaver-delivery-state")
            .join(DURABLE_HUB_DELIVERY_STATE_FILE);
        std::fs::write(&state, b"{").unwrap();
        let corrupt = HubService::with_bundle_root(&root);
        register_test_node(&corrupt).await;
        assert_eq!(
            corrupt
                .resume_run(ResumeRunRequest {
                    protocol_version: HUB_NODE_PROTOCOL_VERSION,
                    node_id: "node-a".into(),
                    run_id: "run-a".into(),
                    node_session_id: "restarted".into(),
                    local_through_sequence: 0
                })
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn managed_delivery_marker_rejects_unbound_legacy_stream_rows() {
        let root = std::env::temp_dir().join(format!(
            "tw-managed-marker-mixed-streams-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let service = HubService::with_bundle_root(&root);
        register_test_node(&service).await;
        let message = collector_event(serde_json::json!({
            "event_type":"session_started", "sequence":1,
            "observed_at":"2026-09-16T00:00:00Z", "agent_version":"legacy-row",
            "process_id":42, "executable_path":"fixture.exe"
        }));
        service
            .submit_sequenced_event_batch(SequencedEventBatchRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                run_id: "legacy-run".into(),
                deliveries: vec![sequenced_delivery(1, message)],
            })
            .unwrap();
        drop(service);

        let state_path = root
            .join(".traceweaver-delivery-state")
            .join(DURABLE_HUB_DELIVERY_STATE_FILE);
        let mut encoded: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        encoded["managed_hub_id"] = serde_json::Value::String("hub-marker-only".into());
        encoded["format_version"] =
            serde_json::Value::from(DURABLE_HUB_DELIVERY_STATE_MANAGED_VERSION);
        std::fs::write(&state_path, serde_json::to_vec(&encoded).unwrap()).unwrap();

        let reopened = HubService::with_bundle_root(&root);
        assert!(reopened
            .load_durable_delivery_state()
            .unwrap_err()
            .contains("unbound legacy stream"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn durable_delivery_state_versions_separate_managed_and_legacy_snapshots() {
        let root =
            std::env::temp_dir().join(format!("tw-delivery-state-version-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let service = HubService::with_bundle_root(&root);
        let legacy = HubService::serialize_durable_delivery_state(&BTreeMap::new(), None).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&legacy).unwrap()["format_version"],
            DURABLE_HUB_DELIVERY_STATE_LEGACY_VERSION
        );
        let path = root
            .join(".traceweaver-delivery-state")
            .join(DURABLE_HUB_DELIVERY_STATE_FILE);
        let stale_temp = path.with_file_name(format!("{DURABLE_HUB_DELIVERY_STATE_FILE}.tmp"));
        std::fs::write(&stale_temp, b"stale temporary snapshot").unwrap();
        service
            .persist_durable_delivery_state(&BTreeMap::new())
            .unwrap();
        let persisted_legacy = std::fs::read(&path).unwrap();
        assert_eq!(
            std::fs::read(&stale_temp).unwrap(),
            b"stale temporary snapshot"
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&persisted_legacy).unwrap()
                ["format_version"],
            DURABLE_HUB_DELIVERY_STATE_LEGACY_VERSION
        );

        let managed =
            HubService::serialize_durable_delivery_state(&BTreeMap::new(), Some("hub-v2")).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&managed).unwrap()["format_version"],
            DURABLE_HUB_DELIVERY_STATE_MANAGED_VERSION
        );
        for (encoded, expected_error) in [
            (
                {
                    let mut value: serde_json::Value = serde_json::from_slice(&managed).unwrap();
                    value["format_version"] =
                        serde_json::Value::from(DURABLE_HUB_DELIVERY_STATE_LEGACY_VERSION);
                    serde_json::to_vec(&value).unwrap()
                },
                "version does not match",
            ),
            (
                {
                    let mut value: serde_json::Value = serde_json::from_slice(&legacy).unwrap();
                    value["format_version"] =
                        serde_json::Value::from(DURABLE_HUB_DELIVERY_STATE_MANAGED_VERSION);
                    serde_json::to_vec(&value).unwrap()
                },
                "version does not match",
            ),
        ] {
            std::fs::write(&path, encoded).unwrap();
            assert!(service
                .load_durable_delivery_state()
                .unwrap_err()
                .contains(expected_error));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn delivery_state_writer_lock_follows_service_clones() {
        let root = std::env::temp_dir().join(format!(
            "tw-delivery-writer-lock-clone-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mut first = HubService::with_bundle_root(&root);
        first.prepare_delivery_state_writer().unwrap();
        let passive_file = first
            .delivery_state_writer_lock
            .as_ref()
            .unwrap()
            ._file
            .as_ref()
            .unwrap()
            .try_clone()
            .unwrap();
        let first_clone = first.clone();
        drop(first);

        let mut competing = HubService::with_bundle_root(&root);
        assert_eq!(
            competing
                .prepare_delivery_state_writer()
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
        drop(first_clone);
        competing.prepare_delivery_state_writer().unwrap();

        let mut contender_while_passive_fd_open = HubService::with_bundle_root(&root);
        assert_eq!(
            contender_while_passive_fd_open
                .prepare_delivery_state_writer()
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
        drop(contender_while_passive_fd_open);

        drop(passive_file);

        let mut contender_after_passive_fd_close = HubService::with_bundle_root(&root);
        assert_eq!(
            contender_after_passive_fd_close
                .prepare_delivery_state_writer()
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
        drop(contender_after_passive_fd_close);
        drop(competing);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn ownerless_service_cannot_mutate_or_resume_managed_delivery_state() {
        let root =
            std::env::temp_dir().join(format!("tw-ownerless-managed-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let raw = br#"{"protocol_version":2,"message_type":"traceweaver.diagnostic","payload":{"message":"hook unavailable"}}"#.to_vec();
        let mut run = HubTransportRun::new();
        run.accepted.insert(
            1,
            AcceptedDelivery {
                payload_sha256: tw_core::sha256_hex(&raw),
            },
        );
        run.raw_bytes = raw.len();
        run.last_contiguous_sequence = 1;
        run.managed_evidence = Some(ManagedEvidenceSession {
            assignment_fingerprint: "a".repeat(64),
            plan_sha256: "b".repeat(64),
            frames: BTreeMap::from([(1, raw)]),
        });
        let runs = BTreeMap::from([(("node-a".into(), "run-managed".into()), run)]);
        let bytes =
            HubService::serialize_durable_delivery_state(&runs, Some("hub-managed")).unwrap();
        let path = root
            .join(".traceweaver-delivery-state")
            .join(DURABLE_HUB_DELIVERY_STATE_FILE);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, bytes).unwrap();

        let service = HubService::with_bundle_root(&root);
        register_test_node(&service).await;
        let before = std::fs::read(&path).unwrap();
        let legacy = service
            .ingest_event_batch(EventBatchRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                run_id: "run-managed".into(),
                collector_messages: vec![b"{}".to_vec()],
            })
            .unwrap_err();
        assert_eq!(legacy.code(), tonic::Code::FailedPrecondition);
        let sequenced = service
            .submit_sequenced_event_batch(SequencedEventBatchRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                run_id: "run-managed".into(),
                deliveries: vec![sequenced_delivery(2, b"new suffix".to_vec())],
            })
            .unwrap_err();
        assert_eq!(sequenced.code(), tonic::Code::FailedPrecondition);
        let resume = service
            .resume_run(ResumeRunRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                run_id: "run-managed".into(),
                node_session_id: "ownerless-replay".into(),
                local_through_sequence: 1,
            })
            .unwrap_err();
        assert_eq!(resume.code(), tonic::Code::FailedPrecondition);
        let completion = service
            .complete_run(CompleteRunRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                run_id: "run-managed".into(),
                final_sequence: 1,
            })
            .unwrap_err();
        assert_eq!(completion.code(), tonic::Code::FailedPrecondition);
        let finalize = service
            .finalize_run(tonic::Request::new(FinalizeRunRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                run_id: "run-managed".into(),
                created_at: "2026-09-16T00:00:00Z".into(),
                target_path: "fixture".into(),
                target_sha256: "c".repeat(64),
            }))
            .await
            .unwrap_err();
        assert_eq!(finalize.code(), tonic::Code::FailedPrecondition);
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(
            service
                .transport_runs
                .lock()
                .unwrap()
                .get(&("node-a".into(), "run-managed".into()))
                .unwrap()
                .last_contiguous_sequence,
            1
        );
        assert!(service.ingestion_sessions.lock().unwrap().is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn managed_evidence_loader_rejects_legacy_delivery_completion_flags() {
        let root = std::env::temp_dir().join(format!(
            "tw-managed-completion-flags-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let raw = br#"{"protocol_version":2,"message_type":"traceweaver.diagnostic","payload":{"message":"hook unavailable"}}"#.to_vec();
        let digest = tw_core::sha256_hex(&raw);
        let mut run = HubTransportRun::new();
        run.accepted.insert(
            1,
            AcceptedDelivery {
                payload_sha256: digest,
            },
        );
        run.raw_bytes = raw.len();
        run.last_contiguous_sequence = 1;
        run.managed_evidence = Some(ManagedEvidenceSession {
            assignment_fingerprint: "a".repeat(64),
            plan_sha256: "b".repeat(64),
            frames: BTreeMap::from([(1, raw)]),
        });
        let runs = BTreeMap::from([(("node-managed".into(), "run-managed".into()), run)]);
        let valid =
            HubService::serialize_durable_delivery_state(&runs, Some("hub-managed")).unwrap();
        let path = root
            .join(".traceweaver-delivery-state")
            .join(DURABLE_HUB_DELIVERY_STATE_FILE);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();

        for (field, value) in [
            ("state", serde_json::Value::from(2)),
            ("final_sequence", serde_json::Value::from(1)),
            ("finalized", serde_json::Value::Bool(true)),
        ] {
            let mut encoded: serde_json::Value = serde_json::from_slice(&valid).unwrap();
            encoded["streams"][0][field] = value;
            std::fs::write(&path, serde_json::to_vec(&encoded).unwrap()).unwrap();
            let reopened = HubService::with_bundle_root(&root);
            assert!(reopened
                .load_durable_delivery_state()
                .unwrap_err()
                .contains("incompatible legacy completion state"));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn managed_evidence_submit_is_atomic_on_capacity_and_write_failure() {
        let frame = br#"{"protocol_version":2,"message_type":"traceweaver.diagnostic","payload":{"message":"hook unavailable"}}"#.to_vec();
        for write_failure in [false, true] {
            let root = std::env::temp_dir().join(format!(
                "tw-managed-submit-atomic-{}-{write_failure}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&root);
            let service = HubService::with_bundle_root(&root);
            register_test_node(&service).await;
            let key = ("node-a".to_owned(), "run-managed".to_owned());
            let mut run = HubTransportRun::new();
            run.managed_evidence = Some(ManagedEvidenceSession {
                assignment_fingerprint: "a".repeat(64),
                plan_sha256: "b".repeat(64),
                frames: BTreeMap::new(),
            });
            if !write_failure {
                run.raw_bytes = MAX_HUB_TRANSPORT_BYTES;
            }
            service
                .transport_runs
                .lock()
                .unwrap()
                .insert(key.clone(), run);
            service.ingestion_sessions.lock().unwrap().insert(
                key.clone(),
                HubIngestionSession {
                    ingestor: tw_ingest::Ingestor::new(key.1.clone()),
                    records: Vec::new(),
                },
            );
            *service.managed_hub_id.lock().unwrap() = Some("hub-managed".into());
            let authority = ManagedCaptureAuthority {
                state: HubRunState::Capturing,
                hub_id: "hub-managed".into(),
                assignment_fingerprint: "a".repeat(64),
                plan_sha256: "b".repeat(64),
                product_capture: false,
                product_readiness_proof: None,
            };
            if write_failure {
                std::fs::create_dir_all(
                    root.join(".traceweaver-delivery-state")
                        .join(DURABLE_HUB_DELIVERY_STATE_FILE),
                )
                .unwrap();
            }
            let error = service
                .submit_sequenced_event_batch_with_capture_state(
                    SequencedEventBatchRequest {
                        protocol_version: HUB_NODE_PROTOCOL_VERSION,
                        node_id: key.0.clone(),
                        run_id: key.1.clone(),
                        deliveries: vec![sequenced_delivery(1, frame.clone())],
                    },
                    false,
                    Some(&authority),
                )
                .unwrap_err();
            assert_eq!(
                error.code(),
                if write_failure {
                    tonic::Code::Unavailable
                } else {
                    tonic::Code::ResourceExhausted
                }
            );
            let unchanged = service.transport_runs.lock().unwrap();
            let run = unchanged.get(&key).unwrap();
            assert_eq!(run.last_contiguous_sequence, 0);
            assert!(run.accepted.is_empty());
            assert_eq!(
                run.raw_bytes,
                if write_failure {
                    0
                } else {
                    MAX_HUB_TRANSPORT_BYTES
                }
            );
            drop(unchanged);
            assert!(service.ingested_records(&key.0, &key.1).is_empty());
            assert_eq!(
                service.delivery_state_fault.lock().unwrap().is_some(),
                write_failure
            );
            let _ = std::fs::remove_dir_all(root);
        }
    }

    #[test]
    fn managed_snapshot_serialized_bound_is_nonsticky_and_allows_later_persist() {
        let root = std::env::temp_dir().join(format!(
            "tw-managed-snapshot-capacity-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let service = HubService::with_bundle_root(&root);
        let raw = vec![0x5a; MAX_ADAPTER_LINE_BYTES];
        let digest = tw_core::sha256_hex(&raw);
        let mut run = HubTransportRun::new();
        run.managed_evidence = Some(ManagedEvidenceSession {
            assignment_fingerprint: "a".repeat(64),
            plan_sha256: "b".repeat(64),
            frames: BTreeMap::new(),
        });
        for sequence in 1..=1024 {
            run.accepted.insert(
                sequence,
                AcceptedDelivery {
                    payload_sha256: digest.clone(),
                },
            );
            run.managed_evidence
                .as_mut()
                .unwrap()
                .frames
                .insert(sequence, raw.clone());
        }
        run.raw_bytes = raw.len() * 1024;
        run.last_contiguous_sequence = 1024;
        let oversized = BTreeMap::from([(("node-a".into(), "run-large".into()), run)]);
        assert_eq!(
            service
                .persist_managed_candidate(&oversized, "hub-managed")
                .unwrap_err()
                .code(),
            tonic::Code::ResourceExhausted
        );
        assert!(service.delivery_state_fault.lock().unwrap().is_none());
        let path = service.delivery_state_path().unwrap();
        assert!(!path.exists());
        service
            .persist_managed_candidate(&BTreeMap::new(), "hub-managed")
            .unwrap();
        assert!(path.exists());
        assert!(service.delivery_state_fault.lock().unwrap().is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn guided_certificate_requires_exact_single_uri_san_and_complete_der() {
        let node_id = "node-0123456789abcdef0123456789abcdef";
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let uri = crate::enrollment_invitation::node_uri_san(node_id)
            .try_into()
            .unwrap();
        params.subject_alt_names = vec![SanType::URI(uri)];
        let key = KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key).unwrap();
        assert!(has_exact_guided_node_uri_san(
            certificate.der().as_ref(),
            node_id
        ));

        let mut trailing_data = certificate.der().as_ref().to_vec();
        trailing_data.push(0);
        assert!(!has_exact_guided_node_uri_san(&trailing_data, node_id));

        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.subject_alt_names = vec![
            SanType::URI(
                crate::enrollment_invitation::node_uri_san(node_id)
                    .try_into()
                    .unwrap(),
            ),
            SanType::DnsName("extra.example".try_into().unwrap()),
        ];
        let key = KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key).unwrap();
        assert!(!has_exact_guided_node_uri_san(
            certificate.der().as_ref(),
            node_id
        ));
    }

    fn test_node_certificate_der(
        node_id: &str,
        not_before: i64,
        not_after: i64,
        include_uri_san: bool,
    ) -> Vec<u8> {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.not_before = time::OffsetDateTime::from_unix_timestamp(not_before).unwrap();
        params.not_after = time::OffsetDateTime::from_unix_timestamp(not_after).unwrap();
        if include_uri_san {
            params.subject_alt_names = vec![SanType::URI(
                crate::enrollment_invitation::node_uri_san(node_id)
                    .try_into()
                    .unwrap(),
            )];
        }
        let key = KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().der().as_ref().to_vec()
    }

    fn static_node_auth_service(certificate_der: &[u8], node_id: &str) -> HubService {
        HubService::default().with_authenticated_node_certificates(BTreeMap::from([(
            tw_core::sha256_hex(certificate_der),
            node_id.into(),
        )]))
    }

    fn assert_invalid_node_certificate_status(status: tonic::Status) {
        assert_eq!(status.code(), tonic::Code::Unauthenticated);
        assert_eq!(status.message(), INVALID_NODE_CERTIFICATE_VALIDITY);
    }

    #[test]
    #[allow(clippy::result_large_err)]
    fn authenticated_node_leaf_validity_is_rechecked_for_each_der_validation() {
        let node_id = "node-expiry-boundary";
        let not_before = 1_700_000_000;
        let not_after = not_before + 60;
        let certificate_der = test_node_certificate_der(node_id, not_before, not_after, false);
        let service = static_node_auth_service(&certificate_der, node_id);
        let check_at =
            |now| service.validate_authenticated_node_der(&certificate_der, node_id, || Ok(now));

        assert_eq!(
            check_at(not_before - 1).unwrap_err().code(),
            tonic::Code::Unauthenticated
        );
        check_at(not_before).unwrap();
        check_at(not_after - 1).unwrap();
        assert_invalid_node_certificate_status(check_at(not_after).unwrap_err());
        assert_invalid_node_certificate_status(check_at(not_after + 1).unwrap_err());
    }

    #[test]
    fn authenticated_node_validity_fails_closed_for_clock_der_and_preserves_guided_identity() {
        let node_id = "node-guided-expiry";
        let not_before = 1_700_000_000;
        let not_after = not_before + 60;
        let valid_der = test_node_certificate_der(node_id, not_before, not_after, true);
        let live_bindings = Arc::new(RwLock::new(BTreeMap::from([(
            tw_core::sha256_hex(&valid_der),
            (node_id.into(), true),
        )])));
        let service = HubService::default().with_live_node_auth_bindings(live_bindings);

        service
            .validate_authenticated_node_der(&valid_der, node_id, || Ok(not_before))
            .unwrap();
        assert_invalid_node_certificate_status(
            service
                .validate_authenticated_node_der(&valid_der, node_id, || Ok(not_after))
                .unwrap_err(),
        );
        assert_eq!(
            service
                .validate_authenticated_node_der(&valid_der, "node-other", || {
                    panic!("Node ID mismatch must be rejected before reading the clock")
                })
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );

        let wrong_san_der = test_node_certificate_der("node-other", not_before, not_after, true);
        let wrong_san_service =
            HubService::default().with_live_node_auth_bindings(Arc::new(RwLock::new(
                BTreeMap::from([(tw_core::sha256_hex(&wrong_san_der), (node_id.into(), true))]),
            )));
        assert_eq!(
            wrong_san_service
                .validate_authenticated_node_der(&wrong_san_der, node_id, || Ok(not_before))
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );

        let mut trailing_guided_der = valid_der.clone();
        trailing_guided_der.push(0);
        let trailing_guided_service = HubService::default().with_live_node_auth_bindings(Arc::new(
            RwLock::new(BTreeMap::from([(
                tw_core::sha256_hex(&trailing_guided_der),
                (node_id.into(), true),
            )])),
        ));
        assert_invalid_node_certificate_status(
            trailing_guided_service
                .validate_authenticated_node_der(&trailing_guided_der, node_id, || Ok(not_before))
                .unwrap_err(),
        );

        for der in [Vec::new(), {
            let mut trailing = valid_der.clone();
            trailing.push(0);
            trailing
        }] {
            let malformed_service = static_node_auth_service(&der, node_id);
            assert_invalid_node_certificate_status(
                malformed_service
                    .validate_authenticated_node_der(&der, node_id, || Ok(not_before))
                    .unwrap_err(),
            );
        }

        let unavailable = checked_hub_unix_seconds(Err(()));
        assert_invalid_node_certificate_status(
            static_node_auth_service(&valid_der, node_id)
                .validate_authenticated_node_der(&valid_der, node_id, || unavailable)
                .unwrap_err(),
        );
        let out_of_range = checked_hub_unix_seconds(Ok(i64::MAX as u64 + 1));
        assert!(out_of_range.is_err());
        assert_invalid_node_certificate_status(
            static_node_auth_service(&valid_der, node_id)
                .validate_authenticated_node_der(&valid_der, node_id, || out_of_range)
                .unwrap_err(),
        );
    }

    #[test]
    fn no_auth_embedded_node_validation_does_not_require_tls_peer_context() {
        HubService::default()
            .validate_authenticated_node(&tonic::Request::new(()), "node-embedded")
            .unwrap();
    }

    #[tokio::test]
    async fn mtls_registration_requires_a_bound_client_certificate_identity() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let (hub_config, node_config) = test_mtls_configs("node-mtls");
        let server = tokio::spawn(serve_mtls_with_service(
            address,
            HubService::default(),
            hub_config,
        ));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let endpoint = format!("https://localhost:{}", address.port());
        let mut client = connect_mtls_node_registry_client(endpoint, &node_config)
            .await
            .unwrap();
        let accepted = client
            .register_node(RegisterNodeRequest {
                supported_run_control_versions: Vec::new(),
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-mtls".into(),
                node_version: "test".into(),
                platform: "linux".into(),
                architecture: "x64".into(),
                capture_adapters: Vec::new(),
                capture_capabilities: Vec::new(),
                environment_capabilities: Vec::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(accepted.node_id, "node-mtls");
        let heartbeat = client
            .heartbeat(HeartbeatRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-mtls".into(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(heartbeat.node_id, "node-mtls");
        let impersonation = client
            .heartbeat(HeartbeatRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-other".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(impersonation.code(), tonic::Code::PermissionDenied);
        server.abort();
    }

    #[tokio::test]
    async fn mtls_delivery_preserves_registration_ack_resume_and_duplicate_semantics() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let (hub_config, node_config) = test_mtls_configs("node-mtls-delivery");
        let server = tokio::spawn(serve_mtls_with_service(
            address,
            HubService::default(),
            hub_config,
        ));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        let endpoint = format!("https://localhost:{}", address.port());
        let mut client = connect_mtls_node_registry_client(endpoint, &node_config)
            .await
            .unwrap();
        client
            .register_node(RegisterNodeRequest {
                supported_run_control_versions: Vec::new(),
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-mtls-delivery".into(),
                node_version: "test".into(),
                platform: "linux".into(),
                architecture: "x64".into(),
                capture_adapters: Vec::new(),
                capture_capabilities: Vec::new(),
                environment_capabilities: Vec::new(),
            })
            .await
            .unwrap();
        let message = collector_event(serde_json::json!({
            "event_type":"session_started", "sequence":1,
            "observed_at":"2026-09-16T00:00:00Z", "agent_version":"mtls-delivery-test",
            "process_id":42, "executable_path":"fixture.exe"
        }));
        let request = SequencedEventBatchRequest {
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            node_id: "node-mtls-delivery".into(),
            run_id: "run-mtls-delivery".into(),
            deliveries: vec![sequenced_delivery(1, message)],
        };
        let accepted = client
            .submit_sequenced_event_batch(request.clone())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(accepted.result, DeliveryResult::Accepted as i32);
        assert_eq!(
            (accepted.through_sequence, accepted.next_expected_sequence),
            (1, 2)
        );
        let resumed = client
            .resume_run(ResumeRunRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-mtls-delivery".into(),
                run_id: "run-mtls-delivery".into(),
                node_session_id: "reconnected-session".into(),
                local_through_sequence: 0,
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            (
                resumed.last_contiguous_accepted_sequence,
                resumed.next_expected_sequence,
            ),
            (1, 2)
        );
        let duplicate = client
            .submit_sequenced_event_batch(request)
            .await
            .unwrap()
            .into_inner();
        assert_eq!(duplicate.result, DeliveryResult::Duplicate as i32);
        assert_eq!(duplicate.through_sequence, 1);
        server.abort();
    }

    #[tokio::test]
    async fn mtls_durable_spool_flush_uses_authenticated_resume_and_ack_retirement() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let hub_root =
            std::env::temp_dir().join(format!("tw-mtls-durable-hub-{}", std::process::id()));
        let spool_root =
            std::env::temp_dir().join(format!("tw-mtls-durable-spool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&hub_root);
        let _ = std::fs::remove_dir_all(&spool_root);
        let node_id = "node-mtls-spool";
        let (hub_config, node_config) = test_mtls_configs(node_id);
        let service = HubService::with_bundle_root(&hub_root);
        let server = tokio::spawn(serve_mtls_with_service(
            address,
            service.clone(),
            hub_config,
        ));
        wait_for_loopback_listener(address).await.unwrap();

        let endpoint = format!("https://localhost:{}", address.port());
        let mut client = connect_mtls_node_registry_client(endpoint.clone(), &node_config)
            .await
            .unwrap();
        client
            .register_node(RegisterNodeRequest {
                supported_run_control_versions: Vec::new(),
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: node_id.into(),
                node_version: "test".into(),
                platform: "linux".into(),
                architecture: "x64".into(),
                capture_adapters: Vec::new(),
                capture_capabilities: Vec::new(),
                environment_capabilities: Vec::new(),
            })
            .await
            .unwrap();
        let event = collector_event(serde_json::json!({
            "event_type":"session_started", "sequence":1,
            "observed_at":"2026-09-16T00:00:00Z", "agent_version":"mtls-spool-test",
            "process_id":42, "executable_path":"fixture.exe"
        }));
        let mut spool = DurableNodeSpool::open(
            &spool_root,
            DurableNodeSpoolLimits {
                max_bytes: 16 * 1024,
                max_entries: 3,
                max_entry_bytes: MAX_ADAPTER_LINE_BYTES,
            },
        )
        .unwrap();
        spool
            .enqueue(durable_entry(node_id, "run-mtls-spool", 1, &event))
            .unwrap();

        assert_eq!(
            flush_durable_node_spool_mtls(
                &mut spool,
                endpoint,
                &node_config,
                "reconnected-session".into(),
            )
            .await
            .unwrap(),
            1
        );
        assert!(spool.entries().is_empty());
        assert_eq!(service.ingested_records(node_id, "run-mtls-spool").len(), 1);
        server.abort();
        let _ = std::fs::remove_dir_all(&hub_root);
        let _ = std::fs::remove_dir_all(&spool_root);
    }

    #[tokio::test]
    async fn mtls_client_rejects_hostname_mismatch_and_invalid_configs() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let (mut hub_config, mut node_config) = test_mtls_configs("node-mtls");
        let (fingerprint, node_id) = hub_config
            .node_certificate_sha256
            .iter()
            .next()
            .map(|(fingerprint, node_id)| (fingerprint.clone(), node_id.clone()))
            .unwrap();
        hub_config.node_certificate_sha256.clear();
        hub_config
            .node_certificate_sha256
            .insert(fingerprint.to_ascii_uppercase(), node_id);
        assert!(hub_config.validate().is_err());
        let (hub_config, _) = test_mtls_configs("node-mtls");
        let server = tokio::spawn(serve_mtls_with_service(
            address,
            HubService::default(),
            hub_config,
        ));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        node_config.expected_server_name = "wrong.example".into();
        let endpoint = format!("https://localhost:{}", address.port());
        assert_eq!(
            connect_mtls_node_registry_client(endpoint, &node_config)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unavailable
        );
        node_config.expected_server_name = "localhost".into();
        assert_eq!(
            connect_mtls_node_registry_client(
                format!("http://localhost:{}", address.port()),
                &node_config,
            )
            .await
            .unwrap_err()
            .code(),
            tonic::Code::InvalidArgument
        );
        let (_, unknown_ca_node) = test_mtls_configs("unknown-node");
        assert_eq!(
            connect_mtls_node_registry_client(
                format!("https://localhost:{}", address.port()),
                &unknown_ca_node,
            )
            .await
            .unwrap_err()
            .code(),
            tonic::Code::Unavailable
        );
        node_config.node_certificate_pem.clear();
        assert_eq!(
            connect_mtls_node_registry_client("https://localhost:1".into(), &node_config)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        server.abort();
    }

    #[tokio::test]
    async fn joint_restart_recovery_replays_actual_spool_path_and_preserves_gap() {
        let hub_root = std::env::temp_dir().join(format!("tw-joint-hub-{}", std::process::id()));
        let spool_root =
            std::env::temp_dir().join(format!("tw-joint-spool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&hub_root);
        let _ = std::fs::remove_dir_all(&spool_root);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let endpoint = format!("http://{address}");
        let mut spool = DurableNodeSpool::open(
            &spool_root,
            DurableNodeSpoolLimits {
                max_bytes: 16 * 1024,
                max_entries: 8,
                max_entry_bytes: MAX_ADAPTER_LINE_BYTES,
            },
        )
        .unwrap();
        let one = collector_event(
            serde_json::json!({"event_type":"session_started","sequence":1,"observed_at":"2026-09-16T00:00:00Z","agent_version":"joint","process_id":42,"executable_path":"fixture.exe"}),
        );
        let two = collector_event(
            serde_json::json!({"event_type":"session_ended","sequence":2,"observed_at":"2026-09-16T00:00:01Z","agent_version":"joint","process_id":42,"reason":"fixture complete"}),
        );
        spool
            .enqueue(durable_entry("node-a", "joint", 1, &one))
            .unwrap();
        spool
            .enqueue(durable_entry("node-a", "joint", 2, &two))
            .unwrap();
        let (first_shutdown_sender, first_shutdown_receiver) = tokio::sync::oneshot::channel();
        let first = tokio::spawn(serve_with_service_until(
            address,
            HubService::with_bundle_root(hub_root.clone()),
            async move {
                let _ = first_shutdown_receiver.await;
            },
        ));
        wait_for_loopback_listener(address).await.unwrap();
        register_node_client(
            endpoint.clone(),
            "node-a".into(),
            "test".into(),
            "linux".into(),
            "x64".into(),
        )
        .await
        .unwrap();
        // Send through gRPC, but do not retire the spool entry: this simulates
        // an ACK lost after durable Hub acceptance.
        let accepted = submit_sequenced_spool_entry_client(
            endpoint.clone(),
            &durable_entry("node-a", "joint", 1, &one),
        )
        .await
        .unwrap();
        assert_eq!(accepted.through_sequence, 1);
        drop(spool);
        first_shutdown_sender.send(()).unwrap();
        first.await.unwrap().unwrap();

        let (recovered_shutdown_sender, recovered_shutdown_receiver) =
            tokio::sync::oneshot::channel();
        let recovered_hub = tokio::spawn(serve_with_service_until(
            address,
            HubService::with_bundle_root(hub_root.clone()),
            async move {
                let _ = recovered_shutdown_receiver.await;
            },
        ));
        wait_for_loopback_listener(address).await.unwrap();
        register_node_client(
            endpoint.clone(),
            "node-a".into(),
            "test".into(),
            "linux".into(),
            "x64".into(),
        )
        .await
        .unwrap();
        let mut recovered_spool = DurableNodeSpool::open(
            &spool_root,
            DurableNodeSpoolLimits {
                max_bytes: 16 * 1024,
                max_entries: 8,
                max_entry_bytes: MAX_ADAPTER_LINE_BYTES,
            },
        )
        .unwrap();
        assert_eq!(
            resume_run_client(
                endpoint.clone(),
                "node-a".into(),
                "joint".into(),
                "restarted".into(),
                0,
            )
            .await
            .unwrap()
            .last_contiguous_accepted_sequence,
            1
        );
        // The production replay path uses resume acknowledgement to retire the
        // uncertain first entry, then submits the second entry and persists its ACK.
        assert_eq!(
            flush_durable_node_spool(&mut recovered_spool, endpoint.clone(), "restarted".into(),)
                .await
                .unwrap(),
            1
        );
        assert!(recovered_spool.entries().is_empty());

        // An existing cursor cannot advance across a gap, including after restart.
        let gap_one = durable_entry("node-a", "gap", 1, b"gap-one");
        let gap_two = durable_entry("node-a", "gap", 2, b"gap-two");
        let gap_three = durable_entry("node-a", "gap", 3, b"gap-three");
        assert_eq!(
            submit_sequenced_spool_entry_client(endpoint.clone(), &gap_one)
                .await
                .unwrap()
                .through_sequence,
            1
        );
        let gap = submit_sequenced_spool_entry_client(endpoint.clone(), &gap_three)
            .await
            .unwrap();
        assert_eq!(gap.result, DeliveryResult::Gap as i32);
        recovered_shutdown_sender.send(()).unwrap();
        recovered_hub.await.unwrap().unwrap();

        let (gap_shutdown_sender, gap_shutdown_receiver) = tokio::sync::oneshot::channel();
        let hub_after_gap = tokio::spawn(serve_with_service_until(
            address,
            HubService::with_bundle_root(hub_root.clone()),
            async move {
                let _ = gap_shutdown_receiver.await;
            },
        ));
        wait_for_loopback_listener(address).await.unwrap();
        register_node_client(
            endpoint.clone(),
            "node-a".into(),
            "test".into(),
            "linux".into(),
            "x64".into(),
        )
        .await
        .unwrap();
        assert_eq!(
            resume_run_client(
                endpoint.clone(),
                "node-a".into(),
                "gap".into(),
                "restarted".into(),
                0,
            )
            .await
            .unwrap()
            .last_contiguous_accepted_sequence,
            1
        );
        assert_eq!(
            submit_sequenced_spool_entry_client(endpoint.clone(), &gap_two)
                .await
                .unwrap()
                .through_sequence,
            2
        );
        assert_eq!(
            submit_sequenced_spool_entry_client(endpoint.clone(), &gap_three)
                .await
                .unwrap()
                .through_sequence,
            3
        );
        gap_shutdown_sender.send(()).unwrap();
        hub_after_gap.await.unwrap().unwrap();
        std::fs::remove_dir_all(&hub_root).unwrap();
        std::fs::remove_dir_all(&spool_root).unwrap();
    }

    #[tokio::test]
    async fn completed_delivery_run_remains_sealed_after_hub_restart() {
        let root =
            std::env::temp_dir().join(format!("tw-completed-restart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let first = HubService::with_bundle_root(&root);
        register_test_node(&first).await;
        let message = collector_event(serde_json::json!({
            "event_type":"session_started", "sequence":1,
            "observed_at":"2026-09-16T00:00:00Z", "agent_version":"completion-test",
            "process_id":42, "executable_path":"fixture.exe"
        }));
        first
            .complete_run(CompleteRunRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                run_id: "completed".into(),
                final_sequence: 1,
            })
            .unwrap();
        first
            .submit_sequenced_event_batch(SequencedEventBatchRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-a".into(),
                run_id: "completed".into(),
                deliveries: vec![sequenced_delivery(1, message)],
            })
            .unwrap();
        drop(first);
        let recovered = HubService::with_bundle_root(&root);
        register_test_node(&recovered).await;
        assert_eq!(
            recovered
                .submit_sequenced_event_batch(SequencedEventBatchRequest {
                    protocol_version: HUB_NODE_PROTOCOL_VERSION,
                    node_id: "node-a".into(),
                    run_id: "completed".into(),
                    deliveries: vec![sequenced_delivery(2, b"sealed".to_vec())],
                })
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn rejected_batch_does_not_create_an_ingestion_session() {
        let service = HubService::default();
        let rejected = service
            .submit_event_batch(tonic::Request::new(EventBatchRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: "unknown".into(),
                run_id: "run-a".into(),
                collector_messages: vec![b"{}".to_vec()],
            }))
            .await
            .unwrap_err();
        assert_eq!(rejected.code(), tonic::Code::FailedPrecondition);
        assert!(service.ingested_records("unknown", "run-a").is_empty());
    }

    #[test]
    fn plaintext_grpc_bind_policy_accepts_only_loopback() {
        for address in ["127.0.0.1:7443", "[::1]:7443"] {
            validate_plaintext_grpc_bind_address(address.parse().unwrap()).unwrap();
        }
        for address in [
            "0.0.0.0:7443",
            "192.168.1.5:7443",
            "203.0.113.5:7443",
            "[::]:7443",
            "[2001:db8::5]:7443",
            "[::ffff:127.0.0.1]:7443",
        ] {
            let error = validate_plaintext_grpc_bind_address(address.parse().unwrap()).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn generic_backend_readiness_requires_a_durable_started_state() {
        assert!(!generic_backend_ready_from_durable_state(
            HubRunState::CaptureStarting
        ));
        assert!(generic_backend_ready_from_durable_state(
            HubRunState::Capturing
        ));
        assert!(generic_backend_ready_from_durable_state(
            HubRunState::DeliveryPending
        ));
        assert!(generic_backend_ready_from_durable_state(
            HubRunState::CaptureEnded
        ));
        for state in [
            HubRunState::CaptureFailed,
            HubRunState::CaptureInterrupted,
            HubRunState::CancelRequested,
            HubRunState::Cancelled,
        ] {
            assert!(!generic_backend_ready_from_durable_state(state));
        }
    }
}
