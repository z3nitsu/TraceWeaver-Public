//! Versioned, loopback-only HTTP/JSON client API for analyst-facing clients.
//!
//! This boundary is intentionally separate from the Hub/Node gRPC protocol.
//! It exposes only immutable, already-validated bundle state and never accepts
//! collector observations or creates evidence.

use crate::{
    bounded_nonempty, safe_path_segment, valid_sha256, HubService, MAX_CAPABILITY_NAME_BYTES,
    MAX_NODE_CAPABILITIES, MAX_NODE_ID_BYTES, MAX_QUERY_MAPPING_RESULTS, MAX_RECIPE_MEMORY_BYTES,
    MAX_RECIPE_STACK_FRAMES, MAX_RECIPE_STRING_BYTES, MAX_RECIPE_TARGET_BYTES,
    MAX_RECIPE_TIMEOUT_SECONDS, MAX_RUN_ID_BYTES,
};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        Html, IntoResponse, Response,
    },
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub const CLIENT_API_VERSION: u32 = 1;
pub const MAX_CLIENT_API_DISCOVERY_RUNS: usize = 256;
pub const MAX_CLIENT_API_NODE_INVENTORY: usize = MAX_CLIENT_API_DISCOVERY_RUNS;
pub const MAX_CLIENT_API_INGESTION_SESSIONS: usize = MAX_CLIENT_API_DISCOVERY_RUNS;
pub const MAX_CLIENT_API_MODULE_SHA256_BYTES: usize = 64;
pub const EMBEDDED_CLIENT_API_LISTEN_ADDRESS: &str = "127.0.0.1:50052";
pub const MAX_CLIENT_LIVE_EVENTS: usize = 256;
pub const MAX_CLIENT_LIVE_EVENT_DATA_BYTES: usize = 1024;
pub const MAX_CLIENT_API_REPORT_ITEMS: usize = 256;
const GUI_HTML: &str = include_str!("../assets/gui.html");

#[derive(Clone)]
struct ClientApiState {
    hub: Arc<HubService>,
}

/// A bounded, in-memory notification store. It deliberately contains only
/// client-facing Hub state metadata, never collector payloads or evidence.
#[derive(Clone)]
pub struct ClientLiveEventStore {
    state: Arc<Mutex<ClientLiveEventState>>,
    sender: tokio::sync::broadcast::Sender<ClientLiveEvent>,
}

#[derive(Default)]
struct ClientLiveEventState {
    next_id: u64,
    retained: VecDeque<ClientLiveEvent>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ClientLiveEvent {
    pub api_version: u32,
    pub event_id: String,
    pub kind: String,
    pub node_id: String,
    pub run_id: String,
}

impl Default for ClientLiveEventStore {
    fn default() -> Self {
        let (sender, _) = tokio::sync::broadcast::channel(MAX_CLIENT_LIVE_EVENTS);
        Self {
            state: Arc::new(Mutex::new(ClientLiveEventState::default())),
            sender,
        }
    }
}

impl ClientLiveEventStore {
    pub fn publish_run_completed(&self, node_id: &str, run_id: &str) {
        if !safe_path_segment(node_id, MAX_NODE_ID_BYTES)
            || !safe_path_segment(run_id, MAX_RUN_ID_BYTES)
        {
            return;
        }
        let mut state = self.state.lock().expect("live event store lock");
        let Some(next_id) = state.next_id.checked_add(1) else {
            return;
        };
        state.next_id = next_id;
        let event = ClientLiveEvent {
            api_version: CLIENT_API_VERSION,
            event_id: next_id.to_string(),
            kind: "traceweaver.run.completed".into(),
            node_id: node_id.into(),
            run_id: run_id.into(),
        };
        state.retained.push_back(event.clone());
        if state.retained.len() > MAX_CLIENT_LIVE_EVENTS {
            state.retained.pop_front();
        }
        // Serialize retained history, subscriber setup, and live delivery on
        // the same lock so replay and broadcast cannot duplicate or reorder IDs.
        let _ = self.sender.send(event);
    }

    #[cfg(test)]
    pub(crate) fn retained_for_test(&self) -> Vec<ClientLiveEvent> {
        self.state
            .lock()
            .expect("live event store lock")
            .retained
            .iter()
            .cloned()
            .collect()
    }

    fn subscribe_after(
        &self,
        last_event_id: Option<u64>,
    ) -> Result<
        (
            Vec<ClientLiveEvent>,
            tokio::sync::broadcast::Receiver<ClientLiveEvent>,
        ),
        ClientApiError,
    > {
        let state = self
            .state
            .lock()
            .map_err(|_| ClientApiError::live_unavailable())?;
        let receiver = self.sender.subscribe();
        if last_event_id.is_some_and(|last| last > state.next_id) {
            return Err(ClientApiError::resume_unavailable());
        }
        if let (Some(last), Some(oldest)) = (last_event_id, state.retained.front()) {
            let oldest = oldest.event_id.parse::<u64>().unwrap_or_default();
            if last.saturating_add(1) < oldest {
                return Err(ClientApiError::resume_unavailable());
            }
        }
        let retained = state
            .retained
            .iter()
            .filter(|event| {
                last_event_id
                    .is_none_or(|last| event.event_id.parse::<u64>().unwrap_or_default() > last)
            })
            .cloned()
            .collect();
        Ok((retained, receiver))
    }
}

#[derive(Debug, Serialize)]
pub struct ClientApiRun {
    /// Legacy API v1 storage-directory aliases retained for existing clients.
    pub node_id: String,
    pub run_id: String,
    pub storage_locator: ClientApiStorageLocator,
    pub manifest_identity: ClientApiManifestIdentity,
    pub bundle_content_identity: ClientApiBundleContentIdentity,
    pub target_path: String,
    pub target_sha256: String,
    pub completed: bool,
    pub record_count: usize,
}

#[derive(Debug, Serialize)]
pub struct ClientApiRunsResponse {
    pub api_version: u32,
    pub binary_sha256: String,
    pub runs: Vec<ClientApiRun>,
}

#[derive(Debug, Serialize)]
pub struct ClientApiNodeCapability {
    pub name: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ClientApiNode {
    pub node_id: String,
    pub node_version: String,
    pub platform: String,
    pub architecture: String,
    pub capture_adapters: Vec<String>,
    pub capture_capabilities: Vec<ClientApiNodeCapability>,
    pub environment_capabilities: Vec<ClientApiNodeCapability>,
    pub heartbeat_count: u64,
}

#[derive(Debug, Serialize)]
pub struct ClientApiNodesResponse {
    pub api_version: u32,
    pub nodes: Vec<ClientApiNode>,
}

#[derive(Debug, Serialize)]
pub struct ClientApiIngestionSession {
    pub node_id: String,
    pub run_id: String,
    pub record_count: usize,
}

#[derive(Debug, Serialize)]
pub struct ClientApiIngestionSessionsResponse {
    pub api_version: u32,
    pub sessions: Vec<ClientApiIngestionSession>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientApiRecipePreviewRequest {
    target: String,
    requested_capabilities: Vec<String>,
    string_bytes: u32,
    memory_bytes: u32,
    stack_frames: u32,
    timeout_seconds: u32,
}

#[derive(Debug, Serialize)]
pub struct ClientApiRecipePreview {
    pub api_version: u32,
    pub node_id: String,
    pub requested_capabilities: Vec<String>,
    pub enabled_capabilities: Vec<String>,
    pub unavailable_capabilities: Vec<String>,
    pub string_bytes: u32,
    pub memory_bytes: u32,
    pub stack_frames: u32,
    pub timeout_seconds: u32,
    pub preview: bool,
    pub dispatched: bool,
    pub run_created: bool,
    pub node_controlled: bool,
}

#[derive(Debug, Serialize)]
pub struct ClientApiDiagnosticSummary {
    pub total: usize,
    pub warnings: usize,
    pub errors: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClientApiBundleContentIdentity {
    pub algorithm: String,
    pub digest: String,
}

#[derive(Debug, Serialize)]
pub struct ClientApiStorageLocator {
    pub node_id: String,
    pub run_id: String,
}

#[derive(Debug, Serialize)]
pub struct ClientApiManifestIdentity {
    pub run_id: String,
    /// Absent for legacy/unmanaged bundles that do not assert a managed Node identity.
    pub managed_node_id: Option<String>,
}

fn client_api_storage_locator(node_id: &str, run_id: &str) -> ClientApiStorageLocator {
    ClientApiStorageLocator {
        node_id: node_id.to_owned(),
        run_id: run_id.to_owned(),
    }
}

fn client_api_manifest_identity(manifest: &tw_core::RunManifest) -> ClientApiManifestIdentity {
    ClientApiManifestIdentity {
        run_id: manifest.run_id.clone(),
        managed_node_id: manifest
            .managed_capture
            .as_ref()
            .map(|provenance| provenance.node_id.clone()),
    }
}

fn client_api_content_identity(
    identity: tw_core::BundleContentIdentity,
) -> ClientApiBundleContentIdentity {
    ClientApiBundleContentIdentity {
        algorithm: identity.algorithm,
        digest: identity.digest,
    }
}

#[derive(Debug, Serialize)]
pub struct ClientApiRunDetail {
    pub api_version: u32,
    /// Legacy API v1 aliases for the requested storage directory.
    pub node_id: String,
    pub run_id: String,
    pub storage_locator: ClientApiStorageLocator,
    pub manifest_identity: ClientApiManifestIdentity,
    pub target_path: String,
    pub target_sha256: String,
    pub created_at: String,
    pub completed: bool,
    pub trace_schema_version: u32,
    pub collector_protocol_version: u32,
    pub record_count: usize,
    pub bundle_content_identity: ClientApiBundleContentIdentity,
    pub diagnostics: ClientApiDiagnosticSummary,
}

#[derive(Debug, Serialize)]
pub struct ClientApiReport {
    pub api_version: u32,
    /// Legacy API v1 aliases for the requested storage directory.
    pub node_id: String,
    pub run_id: String,
    pub storage_locator: ClientApiStorageLocator,
    pub manifest_identity: ClientApiManifestIdentity,
    pub bundle_content_identity: ClientApiBundleContentIdentity,
    pub target: ClientApiReportTarget,
    pub run: ClientApiReportRun,
    pub inventory: ClientApiReportInventory,
    pub module_count: usize,
    pub modules: Vec<ClientApiReportModule>,
    pub diagnostics: ClientApiReportDiagnostics,
    pub static_mapping_coverage: ClientApiReportStaticMappingCoverage,
    pub deterministic_correlations: Vec<ClientApiReportCorrelation>,
    pub analyst_correlations: Vec<ClientApiReportCorrelation>,
    pub findings: Vec<ClientApiReportFinding>,
    pub hypotheses: Vec<ClientApiReportHypothesis>,
    pub incomplete_evidence: bool,
}

#[derive(Debug, Serialize)]
pub struct ClientApiReportTarget {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Serialize)]
pub struct ClientApiReportRun {
    pub created_at: String,
    pub completed: bool,
    pub trace_schema_version: u32,
    pub collector_protocol_version: u32,
    pub record_count: usize,
}

#[derive(Debug, Serialize)]
pub struct ClientApiReportInventory {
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

#[derive(Debug, Serialize)]
pub struct ClientApiReportModule {
    pub module_id: String,
    pub name: String,
    pub size: u64,
    pub sha256: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ClientApiReportDiagnostic {
    pub diagnostic_id: String,
    pub severity: String,
    pub code: String,
}

#[derive(Debug, Serialize)]
pub struct ClientApiReportDiagnostics {
    pub total: usize,
    pub warnings: usize,
    pub errors: usize,
    pub entries: Vec<ClientApiReportDiagnostic>,
}

#[derive(Debug, Serialize)]
pub struct ClientApiReportStaticMappingCoverage {
    pub mapped_runtime_locations: usize,
    pub unresolved_runtime_locations: usize,
    pub verified_mappings: usize,
    pub mapped_functions: usize,
}

#[derive(Debug, Serialize)]
pub struct ClientApiReportGraphNode {
    pub kind: String,
    pub id: String,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClientApiReportSource {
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

#[derive(Debug, Serialize)]
pub struct ClientApiReportCorrelation {
    pub correlation_id: String,
    pub relationship: String,
    pub from: ClientApiReportGraphNode,
    pub to: ClientApiReportGraphNode,
    pub method: String,
    pub source: ClientApiReportSource,
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ClientApiReportFinding {
    pub finding_id: String,
    pub claim: String,
    pub severity: String,
    pub created_at: String,
    pub source: ClientApiReportSource,
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ClientApiReportHypothesis {
    pub hypothesis_id: String,
    pub claim: String,
    pub created_at: String,
    pub source: ClientApiReportSource,
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ClientApiMapping {
    pub mapping_id: String,
    pub evidence_id: String,
    pub mapping_evidence_id: String,
    pub module_id: String,
    /// Serialized as a hexadecimal string so JavaScript clients retain all bits.
    pub rva: String,
    pub frame_position: Option<u32>,
    pub function_id: String,
    pub mapper_backend: String,
    pub mapper_version: String,
    pub verification_basis: String,
}

#[derive(Debug, Serialize)]
pub struct ClientApiMappingsResponse {
    pub api_version: u32,
    /// Legacy API v1 aliases for the requested storage directory.
    pub node_id: String,
    pub run_id: String,
    pub storage_locator: ClientApiStorageLocator,
    pub manifest_identity: ClientApiManifestIdentity,
    pub bundle_content_identity: ClientApiBundleContentIdentity,
    pub module_sha256: String,
    pub mappings: Vec<ClientApiMapping>,
}

#[derive(Debug, Deserialize)]
struct MappingsQuery {
    module_sha256: String,
}

#[derive(Debug, Serialize)]
struct ClientApiErrorBody {
    error: ClientApiErrorDetail,
}

#[derive(Debug, Serialize)]
struct ClientApiErrorDetail {
    code: &'static str,
    message: &'static str,
}

#[derive(Debug)]
struct ClientApiError {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
}

impl ClientApiError {
    const fn invalid_request() -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_request",
            message: "invalid bounded client API request",
        }
    }

    const fn unavailable_bundle() -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "bundle_unavailable",
            message: "requested bundle is unavailable or invalid",
        }
    }

    const fn unavailable_root() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "bundle_root_unavailable",
            message: "Hub bundle root is unavailable",
        }
    }

    const fn discovery_limit() -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "discovery_limit_exceeded",
            message: "client API run discovery limit exceeded",
        }
    }

    const fn node_inventory_unavailable() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "node_inventory_unavailable",
            message: "registered Node inventory is unavailable or invalid",
        }
    }

    const fn node_inventory_limit() -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "node_inventory_limit_exceeded",
            message: "client API Node inventory limit exceeded",
        }
    }

    const fn node_unavailable() -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "node_unavailable",
            message: "requested Node is not registered",
        }
    }

    const fn ingestion_sessions_unavailable() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "ingestion_sessions_unavailable",
            message: "active Hub ingestion sessions are unavailable or invalid",
        }
    }

    const fn ingestion_sessions_limit() -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "ingestion_sessions_limit_exceeded",
            message: "client API active ingestion session limit exceeded",
        }
    }

    const fn node_registry_unavailable() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "node_registry_unavailable",
            message: "registered Node state is unavailable",
        }
    }

    const fn live_unavailable() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "live_events_unavailable",
            message: "live event store is unavailable",
        }
    }

    const fn resume_unavailable() -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code: "event_resume_unavailable",
            message: "requested cursor is outside the retained live event history",
        }
    }

    const fn mapping_limit() -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "mapping_limit_exceeded",
            message: "client API mapping result limit exceeded",
        }
    }

    const fn report_limit() -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "report_limit_exceeded",
            message: "client API report result limit exceeded",
        }
    }
}

impl IntoResponse for ClientApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ClientApiErrorBody {
                error: ClientApiErrorDetail {
                    code: self.code,
                    message: self.message,
                },
            }),
        )
            .into_response()
    }
}

fn valid_client_sha256(value: &str) -> bool {
    value.len() == MAX_CLIENT_API_MODULE_SHA256_BYTES && valid_sha256(value)
}

fn client_api_capability(value: &tw_core::NodeCapability) -> ClientApiNodeCapability {
    let status = match value.status {
        tw_core::CapabilityStatus::Available => "available",
        tw_core::CapabilityStatus::Unavailable => "unavailable",
        tw_core::CapabilityStatus::Unsupported => "unsupported",
    };
    ClientApiNodeCapability {
        name: value.name.clone(),
        status: status.into(),
        detail: value.detail.clone(),
    }
}

fn client_api_capture_adapter(value: &tw_core::CaptureAdapterKind) -> String {
    match value {
        tw_core::CaptureAdapterKind::Frida => "frida",
        tw_core::CaptureAdapterKind::Local => "local",
        tw_core::CaptureAdapterKind::Other => "other",
    }
    .into()
}

fn client_api_platform(value: &tw_core::NodePlatform) -> String {
    match value {
        tw_core::NodePlatform::Windows => "windows",
        tw_core::NodePlatform::Linux => "linux",
        tw_core::NodePlatform::Macos => "macos",
        tw_core::NodePlatform::Android => "android",
        tw_core::NodePlatform::Ios => "ios",
        tw_core::NodePlatform::Other => "other",
    }
    .into()
}

fn client_api_node(
    node_id: &str,
    registered: &crate::RegisteredNode,
) -> Result<ClientApiNode, ClientApiError> {
    let model = &registered.capability_model;
    if !safe_path_segment(node_id, MAX_NODE_ID_BYTES)
        || registered.node_version.is_empty()
        || registered.node_version.len() > crate::MAX_NODE_VERSION_BYTES
        || registered.platform.is_empty()
        || registered.platform.len() > crate::MAX_PLATFORM_BYTES
        || registered.architecture.is_empty()
        || registered.architecture.len() > crate::MAX_ARCHITECTURE_BYTES
        || model.adapters.len() > crate::MAX_NODE_ADAPTERS
        || model.capture_capabilities.len() > crate::MAX_NODE_CAPABILITIES
        || model.environment_capabilities.len() > crate::MAX_NODE_CAPABILITIES
        || model
            .capture_capabilities
            .iter()
            .chain(&model.environment_capabilities)
            .any(|capability| {
                capability.name.is_empty()
                    || capability.name.len() > crate::MAX_CAPABILITY_NAME_BYTES
                    || capability
                        .detail
                        .as_ref()
                        .is_some_and(|detail| detail.len() > crate::MAX_CAPABILITY_DETAIL_BYTES)
            })
    {
        return Err(ClientApiError::node_inventory_unavailable());
    }
    Ok(ClientApiNode {
        node_id: node_id.into(),
        node_version: registered.node_version.clone(),
        platform: client_api_platform(&model.platform),
        architecture: registered.architecture.clone(),
        capture_adapters: model
            .adapters
            .iter()
            .map(client_api_capture_adapter)
            .collect(),
        capture_capabilities: model
            .capture_capabilities
            .iter()
            .map(client_api_capability)
            .collect(),
        environment_capabilities: model
            .environment_capabilities
            .iter()
            .map(client_api_capability)
            .collect(),
        heartbeat_count: registered.heartbeat_count,
    })
}

fn sorted_directories(
    directory: &std::path::Path,
) -> Result<Vec<(String, PathBuf)>, ClientApiError> {
    let entries = std::fs::read_dir(directory).map_err(|_| ClientApiError::unavailable_root())?;
    let mut output = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| ClientApiError::unavailable_root())?;
        let file_type = entry
            .file_type()
            .map_err(|_| ClientApiError::unavailable_root())?;
        if !file_type.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        output.push((name, entry.path()));
    }
    output.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(output)
}

fn is_reserved_bundle_root_directory(name: &str) -> bool {
    matches!(
        name,
        ".traceweaver-delivery-state" | ".traceweaver-finalization-v1"
    )
}

impl HubService {
    fn client_api_nodes(&self) -> Result<ClientApiNodesResponse, ClientApiError> {
        let nodes = self
            .registry
            .nodes
            .lock()
            .map_err(|_| ClientApiError::node_inventory_unavailable())?;
        if nodes.len() > MAX_CLIENT_API_NODE_INVENTORY {
            return Err(ClientApiError::node_inventory_limit());
        }
        let mut projected = nodes
            .iter()
            .map(|(node_id, registered)| client_api_node(node_id, registered))
            .collect::<Result<Vec<_>, _>>()?;
        projected.sort_unstable_by(|left, right| left.node_id.cmp(&right.node_id));
        Ok(ClientApiNodesResponse {
            api_version: CLIENT_API_VERSION,
            nodes: projected,
        })
    }

    fn client_api_ingestion_sessions(
        &self,
    ) -> Result<ClientApiIngestionSessionsResponse, ClientApiError> {
        let sessions = self
            .ingestion_sessions
            .lock()
            .map_err(|_| ClientApiError::ingestion_sessions_unavailable())?;
        if sessions.len() > MAX_CLIENT_API_INGESTION_SESSIONS {
            return Err(ClientApiError::ingestion_sessions_limit());
        }
        let projected = sessions
            .iter()
            .map(|((node_id, run_id), session)| {
                if !safe_path_segment(node_id, MAX_NODE_ID_BYTES)
                    || !safe_path_segment(run_id, MAX_RUN_ID_BYTES)
                {
                    return Err(ClientApiError::ingestion_sessions_unavailable());
                }
                Ok(ClientApiIngestionSession {
                    node_id: node_id.clone(),
                    run_id: run_id.clone(),
                    record_count: session.records.len(),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ClientApiIngestionSessionsResponse {
            api_version: CLIENT_API_VERSION,
            sessions: projected,
        })
    }

    fn client_api_recipe_preview(
        &self,
        node_id: &str,
        request: ClientApiRecipePreviewRequest,
    ) -> Result<ClientApiRecipePreview, ClientApiError> {
        if !safe_path_segment(node_id, MAX_NODE_ID_BYTES)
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
            return Err(ClientApiError::invalid_request());
        }

        let node = self
            .registry
            .nodes
            .lock()
            .map_err(|_| ClientApiError::node_registry_unavailable())?
            .get(node_id)
            .cloned()
            .ok_or_else(ClientApiError::node_unavailable)?;
        let recipe = tw_core::AnalysisRecipe {
            target: request.target,
            requested_capabilities: request.requested_capabilities,
            string_bytes: request.string_bytes,
            memory_bytes: request.memory_bytes,
            stack_frames: request.stack_frames,
            timeout_seconds: request.timeout_seconds,
        };
        let plan = recipe
            .negotiate(&node.capability_model)
            .map_err(|_| ClientApiError::invalid_request())?;
        Ok(ClientApiRecipePreview {
            api_version: CLIENT_API_VERSION,
            node_id: node_id.into(),
            requested_capabilities: plan.requested_capabilities,
            enabled_capabilities: plan.enabled_capabilities,
            unavailable_capabilities: plan.unavailable_capabilities,
            string_bytes: plan.string_bytes,
            memory_bytes: plan.memory_bytes,
            stack_frames: plan.stack_frames,
            timeout_seconds: plan.timeout_seconds,
            preview: true,
            dispatched: false,
            run_created: false,
            node_controlled: false,
        })
    }

    fn client_api_runs_for_binary(
        &self,
        binary_sha256: &str,
    ) -> Result<ClientApiRunsResponse, ClientApiError> {
        if !valid_client_sha256(binary_sha256) {
            return Err(ClientApiError::invalid_request());
        }
        let root = self
            .bundle_root
            .as_ref()
            .ok_or_else(ClientApiError::unavailable_root)?;
        let mut runs = Vec::new();
        let mut discovered = 0usize;
        for (node_id, node_directory) in sorted_directories(root)? {
            if is_reserved_bundle_root_directory(&node_id) {
                continue;
            }
            if !safe_path_segment(&node_id, MAX_NODE_ID_BYTES) {
                continue;
            }
            for (run_id, run_directory) in sorted_directories(&node_directory)? {
                if !safe_path_segment(&run_id, MAX_RUN_ID_BYTES) {
                    continue;
                }
                discovered = discovered
                    .checked_add(1)
                    .ok_or_else(ClientApiError::discovery_limit)?;
                if discovered > MAX_CLIENT_API_DISCOVERY_RUNS {
                    return Err(ClientApiError::discovery_limit());
                }
                let (bundle, content_identity) =
                    tw_core::TraceBundle::load_with_content_identity(&run_directory)
                        .map_err(|_| ClientApiError::unavailable_bundle())?;
                if bundle
                    .manifest
                    .target_sha256
                    .eq_ignore_ascii_case(binary_sha256)
                {
                    runs.push(ClientApiRun {
                        storage_locator: client_api_storage_locator(&node_id, &run_id),
                        manifest_identity: client_api_manifest_identity(&bundle.manifest),
                        bundle_content_identity: client_api_content_identity(content_identity),
                        node_id: node_id.clone(),
                        run_id,
                        target_path: bundle.manifest.target_path,
                        target_sha256: bundle.manifest.target_sha256,
                        completed: bundle.manifest.completed,
                        record_count: bundle.records.len(),
                    });
                }
            }
        }
        Ok(ClientApiRunsResponse {
            api_version: CLIENT_API_VERSION,
            binary_sha256: binary_sha256.to_ascii_lowercase(),
            runs,
        })
    }

    fn client_api_mappings_for_run(
        &self,
        node_id: &str,
        run_id: &str,
        module_sha256: &str,
    ) -> Result<ClientApiMappingsResponse, ClientApiError> {
        if !safe_path_segment(node_id, MAX_NODE_ID_BYTES)
            || !safe_path_segment(run_id, MAX_RUN_ID_BYTES)
            || !valid_client_sha256(module_sha256)
        {
            return Err(ClientApiError::invalid_request());
        }
        let root = self
            .bundle_root
            .as_ref()
            .ok_or_else(ClientApiError::unavailable_root)?;
        let (bundle, content_identity) =
            tw_core::TraceBundle::load_with_content_identity(root.join(node_id).join(run_id))
                .map_err(|_| ClientApiError::unavailable_bundle())?;
        let manifest_identity = client_api_manifest_identity(&bundle.manifest);
        let expected_module_id = format!("sha256:{}", module_sha256.to_ascii_lowercase());
        let mut mappings = Vec::new();
        for record in bundle.records {
            let tw_core::TraceRecord::VerifiedStaticMapping(mapping) = record else {
                continue;
            };
            if mapping.module_id != expected_module_id {
                continue;
            }
            if mappings.len() == MAX_QUERY_MAPPING_RESULTS {
                return Err(ClientApiError::mapping_limit());
            }
            mappings.push(ClientApiMapping {
                mapping_id: mapping.mapping_id,
                evidence_id: mapping.evidence_id.0,
                mapping_evidence_id: mapping.mapping_evidence_id.0,
                module_id: mapping.module_id,
                rva: mapping.rva.to_string(),
                frame_position: mapping.frame_position,
                function_id: mapping.function_id,
                mapper_backend: mapping.mapper_backend,
                mapper_version: mapping.mapper_version,
                verification_basis: mapping.verification_basis,
            });
        }
        Ok(ClientApiMappingsResponse {
            api_version: CLIENT_API_VERSION,
            storage_locator: client_api_storage_locator(node_id, run_id),
            manifest_identity,
            bundle_content_identity: client_api_content_identity(content_identity),
            node_id: node_id.into(),
            run_id: run_id.into(),
            module_sha256: module_sha256.to_ascii_lowercase(),
            mappings,
        })
    }

    fn client_api_report(
        &self,
        node_id: &str,
        run_id: &str,
    ) -> Result<ClientApiReport, ClientApiError> {
        if !safe_path_segment(node_id, MAX_NODE_ID_BYTES)
            || !safe_path_segment(run_id, MAX_RUN_ID_BYTES)
        {
            return Err(ClientApiError::invalid_request());
        }
        let root = self
            .bundle_root
            .as_ref()
            .ok_or_else(ClientApiError::unavailable_root)?;
        let (bundle, bundle_content_identity) =
            tw_core::TraceBundle::load_with_content_identity(root.join(node_id).join(run_id))
                .map_err(|_| ClientApiError::unavailable_bundle())?;
        let report = bundle.analysis_report();
        if [
            report.modules.len(),
            report.diagnostics.len(),
            report.deterministic_correlations.len(),
            report.analyst_correlations.len(),
            report.findings.len(),
            report.hypotheses.len(),
        ]
        .into_iter()
        .any(|count| count > MAX_CLIENT_API_REPORT_ITEMS)
        {
            return Err(ClientApiError::report_limit());
        }
        let manifest = &report.manifest;
        let manifest_identity = client_api_manifest_identity(manifest);
        let diagnostics = report
            .diagnostics
            .iter()
            .map(|diagnostic| ClientApiReportDiagnostic {
                diagnostic_id: diagnostic.diagnostic_id.0.clone(),
                severity: client_api_diagnostic_severity(diagnostic.severity),
                code: diagnostic.code.clone(),
            })
            .collect::<Vec<_>>();
        Ok(ClientApiReport {
            api_version: CLIENT_API_VERSION,
            storage_locator: client_api_storage_locator(node_id, run_id),
            manifest_identity,
            node_id: node_id.into(),
            run_id: run_id.into(),
            bundle_content_identity: ClientApiBundleContentIdentity {
                algorithm: bundle_content_identity.algorithm,
                digest: bundle_content_identity.digest,
            },
            target: ClientApiReportTarget {
                path: manifest.target_path.clone(),
                sha256: manifest.target_sha256.clone(),
            },
            run: ClientApiReportRun {
                created_at: manifest.created_at.clone(),
                completed: manifest.completed,
                trace_schema_version: manifest.schema_version,
                collector_protocol_version: manifest.protocol_version,
                record_count: report.record_count,
            },
            inventory: ClientApiReportInventory {
                runtime_observations: report.inventory.runtime_observations,
                memory_observations: report.inventory.memory_observations,
                call_observations: report.inventory.call_observations,
                lifecycle_records: report.inventory.lifecycle_records,
                diagnostics: report.inventory.diagnostics,
                dynamic_resolutions: report.inventory.dynamic_resolutions,
                permission_transitions: report.inventory.permission_transitions,
                file_activity: report.inventory.file_activity,
                registry_writes: report.inventory.registry_writes,
                network_activity: report.inventory.network_activity,
                process_activity: report.inventory.process_activity,
            },
            module_count: report.modules.len(),
            modules: report
                .modules
                .iter()
                .map(|module| ClientApiReportModule {
                    module_id: module.module_id.clone(),
                    name: module.name.clone(),
                    size: module.size,
                    sha256: module.sha256.clone(),
                })
                .collect(),
            diagnostics: ClientApiReportDiagnostics {
                total: diagnostics.len(),
                warnings: report
                    .diagnostics
                    .iter()
                    .filter(|diagnostic| {
                        matches!(diagnostic.severity, tw_core::DiagnosticSeverity::Warning)
                    })
                    .count(),
                errors: report
                    .diagnostics
                    .iter()
                    .filter(|diagnostic| {
                        matches!(diagnostic.severity, tw_core::DiagnosticSeverity::Error)
                    })
                    .count(),
                entries: diagnostics,
            },
            static_mapping_coverage: ClientApiReportStaticMappingCoverage {
                mapped_runtime_locations: report.static_mapping_coverage.mapped_runtime_locations,
                unresolved_runtime_locations: report
                    .static_mapping_coverage
                    .unresolved_runtime_locations,
                verified_mappings: report.static_mapping_coverage.verified_mappings,
                mapped_functions: report.static_mapping_coverage.mapped_functions,
            },
            deterministic_correlations: report
                .deterministic_correlations
                .iter()
                .map(client_api_correlation)
                .collect(),
            analyst_correlations: report
                .analyst_correlations
                .iter()
                .map(client_api_correlation)
                .collect(),
            findings: report
                .findings
                .iter()
                .map(|finding| ClientApiReportFinding {
                    finding_id: finding.finding_id.0.clone(),
                    claim: finding.claim.clone(),
                    severity: client_api_finding_severity(finding.severity),
                    created_at: finding.created_at.clone(),
                    source: client_api_source(&finding.source),
                    evidence_ids: finding.evidence_ids.iter().map(|id| id.0.clone()).collect(),
                })
                .collect(),
            hypotheses: report
                .hypotheses
                .iter()
                .map(|hypothesis| ClientApiReportHypothesis {
                    hypothesis_id: hypothesis.hypothesis_id.0.clone(),
                    claim: hypothesis.claim.clone(),
                    created_at: hypothesis.created_at.clone(),
                    source: client_api_source(&hypothesis.source),
                    evidence_ids: hypothesis
                        .evidence_ids
                        .iter()
                        .map(|id| id.0.clone())
                        .collect(),
                })
                .collect(),
            incomplete_evidence: !manifest.completed,
        })
    }

    fn client_api_run_detail(
        &self,
        node_id: &str,
        run_id: &str,
    ) -> Result<ClientApiRunDetail, ClientApiError> {
        if !safe_path_segment(node_id, MAX_NODE_ID_BYTES)
            || !safe_path_segment(run_id, MAX_RUN_ID_BYTES)
        {
            return Err(ClientApiError::invalid_request());
        }
        let root = self
            .bundle_root
            .as_ref()
            .ok_or_else(ClientApiError::unavailable_root)?;
        let (bundle, bundle_content_identity) =
            tw_core::TraceBundle::load_with_content_identity(root.join(node_id).join(run_id))
                .map_err(|_| ClientApiError::unavailable_bundle())?;
        let diagnostics = bundle
            .records
            .iter()
            .filter_map(|record| match record {
                tw_core::TraceRecord::Diagnostic(value) => Some(value),
                _ => None,
            })
            .fold(
                ClientApiDiagnosticSummary {
                    total: 0,
                    warnings: 0,
                    errors: 0,
                },
                |mut summary, diagnostic| {
                    summary.total += 1;
                    match diagnostic.severity {
                        tw_core::DiagnosticSeverity::Warning => summary.warnings += 1,
                        tw_core::DiagnosticSeverity::Error => summary.errors += 1,
                    }
                    summary
                },
            );
        let manifest = bundle.manifest;
        let manifest_identity = client_api_manifest_identity(&manifest);
        Ok(ClientApiRunDetail {
            api_version: CLIENT_API_VERSION,
            storage_locator: client_api_storage_locator(node_id, run_id),
            manifest_identity,
            node_id: node_id.into(),
            run_id: run_id.into(),
            target_path: manifest.target_path,
            target_sha256: manifest.target_sha256,
            created_at: manifest.created_at,
            completed: manifest.completed,
            trace_schema_version: manifest.schema_version,
            collector_protocol_version: manifest.protocol_version,
            record_count: bundle.records.len(),
            bundle_content_identity: client_api_content_identity(bundle_content_identity),
            diagnostics,
        })
    }
}

fn client_api_diagnostic_severity(value: tw_core::DiagnosticSeverity) -> String {
    match value {
        tw_core::DiagnosticSeverity::Warning => "warning",
        tw_core::DiagnosticSeverity::Error => "error",
    }
    .into()
}

fn client_api_finding_severity(value: tw_core::FindingSeverity) -> String {
    match value {
        tw_core::FindingSeverity::Unspecified => "unspecified",
        tw_core::FindingSeverity::Informational => "informational",
        tw_core::FindingSeverity::Low => "low",
        tw_core::FindingSeverity::Medium => "medium",
        tw_core::FindingSeverity::High => "high",
        tw_core::FindingSeverity::Critical => "critical",
    }
    .into()
}

fn client_api_source(value: &tw_core::DerivationSource) -> ClientApiReportSource {
    match value {
        tw_core::DerivationSource::Analyst { identifier } => ClientApiReportSource::Analyst {
            identifier: identifier.clone(),
        },
        tw_core::DerivationSource::DeterministicRule {
            rule_id,
            rule_version,
        } => ClientApiReportSource::DeterministicRule {
            rule_id: rule_id.clone(),
            rule_version: rule_version.clone(),
        },
        tw_core::DerivationSource::Heuristic {
            heuristic_id,
            heuristic_version,
        } => ClientApiReportSource::Heuristic {
            heuristic_id: heuristic_id.clone(),
            heuristic_version: heuristic_version.clone(),
        },
        tw_core::DerivationSource::Ai { provider, model } => ClientApiReportSource::Ai {
            provider: provider.clone(),
            model: model.clone(),
        },
    }
}

fn client_api_graph_node(value: &tw_core::GraphNodeRef) -> ClientApiReportGraphNode {
    let (kind, id) = match value {
        tw_core::GraphNodeRef::Evidence(id) => ("evidence", id.0.clone()),
        tw_core::GraphNodeRef::Module(id) => ("module", id.clone()),
        tw_core::GraphNodeRef::Instruction(id) => ("instruction", id.clone()),
        tw_core::GraphNodeRef::Function(id) => ("function", id.clone()),
        tw_core::GraphNodeRef::Session(id) => ("session", id.clone()),
        tw_core::GraphNodeRef::Process(id) => ("process", id.clone()),
        tw_core::GraphNodeRef::Thread(id) => ("thread", id.clone()),
        tw_core::GraphNodeRef::StackFrame(id) => ("stack_frame", id.clone()),
        tw_core::GraphNodeRef::MemoryRegion(id) => ("memory_region", id.clone()),
        tw_core::GraphNodeRef::ApiCall(id) => ("api_call", id.clone()),
        tw_core::GraphNodeRef::Buffer(id) => ("buffer", id.clone()),
        tw_core::GraphNodeRef::String(id) => ("string", id.clone()),
        tw_core::GraphNodeRef::File(id) => ("file", id.clone()),
        tw_core::GraphNodeRef::RegistryOperation(id) => ("registry_operation", id.clone()),
        tw_core::GraphNodeRef::NetworkOperation(id) => ("network_operation", id.clone()),
        tw_core::GraphNodeRef::Finding(id) => ("finding", id.0.clone()),
        tw_core::GraphNodeRef::Hypothesis(id) => ("hypothesis", id.0.clone()),
    };
    ClientApiReportGraphNode {
        kind: kind.into(),
        id,
    }
}

fn client_api_correlation(value: &tw_core::Correlation) -> ClientApiReportCorrelation {
    ClientApiReportCorrelation {
        correlation_id: value.correlation_id.0.clone(),
        relationship: value.relationship.clone(),
        from: client_api_graph_node(&value.from),
        to: client_api_graph_node(&value.to),
        method: match value.method {
            tw_core::CorrelationMethod::Deterministic => "deterministic",
            tw_core::CorrelationMethod::Heuristic => "heuristic",
            tw_core::CorrelationMethod::AnalystAsserted => "analyst_asserted",
        }
        .into(),
        source: client_api_source(&value.source),
        evidence_ids: value.evidence_ids.iter().map(|id| id.0.clone()).collect(),
    }
}

async fn runs_handler(
    State(state): State<ClientApiState>,
    Path(binary_sha256): Path<String>,
) -> Result<Json<ClientApiRunsResponse>, ClientApiError> {
    Ok(Json(state.hub.client_api_runs_for_binary(&binary_sha256)?))
}

async fn nodes_handler(
    State(state): State<ClientApiState>,
) -> Result<Json<ClientApiNodesResponse>, ClientApiError> {
    Ok(Json(state.hub.client_api_nodes()?))
}

async fn ingestion_sessions_handler(
    State(state): State<ClientApiState>,
) -> Result<Json<ClientApiIngestionSessionsResponse>, ClientApiError> {
    Ok(Json(state.hub.client_api_ingestion_sessions()?))
}

async fn recipe_preview_handler(
    State(state): State<ClientApiState>,
    Path(node_id): Path<String>,
    Json(request): Json<ClientApiRecipePreviewRequest>,
) -> Result<Json<ClientApiRecipePreview>, ClientApiError> {
    Ok(Json(
        state.hub.client_api_recipe_preview(&node_id, request)?,
    ))
}

async fn mappings_handler(
    State(state): State<ClientApiState>,
    Path((node_id, run_id)): Path<(String, String)>,
    Query(query): Query<MappingsQuery>,
) -> Result<Json<ClientApiMappingsResponse>, ClientApiError> {
    Ok(Json(state.hub.client_api_mappings_for_run(
        &node_id,
        &run_id,
        &query.module_sha256,
    )?))
}

async fn report_handler(
    State(state): State<ClientApiState>,
    Path((node_id, run_id)): Path<(String, String)>,
) -> Result<Json<ClientApiReport>, ClientApiError> {
    Ok(Json(state.hub.client_api_report(&node_id, &run_id)?))
}

async fn run_detail_handler(
    State(state): State<ClientApiState>,
    Path((node_id, run_id)): Path<(String, String)>,
) -> Result<Json<ClientApiRunDetail>, ClientApiError> {
    Ok(Json(state.hub.client_api_run_detail(&node_id, &run_id)?))
}

fn sse_event(event: ClientLiveEvent) -> Event {
    let data = serde_json::to_string(&event).expect("serializable live event");
    debug_assert!(data.len() <= MAX_CLIENT_LIVE_EVENT_DATA_BYTES);
    Event::default()
        .id(event.event_id)
        .event(event.kind)
        .data(data)
}

async fn live_events_handler(
    State(state): State<ClientApiState>,
    headers: HeaderMap,
) -> Result<Sse<impl futures_core::Stream<Item = Result<Event, Infallible>>>, ClientApiError> {
    let last_event_id = match headers.get("last-event-id") {
        None => None,
        Some(value) => value
            .to_str()
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(ClientApiError::invalid_request)
            .map(Some)?,
    };
    let (retained, mut receiver) = state.hub.live_events.subscribe_after(last_event_id)?;
    let stream = async_stream::stream! {
        for event in retained {
            yield Ok::<Event, Infallible>(sse_event(event));
        }
        loop {
            match receiver.recv().await {
                Ok(event) => yield Ok(sse_event(event)),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => break,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    };
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

async fn gui_handler() -> Html<&'static str> {
    Html(GUI_HTML)
}

/// Creates the versioned HTTP/JSON client API router.
///
/// The API is for Ghidra/GUI/CLI clients only. Hub/Node traffic remains on the
/// independent protobuf gRPC/HTTP2 boundary.
pub fn client_api_router(bundle_root: impl Into<PathBuf>) -> Router {
    client_api_router_for_hub(HubService::with_bundle_root(bundle_root))
}

/// Creates a router backed by a shared Hub instance for embedded development.
pub fn client_api_router_for_hub(hub: HubService) -> Router {
    let state = ClientApiState { hub: Arc::new(hub) };
    Router::new()
        .route("/api/v1/nodes", get(nodes_handler))
        .route("/api/v1/sessions", get(ingestion_sessions_handler))
        .route(
            "/api/v1/nodes/:node_id/recipe-preview",
            post(recipe_preview_handler),
        )
        .route("/api/v1/binaries/:binary_sha256/runs", get(runs_handler))
        .route(
            "/api/v1/runs/:node_id/:run_id/mappings",
            get(mappings_handler),
        )
        .route("/api/v1/runs/:node_id/:run_id", get(run_detail_handler))
        .route("/api/v1/runs/:node_id/:run_id/report", get(report_handler))
        .route("/api/v1/events", get(live_events_handler))
        .route("/gui", get(gui_handler))
        .route("/gui/", get(gui_handler))
        .with_state(state)
}

/// Serves the development client API on an explicit loopback address.
///
/// Authentication, TLS/mTLS, and remote binding remain outside this
/// development-only API. The bounded SSE endpoint is available only through
/// the shared embedded Hub path.
pub async fn serve_client_api(
    address: std::net::SocketAddr,
    bundle_root: impl Into<PathBuf>,
) -> Result<(), std::io::Error> {
    serve_client_api_with_hub(address, HubService::with_bundle_root(bundle_root)).await
}

/// Serves the Client API against an existing shared Hub instance.
pub async fn serve_client_api_with_hub(
    address: std::net::SocketAddr,
    hub: HubService,
) -> Result<(), std::io::Error> {
    if !address.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "development client API must bind to loopback",
        ));
    }
    let listener = tokio::net::TcpListener::bind(address).await?;
    axum::serve(listener, client_api_router_for_hub(hub)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::node_registry_server::NodeRegistry;
    use crate::protocol::{
        CapabilityStatus, EventBatchRequest, RegisterNodeRequest, RegistrationCapability,
    };
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use std::sync::atomic::{AtomicU64, Ordering};
    use tower::ServiceExt;

    static PERSISTED_MAPPING_ROOT_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn persisted_mapping_root() -> (std::path::PathBuf, String, String, String) {
        let counter = PERSISTED_MAPPING_ROOT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "traceweaver-client-api-{}-{counter}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let node_id = "node-client-api".to_owned();
        let run_id = "run-client-api".to_owned();
        let hash = "a".repeat(64);
        let module = tw_core::ModuleInfo {
            module_id: format!("sha256:{hash}"),
            name: "fixture.exe".into(),
            path: "C:\\fixture.exe".into(),
            base_address: tw_core::HexAddress(0x0001_4000_0000),
            size: 0x4000,
            sha256: Some(hash.clone()),
        };
        let evidence_id = tw_core::EvidenceId("evidence:run-client-api:1".into());
        let observation = tw_core::RuntimeObservation {
            schema_version: tw_core::TRACE_SCHEMA_VERSION,
            event_id: tw_core::EventId("event:run-client-api:1".into()),
            evidence_id: evidence_id.clone(),
            run_id: run_id.clone(),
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
            mapping_id: "mapping:run-client-api:1".into(),
            run_id: run_id.clone(),
            evidence_id,
            mapping_evidence_id: tw_core::EvidenceId(
                "evidence:run-client-api:1:verified-static-mapping".into(),
            ),
            module_id: module.module_id,
            rva: tw_core::HexAddress(0x1829),
            frame_position: None,
            function_id: "function:sha256:fixture+rva:0x1800".into(),
            mapper_backend: "test-mapper".into(),
            mapper_version: "1".into(),
            verification_basis: "exact_sha256".into(),
        };
        let diagnostic = tw_core::Diagnostic {
            schema_version: tw_core::TRACE_SCHEMA_VERSION,
            diagnostic_id: tw_core::DiagnosticId("diagnostic:run-client-api:1".into()),
            run_id: run_id.clone(),
            severity: tw_core::DiagnosticSeverity::Warning,
            code: "fixture_warning".into(),
            message: "bounded fixture diagnostic".into(),
            raw_sha256: None,
            raw_excerpt: None,
        };
        crate::persist_run(
            root.join(&node_id).join(&run_id),
            &[
                tw_core::TraceRecord::Observation(observation),
                tw_core::TraceRecord::VerifiedStaticMapping(mapping),
                tw_core::TraceRecord::Diagnostic(diagnostic),
            ],
            tw_core::RunManifest::new(
                run_id.clone(),
                "2026-09-15T12:00:00Z".into(),
                "fixture.exe".into(),
                hash.clone(),
            ),
        )
        .unwrap();
        (root, node_id, run_id, hash)
    }

    async fn register_inventory_node(
        service: &HubService,
        node_id: &str,
        platform: &str,
        capture_adapters: Vec<&str>,
        capture_capabilities: Vec<RegistrationCapability>,
        environment_capabilities: Vec<RegistrationCapability>,
    ) {
        service
            .register_node(tonic::Request::new(RegisterNodeRequest {
                supported_run_control_versions: Vec::new(),
                protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
                node_id: node_id.into(),
                node_version: "node-test-1.2.3".into(),
                platform: platform.into(),
                architecture: "x86_64".into(),
                capture_adapters: capture_adapters.into_iter().map(str::to_owned).collect(),
                capture_capabilities,
                environment_capabilities,
            }))
            .await
            .unwrap();
    }

    fn inventory_capability(
        name: &str,
        status: CapabilityStatus,
        detail: &str,
    ) -> RegistrationCapability {
        RegistrationCapability {
            name: name.into(),
            status: status as i32,
            detail: detail.into(),
        }
    }

    async fn get_nodes(service: HubService) -> (StatusCode, serde_json::Value) {
        let response = client_api_router_for_hub(service)
            .oneshot(
                Request::builder()
                    .uri("/api/v1/nodes")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    async fn get_ingestion_sessions(service: HubService) -> (StatusCode, serde_json::Value) {
        let response = client_api_router_for_hub(service)
            .oneshot(
                Request::builder()
                    .uri("/api/v1/sessions")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    async fn submit_session_started(
        service: &HubService,
        node_id: &str,
        run_id: &str,
    ) -> Result<(), Box<tonic::Status>> {
        service
            .submit_event_batch(tonic::Request::new(EventBatchRequest {
                protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
                node_id: node_id.into(),
                run_id: run_id.into(),
                collector_messages: vec![serde_json::to_vec(&serde_json::json!({
                    "event_type": "session_started",
                    "sequence": 1,
                    "observed_at": "2026-09-15T12:00:00Z",
                    "agent_version": "client-api-test",
                    "process_id": 42,
                    "executable_path": "fixture.exe"
                }))
                .expect("serializable fixture")],
            }))
            .await
            .map(|_| ())
            .map_err(Box::new)
    }

    async fn post_recipe_preview(
        service: HubService,
        node_id: &str,
        request: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let response = client_api_router_for_hub(service)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/nodes/{node_id}/recipe-preview"))
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    fn recipe_preview_request() -> serde_json::Value {
        serde_json::json!({
            "target": "fixture.exe",
            "requested_capabilities": [
                "unknown.capture",
                "files.write",
                "files.write",
                "network.connect",
            ],
            "string_bytes": 1024,
            "memory_bytes": 4096,
            "stack_frames": 16,
            "timeout_seconds": 60,
        })
    }

    #[tokio::test]
    async fn client_api_recipe_preview_is_deterministic_and_non_dispatching() {
        let service = HubService::default();
        register_inventory_node(
            &service,
            "node-recipe-preview",
            "windows",
            vec!["frida"],
            vec![
                inventory_capability("files.write", CapabilityStatus::Available, "bounded"),
                inventory_capability("network.connect", CapabilityStatus::Unavailable, "offline"),
            ],
            vec![],
        )
        .await;
        let (before_status, before_inventory) = get_nodes(service.clone()).await;
        assert_eq!(before_status, StatusCode::OK);
        let before_events = service.live_events.retained_for_test();
        assert!(service
            .ingested_records("node-recipe-preview", "run-preview")
            .is_empty());

        let request = recipe_preview_request();
        let (status, body) =
            post_recipe_preview(service.clone(), "node-recipe-preview", request.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["api_version"], CLIENT_API_VERSION);
        assert_eq!(body["node_id"], "node-recipe-preview");
        assert_eq!(
            body["requested_capabilities"],
            serde_json::json!(["files.write", "network.connect", "unknown.capture"])
        );
        assert_eq!(
            body["enabled_capabilities"],
            serde_json::json!(["files.write"])
        );
        assert_eq!(
            body["unavailable_capabilities"],
            serde_json::json!(["network.connect", "unknown.capture"])
        );
        assert_eq!(body["string_bytes"], 1024);
        assert_eq!(body["memory_bytes"], 4096);
        assert_eq!(body["stack_frames"], 16);
        assert_eq!(body["timeout_seconds"], 60);
        assert_eq!(body["preview"], true);
        assert_eq!(body["dispatched"], false);
        assert_eq!(body["run_created"], false);
        assert_eq!(body["node_controlled"], false);

        let (repeat_status, repeat_body) =
            post_recipe_preview(service.clone(), "node-recipe-preview", request).await;
        assert_eq!(repeat_status, StatusCode::OK);
        assert_eq!(repeat_body, body);

        let (after_status, after_inventory) = get_nodes(service.clone()).await;
        assert_eq!(after_status, StatusCode::OK);
        assert_eq!(after_inventory, before_inventory);
        assert_eq!(
            serde_json::to_value(service.live_events.retained_for_test()).unwrap(),
            serde_json::to_value(before_events).unwrap()
        );
        assert!(service
            .ingested_records("node-recipe-preview", "run-preview")
            .is_empty());
    }

    #[tokio::test]
    async fn client_api_recipe_preview_rejects_absent_node() {
        let (status, body) = post_recipe_preview(
            HubService::default(),
            "missing-node",
            recipe_preview_request(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"]["code"], "node_unavailable");
    }

    #[tokio::test]
    async fn client_api_recipe_preview_rejects_malformed_and_oversized_inputs() {
        let service = HubService::default();
        register_inventory_node(
            &service,
            "node-recipe-bounds",
            "linux",
            vec![],
            vec![],
            vec![],
        )
        .await;

        let malformed = client_api_router_for_hub(service.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/nodes/node-recipe-bounds/recipe-preview")
                    .header("content-type", "application/json")
                    .body(Body::from(b"not-json".as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);

        let mut unknown_field = recipe_preview_request();
        unknown_field["unexpected"] = serde_json::json!(true);
        let (status, _) =
            post_recipe_preview(service.clone(), "node-recipe-bounds", unknown_field).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        let mut oversized_target = recipe_preview_request();
        oversized_target["target"] =
            serde_json::Value::String("x".repeat(MAX_RECIPE_TARGET_BYTES + 1));
        let (status, _) =
            post_recipe_preview(service.clone(), "node-recipe-bounds", oversized_target).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let mut oversized_capabilities = recipe_preview_request();
        oversized_capabilities["requested_capabilities"] = serde_json::json!((0
            ..=MAX_NODE_CAPABILITIES)
            .map(|index| format!("capability-{index}"))
            .collect::<Vec<_>>());
        let (status, _) = post_recipe_preview(
            service.clone(),
            "node-recipe-bounds",
            oversized_capabilities,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let mut oversized_capability_name = recipe_preview_request();
        oversized_capability_name["requested_capabilities"] =
            serde_json::json!(["x".repeat(MAX_CAPABILITY_NAME_BYTES + 1)]);
        let (status, _) = post_recipe_preview(
            service.clone(),
            "node-recipe-bounds",
            oversized_capability_name,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        for (field, value) in [
            (
                "string_bytes",
                serde_json::json!(MAX_RECIPE_STRING_BYTES + 1),
            ),
            (
                "memory_bytes",
                serde_json::json!(MAX_RECIPE_MEMORY_BYTES + 1),
            ),
            (
                "stack_frames",
                serde_json::json!(MAX_RECIPE_STACK_FRAMES + 1),
            ),
            (
                "timeout_seconds",
                serde_json::json!(MAX_RECIPE_TIMEOUT_SECONDS + 1),
            ),
        ] {
            let mut oversized = recipe_preview_request();
            oversized[field] = value;
            let (status, _) =
                post_recipe_preview(service.clone(), "node-recipe-bounds", oversized).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "field {field}");
        }

        let (status, _) =
            post_recipe_preview(service, "node/unsafe", recipe_preview_request()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn client_api_ingestion_sessions_are_empty_versioned_and_read_only() {
        let service = HubService::default();
        let (status, body) = get_ingestion_sessions(service.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["api_version"], CLIENT_API_VERSION);
        assert_eq!(body["sessions"], serde_json::json!([]));

        let rejected = submit_session_started(&service, "unknown-node", "run-rejected").await;
        assert!(rejected.is_err());
        let (status, body) = get_ingestion_sessions(service).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["sessions"], serde_json::json!([]));
    }

    #[tokio::test]
    async fn client_api_ingestion_sessions_reject_over_limit_projection() {
        let service = HubService::default();
        register_inventory_node(
            &service,
            "node-session-limit",
            "linux",
            vec![],
            vec![],
            vec![],
        )
        .await;
        for index in 0..=MAX_CLIENT_API_INGESTION_SESSIONS {
            submit_session_started(
                &service,
                "node-session-limit",
                &format!("run-session-{index:03}"),
            )
            .await
            .unwrap();
        }
        let (status, body) = get_ingestion_sessions(service).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body["error"]["code"], "ingestion_sessions_limit_exceeded");
    }

    #[tokio::test]
    async fn client_api_ingestion_sessions_are_deterministic_and_removed_on_finalization() {
        let service = HubService::default();
        register_inventory_node(&service, "node-z", "windows", vec![], vec![], vec![]).await;
        register_inventory_node(&service, "node-a", "linux", vec![], vec![], vec![]).await;
        submit_session_started(&service, "node-z", "run-z")
            .await
            .unwrap();
        submit_session_started(&service, "node-a", "run-a")
            .await
            .unwrap();

        let (status, first) = get_ingestion_sessions(service.clone()).await;
        assert_eq!(status, StatusCode::OK);
        let (repeat_status, repeat) = get_ingestion_sessions(service.clone()).await;
        assert_eq!(repeat_status, StatusCode::OK);
        assert_eq!(first, repeat);
        assert_eq!(
            first["sessions"],
            serde_json::json!([
                {"node_id": "node-a", "run_id": "run-a", "record_count": 1},
                {"node_id": "node-z", "run_id": "run-z", "record_count": 1}
            ])
        );
        assert!(first.get("records").is_none());
        assert!(first.get("collector_messages").is_none());

        let directory = std::env::temp_dir().join(format!(
            "traceweaver-client-api-session-finalization-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        service
            .finalize_ingested_run(
                "node-a",
                "run-a",
                &directory,
                tw_core::RunManifest::new(
                    "run-a".into(),
                    "2026-09-15T12:00:00Z".into(),
                    "fixture.exe".into(),
                    "a".repeat(64),
                ),
            )
            .unwrap();
        let (status, after_finalization) = get_ingestion_sessions(service).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            after_finalization["sessions"],
            serde_json::json!([{"node_id": "node-z", "run_id": "run-z", "record_count": 1}])
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn client_inventory_ignores_reserved_managed_finalization_namespace() {
        let (root, node_id, run_id, hash) = persisted_mapping_root();
        let reserved = root
            .join(".traceweaver-finalization-v1")
            .join(&node_id)
            .join(&run_id);
        std::fs::create_dir_all(&reserved).unwrap();
        std::fs::write(reserved.join("checkpoint.json"), b"not a bundle").unwrap();
        let service = HubService::with_bundle_root(&root);
        let response = service.client_api_runs_for_binary(&hash).unwrap();
        assert_eq!(response.runs.len(), 1);
        assert_eq!(response.runs[0].node_id, node_id);
        assert_eq!(response.runs[0].run_id, run_id);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn run_api_separates_storage_locator_from_validated_manifest_identity() {
        let (root, original_node, original_run, hash) = persisted_mapping_root();
        let source =
            tw_core::TraceBundle::load(root.join(&original_node).join(&original_run)).unwrap();
        let storage_node = "storage-node-alias";
        let storage_run = "storage-run-alias";
        crate::persist_run(
            root.join(storage_node).join(storage_run),
            &source.records,
            source.manifest,
        )
        .unwrap();

        let service = HubService::with_bundle_root(&root);
        let discovered = service.client_api_runs_for_binary(&hash).unwrap();
        let alias = discovered
            .runs
            .iter()
            .find(|run| run.storage_locator.node_id == storage_node)
            .unwrap();
        assert_eq!(alias.node_id, storage_node);
        assert_eq!(alias.run_id, storage_run);
        assert_eq!(alias.storage_locator.node_id, storage_node);
        assert_eq!(alias.storage_locator.run_id, storage_run);
        assert_eq!(alias.manifest_identity.run_id, original_run);
        assert_eq!(alias.manifest_identity.managed_node_id, None);
        assert_eq!(alias.bundle_content_identity.algorithm, "sha256");
        assert_eq!(alias.bundle_content_identity.digest.len(), 64);

        let detail = service
            .client_api_run_detail(storage_node, storage_run)
            .unwrap();
        assert_eq!(detail.node_id, storage_node);
        assert_eq!(detail.run_id, storage_run);
        assert_eq!(detail.storage_locator.node_id, storage_node);
        assert_eq!(detail.storage_locator.run_id, storage_run);
        assert_eq!(detail.manifest_identity.run_id, original_run);
        assert_eq!(detail.manifest_identity.managed_node_id, None);

        let report = service
            .client_api_report(storage_node, storage_run)
            .unwrap();
        assert_eq!(report.node_id, storage_node);
        assert_eq!(report.run_id, storage_run);
        assert_eq!(report.storage_locator.node_id, storage_node);
        assert_eq!(report.storage_locator.run_id, storage_run);
        assert_eq!(report.manifest_identity.run_id, original_run);

        let mappings = service
            .client_api_mappings_for_run(storage_node, storage_run, &hash)
            .unwrap();
        assert_eq!(mappings.node_id, storage_node);
        assert_eq!(mappings.run_id, storage_run);
        assert_eq!(mappings.storage_locator.node_id, storage_node);
        assert_eq!(mappings.storage_locator.run_id, storage_run);
        assert_eq!(mappings.manifest_identity.run_id, original_run);
        assert_eq!(
            mappings.bundle_content_identity,
            alias.bundle_content_identity
        );
        assert_eq!(mappings.mappings.len(), 1);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn client_api_nodes_returns_empty_versioned_inventory() {
        let (status, body) = get_nodes(HubService::default()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["api_version"], CLIENT_API_VERSION);
        assert_eq!(body["nodes"], serde_json::json!([]));
    }

    #[tokio::test]
    async fn client_api_nodes_projects_capabilities_without_internal_structs() {
        let service = HubService::default();
        register_inventory_node(
            &service,
            "node-capabilities",
            "windows",
            vec!["frida", "local", "other"],
            vec![
                inventory_capability("files.write", CapabilityStatus::Available, "bounded"),
                inventory_capability("network.connect", CapabilityStatus::Unavailable, ""),
            ],
            vec![inventory_capability(
                "vm.snapshot",
                CapabilityStatus::Unsupported,
                "not advertised",
            )],
        )
        .await;
        service
            .heartbeat(tonic::Request::new(crate::protocol::HeartbeatRequest {
                protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-capabilities".into(),
            }))
            .await
            .unwrap();

        let (status, body) = get_nodes(service).await;
        assert_eq!(status, StatusCode::OK);
        let node = &body["nodes"][0];
        assert_eq!(node["node_id"], "node-capabilities");
        assert_eq!(node["node_version"], "node-test-1.2.3");
        assert_eq!(node["platform"], "windows");
        assert_eq!(node["architecture"], "x86_64");
        assert_eq!(
            node["capture_adapters"],
            serde_json::json!(["frida", "local", "other"])
        );
        assert_eq!(node["heartbeat_count"], 1);
        assert_eq!(
            node["capture_capabilities"],
            serde_json::json!([
                {"name": "files.write", "status": "available", "detail": "bounded"},
                {"name": "network.connect", "status": "unavailable"},
            ])
        );
        assert_eq!(
            node["environment_capabilities"],
            serde_json::json!([
                {"name": "vm.snapshot", "status": "unsupported", "detail": "not advertised"},
            ])
        );
        assert!(body.get("hosts").is_none());
        assert!(body.get("evidence").is_none());
    }

    #[tokio::test]
    async fn client_api_nodes_are_sorted_by_node_id() {
        let service = HubService::default();
        register_inventory_node(&service, "node-z", "linux", vec![], vec![], vec![]).await;
        register_inventory_node(&service, "node-a", "macos", vec![], vec![], vec![]).await;
        let (status, body) = get_nodes(service).await;
        assert_eq!(status, StatusCode::OK);
        let ids = body["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|node| node["node_id"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(ids, vec!["node-a", "node-z"]);
    }

    #[tokio::test]
    async fn client_api_nodes_reject_over_limit_inventory_before_projection() {
        let service = HubService::default();
        for index in 0..=MAX_CLIENT_API_NODE_INVENTORY {
            register_inventory_node(
                &service,
                &format!("node-{index:03}"),
                "linux",
                vec![],
                vec![],
                vec![],
            )
            .await;
        }
        let (status, body) = get_nodes(service).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body["error"]["code"], "node_inventory_limit_exceeded");
    }

    #[tokio::test]
    async fn client_api_nodes_reject_unsafe_registered_node_id() {
        let service = HubService::default();
        register_inventory_node(&service, "node/unsafe", "linux", vec![], vec![], vec![]).await;
        let (status, body) = get_nodes(service).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["error"]["code"], "node_inventory_unavailable");
    }

    #[tokio::test]
    async fn client_api_nodes_omit_rejected_registration() {
        let service = HubService::default();
        let rejected = service
            .register_node(tonic::Request::new(RegisterNodeRequest {
                protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
                node_id: "node-rejected".into(),
                node_version: "node-test-1.2.3".into(),
                platform: "linux".into(),
                architecture: "x86_64".into(),
                capture_capabilities: vec![inventory_capability(
                    "files.write",
                    CapabilityStatus::try_from(99).unwrap_or(CapabilityStatus::Unspecified),
                    "bad status",
                )],
                ..Default::default()
            }))
            .await;
        assert!(rejected.is_err());
        let (status, body) = get_nodes(service).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["nodes"], serde_json::json!([]));
    }

    #[tokio::test]
    async fn versioned_client_api_discovers_runs_and_returns_exact_mapping_dtos() {
        let (root, node_id, run_id, hash) = persisted_mapping_root();
        let app = client_api_router(&root);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/binaries/{hash}/runs"))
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
        assert_eq!(discovered["api_version"], CLIENT_API_VERSION);
        assert_eq!(discovered["binary_sha256"], hash);
        assert_eq!(discovered["runs"].as_array().unwrap().len(), 1);
        assert_eq!(discovered["runs"][0]["node_id"], node_id);
        assert_eq!(discovered["runs"][0]["run_id"], run_id);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/runs/{node_id}/{run_id}/mappings?module_sha256={hash}"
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
        assert_eq!(mappings["api_version"], CLIENT_API_VERSION);
        assert_eq!(mappings["module_sha256"], hash);
        assert_eq!(mappings["mappings"].as_array().unwrap().len(), 1);
        assert_eq!(mappings["mappings"][0]["rva"], "0x1829");
        assert_eq!(
            mappings["mappings"][0]["module_id"],
            format!("sha256:{hash}")
        );

        let response = client_api_router(&root)
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/runs/{node_id}/{run_id}"))
                    .header("accept", "application/json")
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
        assert_eq!(detail["api_version"], CLIENT_API_VERSION);
        assert_eq!(detail["node_id"], node_id);
        assert_eq!(detail["run_id"], run_id);
        assert_eq!(detail["target_path"], "fixture.exe");
        assert_eq!(detail["target_sha256"], hash);
        assert_eq!(detail["completed"], false);
        assert_eq!(
            detail["trace_schema_version"],
            tw_core::TRACE_SCHEMA_VERSION
        );
        assert_eq!(
            detail["collector_protocol_version"],
            tw_core::COLLECTOR_PROTOCOL_VERSION
        );
        assert_eq!(detail["record_count"], 3);
        assert_eq!(detail["bundle_content_identity"]["algorithm"], "sha256");
        assert_eq!(
            detail["bundle_content_identity"]["digest"]
                .as_str()
                .unwrap()
                .len(),
            64
        );
        assert_eq!(detail["diagnostics"]["total"], 1);
        assert_eq!(detail["diagnostics"]["warnings"], 1);
        assert_eq!(detail["diagnostics"]["errors"], 0);

        let report_uri = format!("/api/v1/runs/{node_id}/{run_id}/report");
        let first_report = client_api_router(&root)
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&report_uri)
                    .header("accept", "application/json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(first_report.status(), StatusCode::OK);
        let first_report_body = axum::body::to_bytes(first_report.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let second_report = client_api_router(&root)
            .oneshot(
                Request::builder()
                    .uri(&report_uri)
                    .header("accept", "application/json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let second_report_body = axum::body::to_bytes(second_report.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(first_report_body, second_report_body);
        let report: serde_json::Value = serde_json::from_slice(&first_report_body).unwrap();
        assert_eq!(report["api_version"], CLIENT_API_VERSION);
        assert_eq!(report["node_id"], node_id);
        assert_eq!(report["run_id"], run_id);
        assert_eq!(report["target"]["sha256"], hash);
        assert_eq!(report["run"]["record_count"], 3);
        assert_eq!(report["inventory"]["runtime_observations"], 1);
        assert_eq!(report["inventory"]["diagnostics"], 1);
        assert_eq!(report["diagnostics"]["warnings"], 1);
        assert_eq!(report["static_mapping_coverage"]["verified_mappings"], 1);
        assert_eq!(report["module_count"], 1);
        assert!(report.get("records").is_none());
        assert!(report["diagnostics"]["entries"][0].get("message").is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn live_events_replay_retained_completion_and_validate_resume_ids() {
        let store = ClientLiveEventStore::default();
        store.publish_run_completed("node-live", "run-live");
        let (events, _receiver) = store.subscribe_after(None).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_id, "1");
        assert_eq!(events[0].kind, "traceweaver.run.completed");
        assert_eq!(events[0].node_id, "node-live");
        assert_eq!(events[0].run_id, "run-live");

        let hub = HubService::default();
        hub.live_events
            .publish_run_completed("node-live", "run-live");
        let response = client_api_router_for_hub(hub)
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
    }

    #[test]
    fn live_event_replay_boundary_does_not_duplicate_retained_events() {
        let store = ClientLiveEventStore::default();
        store.publish_run_completed("node-live", "run-before-subscribe");

        let (replayed, mut receiver) = store.subscribe_after(Some(0)).unwrap();
        assert_eq!(
            replayed
                .iter()
                .map(|event| event.event_id.as_str())
                .collect::<Vec<_>>(),
            vec!["1"]
        );

        store.publish_run_completed("node-live", "run-after-subscribe");
        assert_eq!(receiver.try_recv().unwrap().event_id, "2");
        assert!(matches!(
            receiver.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));
    }

    #[test]
    fn live_event_resume_rejects_future_cursor_but_accepts_fresh_and_latest() {
        let store = ClientLiveEventStore::default();
        assert!(store.subscribe_after(Some(0)).is_ok());
        store.publish_run_completed("node-live", "run-live");
        assert!(store.subscribe_after(Some(1)).is_ok());
        let error = match store.subscribe_after(Some(2)) {
            Err(error) => error,
            Ok(_) => panic!("future event cursor must be rejected"),
        };
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(error.code, "event_resume_unavailable");
    }

    #[test]
    fn live_event_subscribers_receive_monotonic_order_and_replay_matches() {
        let store = ClientLiveEventStore::default();
        let (initial_replay, mut first) = store.subscribe_after(None).unwrap();
        let (second_replay, mut second) = store.subscribe_after(Some(0)).unwrap();
        assert!(initial_replay.is_empty());
        assert!(second_replay.is_empty());

        for index in 0..3 {
            store.publish_run_completed("node-live", &format!("run-{index}"));
        }

        for receiver in [&mut first, &mut second] {
            let ids = (0..3)
                .map(|_| receiver.try_recv().unwrap().event_id)
                .collect::<Vec<_>>();
            assert_eq!(ids, vec!["1", "2", "3"]);
            assert!(matches!(
                receiver.try_recv(),
                Err(tokio::sync::broadcast::error::TryRecvError::Empty)
            ));
        }

        let (replayed, _receiver) = store.subscribe_after(Some(0)).unwrap();
        assert_eq!(
            replayed
                .iter()
                .map(|event| event.event_id.as_str())
                .collect::<Vec<_>>(),
            vec!["1", "2", "3"]
        );
    }

    #[test]
    fn live_event_id_exhaustion_does_not_repeat_the_last_identifier() {
        let store = ClientLiveEventStore::default();
        store.state.lock().unwrap().next_id = u64::MAX - 1;
        let (_replay, mut receiver) = store.subscribe_after(None).unwrap();

        store.publish_run_completed("node-live", "run-last-id");
        assert_eq!(receiver.try_recv().unwrap().event_id, u64::MAX.to_string());
        store.publish_run_completed("node-live", "run-after-exhaustion");
        assert!(matches!(
            receiver.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));

        let retained = store.retained_for_test();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].event_id, u64::MAX.to_string());
    }

    #[tokio::test]
    async fn client_api_rejects_invalid_identity_and_non_loopback_binding() {
        let root = std::env::temp_dir().join(format!(
            "traceweaver-client-api-invalid-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let app = client_api_router(&root);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/binaries/not-a-digest/runs")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let rejected = serve_client_api("0.0.0.0:0".parse().unwrap(), root.clone())
            .await
            .unwrap_err();
        assert_eq!(rejected.kind(), std::io::ErrorKind::InvalidInput);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn gui_foundation_is_served_by_the_versioned_client_api() {
        let root =
            std::env::temp_dir().join(format!("traceweaver-client-api-gui-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let response = client_api_router(&root)
            .oneshot(Request::builder().uri("/gui/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()["content-type"],
            "text/html; charset=utf-8"
        );
        let body = axum::body::to_bytes(response.into_body(), 256 * 1024)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("/api/v1/binaries/"));
        assert!(html.contains("/api/v1/events"));
        assert!(html.contains("/api/v1/runs/"));
        assert!(html.contains("/report"));
        assert!(html.contains("/mappings?module_sha256="));
        assert!(html.contains("/api/v1/nodes"));
        assert!(html.contains("/api/v1/nodes/"));
        assert!(html.contains("/recipe-preview"));
        assert!(html.contains("validateRecipePreview"));
        assert!(html.contains("MAX_RECIPE_TARGET_BYTES"));
        assert!(html.contains("MAX_RECIPE_STRING_BYTES"));
        assert!(html.contains("Requested capabilities"));
        assert!(html.contains("does not start a run"));
        assert!(html.contains("does not contact or control a Node"));
        assert!(html.contains("does not persist a recipe"));
        assert!(html.contains("validateNodes"));
        assert!(html.contains("MAX_NODE_INVENTORY"));
        assert!(html.contains("Load Node inventory"));
        assert!(html.contains("unauthenticated"));
        assert!(html.contains("/api/v1/sessions"));
        assert!(html.contains("validateIngestionSessions"));
        assert!(html.contains("MAX_INGESTION_SESSIONS"));
        assert!(html.contains("Load active sessions"));
        assert!(html.contains("manual in-memory snapshot"));
        assert!(html.contains("verified mapping"));
        assert!(html.contains("textContent"));
        assert!(html.contains("Analyst-authored findings"));
        assert!(html.contains("MAX_RESPONSE_BYTES"));
        std::fs::remove_dir_all(root).unwrap();
    }
}
