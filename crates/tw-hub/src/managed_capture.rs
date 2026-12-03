//! Production Node-side orchestration for a claimed managed capture.
//!
//! This module is shared by the CLI and the authenticated loopback tests so
//! lifecycle, supervision, bounded spooling, and sequenced delivery use one
//! implementation.

#[cfg(unix)]
use crate::HubRunState;
#[cfg(unix)]
use crate::{
    flush_durable_node_spool_mtls, resume_run_mtls_client, AdapterLimits, CaptureCancellation,
    CaptureFailure, CaptureFailureCode, CapturePullHandle, CaptureReport, DurableNodeSpoolEntry,
    DurableNodeSpoolLimits, FridaAdapter, FridaCaptureRequest, PythonBridgeBackend,
    HUB_NODE_PROTOCOL_VERSION, MAX_ADAPTER_LINE_BYTES,
};
use crate::{
    hub_run_control, identity_config, protocol, DurableNodeSpool, MtlsNodeTransportConfig,
};
#[cfg(unix)]
use std::future::Future;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::Mutex;
use std::time::Duration;

#[cfg(unix)]
pub type RegistryClient =
    protocol::node_registry_client::NodeRegistryClient<tonic::transport::Channel>;

#[cfg(unix)]
struct SelectedRegistryClient<'a> {
    inner: &'a mut RegistryClient,
    selection: crate::RunControlSelection,
}

#[cfg(unix)]
pub fn classify_capture_failure(
    code: CaptureFailureCode,
) -> (
    hub_run_control::CaptureFailureClass,
    hub_run_control::CaptureFailureSource,
) {
    use hub_run_control::{CaptureFailureClass as Class, CaptureFailureSource as Source};
    match code {
        CaptureFailureCode::InvalidLimits
        | CaptureFailureCode::InvalidAssets
        | CaptureFailureCode::UnsupportedPlatform
        | CaptureFailureCode::SpawnFailed
        | CaptureFailureCode::StartupFailed
        | CaptureFailureCode::FridaUnavailable
        | CaptureFailureCode::DeviceDiscoveryFailed
        | CaptureFailureCode::TargetSpawnFailed
        | CaptureFailureCode::AttachFailed
        | CaptureFailureCode::SensorLoadFailed
        | CaptureFailureCode::TargetResumeFailed
        | CaptureFailureCode::TargetIdentityMismatch
        | CaptureFailureCode::ProductHookUnavailable
        | CaptureFailureCode::WatchdogStartFailed => (Class::Startup, Source::NodeAdapter),
        CaptureFailureCode::StartupTimeout | CaptureFailureCode::MissingReadiness => {
            (Class::Readiness, Source::NodeAdapter)
        }
        CaptureFailureCode::ControlProtocol => (Class::Protocol, Source::SensorControl),
        CaptureFailureCode::CollectorFrameTooLarge | CaptureFailureCode::QueueReaderFailed => {
            (Class::Protocol, Source::NodeAdapter)
        }
        CaptureFailureCode::CaptureLimitExceeded => (Class::Runtime, Source::NodeAdapter),
        CaptureFailureCode::CaptureTimeout => (Class::Timeout, Source::NodeAdapter),
        CaptureFailureCode::Cancelled => (Class::Cancellation, Source::Cancellation),
        CaptureFailureCode::ConsumerFailed
        | CaptureFailureCode::BridgeFailed
        | CaptureFailureCode::DetachedWithoutResult
        | CaptureFailureCode::CaptureNotFinished
        | CaptureFailureCode::UndrainedFrames
        | CaptureFailureCode::PollTimeout => (Class::Runtime, Source::NodeAdapter),
        CaptureFailureCode::TargetCleanupUnconfirmed => (Class::Cleanup, Source::Target),
        CaptureFailureCode::TargetCrashed => (Class::TargetCrash, Source::Target),
        CaptureFailureCode::TargetStatusUnavailable => (Class::Runtime, Source::NodeAdapter),
        CaptureFailureCode::SensorRuntimeFailure => (Class::Runtime, Source::SensorControl),
    }
}

#[cfg(unix)]
struct CaptureTerminalReport {
    outcome: hub_run_control::CaptureOutcome,
    classification: hub_run_control::CaptureFailureClass,
    source: hub_run_control::CaptureFailureSource,
    backend_ready: bool,
    final_sequence: Option<u64>,
    delivery_drained: bool,
    cleanup_confirmed: bool,
    diagnostics: String,
}

#[cfg(unix)]
fn format_capture_failure_diagnostic(failure: &CaptureFailure) -> String {
    let bridge_exit_code = failure
        .bridge_exit_code
        .map_or_else(|| "unavailable".to_owned(), |code| code.to_string());
    let target_cleanup_confirmed = match failure.target_cleanup_confirmed {
        Some(true) => "true",
        Some(false) => "false",
        None => "unavailable",
    };
    format!(
        "{} [adapter metadata: code={:?}; bridge_exit_code={}; bridge_forced_kill={}; target_cleanup_confirmed={}; stderr_bytes_seen={}; stderr_bytes_omitted={}]",
        failure,
        failure.code,
        bridge_exit_code,
        failure.bridge_forced_kill,
        target_cleanup_confirmed,
        failure.diagnostics.stderr_bytes_seen,
        failure.diagnostics.stderr_bytes_omitted
    )
}

#[cfg(unix)]
async fn report_capture_failure_terminal(
    client: &mut SelectedRegistryClient<'_>,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
    failure: &CaptureFailure,
    backend_ready: bool,
    final_sequence: Option<u64>,
    delivery_drained: bool,
) -> Result<(), String> {
    let (classification, source) = classify_capture_failure(failure.code);
    report_terminal_with_cancel_recheck(
        client,
        node_id,
        assignment,
        CaptureTerminalReport {
            outcome: hub_run_control::CaptureOutcome::Failed,
            classification,
            source,
            backend_ready,
            final_sequence,
            delivery_drained,
            cleanup_confirmed: failure.target_cleanup_confirmed == Some(true),
            diagnostics: format_capture_failure_diagnostic(failure),
        },
    )
    .await
}

#[cfg(unix)]
pub struct ClaimedCaptureExecution<'a> {
    pub endpoint: &'a str,
    pub transport: &'a MtlsNodeTransportConfig,
    pub node: &'a identity_config::NodeConfig,
    pub assignment: &'a hub_run_control::RunRecord,
    pub plan: &'a tw_core::EffectiveCapturePlan,
    pub policy: &'a hub_run_control::NodeRunPolicy,
}

#[cfg(unix)]
pub struct ClaimedProductCaptureExecution<'a> {
    pub endpoint: &'a str,
    pub transport: &'a MtlsNodeTransportConfig,
    pub node: &'a identity_config::NodeConfig,
    pub assignment: &'a hub_run_control::RunRecord,
    pub request: &'a hub_run_control::CaptureRequest,
    pub prepared: crate::target_preparation::PreparedTarget,
    pub plan: &'a tw_core::EffectiveCapturePlan,
    pub policy_path: &'a std::path::Path,
    pub policy: &'a hub_run_control::NodeProductRuntimePolicy,
    pub model: &'a tw_core::NodeCapabilityModel,
}

#[cfg(unix)]
enum ProductAdapterMessage {
    ValidatedFrame {
        raw: Vec<u8>,
        module_lifecycle: bool,
    },
}

#[cfg(unix)]
#[derive(Clone, Copy)]
struct ProductExecutionFailure {
    classification: hub_run_control::CaptureFailureClass,
    source: hub_run_control::CaptureFailureSource,
    diagnostics: &'static str,
}

#[cfg(unix)]
#[derive(Clone, Copy)]
struct ProductFailureContext {
    backend_ready: bool,
    final_sequence: Option<u64>,
    spool_empty: bool,
    cleanup_confirmed: bool,
}

#[cfg(unix)]
struct ProductReplayCancelContext<'a> {
    endpoint: &'a str,
    transport: &'a MtlsNodeTransportConfig,
    node: &'a identity_config::NodeConfig,
    assignment: &'a hub_run_control::RunRecord,
    session_id: &'a str,
    phase: &'a str,
}

#[cfg(unix)]
fn product_worker_queue_drained(worker_finished: bool, receiver_empty: bool) -> bool {
    worker_finished && receiver_empty
}

#[cfg(unix)]
fn product_receiver_poll_enabled(worker_finished: bool, receiver_empty: bool) -> bool {
    !worker_finished || !receiver_empty
}

#[cfg(unix)]
fn product_spool_failure() -> ProductExecutionFailure {
    ProductExecutionFailure {
        classification: hub_run_control::CaptureFailureClass::Spool,
        source: hub_run_control::CaptureFailureSource::NodeSpool,
        diagnostics: "durable product spool rejected a validated frame",
    }
}

#[cfg(unix)]
fn product_failure_keeps_delivery_pending(
    failure: ProductExecutionFailure,
    spool_empty: bool,
    cleanup_confirmed: bool,
) -> bool {
    failure.classification == hub_run_control::CaptureFailureClass::Delivery
        && failure.source == hub_run_control::CaptureFailureSource::HubDelivery
        && cleanup_confirmed
        && !spool_empty
}

#[cfg(unix)]
fn enqueue_product_frame(
    spool: &mut DurableNodeSpool,
    node_id: &str,
    run_id: &str,
    sequence: u64,
    raw: Vec<u8>,
) -> Result<(), ProductExecutionFailure> {
    spool
        .enqueue(DurableNodeSpoolEntry {
            node_id: node_id.to_owned(),
            run_id: run_id.to_owned(),
            stream_sequence: sequence,
            payload_sha256: tw_core::sha256_hex(&raw),
            collector_message: raw,
        })
        .map_err(|_| product_spool_failure())
}

#[cfg(unix)]
async fn report_capture_lifecycle(
    client: &mut SelectedRegistryClient<'_>,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
    event: protocol::CaptureLifecycleEventV1,
    reason: protocol::CaptureLifecycleReasonV1,
    expected_state: &str,
) -> Result<(), String> {
    report_capture_lifecycle_with_product_readiness(
        client,
        node_id,
        assignment,
        event,
        reason,
        expected_state,
        None,
    )
    .await
}

#[cfg(unix)]
async fn report_capture_lifecycle_with_product_readiness(
    client: &mut SelectedRegistryClient<'_>,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
    event: protocol::CaptureLifecycleEventV1,
    reason: protocol::CaptureLifecycleReasonV1,
    expected_state: &str,
    product_readiness_proof: Option<&tw_core::ManagedProductReadinessProof>,
) -> Result<(), String> {
    let terminal_event = matches!(
        event,
        protocol::CaptureLifecycleEventV1::Failed
            | protocol::CaptureLifecycleEventV1::Cancelled
            | protocol::CaptureLifecycleEventV1::Interrupted
    );
    if terminal_event {
        let (outcome, classification, source, cleanup_confirmed) = match event {
            protocol::CaptureLifecycleEventV1::Cancelled => (
                hub_run_control::CaptureOutcome::Cancelled,
                hub_run_control::CaptureFailureClass::Cancellation,
                hub_run_control::CaptureFailureSource::Cancellation,
                true,
            ),
            protocol::CaptureLifecycleEventV1::Interrupted => (
                hub_run_control::CaptureOutcome::Interrupted,
                hub_run_control::CaptureFailureClass::Interruption,
                hub_run_control::CaptureFailureSource::NodeAdapter,
                false,
            ),
            protocol::CaptureLifecycleEventV1::Failed => match reason {
                protocol::CaptureLifecycleReasonV1::DeliveryFailure => (
                    hub_run_control::CaptureOutcome::Failed,
                    hub_run_control::CaptureFailureClass::Delivery,
                    hub_run_control::CaptureFailureSource::HubDelivery,
                    false,
                ),
                protocol::CaptureLifecycleReasonV1::ResourceLimit => (
                    hub_run_control::CaptureOutcome::Failed,
                    hub_run_control::CaptureFailureClass::Runtime,
                    hub_run_control::CaptureFailureSource::NodeAdapter,
                    false,
                ),
                protocol::CaptureLifecycleReasonV1::CleanupFailure => (
                    hub_run_control::CaptureOutcome::Failed,
                    hub_run_control::CaptureFailureClass::Cleanup,
                    hub_run_control::CaptureFailureSource::Target,
                    false,
                ),
                _ => (
                    hub_run_control::CaptureOutcome::Failed,
                    hub_run_control::CaptureFailureClass::Runtime,
                    hub_run_control::CaptureFailureSource::NodeAdapter,
                    false,
                ),
            },
            _ => unreachable!(),
        };
        report_terminal_with_cancel_recheck(
            client,
            node_id,
            assignment,
            CaptureTerminalReport {
                outcome,
                classification,
                source,
                backend_ready: expected_state == "capturing"
                    || expected_state == "delivery_pending",
                final_sequence: None,
                delivery_drained: false,
                cleanup_confirmed,
                diagnostics: "managed capture lifecycle terminal report".into(),
            },
        )
        .await?;
    }
    let response = client
        .inner
        .report_run_capture_lifecycle(protocol::ReportRunCaptureLifecycleRequest {
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            control_version: client.selection.version(),
            node_id: node_id.into(),
            run_id: assignment.run_id.clone(),
            assignment_fingerprint: assignment.assignment_fingerprint.clone(),
            event: event as i32,
            reason: reason as i32,
            product_readiness_proof: product_readiness_proof
                .map(crate::product_readiness_proof_to_proto),
        })
        .await
        .map_err(|_| "Hub rejected the bounded capture lifecycle report")?
        .into_inner();
    if response.protocol_version != HUB_NODE_PROTOCOL_VERSION
        || response.control_version != client.selection.version()
        || response.node_id != node_id
        || response.run_id != assignment.run_id
        || response.assignment_fingerprint != assignment.assignment_fingerprint
        || response.state != expected_state
    {
        return Err("Hub returned a conflicting capture lifecycle acknowledgement".into());
    }
    Ok(())
}

#[cfg(unix)]
async fn report_capture_terminal(
    client: &mut SelectedRegistryClient<'_>,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
    report: CaptureTerminalReport,
) -> Result<(), String> {
    report_capture_terminal_with_product_proof(client, node_id, assignment, report, None).await
}

#[cfg(unix)]
async fn report_capture_terminal_with_product_proof(
    client: &mut SelectedRegistryClient<'_>,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
    report: CaptureTerminalReport,
    product_capture_proof: Option<&tw_core::ManagedProductCaptureProof>,
) -> Result<(), String> {
    let reported_at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "capture terminal clock is before Unix epoch")?
        .as_secs()
        .try_into()
        .map_err(|_| "capture terminal timestamp overflow")?;
    report_capture_terminal_at_with_product_proof(
        client,
        node_id,
        assignment,
        reported_at_unix,
        report,
        product_capture_proof,
    )
    .await
}

#[cfg(unix)]
async fn report_capture_terminal_at_with_product_proof(
    client: &mut SelectedRegistryClient<'_>,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
    reported_at_unix: i64,
    report: CaptureTerminalReport,
    product_capture_proof: Option<&tw_core::ManagedProductCaptureProof>,
) -> Result<(), String> {
    let CaptureTerminalReport {
        outcome,
        classification,
        source,
        backend_ready,
        final_sequence,
        delivery_drained,
        cleanup_confirmed,
        diagnostics,
    } = report;
    if diagnostics.len() > hub_run_control::MAX_TERMINAL_DIAGNOSTIC_BYTES {
        return Err("capture terminal diagnostic exceeds its bound".into());
    }
    let response = client
        .inner
        .report_run_capture_terminal(protocol::ReportRunCaptureTerminalRequest {
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            control_version: client.selection.version(),
            terminal_version: hub_run_control::TERMINAL_OUTCOME_VERSION,
            node_id: node_id.into(),
            run_id: assignment.run_id.clone(),
            assignment_fingerprint: assignment.assignment_fingerprint.clone(),
            outcome: match outcome {
                hub_run_control::CaptureOutcome::Succeeded => {
                    protocol::CaptureOutcomeV1::Succeeded as i32
                }
                hub_run_control::CaptureOutcome::Failed => {
                    protocol::CaptureOutcomeV1::Failed as i32
                }
                hub_run_control::CaptureOutcome::Cancelled => {
                    protocol::CaptureOutcomeV1::Cancelled as i32
                }
                hub_run_control::CaptureOutcome::Interrupted => {
                    protocol::CaptureOutcomeV1::Interrupted as i32
                }
            },
            classification: capture_class_to_proto(classification),
            source: capture_source_to_proto(source),
            reported_at_unix,
            accepted_evidence: false,
            backend_ready,
            has_final_sequence: final_sequence.is_some(),
            final_sequence: final_sequence.unwrap_or_default(),
            delivery_drained,
            cleanup_confirmed,
            diagnostics,
            product_capture_proof: product_capture_proof
                .cloned()
                .map(|proof| crate::product_capture_proof_to_proto(&proof)),
        })
        .await
        .map_err(|error| {
            format!(
                "Hub rejected the bounded capture terminal report ({:?})",
                error.code()
            )
        })?
        .into_inner();
    if response.protocol_version != HUB_NODE_PROTOCOL_VERSION
        || response.control_version != client.selection.version()
        || response.terminal_version != hub_run_control::TERMINAL_OUTCOME_VERSION
        || response.node_id != node_id
        || response.run_id != assignment.run_id
        || response.assignment_fingerprint != assignment.assignment_fingerprint
        || response.outcome
            != match outcome {
                hub_run_control::CaptureOutcome::Succeeded => {
                    protocol::CaptureOutcomeV1::Succeeded as i32
                }
                hub_run_control::CaptureOutcome::Failed => {
                    protocol::CaptureOutcomeV1::Failed as i32
                }
                hub_run_control::CaptureOutcome::Cancelled => {
                    protocol::CaptureOutcomeV1::Cancelled as i32
                }
                hub_run_control::CaptureOutcome::Interrupted => {
                    protocol::CaptureOutcomeV1::Interrupted as i32
                }
            }
    {
        return Err("Hub returned a conflicting capture terminal acknowledgement".into());
    }
    Ok(())
}

#[cfg(unix)]
async fn report_terminal_with_cancel_recheck(
    client: &mut SelectedRegistryClient<'_>,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
    report: CaptureTerminalReport,
) -> Result<(), String> {
    let outcome = report.outcome;
    let cleanup_confirmed = report.cleanup_confirmed;
    let backend_ready = report.backend_ready;
    let final_sequence = report.final_sequence;
    let delivery_drained = report.delivery_drained;
    match report_capture_terminal(client, node_id, assignment, report).await {
        Ok(()) => Ok(()),
        Err(error) if outcome == hub_run_control::CaptureOutcome::Failed => {
            let cancel_requested =
                match capture_run_cancel_requested(client, node_id, assignment).await {
                    Ok(value) => value,
                    Err(_) => return Err(error),
                };
            if cancel_requested && cleanup_confirmed {
                report_capture_terminal(
                    client,
                    node_id,
                    assignment,
                    CaptureTerminalReport {
                        outcome: hub_run_control::CaptureOutcome::Cancelled,
                        classification: hub_run_control::CaptureFailureClass::Cancellation,
                        source: hub_run_control::CaptureFailureSource::Cancellation,
                        backend_ready,
                        final_sequence,
                        delivery_drained,
                        cleanup_confirmed: true,
                        diagnostics: "pending cancellation superseded a rejected terminal failure"
                            .into(),
                    },
                )
                .await
            } else {
                Err(error)
            }
        }
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn capture_class_to_proto(value: hub_run_control::CaptureFailureClass) -> i32 {
    use hub_run_control::CaptureFailureClass as Class;
    match value {
        Class::None => protocol::CaptureFailureClassV1::None as i32,
        Class::Startup => protocol::CaptureFailureClassV1::Startup as i32,
        Class::Readiness => protocol::CaptureFailureClassV1::Readiness as i32,
        Class::Runtime => protocol::CaptureFailureClassV1::Runtime as i32,
        Class::Protocol => protocol::CaptureFailureClassV1::Protocol as i32,
        Class::TargetCrash => protocol::CaptureFailureClassV1::TargetCrash as i32,
        Class::Cleanup => protocol::CaptureFailureClassV1::Cleanup as i32,
        Class::Timeout => protocol::CaptureFailureClassV1::Timeout as i32,
        Class::Cancellation => protocol::CaptureFailureClassV1::Cancellation as i32,
        Class::Delivery => protocol::CaptureFailureClassV1::Delivery as i32,
        Class::Spool => protocol::CaptureFailureClassV1::Spool as i32,
        Class::Evidence => protocol::CaptureFailureClassV1::Evidence as i32,
        Class::Ingestion => protocol::CaptureFailureClassV1::Ingestion as i32,
        Class::Interruption => protocol::CaptureFailureClassV1::Interruption as i32,
    }
}

#[cfg(unix)]
fn capture_source_to_proto(value: hub_run_control::CaptureFailureSource) -> i32 {
    use hub_run_control::CaptureFailureSource as Source;
    match value {
        Source::NodeAdapter => protocol::CaptureFailureSourceV1::NodeAdapter as i32,
        Source::SensorControl => protocol::CaptureFailureSourceV1::SensorControl as i32,
        Source::Target => protocol::CaptureFailureSourceV1::Target as i32,
        Source::HubDelivery => protocol::CaptureFailureSourceV1::HubDelivery as i32,
        Source::HubIngestion => protocol::CaptureFailureSourceV1::HubIngestion as i32,
        Source::NodeSpool => protocol::CaptureFailureSourceV1::NodeSpool as i32,
        Source::HubEvidence => protocol::CaptureFailureSourceV1::HubEvidence as i32,
        Source::Cancellation => protocol::CaptureFailureSourceV1::Cancellation as i32,
        Source::Recovery => protocol::CaptureFailureSourceV1::Recovery as i32,
    }
}

#[cfg(unix)]
fn terminal_failure_fallback_allowed(state: &str, terminal_present: bool) -> bool {
    !terminal_present && state != "cancel_requested"
}

#[cfg(unix)]
pub async fn mark_claimed_capture_failure(
    client: &mut RegistryClient,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
) -> Result<(), String> {
    Box::pin(mark_claimed_capture_failure_with_selection(
        client,
        node_id,
        assignment,
        crate::RunControlSelection::legacy_v1(),
    ))
    .await
}

#[cfg(unix)]
pub async fn mark_claimed_capture_failure_with_selection(
    client: &mut RegistryClient,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
    selection: crate::RunControlSelection,
) -> Result<(), String> {
    let client = &mut SelectedRegistryClient {
        inner: client,
        selection,
    };

    let response = client
        .inner
        .get_run_capture_state(protocol::GetRunCaptureStateRequest {
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            control_version: client.selection.version(),
            node_id: node_id.into(),
            run_id: assignment.run_id.clone(),
            assignment_fingerprint: assignment.assignment_fingerprint.clone(),
        })
        .await;
    let response = response.map_err(|_| "Hub capture state is unavailable")?;
    let response = response.into_inner();
    if response.protocol_version != HUB_NODE_PROTOCOL_VERSION
        || response.control_version != client.selection.version()
        || response.node_id != node_id
        || response.run_id != assignment.run_id
        || response.assignment_fingerprint != assignment.assignment_fingerprint
        || !matches!(
            response.state.as_str(),
            "capture_starting"
                | "capturing"
                | "delivery_pending"
                | "cancel_requested"
                | "capture_failed"
        )
    {
        return Err("Hub returned conflicting capture state during failure recovery".into());
    }
    if !terminal_failure_fallback_allowed(
        response.state.as_str(),
        response.stored_terminal.is_some(),
    ) {
        // Cleanup was not proven by this recovery-only path. Leave the
        // operator's pending cancellation durable rather than rewriting it
        // as an inferred failure.
        return Ok(());
    }
    let product_readiness = response
        .product_readiness_proof
        .map(crate::product_readiness_proof_from_proto)
        .transpose()?;
    let product_terminal_proof = product_readiness
        .as_ref()
        .map(hub_run_control::product_terminal_proof_from_readiness);
    let product_capture = assignment.capture_request.is_some();
    let backend_ready = if product_capture {
        product_readiness.is_some()
    } else {
        matches!(response.state.as_str(), "capturing" | "delivery_pending")
    };
    let report = CaptureTerminalReport {
        outcome: hub_run_control::CaptureOutcome::Failed,
        classification: hub_run_control::CaptureFailureClass::Interruption,
        source: hub_run_control::CaptureFailureSource::Recovery,
        backend_ready,
        final_sequence: None,
        delivery_drained: false,
        cleanup_confirmed: false,
        diagnostics:
            "managed capture exited before a typed terminal origin was available; preserved as recovery interruption".into(),
    };
    if product_capture {
        report_product_terminal_with_proof(
            client,
            node_id,
            assignment,
            report,
            product_terminal_proof.as_ref(),
        )
        .await
    } else {
        report_capture_terminal(client, node_id, assignment, report).await
    }
}

#[cfg(unix)]
async fn capture_run_cancel_requested(
    client: &mut SelectedRegistryClient<'_>,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
) -> Result<bool, String> {
    let response = tokio::time::timeout(
        Duration::from_secs(2),
        client
            .inner
            .get_run_capture_state(protocol::GetRunCaptureStateRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                control_version: client.selection.version(),
                node_id: node_id.into(),
                run_id: assignment.run_id.clone(),
                assignment_fingerprint: assignment.assignment_fingerprint.clone(),
            }),
    )
    .await
    .map_err(|_| "Hub capture state query exceeded its two-second bound")?
    .map_err(|_| "Hub capture state is unavailable")?
    .into_inner();
    if response.protocol_version != HUB_NODE_PROTOCOL_VERSION
        || response.control_version != client.selection.version()
        || response.node_id != node_id
        || response.run_id != assignment.run_id
        || response.assignment_fingerprint != assignment.assignment_fingerprint
    {
        return Err("Hub returned a conflicting capture state".into());
    }
    Ok(response.state == "cancel_requested")
}

#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
enum CaptureDrainError {
    SpoolFailure,
    QueueFailure,
    SequenceLimit,
}

#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
enum DeliveryFailureDisposition {
    DeliveryPending,
    ResourceLimit,
    SpoolFailure,
    BackendFailure,
}

#[cfg(unix)]
fn delivery_failure_disposition(
    retain_result: &Result<(), CaptureDrainError>,
    completion: &Result<CaptureReport, CaptureFailure>,
) -> DeliveryFailureDisposition {
    match retain_result {
        Err(CaptureDrainError::SequenceLimit) => DeliveryFailureDisposition::ResourceLimit,
        Err(CaptureDrainError::SpoolFailure) => DeliveryFailureDisposition::SpoolFailure,
        Err(CaptureDrainError::QueueFailure) => DeliveryFailureDisposition::BackendFailure,
        Ok(()) if capture_cleanup_confirmed_for_cancel(completion) => {
            DeliveryFailureDisposition::DeliveryPending
        }
        Ok(()) => DeliveryFailureDisposition::BackendFailure,
    }
}

#[cfg(unix)]
fn retain_queued_capture_frames(
    pull: &CapturePullHandle,
    spool: &mut DurableNodeSpool,
    node_id: &str,
    run_id: &str,
    next_sequence: &mut u64,
) -> Result<(), CaptureDrainError> {
    loop {
        match pull.next_frame(Duration::ZERO) {
            Ok(Some(raw)) => {
                retain_capture_frame(spool, node_id, run_id, next_sequence, raw)?;
            }
            Ok(None) => return Ok(()),
            Err(failure) if failure.code == CaptureFailureCode::PollTimeout => {
                return Err(CaptureDrainError::QueueFailure)
            }
            Err(_) => return Err(CaptureDrainError::QueueFailure),
        }
    }
}

#[cfg(unix)]
fn retain_capture_frame(
    spool: &mut DurableNodeSpool,
    node_id: &str,
    run_id: &str,
    next_sequence: &mut u64,
    raw: Vec<u8>,
) -> Result<(), CaptureDrainError> {
    let sequence = *next_sequence;
    spool
        .enqueue(DurableNodeSpoolEntry {
            node_id: node_id.into(),
            run_id: run_id.into(),
            stream_sequence: sequence,
            payload_sha256: tw_core::sha256_hex(&raw),
            collector_message: raw,
        })
        .map_err(|_| CaptureDrainError::SpoolFailure)?;
    *next_sequence = sequence
        .checked_add(1)
        .ok_or(CaptureDrainError::SequenceLimit)?;
    Ok(())
}

#[cfg(unix)]
async fn flush_capture_spool_with_retry(
    spool: &mut DurableNodeSpool,
    endpoint: &str,
    transport: &MtlsNodeTransportConfig,
    node_session_id: &str,
) -> Result<(), String> {
    let delays = [
        Duration::ZERO,
        Duration::from_millis(100),
        Duration::from_millis(300),
    ];
    let mut last_error = None;
    for delay in delays {
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        match tokio::time::timeout(
            Duration::from_secs(8),
            flush_durable_node_spool_mtls(
                spool,
                endpoint.to_owned(),
                transport,
                node_session_id.to_owned(),
            ),
        )
        .await
        {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(error)) => last_error = Some(error),
            Err(_) => {
                last_error = Some("sequenced mTLS delivery exceeded its eight-second bound".into())
            }
        }
    }
    Err(last_error.unwrap_or_else(|| "sequenced mTLS delivery failed".into()))
}

#[cfg(unix)]
pub fn open_capture_spool(
    node: &identity_config::NodeConfig,
    run_id: &str,
) -> Result<DurableNodeSpool, String> {
    if run_id.is_empty()
        || run_id.len() > 256
        || run_id.contains('/')
        || run_id.contains('\\')
        || run_id == "."
        || run_id == ".."
    {
        return Err("invalid bounded capture Run ID".into());
    }
    let root = node
        .spool_directory
        .clone()
        .or(identity_config::default_node_spool_directory()?)
        .ok_or("Node has no durable spool directory")?;
    DurableNodeSpool::open(
        root.join("managed-capture").join(run_id),
        DurableNodeSpoolLimits {
            max_bytes: 16 * 1024 * 1024,
            max_entries: 10_000,
            max_entry_bytes: MAX_ADAPTER_LINE_BYTES,
        },
    )
}

#[cfg(unix)]
pub struct ManagedRunSpoolGuard {
    _file: std::fs::File,
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProductPreparationFailureKind {
    FreshTargetPreparation,
    ReviewedTargetIdentityChanged,
}

#[cfg(unix)]
pub async fn report_product_preparation_failure(
    client: &mut RegistryClient,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
    failure_kind: ProductPreparationFailureKind,
) -> Result<(), String> {
    report_product_preparation_failure_with_selection(
        client,
        node_id,
        assignment,
        failure_kind,
        crate::RunControlSelection::legacy_v1(),
    )
    .await
}

#[cfg(unix)]
pub async fn report_product_preparation_failure_with_selection(
    client: &mut RegistryClient,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
    failure_kind: ProductPreparationFailureKind,
    selection: crate::RunControlSelection,
) -> Result<(), String> {
    let client = &mut SelectedRegistryClient {
        inner: client,
        selection,
    };

    let cancelled = capture_run_cancel_requested(client, node_id, assignment).await?;
    let diagnostics = product_preparation_failure_diagnostic(failure_kind, cancelled);
    let (outcome, classification, source) = if cancelled {
        (
            hub_run_control::CaptureOutcome::Cancelled,
            hub_run_control::CaptureFailureClass::Cancellation,
            hub_run_control::CaptureFailureSource::Cancellation,
        )
    } else {
        (
            hub_run_control::CaptureOutcome::Failed,
            hub_run_control::CaptureFailureClass::Startup,
            hub_run_control::CaptureFailureSource::NodeAdapter,
        )
    };
    let report = report_product_terminal(
        client,
        node_id,
        assignment,
        CaptureTerminalReport {
            outcome,
            classification,
            source,
            backend_ready: false,
            final_sequence: None,
            delivery_drained: false,
            cleanup_confirmed: true,
            diagnostics: diagnostics.into(),
        },
    )
    .await;
    if let Err(report_error) = report {
        let failure = ProductExecutionFailure {
            classification: hub_run_control::CaptureFailureClass::Startup,
            source: hub_run_control::CaptureFailureSource::NodeAdapter,
            diagnostics: product_preparation_failure_diagnostic(failure_kind, false),
        };
        if report_product_cancel_race(
            client,
            node_id,
            assignment,
            failure,
            ProductFailureContext {
                backend_ready: false,
                final_sequence: None,
                spool_empty: false,
                cleanup_confirmed: true,
            },
            report_error,
            None,
        )
        .await?
        .is_some()
        {
            return Ok(());
        }
        return Err("Hub rejected the bounded product preparation terminal report".into());
    }
    Ok(())
}

#[cfg(unix)]
fn product_preparation_failure_diagnostic(
    failure_kind: ProductPreparationFailureKind,
    cancelled: bool,
) -> &'static str {
    match (failure_kind, cancelled) {
        (
            ProductPreparationFailureKind::FreshTargetPreparation,
            true,
        ) => "owner cancellation stopped product execution before target start after fresh target preparation failed",
        (
            ProductPreparationFailureKind::ReviewedTargetIdentityChanged,
            true,
        ) => "owner cancellation stopped product execution before target start after reviewed target identity changed",
        (
            ProductPreparationFailureKind::FreshTargetPreparation,
            false,
        ) => "fresh product target preparation failed before target start",
        (
            ProductPreparationFailureKind::ReviewedTargetIdentityChanged,
            false,
        ) => "fresh target identity differs from immutable accepted planning; target execution was refused",
    }
}

#[cfg(unix)]
pub async fn report_product_cancel_before_preparation(
    client: &mut RegistryClient,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
) -> Result<bool, String> {
    report_product_cancel_before_preparation_with_selection(
        client,
        node_id,
        assignment,
        crate::RunControlSelection::legacy_v1(),
    )
    .await
}

#[cfg(unix)]
pub async fn report_product_cancel_before_preparation_with_selection(
    client: &mut RegistryClient,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
    selection: crate::RunControlSelection,
) -> Result<bool, String> {
    let client = &mut SelectedRegistryClient {
        inner: client,
        selection,
    };

    if !capture_run_cancel_requested(client, node_id, assignment).await? {
        return Ok(false);
    }
    report_product_terminal(
        client,
        node_id,
        assignment,
        CaptureTerminalReport {
            outcome: hub_run_control::CaptureOutcome::Cancelled,
            classification: hub_run_control::CaptureFailureClass::Cancellation,
            source: hub_run_control::CaptureFailureSource::Cancellation,
            backend_ready: false,
            final_sequence: None,
            delivery_drained: false,
            cleanup_confirmed: true,
            diagnostics: "owner cancellation stopped product execution before target start".into(),
        },
    )
    .await?;
    Ok(true)
}

/// Obtain the shared cross-process exclusive owner of a Run's capture and
/// retained-delivery state. A busy or uncertain lock is a refusal; this code
/// never removes a lock based on PID or age.
#[cfg(unix)]
pub fn acquire_run_spool_guard(
    node: &identity_config::NodeConfig,
    run_id: &str,
) -> Result<ManagedRunSpoolGuard, String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::Component;

    if run_id.is_empty()
        || run_id.len() > 256
        || !run_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        || run_id == "."
        || run_id == ".."
    {
        return Err("invalid bounded capture Run ID".into());
    }
    let root = node
        .spool_directory
        .clone()
        .or(identity_config::default_node_spool_directory()?)
        .ok_or("Node has no protected spool directory for Run ownership")?;
    let directory = root.join("managed-capture").join(run_id);
    identity_config::ensure_private_state_directory(&directory)?;

    // Validate the entire resolved directory path, while permitting the
    // root-owned sticky shared temp root used by controlled test deployments.
    let canonical = directory
        .canonicalize()
        .map_err(|_| "cannot resolve capture Run state")?;
    let mut current = std::path::PathBuf::new();
    for component in canonical.components() {
        match component {
            Component::RootDir => current.push(component.as_os_str()),
            Component::Normal(name) => current.push(name),
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err("capture Run state path is not canonical".into());
            }
        }
        let metadata = std::fs::symlink_metadata(&current)
            .map_err(|_| "cannot inspect capture Run state path")?;
        let sticky_shared_root = metadata.uid() == 0
            && metadata.permissions().mode() & 0o1000 != 0
            && metadata.permissions().mode() & 0o022 == 0o022;
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || (metadata.uid() != unsafe { libc::geteuid() } && metadata.uid() != 0)
            || (metadata.permissions().mode() & 0o022 != 0 && !sticky_shared_root)
        {
            return Err("capture Run state path is not protected".into());
        }
    }
    if canonical != directory {
        return Err("capture Run state path changed during validation".into());
    }

    let path = directory.join("executor-spool-v1.lock");
    let directory_identity =
        std::fs::symlink_metadata(&canonical).map_err(|_| "cannot inspect capture Run state")?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|_| "cannot open protected capture Run ownership lock")?;
    let metadata = file
        .metadata()
        .map_err(|_| "cannot inspect capture Run ownership lock")?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err("capture Run ownership lock is not owner-private".into());
    }
    let named_lock = std::fs::symlink_metadata(&path)
        .map_err(|_| "cannot recheck capture Run ownership lock")?;
    let current_directory =
        std::fs::symlink_metadata(&canonical).map_err(|_| "capture Run state changed")?;
    if named_lock.file_type().is_symlink()
        || !named_lock.is_file()
        || named_lock.dev() != metadata.dev()
        || named_lock.ino() != metadata.ino()
        || current_directory.dev() != directory_identity.dev()
        || current_directory.ino() != directory_identity.ino()
    {
        return Err("capture Run ownership path changed during lock acquisition".into());
    }
    // SAFETY: the locked descriptor stays owned by the returned guard.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("capture Run or spool is already in use".into());
    }
    Ok(ManagedRunSpoolGuard { _file: file })
}

#[cfg(unix)]
pub async fn execute_claimed_product_capture(
    client: &mut RegistryClient,
    execution: ClaimedProductCaptureExecution<'_>,
    spool: &mut DurableNodeSpool,
) -> Result<hub_run_control::CaptureOutcome, Box<dyn std::error::Error + Send + Sync>> {
    execute_claimed_product_capture_with_selection(
        client,
        execution,
        spool,
        crate::RunControlSelection::legacy_v1(),
    )
    .await
}

#[cfg(unix)]
pub async fn execute_claimed_product_capture_with_selection(
    client: &mut RegistryClient,
    execution: ClaimedProductCaptureExecution<'_>,
    spool: &mut DurableNodeSpool,
    selection: crate::RunControlSelection,
) -> Result<hub_run_control::CaptureOutcome, Box<dyn std::error::Error + Send + Sync>> {
    let client = &mut SelectedRegistryClient {
        inner: client,
        selection,
    };

    let ClaimedProductCaptureExecution {
        endpoint,
        transport,
        node,
        assignment,
        request,
        prepared,
        plan,
        policy_path,
        policy,
        model,
    } = execution;
    let fingerprint_matches = hub_run_control::assignment_fingerprint(assignment)
        .is_ok_and(|fingerprint| fingerprint == assignment.assignment_fingerprint);
    let planned_identity = assignment.product_planning_identity.as_ref();
    let current_identity = hub_run_control::ProductPlanningIdentity::from_prepared(
        request,
        &prepared,
        policy.bridge_sha256.clone(),
        policy.sensor_sha256.clone(),
    );
    let authorization_matches = assignment
        .execution_authorization
        .as_ref()
        .is_some_and(|auth| {
            auth.assignment_fingerprint == assignment.assignment_fingerprint
                && hub_run_control::accepted_plan_digest(plan)
                    .is_ok_and(|digest| auth.plan_sha256 == digest)
                && planned_identity.is_some_and(|identity| {
                    identity
                        .digest()
                        .is_ok_and(|digest| auth.planning_identity_sha256 == digest)
                })
        });
    let planned_identity_invalid = match planned_identity {
        Some(identity) => {
            identity.validate(request).is_err()
                || hub_run_control::validate_product_plan_binding(plan, request, identity, model)
                    .is_err()
        }
        None => true,
    };
    if node.node_id != assignment.node_id
        || assignment.capture_request.as_ref() != Some(request)
        || assignment.plan.as_ref() != Some(plan)
        || assignment.status != HubRunState::Accepted
        || !fingerprint_matches
        || !authorization_matches
        || current_identity.as_ref().ok() != planned_identity
        || planned_identity_invalid
        || plan.validate().is_err()
        || tw_hub_policy_still_matches(policy_path, policy).is_err()
    {
        let report = report_product_failure(
            client,
            &node.node_id,
            assignment,
            ProductExecutionFailure {
                classification: hub_run_control::CaptureFailureClass::Protocol,
                source: hub_run_control::CaptureFailureSource::NodeAdapter,
                diagnostics: "product execution inputs did not match the immutable accepted Run",
            },
            ProductFailureContext {
                backend_ready: false,
                final_sequence: None,
                spool_empty: true,
                cleanup_confirmed: true,
            },
        )
        .await;
        match report {
            Ok(Some(outcome)) => return Ok(outcome),
            Ok(None) => {}
            Err(report_error) => {
                return Err(format!(
                    "product execution inputs do not match the immutable accepted Run; Hub outcome was not acknowledged: {report_error}"
                )
                .into());
            }
        }
        return Err("product execution inputs do not match the immutable accepted Run".into());
    }

    let session_id = format!(
        "product-{}-{}",
        std::process::id(),
        &tw_core::sha256_hex(assignment.run_id.as_bytes())[..16]
    );
    let cursor = tokio::time::timeout(
        Duration::from_secs(8),
        resume_run_mtls_client(
            endpoint.to_owned(),
            transport,
            node.node_id.clone(),
            assignment.run_id.clone(),
            session_id.clone(),
            0,
        ),
    )
    .await
    .map_err(|_| "Hub product delivery cursor exceeded its eight-second bound".to_owned())
    .and_then(|result| {
        result.map_err(|_| "Hub product delivery cursor was unavailable".to_owned())
    });
    let cursor = match cursor {
        Ok(cursor)
            if cursor.accepted_protocol_version == HUB_NODE_PROTOCOL_VERSION
                && cursor.node_id == node.node_id
                && cursor.run_id == assignment.run_id
                && cursor.last_contiguous_accepted_sequence == 0
                && cursor.next_expected_sequence == 1 =>
        {
            cursor
        }
        _ => {
            let report = report_product_failure(
                client,
                &node.node_id,
                assignment,
                ProductExecutionFailure {
                    classification: hub_run_control::CaptureFailureClass::Delivery,
                    source: hub_run_control::CaptureFailureSource::HubDelivery,
                    diagnostics: "Hub refused a clean product delivery cursor before target start",
                },
                ProductFailureContext {
                    backend_ready: false,
                    final_sequence: None,
                    spool_empty: true,
                    cleanup_confirmed: true,
                },
            )
            .await;
            match report {
                Ok(Some(outcome)) => return Ok(outcome),
                Ok(None) => {}
                Err(report_error) => {
                    return Err(format!(
                        "Hub delivery cursor was unavailable or nonempty before target start; Hub outcome was not acknowledged: {report_error}"
                    )
                    .into());
                }
            }
            return Err(
                "Hub delivery cursor was unavailable or nonempty before target start".into(),
            );
        }
    };
    let mut next_sequence = cursor.next_expected_sequence;
    if plan.enabled_capabilities != ["calls.selected", "modules.lifecycle"] {
        return Err("accepted product plan does not enable its exact required capabilities".into());
    }

    let adapter = FridaAdapter {
        backend: PythonBridgeBackend {
            python: policy.python.to_string_lossy().into_owned(),
            bridge: policy.bridge_path.clone(),
        },
    };
    let bridge_pin = crate::capture_plan::CaptureAssetPin {
        expected_sha256: policy.bridge_sha256.clone(),
    };
    let sensor_pin = crate::capture_plan::CaptureAssetPin {
        expected_sha256: policy.sensor_sha256.clone(),
    };
    let cancellation = CaptureCancellation::default();
    let worker_cancellation = cancellation.clone();
    let frame_cancellation = cancellation.clone();
    let ingestion_cancellation = cancellation.clone();
    let readiness = Arc::new(AtomicBool::new(false));
    let worker_readiness = Arc::clone(&readiness);
    let readiness_proof = Arc::new(Mutex::new(None));
    let worker_readiness_proof = Arc::clone(&readiness_proof);
    let ingestion_rejected = Arc::new(AtomicBool::new(false));
    let worker_ingestion_rejected = Arc::clone(&ingestion_rejected);
    let callback_queue_failed = Arc::new(AtomicBool::new(false));
    let worker_queue_failed = Arc::clone(&callback_queue_failed);
    // Reserve bounded headroom from the existing aggregate adapter queue
    // ceiling for this nonblocking callback handoff.
    let (sender, mut receiver) = tokio::sync::mpsc::channel::<ProductAdapterMessage>(
        crate::selected_call_adapter::PRODUCT_CALLBACK_HANDOFF_QUEUE_FRAMES,
    );
    let worker_sender = sender.clone();
    drop(sender);
    let profile = request.profile().clone();
    let run_id = assignment.run_id.clone();
    let sensor_path = policy.sensor_path.clone();
    let bridge_pin_for_worker = bridge_pin.clone();
    let sensor_pin_for_worker = sensor_pin.clone();
    let plan_for_worker = plan.clone();
    let worker = tokio::task::spawn_blocking(move || {
        let callbacks = crate::selected_call_adapter::ProductCaptureCallbacks {
            supervisor_queue_bytes: crate::frida_supervisor::MAX_ADAPTER_QUEUE_BYTES
                - crate::selected_call_adapter::PRODUCT_CALLBACK_HANDOFF_QUEUE_BYTES,
            on_ready: Box::new(move |proof| {
                if let Ok(mut saved) = worker_readiness_proof.lock() {
                    *saved = Some(proof);
                    worker_readiness.store(true, Ordering::SeqCst);
                }
            }),
            on_validated_frame: Box::new(move |raw, records| {
                let module_lifecycle = records.iter().any(|record| {
                    matches!(
                        record,
                        tw_core::TraceRecord::Lifecycle(value)
                            if matches!(value.data.as_ref(), tw_core::LifecycleData::ModuleLoaded { .. })
                    )
                });
                if raw.len() > crate::MAX_ADAPTER_LINE_BYTES
                    || worker_sender
                        .try_send(ProductAdapterMessage::ValidatedFrame {
                            raw: raw.to_vec(),
                            module_lifecycle,
                        })
                        .is_err()
                {
                    worker_queue_failed.store(true, Ordering::SeqCst);
                    frame_cancellation.cancel();
                    return Err(());
                }
                Ok(())
            }),
            on_rejected_records: Box::new(move |_| {
                worker_ingestion_rejected.store(true, Ordering::SeqCst);
                ingestion_cancellation.cancel();
                Ok(())
            }),
        };
        crate::selected_call_adapter::capture_selected_calls_with_callbacks(
            &adapter,
            &sensor_path,
            &bridge_pin_for_worker,
            &sensor_pin_for_worker,
            &profile,
            &prepared,
            &plan_for_worker,
            &run_id,
            &worker_cancellation,
            callbacks,
        )
    });
    tokio::pin!(worker);
    let mut worker_finished = false;
    let mut worker_join_failed = false;
    let mut completion = None;
    let mut backend_ready = false;
    let mut durable_readiness_proof = None;
    let mut module_lifecycle = false;
    let mut owner_cancelled = false;
    let mut primary_failure: Option<ProductExecutionFailure> = None;
    let mut last_sequence = None;

    loop {
        if readiness.load(Ordering::SeqCst) && !backend_ready {
            let proof = readiness_proof.lock().ok().and_then(|saved| saved.clone());
            let Some(proof) = proof else {
                primary_failure.get_or_insert(ProductExecutionFailure {
                    classification: hub_run_control::CaptureFailureClass::Evidence,
                    source: hub_run_control::CaptureFailureSource::HubEvidence,
                    diagnostics: "Supervisor readiness callback omitted its typed proof",
                });
                cancellation.cancel();
                continue;
            };
            match report_product_lifecycle(
                client,
                &node.node_id,
                assignment,
                protocol::CaptureLifecycleEventV1::BackendReady,
                protocol::CaptureLifecycleReasonV1::Unspecified,
                "capturing",
                &proof,
            )
            .await
            {
                Ok(()) => {
                    backend_ready = true;
                    durable_readiness_proof = Some(proof);
                }
                Err(_) => {
                    primary_failure.get_or_insert(ProductExecutionFailure {
                        classification: hub_run_control::CaptureFailureClass::Evidence,
                        source: hub_run_control::CaptureFailureSource::HubEvidence,
                        diagnostics: "Hub rejected verified product readiness",
                    });
                    cancellation.cancel();
                }
            }
        }
        if !owner_cancelled && primary_failure.is_none() {
            match capture_run_cancel_requested(client, &node.node_id, assignment).await {
                Ok(true) => {
                    owner_cancelled = true;
                    cancellation.cancel();
                }
                Ok(false) => {}
                Err(_) => {
                    primary_failure.get_or_insert(ProductExecutionFailure {
                        classification: hub_run_control::CaptureFailureClass::Delivery,
                        source: hub_run_control::CaptureFailureSource::HubDelivery,
                        diagnostics: "Hub cancellation state became unavailable during capture",
                    });
                    cancellation.cancel();
                }
            }
        }
        if callback_queue_failed.load(Ordering::SeqCst) {
            primary_failure.get_or_insert(ProductExecutionFailure {
                diagnostics:
                    "bounded product frame handoff was full; no frame was silently dropped",
                ..product_spool_failure()
            });
        }
        if ingestion_rejected.load(Ordering::SeqCst) {
            primary_failure.get_or_insert(ProductExecutionFailure {
                classification: hub_run_control::CaptureFailureClass::Ingestion,
                source: hub_run_control::CaptureFailureSource::HubIngestion,
                diagnostics: "tw-ingest rejected a product evidence frame",
            });
        }
        if product_worker_queue_drained(worker_finished, receiver.is_empty()) {
            break;
        }

        enum ProductWake {
            Message(Option<ProductAdapterMessage>),
            Worker(
                Box<
                    Result<
                        Result<
                            crate::selected_call_adapter::ProductCaptureResult,
                            crate::selected_call_adapter::ProductCaptureAdmissionError,
                        >,
                        tokio::task::JoinError,
                    >,
                >,
            ),
            Tick,
        }
        let receive_enabled = product_receiver_poll_enabled(worker_finished, receiver.is_empty());
        let wake = tokio::select! {
            message = receiver.recv(), if receive_enabled => ProductWake::Message(message),
            joined = &mut worker, if !worker_finished => ProductWake::Worker(Box::new(joined)),
            _ = tokio::time::sleep(Duration::from_millis(100)) => ProductWake::Tick,
        };
        match wake {
            ProductWake::Message(Some(ProductAdapterMessage::ValidatedFrame {
                raw,
                module_lifecycle: contains_module,
            })) => {
                module_lifecycle |= contains_module;
                let sequence = next_sequence;
                match enqueue_product_frame(spool, &node.node_id, &assignment.run_id, sequence, raw)
                {
                    Ok(()) => {
                        last_sequence = Some(sequence);
                        next_sequence = match sequence.checked_add(1) {
                            Some(next) => next,
                            None => {
                                primary_failure.get_or_insert(ProductExecutionFailure {
                                    classification: hub_run_control::CaptureFailureClass::Spool,
                                    source: hub_run_control::CaptureFailureSource::NodeSpool,
                                    diagnostics: "product delivery sequence exceeded its bound",
                                });
                                cancellation.cancel();
                                sequence
                            }
                        };
                        if primary_failure.is_none()
                            && flush_capture_spool_with_retry(
                                spool,
                                endpoint,
                                transport,
                                &session_id,
                            )
                            .await
                            .is_err()
                        {
                            primary_failure = Some(ProductExecutionFailure {
                                classification: hub_run_control::CaptureFailureClass::Delivery,
                                source: hub_run_control::CaptureFailureSource::HubDelivery,
                                diagnostics: "validated product evidence remains in the durable spool after delivery failure",
                            });
                            cancellation.cancel();
                        }
                    }
                    Err(_) => {
                        primary_failure.get_or_insert(product_spool_failure());
                        cancellation.cancel();
                    }
                }
            }
            ProductWake::Message(None) | ProductWake::Tick => {}
            ProductWake::Worker(joined) => {
                worker_finished = true;
                completion = Some(match *joined {
                    Ok(result) => result,
                    Err(_) => {
                        worker_join_failed = true;
                        primary_failure.get_or_insert(ProductExecutionFailure {
                            classification: hub_run_control::CaptureFailureClass::Runtime,
                            source: hub_run_control::CaptureFailureSource::NodeAdapter,
                            diagnostics: "product capture worker terminated without a typed result",
                        });
                        Err(crate::selected_call_adapter::ProductCaptureAdmissionError::InvalidPlan)
                    }
                });
            }
        }
    }

    let result = completion.unwrap_or(Err(
        crate::selected_call_adapter::ProductCaptureAdmissionError::InvalidPlan,
    ));
    let result = match result {
        Ok(result) => result,
        Err(_) => {
            if primary_failure.is_none() {
                primary_failure = Some(ProductExecutionFailure {
                    classification: hub_run_control::CaptureFailureClass::Startup,
                    source: hub_run_control::CaptureFailureSource::NodeAdapter,
                    diagnostics: "strict selected-calls admission failed before target execution",
                });
            }
            let failure = primary_failure.unwrap();
            let readiness_terminal_proof = durable_readiness_proof
                .as_ref()
                .map(readiness_checkpoint_terminal_proof);
            let report = report_product_failure_with_proof(
                client,
                &node.node_id,
                assignment,
                failure,
                ProductFailureContext {
                    backend_ready,
                    final_sequence: last_sequence,
                    spool_empty: spool.entries().is_empty(),
                    cleanup_confirmed: !worker_join_failed,
                },
                readiness_terminal_proof.as_ref(),
                None,
            )
            .await?;
            if let Some(outcome) = report {
                return Ok(outcome);
            }
            return Err(
                "product selected-calls execution failed before successful completion".into(),
            );
        }
    };

    let product_capture_proof = match &result.capture_report {
        Ok(report) => report.product_capture_proof.clone(),
        Err(failure) => failure.product_capture_proof.as_deref().cloned(),
    };
    let product_capture_proof = product_capture_proof.or_else(|| {
        durable_readiness_proof
            .as_ref()
            .map(readiness_checkpoint_terminal_proof)
    });
    let product_capture_proof = product_capture_proof.as_ref();
    let completion_cleanup = result.cleanup_confirmed == Some(true);
    if primary_failure.is_none() {
        if let Some(root_failure) = &result.root_failure {
            primary_failure = Some(match root_failure {
                crate::selected_call_adapter::ProductCaptureRootFailure::IngestionRejected => {
                    ProductExecutionFailure {
                        classification: hub_run_control::CaptureFailureClass::Ingestion,
                        source: hub_run_control::CaptureFailureSource::HubIngestion,
                        diagnostics: "tw-ingest rejected a product evidence frame",
                    }
                }
                crate::selected_call_adapter::ProductCaptureRootFailure::RecordConsumerStopped => {
                    ProductExecutionFailure {
                        classification: hub_run_control::CaptureFailureClass::Spool,
                        source: hub_run_control::CaptureFailureSource::NodeSpool,
                        diagnostics:
                            "bounded product handoff stopped before retaining a validated frame",
                    }
                }
                crate::selected_call_adapter::ProductCaptureRootFailure::Capture(code) => {
                    let (classification, source) = classify_capture_failure(*code);
                    ProductExecutionFailure {
                        classification,
                        source,
                        diagnostics: "selected-calls adapter reported a bounded capture failure",
                    }
                }
            });
        }
        if let Err(failure) = &result.capture_report {
            let (classification, source) = classify_capture_failure(failure.code);
            primary_failure.get_or_insert(ProductExecutionFailure {
                classification,
                source,
                diagnostics: "selected-calls adapter did not complete successfully",
            });
        }
        if !result.identity_and_hook_ready || !backend_ready {
            primary_failure.get_or_insert(ProductExecutionFailure {
                classification: hub_run_control::CaptureFailureClass::Readiness,
                source: hub_run_control::CaptureFailureSource::NodeAdapter,
                diagnostics: "capture did not establish the verified identity and hook-ready proof",
            });
        }
        if !module_lifecycle {
            primary_failure.get_or_insert(ProductExecutionFailure {
                classification: hub_run_control::CaptureFailureClass::Evidence,
                source: hub_run_control::CaptureFailureSource::HubEvidence,
                diagnostics: "capture completed without validated module lifecycle evidence",
            });
        }
    }

    if let Some(failure) = primary_failure {
        if owner_cancelled
            && failure.classification == hub_run_control::CaptureFailureClass::Cancellation
            && completion_cleanup
        {
            report_product_terminal_with_proof(
                client,
                &node.node_id,
                assignment,
                CaptureTerminalReport {
                    outcome: hub_run_control::CaptureOutcome::Cancelled,
                    classification: hub_run_control::CaptureFailureClass::Cancellation,
                    source: hub_run_control::CaptureFailureSource::Cancellation,
                    backend_ready,
                    final_sequence: last_sequence,
                    delivery_drained: last_sequence.is_some() && spool.entries().is_empty(),
                    cleanup_confirmed: true,
                    diagnostics:
                        "owner cancellation stopped the product capture after bounded cleanup"
                            .into(),
                },
                product_capture_proof,
            )
            .await?;
            return Ok(hub_run_control::CaptureOutcome::Cancelled);
        }
        let report = report_product_failure_with_proof(
            client,
            &node.node_id,
            assignment,
            failure,
            ProductFailureContext {
                backend_ready,
                final_sequence: last_sequence,
                spool_empty: spool.entries().is_empty(),
                cleanup_confirmed: completion_cleanup,
            },
            product_capture_proof,
            result.capture_report.as_ref().err(),
        )
        .await?;
        if let Some(outcome) = report {
            return Ok(outcome);
        }
        return Err(failure.diagnostics.into());
    }
    if !completion_cleanup {
        let failure = ProductExecutionFailure {
            classification: hub_run_control::CaptureFailureClass::Cleanup,
            source: hub_run_control::CaptureFailureSource::Target,
            diagnostics: "product target cleanup was not confirmed",
        };
        let report = report_product_failure_with_proof(
            client,
            &node.node_id,
            assignment,
            failure,
            ProductFailureContext {
                backend_ready,
                final_sequence: last_sequence,
                spool_empty: spool.entries().is_empty(),
                cleanup_confirmed: false,
            },
            product_capture_proof,
            None,
        )
        .await?;
        if let Some(outcome) = report {
            return Ok(outcome);
        }
        return Err(failure.diagnostics.into());
    }
    if owner_cancelled {
        report_product_terminal_with_proof(
            client,
            &node.node_id,
            assignment,
            CaptureTerminalReport {
                outcome: hub_run_control::CaptureOutcome::Cancelled,
                classification: hub_run_control::CaptureFailureClass::Cancellation,
                source: hub_run_control::CaptureFailureSource::Cancellation,
                backend_ready,
                final_sequence: last_sequence,
                delivery_drained: last_sequence.is_some() && spool.entries().is_empty(),
                cleanup_confirmed: true,
                diagnostics: "owner cancellation stopped the product capture after bounded cleanup"
                    .into(),
            },
            product_capture_proof,
        )
        .await?;
        return Ok(hub_run_control::CaptureOutcome::Cancelled);
    }
    if !spool.entries().is_empty() {
        let failure = ProductExecutionFailure {
            classification: hub_run_control::CaptureFailureClass::Delivery,
            source: hub_run_control::CaptureFailureSource::HubDelivery,
            diagnostics: "product capture ended with retained unacknowledged evidence",
        };
        let report = report_product_failure_with_proof(
            client,
            &node.node_id,
            assignment,
            failure,
            ProductFailureContext {
                backend_ready,
                final_sequence: last_sequence,
                spool_empty: false,
                cleanup_confirmed: true,
            },
            product_capture_proof,
            None,
        )
        .await?;
        if let Some(outcome) = report {
            return Ok(outcome);
        }
        return Err(failure.diagnostics.into());
    }
    let success = report_product_terminal_with_proof(
        client,
        &node.node_id,
        assignment,
        CaptureTerminalReport {
            outcome: hub_run_control::CaptureOutcome::Succeeded,
            classification: hub_run_control::CaptureFailureClass::None,
            source: hub_run_control::CaptureFailureSource::NodeAdapter,
            backend_ready,
            final_sequence: last_sequence,
            delivery_drained: true,
            cleanup_confirmed: true,
            diagnostics: "selected-calls capture completed with readiness and durable ACK proof"
                .into(),
        },
        product_capture_proof,
    )
    .await;
    if let Err(error) = success {
        if matches!(
            capture_run_cancel_requested(client, &node.node_id, assignment).await,
            Ok(true)
        ) && completion_cleanup
        {
            report_product_terminal_with_proof(
                client,
                &node.node_id,
                assignment,
                CaptureTerminalReport {
                    outcome: hub_run_control::CaptureOutcome::Cancelled,
                    classification: hub_run_control::CaptureFailureClass::Cancellation,
                    source: hub_run_control::CaptureFailureSource::Cancellation,
                    backend_ready,
                    final_sequence: last_sequence,
                    delivery_drained: true,
                    cleanup_confirmed: true,
                    diagnostics:
                        "owner cancellation won the terminal-report race after bounded cleanup"
                            .into(),
                },
                product_capture_proof,
            )
            .await?;
            return Ok(hub_run_control::CaptureOutcome::Cancelled);
        }
        return Err(error.into());
    }
    Ok(hub_run_control::CaptureOutcome::Succeeded)
}

#[cfg(unix)]
fn tw_hub_policy_still_matches(
    path: &std::path::Path,
    expected: &hub_run_control::NodeProductRuntimePolicy,
) -> Result<(), String> {
    let current = hub_run_control::validate_node_product_runtime_policy_file(path)?;
    if current.schema_version != expected.schema_version
        || current.python != expected.python
        || current.bridge_path != expected.bridge_path
        || current.bridge_sha256 != expected.bridge_sha256
        || current.sensor_path != expected.sensor_path
        || current.sensor_sha256 != expected.sensor_sha256
    {
        return Err("Node-local product runtime policy changed".into());
    }
    Ok(())
}

#[cfg(unix)]
async fn report_product_failure(
    client: &mut SelectedRegistryClient<'_>,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
    failure: ProductExecutionFailure,
    context: ProductFailureContext,
) -> Result<Option<hub_run_control::CaptureOutcome>, String> {
    report_product_failure_with_proof(client, node_id, assignment, failure, context, None, None)
        .await
}

#[cfg(unix)]
async fn report_product_failure_with_proof(
    client: &mut SelectedRegistryClient<'_>,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
    failure: ProductExecutionFailure,
    context: ProductFailureContext,
    product_capture_proof: Option<&tw_core::ManagedProductCaptureProof>,
    adapter_failure: Option<&CaptureFailure>,
) -> Result<Option<hub_run_control::CaptureOutcome>, String> {
    let cancellation_pending = capture_run_cancel_requested(client, node_id, assignment).await?;
    if cancellation_pending {
        if context.cleanup_confirmed {
            report_product_terminal_with_proof(
                client,
                node_id,
                assignment,
                CaptureTerminalReport {
                    outcome: hub_run_control::CaptureOutcome::Cancelled,
                    classification: hub_run_control::CaptureFailureClass::Cancellation,
                    source: hub_run_control::CaptureFailureSource::Cancellation,
                    backend_ready: context.backend_ready,
                    final_sequence: context.final_sequence,
                    delivery_drained: context.spool_empty && context.final_sequence.is_some(),
                    cleanup_confirmed: true,
                    diagnostics: "owner cancellation stopped product capture after bounded cleanup; the accepted evidence prefix was preserved".into(),
                },
                product_capture_proof,
            )
            .await?;
            return Ok(Some(hub_run_control::CaptureOutcome::Cancelled));
        }
        let diagnostic = format!(
            "owner cancellation was pending after product failure class={:?}, source={:?}; target cleanup was not confirmed",
            failure.classification, failure.source
        );
        report_product_terminal_with_proof(
            client,
            node_id,
            assignment,
            CaptureTerminalReport {
                outcome: hub_run_control::CaptureOutcome::Failed,
                classification: hub_run_control::CaptureFailureClass::Cleanup,
                source: hub_run_control::CaptureFailureSource::Target,
                backend_ready: context.backend_ready,
                final_sequence: context.final_sequence,
                delivery_drained: false,
                cleanup_confirmed: false,
                diagnostics: diagnostic,
            },
            product_capture_proof,
        )
        .await?;
        return Ok(Some(hub_run_control::CaptureOutcome::Failed));
    }
    if product_failure_keeps_delivery_pending(
        failure,
        context.spool_empty,
        context.cleanup_confirmed,
    ) {
        // Keep the terminal unset while a complete, validated suffix remains
        // in the durable Node spool. The existing explicit resume path can
        // then deliver it; a terminal outcome would correctly fence new data.
        let lifecycle = report_capture_lifecycle(
            client,
            node_id,
            assignment,
            protocol::CaptureLifecycleEventV1::DeliveryPending,
            protocol::CaptureLifecycleReasonV1::DeliveryFailure,
            "delivery_pending",
        )
        .await;
        if let Err(error) = lifecycle {
            if let Some(outcome) = report_product_cancel_race(
                client,
                node_id,
                assignment,
                failure,
                context,
                error,
                product_capture_proof,
            )
            .await?
            {
                return Ok(Some(outcome));
            }
            return Err(
                "Hub did not acknowledge delivery-pending state; the retained bounded suffix remains in the Node spool".into(),
            );
        }
        return Ok(None);
    }
    let terminal = report_product_terminal_with_proof(
        client,
        node_id,
        assignment,
        CaptureTerminalReport {
            outcome: hub_run_control::CaptureOutcome::Failed,
            classification: failure.classification,
            source: failure.source,
            backend_ready: context.backend_ready,
            final_sequence: context.final_sequence,
            delivery_drained: context.spool_empty && context.final_sequence.is_some(),
            cleanup_confirmed: context.cleanup_confirmed,
            diagnostics: match adapter_failure {
                Some(adapter_failure) => format!(
                    "{}; secondary adapter failure observation: {}",
                    failure.diagnostics,
                    format_capture_failure_diagnostic(adapter_failure)
                ),
                None => failure.diagnostics.into(),
            },
        },
        product_capture_proof,
    )
    .await;
    if let Err(error) = terminal {
        if let Some(outcome) = report_product_cancel_race(
            client,
            node_id,
            assignment,
            failure,
            context,
            error,
            product_capture_proof,
        )
        .await?
        {
            return Ok(Some(outcome));
        }
        return Err("Hub rejected the bounded product terminal report".into());
    }
    Ok(Some(hub_run_control::CaptureOutcome::Failed))
}

#[cfg(unix)]
async fn report_product_cancel_race(
    client: &mut SelectedRegistryClient<'_>,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
    failure: ProductExecutionFailure,
    context: ProductFailureContext,
    original_error: String,
    product_capture_proof: Option<&tw_core::ManagedProductCaptureProof>,
) -> Result<Option<hub_run_control::CaptureOutcome>, String> {
    let cancel_requested = capture_run_cancel_requested(client, node_id, assignment)
        .await
        .map_err(|_| {
            format!(
                "Hub rejected the bounded product failure report and cancellation recheck failed; original {:?}/{:?} failure remains unacknowledged: {original_error}",
                failure.classification, failure.source
            )
        })?;
    if !cancel_requested {
        return Ok(None);
    }
    let (outcome, classification, source, delivery_drained, diagnostics) = if context
        .cleanup_confirmed
    {
        (
            hub_run_control::CaptureOutcome::Cancelled,
            hub_run_control::CaptureFailureClass::Cancellation,
            hub_run_control::CaptureFailureSource::Cancellation,
            context.spool_empty && context.final_sequence.is_some(),
            format!(
                "owner cancellation won rejected {:?}/{:?} product report after confirmed target cleanup; original failure: {}",
                failure.classification, failure.source, failure.diagnostics
            ),
        )
    } else {
        (
            hub_run_control::CaptureOutcome::Failed,
            hub_run_control::CaptureFailureClass::Cleanup,
            hub_run_control::CaptureFailureSource::Target,
            false,
            format!(
                "owner cancellation was pending after rejected {:?}/{:?} product report; target cleanup was not confirmed; original failure: {}",
                failure.classification, failure.source, failure.diagnostics
            ),
        )
    };
    report_product_terminal_with_proof(
        client,
        node_id,
        assignment,
        CaptureTerminalReport {
            outcome,
            classification,
            source,
            backend_ready: context.backend_ready,
            final_sequence: context.final_sequence,
            delivery_drained,
            cleanup_confirmed: context.cleanup_confirmed,
            diagnostics,
        },
        product_capture_proof,
    )
    .await
    .map_err(|_| {
        format!(
            "Hub rejected the bounded product cancellation-race terminal report; original report error: {original_error}"
        )
    })?;
    Ok(Some(outcome))
}

#[cfg(unix)]
async fn report_product_terminal(
    client: &mut SelectedRegistryClient<'_>,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
    report: CaptureTerminalReport,
) -> Result<(), String> {
    let checkpoint = assignment
        .product_readiness_proof
        .as_ref()
        .map(readiness_checkpoint_terminal_proof);
    report_product_terminal_with_proof(client, node_id, assignment, report, checkpoint.as_ref())
        .await
}

#[cfg(unix)]
fn readiness_checkpoint_terminal_proof(
    readiness: &tw_core::ManagedProductReadinessProof,
) -> tw_core::ManagedProductCaptureProof {
    hub_run_control::product_terminal_proof_from_readiness(readiness)
}

#[cfg(unix)]
async fn report_product_terminal_with_proof(
    client: &mut SelectedRegistryClient<'_>,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
    report: CaptureTerminalReport,
    product_capture_proof: Option<&tw_core::ManagedProductCaptureProof>,
) -> Result<(), String> {
    tokio::time::timeout(
        Duration::from_secs(8),
        report_capture_terminal_with_product_proof(
            client,
            node_id,
            assignment,
            report,
            product_capture_proof,
        ),
    )
    .await
    .map_err(|_| "Hub product terminal report exceeded its eight-second bound")?
}

#[cfg(unix)]
async fn report_product_lifecycle(
    client: &mut SelectedRegistryClient<'_>,
    node_id: &str,
    assignment: &hub_run_control::RunRecord,
    event: protocol::CaptureLifecycleEventV1,
    reason: protocol::CaptureLifecycleReasonV1,
    expected_state: &str,
    readiness_proof: &tw_core::ManagedProductReadinessProof,
) -> Result<(), String> {
    tokio::time::timeout(
        Duration::from_secs(8),
        report_capture_lifecycle_with_product_readiness(
            client,
            node_id,
            assignment,
            event,
            reason,
            expected_state,
            Some(readiness_proof),
        ),
    )
    .await
    .map_err(|_| "Hub product lifecycle report exceeded its eight-second bound")?
}

#[cfg(unix)]
pub async fn execute_claimed_capture(
    client: &mut RegistryClient,
    execution: ClaimedCaptureExecution<'_>,
    spool: &mut DurableNodeSpool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    Box::pin(execute_claimed_capture_with_selection(
        client,
        execution,
        spool,
        crate::RunControlSelection::legacy_v1(),
    ))
    .await
}

#[cfg(unix)]
pub async fn execute_claimed_capture_with_selection(
    client: &mut RegistryClient,
    execution: ClaimedCaptureExecution<'_>,
    spool: &mut DurableNodeSpool,
    selection: crate::RunControlSelection,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let client = &mut SelectedRegistryClient {
        inner: client,
        selection,
    };

    let ClaimedCaptureExecution {
        endpoint,
        transport,
        node,
        assignment,
        plan,
        policy,
    } = execution;
    let fingerprint_matches = hub_run_control::assignment_fingerprint(assignment)
        .is_ok_and(|fingerprint| fingerprint == assignment.assignment_fingerprint);
    if node.node_id != assignment.node_id
        || assignment.plan.as_ref() != Some(plan)
        || !matches!(
            assignment.status,
            HubRunState::Accepted | HubRunState::CaptureStarting
        )
        || !fingerprint_matches
        || plan.validate().is_err()
    {
        let _ = report_terminal_with_cancel_recheck(
            client,
            &node.node_id,
            assignment,
            CaptureTerminalReport {
                outcome: hub_run_control::CaptureOutcome::Failed,
                classification: hub_run_control::CaptureFailureClass::Protocol,
                source: hub_run_control::CaptureFailureSource::NodeAdapter,
                backend_ready: false,
                final_sequence: None,
                delivery_drained: spool.entries().is_empty(),
                cleanup_confirmed: false,
                diagnostics: "capture executor inputs did not match the accepted immutable Run"
                    .into(),
            },
        )
        .await;
        return Err("capture executor inputs do not match the accepted immutable Run".into());
    }
    let node_session_id = format!(
        "capture-{}-{}",
        std::process::id(),
        &tw_core::sha256_hex(assignment.run_id.as_bytes())[..16]
    );
    let resume = match resume_run_mtls_client(
        endpoint.to_owned(),
        transport,
        node.node_id.clone(),
        assignment.run_id.clone(),
        node_session_id.clone(),
        0,
    )
    .await
    {
        Ok(resume) => resume,
        Err(error) => {
            let _ = report_terminal_with_cancel_recheck(
                client,
                &node.node_id,
                assignment,
                CaptureTerminalReport {
                    outcome: hub_run_control::CaptureOutcome::Failed,
                    classification: hub_run_control::CaptureFailureClass::Delivery,
                    source: hub_run_control::CaptureFailureSource::HubDelivery,
                    backend_ready: false,
                    final_sequence: None,
                    delivery_drained: spool.entries().is_empty(),
                    cleanup_confirmed: false,
                    diagnostics: "Hub capture resume/cursor RPC failed before adapter startup"
                        .into(),
                },
            )
            .await;
            return Err(Box::new(error));
        }
    };
    if resume.accepted_protocol_version != HUB_NODE_PROTOCOL_VERSION
        || resume.node_id != node.node_id
        || resume.run_id != assignment.run_id
        || resume.last_contiguous_accepted_sequence != 0
        || resume.next_expected_sequence != 1
    {
        report_terminal_with_cancel_recheck(
            client,
            &node.node_id,
            assignment,
            CaptureTerminalReport {
                outcome: hub_run_control::CaptureOutcome::Failed,
                classification: hub_run_control::CaptureFailureClass::Evidence,
                source: hub_run_control::CaptureFailureSource::HubEvidence,
                backend_ready: false,
                final_sequence: (resume.last_contiguous_accepted_sequence > 0)
                    .then_some(resume.last_contiguous_accepted_sequence),
                delivery_drained: false,
                cleanup_confirmed: false,
                diagnostics: "Hub capture cursor was not empty before one-shot Sensor startup"
                    .into(),
            },
        )
        .await?;
        return Err(
            "Hub capture stream already has delivery progress; refusing a new Sensor session"
                .into(),
        );
    }
    let enabled: Vec<String> =
        plan.enabled_capabilities
            .iter()
            .filter(|name| {
                plan.capture_truth.as_ref().is_some_and(|truth| {
                    truth.features.iter().any(|feature| {
                        feature.name == **name && feature.enabled && feature.available
                    })
                })
            })
            .cloned()
            .collect();
    if enabled.is_empty() {
        return Err("accepted Run has no enabled features; target was not started".into());
    }
    let adapter = FridaAdapter {
        backend: PythonBridgeBackend {
            python: policy.python.to_string_lossy().into_owned(),
            bridge: policy.bridge_path.clone(),
        },
    };
    let request = FridaCaptureRequest {
        target: policy.target_path.clone(),
        agent: policy.sensor_path.clone(),
        target_sha256: policy.target_sha256.clone(),
        run_id: assignment.run_id.clone(),
    };
    let limits = AdapterLimits {
        capture_timeout: Duration::from_secs(u64::from(plan.timeout_seconds)),
        ..AdapterLimits::default()
    };
    let mut pull =
        match adapter.capture_pull_with_limits_and_features(&request, &limits, Some(&enabled)) {
            Ok(pull) => pull,
            Err(failure) => {
                report_capture_failure_terminal(
                    client,
                    &node.node_id,
                    assignment,
                    &failure,
                    false,
                    None,
                    spool.entries().is_empty(),
                )
                .await?;
                return Err(failure.into());
            }
        };
    let ready_deadline = std::time::Instant::now() + Duration::from_secs(31);
    loop {
        match pull.wait_ready(Duration::from_millis(100)) {
            Ok(()) => break,
            Err(failure) if failure.code == CaptureFailureCode::PollTimeout => {
                if capture_run_cancel_requested(client, &node.node_id, assignment).await? {
                    pull.stop();
                    let completion = pull.wait();
                    if capture_cleanup_confirmed_for_cancel(&completion) {
                        report_capture_lifecycle(
                            client,
                            &node.node_id,
                            assignment,
                            protocol::CaptureLifecycleEventV1::Cancelled,
                            protocol::CaptureLifecycleReasonV1::Cancelled,
                            "cancelled",
                        )
                        .await?;
                        return Ok(());
                    }
                    report_capture_lifecycle(
                        client,
                        &node.node_id,
                        assignment,
                        protocol::CaptureLifecycleEventV1::Failed,
                        protocol::CaptureLifecycleReasonV1::CleanupFailure,
                        "capture_failed",
                    )
                    .await?;
                    return Err(
                        "Run cancellation before readiness did not confirm target cleanup".into(),
                    );
                }
                if std::time::Instant::now() >= ready_deadline {
                    pull.stop();
                    let completion = pull.wait();
                    report_terminal_with_cancel_recheck(
                        client,
                        &node.node_id,
                        assignment,
                        CaptureTerminalReport {
                            outcome: hub_run_control::CaptureOutcome::Failed,
                            classification: hub_run_control::CaptureFailureClass::Readiness,
                            source: hub_run_control::CaptureFailureSource::NodeAdapter,
                            backend_ready: false,
                            final_sequence: None,
                            delivery_drained: spool.entries().is_empty(),
                            cleanup_confirmed: capture_cleanup_confirmed_for_cancel(&completion),
                            diagnostics: "Frida supervisor did not become ready within its bound"
                                .into(),
                        },
                    )
                    .await?;
                    return Err("Frida supervisor did not become ready within its bound".into());
                }
            }
            Err(failure) => {
                let _ = pull.wait();
                report_capture_failure_terminal(
                    client,
                    &node.node_id,
                    assignment,
                    &failure,
                    false,
                    None,
                    spool.entries().is_empty(),
                )
                .await?;
                return Err(failure.into());
            }
        }
    }
    if let Err(error) = report_capture_lifecycle(
        client,
        &node.node_id,
        assignment,
        protocol::CaptureLifecycleEventV1::BackendReady,
        protocol::CaptureLifecycleReasonV1::Unspecified,
        "capturing",
    )
    .await
    {
        let _ = report_terminal_with_cancel_recheck(
            client,
            &node.node_id,
            assignment,
            CaptureTerminalReport {
                outcome: hub_run_control::CaptureOutcome::Failed,
                classification: hub_run_control::CaptureFailureClass::Evidence,
                source: hub_run_control::CaptureFailureSource::HubEvidence,
                backend_ready: false,
                final_sequence: None,
                delivery_drained: spool.entries().is_empty(),
                cleanup_confirmed: false,
                diagnostics: "Hub rejected the backend-ready lifecycle proof".into(),
            },
        )
        .await;
        return Err(error.into());
    }

    let mut next_sequence = 1u64;
    let mut cancellation_requested = false;
    loop {
        match pull.next_frame(Duration::from_millis(100)) {
            Ok(Some(raw)) => {
                let entry = DurableNodeSpoolEntry {
                    node_id: node.node_id.clone(),
                    run_id: assignment.run_id.clone(),
                    stream_sequence: next_sequence,
                    payload_sha256: tw_core::sha256_hex(&raw),
                    collector_message: raw,
                };
                if let Err(error) = spool.enqueue(entry) {
                    pull.stop();
                    let completion = pull.wait();
                    report_terminal_with_cancel_recheck(
                        client,
                        &node.node_id,
                        assignment,
                        CaptureTerminalReport {
                            outcome: hub_run_control::CaptureOutcome::Failed,
                            classification: hub_run_control::CaptureFailureClass::Spool,
                            source: hub_run_control::CaptureFailureSource::NodeSpool,
                            backend_ready: true,
                            final_sequence: None,
                            delivery_drained: spool.entries().is_empty(),
                            cleanup_confirmed: capture_cleanup_confirmed_for_cancel(&completion),
                            diagnostics:
                                "durable Node capture spool rejected a frame; retained delivery is bounded"
                                    .into(),
                        },
                    )
                    .await?;
                    return Err(error.into());
                }
                let Some(next) = next_sequence.checked_add(1) else {
                    pull.stop();
                    let completion = pull.wait();
                    report_terminal_with_cancel_recheck(
                        client,
                        &node.node_id,
                        assignment,
                        CaptureTerminalReport {
                            outcome: hub_run_control::CaptureOutcome::Failed,
                            classification: hub_run_control::CaptureFailureClass::Spool,
                            source: hub_run_control::CaptureFailureSource::NodeSpool,
                            backend_ready: true,
                            final_sequence: Some(next_sequence),
                            delivery_drained: false,
                            cleanup_confirmed: capture_cleanup_confirmed_for_cancel(&completion),
                            diagnostics: "managed capture transport sequence overflow".into(),
                        },
                    )
                    .await?;
                    return Err("managed capture transport sequence overflow".into());
                };
                next_sequence = next;
                if flush_capture_spool_with_retry(spool, endpoint, transport, &node_session_id)
                    .await
                    .is_err()
                {
                    pull.stop();
                    let retain_result = retain_queued_capture_frames(
                        &pull,
                        spool,
                        &node.node_id,
                        &assignment.run_id,
                        &mut next_sequence,
                    );
                    let completion = pull.wait();
                    let cancel_requested =
                        match capture_run_cancel_requested(client, &node.node_id, assignment).await
                        {
                            Ok(value) => value,
                            Err(_) => return Err(
                                "Hub capture state was unavailable while deciding delivery failure"
                                    .into(),
                            ),
                        };
                    if cancel_requested && capture_cleanup_confirmed_for_cancel(&completion) {
                        report_capture_terminal(
                            client,
                            &node.node_id,
                            assignment,
                            CaptureTerminalReport {
                                outcome: hub_run_control::CaptureOutcome::Cancelled,
                                classification: hub_run_control::CaptureFailureClass::Cancellation,
                                source: hub_run_control::CaptureFailureSource::Cancellation,
                                backend_ready: true,
                                final_sequence: next_sequence.checked_sub(1),
                                delivery_drained: spool.entries().is_empty(),
                                cleanup_confirmed: true,
                                diagnostics:
                                    "capture cancellation won during delivery retry; owned-target cleanup confirmed".into(),
                            },
                        )
                        .await?;
                        return Ok(());
                    }
                    match delivery_failure_disposition(&retain_result, &completion) {
                        DeliveryFailureDisposition::ResourceLimit => {
                            report_terminal_with_cancel_recheck(
                                client,
                                &node.node_id,
                                assignment,
                                CaptureTerminalReport {
                                    outcome: hub_run_control::CaptureOutcome::Failed,
                                    classification: hub_run_control::CaptureFailureClass::Spool,
                                    source: hub_run_control::CaptureFailureSource::NodeSpool,
                                    backend_ready: true,
                                    final_sequence: next_sequence.checked_sub(1),
                                    delivery_drained: false,
                                    cleanup_confirmed: capture_cleanup_confirmed_for_cancel(
                                        &completion,
                                    ),
                                    diagnostics:
                                        "capture spool bound prevented retaining all queued frames"
                                            .into(),
                                },
                            )
                            .await?;
                            return Err(
                                "capture spool bound prevented retaining all queued frames".into(),
                            );
                        }
                        DeliveryFailureDisposition::BackendFailure => {
                            report_terminal_with_cancel_recheck(
                                client,
                                &node.node_id,
                                assignment,
                                CaptureTerminalReport {
                                    outcome: hub_run_control::CaptureOutcome::Failed,
                                    classification: hub_run_control::CaptureFailureClass::Cleanup,
                                    source: hub_run_control::CaptureFailureSource::Target,
                                    backend_ready: true,
                                    final_sequence: next_sequence.checked_sub(1),
                                    delivery_drained: false,
                                    cleanup_confirmed: capture_cleanup_confirmed_for_cancel(
                                        &completion,
                                    ),
                                    diagnostics: "capture stop did not confirm backend cleanup"
                                        .into(),
                                },
                            )
                            .await?;
                            return Err("capture stop did not confirm backend cleanup; delivery remains retained".into());
                        }
                        DeliveryFailureDisposition::SpoolFailure => {
                            report_terminal_with_cancel_recheck(
                                client,
                                &node.node_id,
                                assignment,
                                CaptureTerminalReport {
                                    outcome: hub_run_control::CaptureOutcome::Failed,
                                    classification: hub_run_control::CaptureFailureClass::Spool,
                                    source: hub_run_control::CaptureFailureSource::NodeSpool,
                                    backend_ready: true,
                                    final_sequence: next_sequence.checked_sub(1),
                                    delivery_drained: false,
                                    cleanup_confirmed:
                                        capture_cleanup_confirmed_for_cancel(&completion),
                                    diagnostics:
                                        "durable Node spool rejected a retained frame; delivery remains bounded".into(),
                                },
                            )
                            .await?;
                            return Err(
                                "durable Node spool rejected a retained frame; delivery remains bounded"
                                    .into(),
                            );
                        }
                        DeliveryFailureDisposition::DeliveryPending => {}
                    }
                    report_terminal_with_cancel_recheck(
                        client,
                        &node.node_id,
                        assignment,
                        CaptureTerminalReport {
                            outcome: hub_run_control::CaptureOutcome::Failed,
                            classification: hub_run_control::CaptureFailureClass::Delivery,
                            source: hub_run_control::CaptureFailureSource::HubDelivery,
                            backend_ready: true,
                            final_sequence: next_sequence.checked_sub(1),
                            delivery_drained: false,
                            cleanup_confirmed: capture_cleanup_confirmed_for_cancel(&completion),
                            diagnostics:
                                "sequenced delivery remains pending in the durable Node spool"
                                    .into(),
                        },
                    )
                    .await?;
                    return Err(
                        "sequenced delivery remains pending in the durable Node spool".into(),
                    );
                }
                if !cancellation_requested
                    && capture_run_cancel_requested(client, &node.node_id, assignment).await?
                {
                    pull.stop();
                    cancellation_requested = true;
                }
            }
            Ok(None) => break,
            Err(failure) if failure.code == CaptureFailureCode::PollTimeout => {
                if capture_run_cancel_requested(client, &node.node_id, assignment).await? {
                    pull.stop();
                    cancellation_requested = true;
                }
            }
            Err(failure) => {
                let _ = pull.wait();
                report_capture_failure_terminal(
                    client,
                    &node.node_id,
                    assignment,
                    &failure,
                    true,
                    next_sequence.checked_sub(1),
                    spool.entries().is_empty(),
                )
                .await?;
                return Err(failure.into());
            }
        }
    }
    let completion = pull.wait();
    if cancellation_requested {
        if capture_cleanup_confirmed_for_cancel(&completion) {
            report_terminal_with_cancel_recheck(
                client,
                &node.node_id,
                assignment,
                CaptureTerminalReport {
                    outcome: hub_run_control::CaptureOutcome::Cancelled,
                    classification: hub_run_control::CaptureFailureClass::Cancellation,
                    source: hub_run_control::CaptureFailureSource::Cancellation,
                    backend_ready: true,
                    final_sequence: next_sequence.checked_sub(1),
                    delivery_drained: spool.entries().is_empty(),
                    cleanup_confirmed: true,
                    diagnostics: "capture cancelled after bounded owned-target cleanup".into(),
                },
            )
            .await?;
            return Ok(());
        }
        report_terminal_with_cancel_recheck(
            client,
            &node.node_id,
            assignment,
            CaptureTerminalReport {
                outcome: hub_run_control::CaptureOutcome::Failed,
                classification: hub_run_control::CaptureFailureClass::Cleanup,
                source: hub_run_control::CaptureFailureSource::Target,
                backend_ready: true,
                final_sequence: next_sequence.checked_sub(1),
                delivery_drained: spool.entries().is_empty(),
                cleanup_confirmed: capture_cleanup_confirmed_for_cancel(&completion),
                diagnostics: "capture cancellation did not confirm owned-target cleanup".into(),
            },
        )
        .await?;
        return Err("capture cancellation did not confirm owned-target cleanup".into());
    }
    if let Err(error) = &completion {
        report_capture_failure_terminal(
            client,
            &node.node_id,
            assignment,
            error,
            true,
            next_sequence.checked_sub(1),
            spool.entries().is_empty(),
        )
        .await?;
        return Err(error.clone().into());
    }
    if !spool.entries().is_empty() {
        report_terminal_with_cancel_recheck(
            client,
            &node.node_id,
            assignment,
            CaptureTerminalReport {
                outcome: hub_run_control::CaptureOutcome::Failed,
                classification: hub_run_control::CaptureFailureClass::Delivery,
                source: hub_run_control::CaptureFailureSource::HubDelivery,
                backend_ready: true,
                final_sequence: next_sequence.checked_sub(1),
                delivery_drained: false,
                cleanup_confirmed: true,
                diagnostics: "capture ended with retained deliveries".into(),
            },
        )
        .await?;
        return Err("capture ended with retained deliveries".into());
    }
    let successful_terminal = report_capture_terminal(
        client,
        &node.node_id,
        assignment,
        CaptureTerminalReport {
            outcome: hub_run_control::CaptureOutcome::Succeeded,
            classification: hub_run_control::CaptureFailureClass::None,
            source: hub_run_control::CaptureFailureSource::NodeAdapter,
            backend_ready: true,
            final_sequence: next_sequence.checked_sub(1),
            delivery_drained: true,
            cleanup_confirmed: completion
                .as_ref()
                .is_ok_and(|report| report.cleanup_confirmed),
            diagnostics: "capture completed with explicit adapter lifecycle proof".into(),
        },
    )
    .await;
    if let Err(error) = successful_terminal {
        let cancel_requested =
            match capture_run_cancel_requested(client, &node.node_id, assignment).await {
                Ok(value) => value,
                Err(_) => return Err(error.into()),
            };
        if cancel_requested
            && completion
                .as_ref()
                .is_ok_and(|report| report.cleanup_confirmed)
        {
            report_capture_terminal(
                client,
                &node.node_id,
                assignment,
                CaptureTerminalReport {
                    outcome: hub_run_control::CaptureOutcome::Cancelled,
                    classification: hub_run_control::CaptureFailureClass::Cancellation,
                    source: hub_run_control::CaptureFailureSource::Cancellation,
                    backend_ready: true,
                    final_sequence: next_sequence.checked_sub(1),
                    delivery_drained: spool.entries().is_empty(),
                    cleanup_confirmed: true,
                    diagnostics:
                        "pending cancellation superseded late successful adapter completion".into(),
                },
            )
            .await?;
            return Ok(());
        }
        return Err(error.into());
    }
    Ok(())
}

#[cfg(unix)]
pub fn capture_cleanup_confirmed_for_cancel(
    completion: &Result<CaptureReport, CaptureFailure>,
) -> bool {
    match completion {
        Ok(report) => report.cleanup_confirmed,
        Err(failure) => {
            failure.code == CaptureFailureCode::Cancelled
                && failure.target_cleanup_confirmed == Some(true)
        }
    }
}

#[cfg(unix)]
pub async fn replay_claimed_capture_spool(
    client: &mut RegistryClient,
    endpoint: &str,
    transport: &MtlsNodeTransportConfig,
    node: &identity_config::NodeConfig,
    assignment: &hub_run_control::RunRecord,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    Box::pin(replay_claimed_capture_spool_with_selection(
        client,
        endpoint,
        transport,
        node,
        assignment,
        crate::RunControlSelection::legacy_v1(),
    ))
    .await
}

#[cfg(unix)]
pub async fn replay_claimed_capture_spool_with_selection(
    client: &mut RegistryClient,
    endpoint: &str,
    transport: &MtlsNodeTransportConfig,
    node: &identity_config::NodeConfig,
    assignment: &hub_run_control::RunRecord,
    selection: crate::RunControlSelection,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let client = &mut SelectedRegistryClient {
        inner: client,
        selection,
    };

    replay_claimed_capture_spool_inner(
        client,
        endpoint,
        transport,
        node,
        assignment,
        || async {},
        || async {},
    )
    .await
}

#[cfg(all(test, unix))]
pub(crate) async fn replay_claimed_capture_spool_with_hooks<
    BeforeFlush,
    BeforeFlushFuture,
    BeforeInterrupted,
    BeforeInterruptedFuture,
>(
    client: &mut RegistryClient,
    endpoint: &str,
    transport: &MtlsNodeTransportConfig,
    node: &identity_config::NodeConfig,
    assignment: &hub_run_control::RunRecord,
    before_flush: BeforeFlush,
    before_interrupted: BeforeInterrupted,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    BeforeFlush: FnOnce() -> BeforeFlushFuture,
    BeforeFlushFuture: Future<Output = ()>,
    BeforeInterrupted: FnOnce() -> BeforeInterruptedFuture,
    BeforeInterruptedFuture: Future<Output = ()>,
{
    let client = &mut SelectedRegistryClient {
        inner: client,
        selection: crate::RunControlSelection::legacy_v1(),
    };

    replay_claimed_capture_spool_inner(
        client,
        endpoint,
        transport,
        node,
        assignment,
        before_flush,
        before_interrupted,
    )
    .await
}

#[cfg(unix)]
async fn replay_claimed_capture_spool_inner<
    BeforeFlush,
    BeforeFlushFuture,
    BeforeInterrupted,
    BeforeInterruptedFuture,
>(
    client: &mut SelectedRegistryClient<'_>,
    endpoint: &str,
    transport: &MtlsNodeTransportConfig,
    node: &identity_config::NodeConfig,
    assignment: &hub_run_control::RunRecord,
    before_flush: BeforeFlush,
    before_interrupted: BeforeInterrupted,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    BeforeFlush: FnOnce() -> BeforeFlushFuture,
    BeforeFlushFuture: Future<Output = ()>,
    BeforeInterrupted: FnOnce() -> BeforeInterruptedFuture,
    BeforeInterruptedFuture: Future<Output = ()>,
{
    let product_run = assignment.capture_request.is_some();
    let mut spool = open_capture_spool(node, &assignment.run_id)?;
    if spool
        .entries()
        .iter()
        .any(|entry| entry.node_id != node.node_id || entry.run_id != assignment.run_id)
    {
        return Err("capture spool contains an entry outside the immutable Run identity".into());
    }
    let session_id = format!(
        "replay-{}-{}",
        std::process::id(),
        &tw_core::sha256_hex(assignment.run_id.as_bytes())[..16]
    );
    let response = tokio::time::timeout(
        Duration::from_secs(8),
        resume_run_mtls_client(
            endpoint.to_owned(),
            transport,
            node.node_id.clone(),
            assignment.run_id.clone(),
            session_id.clone(),
            0,
        ),
    )
    .await
    .map_err(|_| "Hub capture replay cursor exceeded its eight-second bound")??;
    if response.accepted_protocol_version != HUB_NODE_PROTOCOL_VERSION
        || response.node_id != node.node_id
        || response.run_id != assignment.run_id
        || response.next_expected_sequence
            != response.last_contiguous_accepted_sequence.saturating_add(1)
    {
        return Err("Hub returned a conflicting capture replay cursor".into());
    }
    if product_run
        && replay_cancel_won(
            client,
            ProductReplayCancelContext {
                endpoint,
                transport,
                node,
                assignment,
                session_id: &session_id,
                phase: "before retained suffix replay",
            },
            &mut spool,
        )
        .await
        .map_err(std::io::Error::other)?
    {
        return Err(
            "owner cancellation recovery recorded a terminal outcome; no unaccepted suffix was forwarded"
                .into(),
        );
    }
    if product_run && assignment.status == HubRunState::CancelRequested {
        // The shared per-Run guard proves no local executor still owns the
        // capture. A pending owner cancel cannot be reported as successful
        // cleanup after a restart: reconcile only the Hub-accepted prefix,
        // retain every unaccepted suffix entry, and record conservative
        // cleanup failure without preparing or forwarding anything.
        spool.acknowledge(
            &node.node_id,
            &assignment.run_id,
            response.last_contiguous_accepted_sequence,
        )?;
        let final_sequence = (response.last_contiguous_accepted_sequence > 0)
            .then_some(response.last_contiguous_accepted_sequence);
        report_product_terminal(
            client,
            &node.node_id,
            assignment,
            CaptureTerminalReport {
                outcome: hub_run_control::CaptureOutcome::Failed,
                classification: hub_run_control::CaptureFailureClass::Cleanup,
                source: hub_run_control::CaptureFailureSource::Target,
                backend_ready: assignment.product_readiness_proof.is_some(),
                final_sequence,
                delivery_drained: false,
                cleanup_confirmed: false,
                diagnostics: "owner cancellation was pending after Node executor ownership ended; target cleanup cannot be confirmed; accepted prefix retained and no unaccepted suffix was forwarded".into(),
            },
        )
        .await?;
        return Err(
            "owner cancellation recovery recorded cleanup failure; retained unaccepted suffix was not forwarded".into(),
        );
    }
    if product_run
        && assignment.terminal_outcome.is_some()
        && spool
            .entries()
            .iter()
            .any(|entry| entry.stream_sequence > response.last_contiguous_accepted_sequence)
    {
        return Err(
            "product terminal outcome fences the retained suffix; no forward delivery was attempted"
                .into(),
        );
    }
    before_flush().await;
    if !spool.entries().is_empty() {
        let flush = tokio::time::timeout(
            Duration::from_secs(8),
            flush_durable_node_spool_mtls(
                &mut spool,
                endpoint.to_owned(),
                transport,
                session_id.clone(),
            ),
        )
        .await;
        let flush_error = match flush {
            Ok(Ok(_)) => None,
            Ok(Err(_)) => Some("retained capture spool could not be safely replayed"),
            Err(_) => Some("retained capture spool replay exceeded its eight-second bound"),
        };
        if let Some(error) = flush_error {
            if product_run
                && replay_cancel_won(
                    client,
                    ProductReplayCancelContext {
                        endpoint,
                        transport,
                        node,
                        assignment,
                        session_id: &session_id,
                        phase: "after retained suffix replay was rejected",
                    },
                    &mut spool,
                )
                .await
                .map_err(std::io::Error::other)?
            {
                return Err(
                    "owner cancellation recovery recorded a terminal outcome; unaccepted suffix remains retained"
                        .into(),
                );
            }
            return Err(error.into());
        }
    }
    if product_run && should_mark_capture_interrupted_after_replay(assignment.status) {
        let final_cursor = tokio::time::timeout(
            Duration::from_secs(8),
            resume_run_mtls_client(
                endpoint.to_owned(),
                transport,
                node.node_id.clone(),
                assignment.run_id.clone(),
                session_id.clone(),
                0,
            ),
        )
        .await
        .map_err(|_| "Hub product replay cursor exceeded its eight-second bound")??;
        if final_cursor.accepted_protocol_version != HUB_NODE_PROTOCOL_VERSION
            || final_cursor.node_id != node.node_id
            || final_cursor.run_id != assignment.run_id
            || final_cursor.next_expected_sequence
                != final_cursor
                    .last_contiguous_accepted_sequence
                    .saturating_add(1)
        {
            return Err("Hub returned a conflicting product replay completion cursor".into());
        }
        let final_sequence = (final_cursor.last_contiguous_accepted_sequence > 0)
            .then_some(final_cursor.last_contiguous_accepted_sequence);
        let delivery_drained = spool.entries().is_empty() && final_sequence.is_some();
        before_interrupted().await;
        if let Err(_error) = report_product_terminal(
            client,
            &node.node_id,
            assignment,
            CaptureTerminalReport {
                outcome: hub_run_control::CaptureOutcome::Interrupted,
                classification: hub_run_control::CaptureFailureClass::Interruption,
                source: hub_run_control::CaptureFailureSource::Recovery,
                backend_ready: assignment.product_readiness_proof.is_some(),
                final_sequence,
                delivery_drained,
                cleanup_confirmed: false,
                diagnostics: "product capture process was interrupted; retained delivery was replayed and capture was not relaunched; target exit status remains unproven".into(),
            },
        )
        .await
        {
            if replay_cancel_won(
                client,
                ProductReplayCancelContext {
                    endpoint,
                    transport,
                    node,
                    assignment,
                    session_id: &session_id,
                    phase: "after interrupted replay terminal report was rejected",
                },
                &mut spool,
            )
            .await
            .map_err(std::io::Error::other)?
            {
                return Err(
                    "owner cancellation recovery recorded a terminal outcome after replay; accepted cursor was reconciled"
                        .into(),
                );
            }
            return Err("Hub rejected the bounded product interrupted replay report".into());
        }
    } else if !product_run && should_mark_capture_interrupted_after_replay(assignment.status) {
        report_capture_lifecycle(
            client,
            &node.node_id,
            assignment,
            protocol::CaptureLifecycleEventV1::Interrupted,
            protocol::CaptureLifecycleReasonV1::ProcessRestart,
            "capture_interrupted",
        )
        .await?;
    }
    Ok(())
}

#[cfg(unix)]
async fn replay_cancel_won(
    client: &mut SelectedRegistryClient<'_>,
    context: ProductReplayCancelContext<'_>,
    spool: &mut DurableNodeSpool,
) -> Result<bool, String> {
    let ProductReplayCancelContext {
        endpoint,
        transport,
        node,
        assignment,
        session_id,
        phase,
    } = context;
    if !capture_run_cancel_requested(client, &node.node_id, assignment).await? {
        return Ok(false);
    }

    let cursor = tokio::time::timeout(
        Duration::from_secs(8),
        resume_run_mtls_client(
            endpoint.to_owned(),
            transport,
            node.node_id.clone(),
            assignment.run_id.clone(),
            session_id.to_owned(),
            0,
        ),
    )
    .await
    .map_err(|_| "Hub cancellation replay cursor exceeded its eight-second bound")?
    .map_err(|_| "Hub cancellation replay cursor is unavailable")?;
    validate_capture_replay_cursor(&cursor, node, assignment)
        .map_err(|_| "Hub returned a conflicting cancellation replay cursor")?;
    spool.acknowledge(
        &node.node_id,
        &assignment.run_id,
        cursor.last_contiguous_accepted_sequence,
    )?;

    // The durable readiness checkpoint survives process replacement, but it
    // does not prove target exit or cleanup. Without a terminal proof, a
    // cancellation after lost executor ownership remains a cleanup failure.
    let cleanup_confirmed = false;
    let backend_ready = assignment.product_readiness_proof.is_some();
    let final_sequence = (cursor.last_contiguous_accepted_sequence > 0)
        .then_some(cursor.last_contiguous_accepted_sequence);
    let outcome = hub_run_control::CaptureOutcome::Failed;
    let classification = hub_run_control::CaptureFailureClass::Cleanup;
    let source = hub_run_control::CaptureFailureSource::Target;
    let diagnostics = format!(
        "owner cancellation won product replay {phase}; target cleanup is unconfirmed from the acquired {:?} state; only the authoritative Hub-accepted prefix was acknowledged and no later suffix was forwarded",
        assignment.status
    );
    report_product_terminal(
        client,
        &node.node_id,
        assignment,
        CaptureTerminalReport {
            outcome,
            classification,
            source,
            backend_ready,
            final_sequence,
            delivery_drained: cleanup_confirmed
                && spool.entries().is_empty()
                && final_sequence.is_some(),
            cleanup_confirmed,
            diagnostics,
        },
    )
    .await?;
    Ok(true)
}

#[cfg(unix)]
fn validate_capture_replay_cursor(
    response: &protocol::ResumeRunResponse,
    node: &identity_config::NodeConfig,
    assignment: &hub_run_control::RunRecord,
) -> Result<(), &'static str> {
    if response.accepted_protocol_version != HUB_NODE_PROTOCOL_VERSION
        || response.node_id != node.node_id
        || response.run_id != assignment.run_id
        || response.next_expected_sequence
            != response.last_contiguous_accepted_sequence.saturating_add(1)
    {
        return Err("conflicting Hub replay cursor");
    }
    Ok(())
}

#[cfg(unix)]
pub fn should_mark_capture_interrupted_after_replay(status: HubRunState) -> bool {
    matches!(
        status,
        HubRunState::CaptureStarting | HubRunState::Capturing | HubRunState::DeliveryPending
    )
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn product_worker_completion_drains_all_pending_callback_frames() {
        let (sender, mut receiver) = tokio::sync::mpsc::channel::<u8>(4);
        for frame in [1, 2, 3] {
            sender.try_send(frame).unwrap();
        }
        drop(sender);

        let received = tokio::time::timeout(Duration::from_secs(1), async {
            let worker_finished = true;
            let mut received = Vec::new();
            loop {
                if product_worker_queue_drained(worker_finished, receiver.is_empty()) {
                    break;
                }
                let receive_enabled =
                    product_receiver_poll_enabled(worker_finished, receiver.is_empty());
                tokio::select! {
                    message = receiver.recv(), if receive_enabled => {
                        if let Some(frame) = message {
                            received.push(frame);
                        }
                    }
                }
            }
            received
        })
        .await
        .expect("completed worker drains its bounded pending callback queue");
        assert_eq!(received, vec![1, 2, 3]);
        assert!(product_worker_queue_drained(true, receiver.is_empty()));
        assert!(!product_receiver_poll_enabled(true, receiver.is_empty()));
    }

    #[test]
    fn product_retained_delivery_requires_confirmed_cleanup_and_nonempty_spool() {
        let hub_delivery = ProductExecutionFailure {
            classification: hub_run_control::CaptureFailureClass::Delivery,
            source: hub_run_control::CaptureFailureSource::HubDelivery,
            diagnostics: "test delivery failure",
        };
        assert!(product_failure_keeps_delivery_pending(
            hub_delivery,
            false,
            true
        ));
        assert!(!product_failure_keeps_delivery_pending(
            hub_delivery,
            true,
            true
        ));
        assert!(!product_failure_keeps_delivery_pending(
            hub_delivery,
            false,
            false
        ));
        assert!(!product_failure_keeps_delivery_pending(
            ProductExecutionFailure {
                classification: hub_run_control::CaptureFailureClass::Spool,
                source: hub_run_control::CaptureFailureSource::NodeSpool,
                diagnostics: "test spool failure",
            },
            false,
            true
        ));
    }

    #[cfg(unix)]
    #[test]
    fn product_capture_and_delivery_share_one_exclusive_run_guard() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "traceweaver-product-run-guard-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut node = identity_config::NodeConfig::for_initialization().unwrap();
        node.spool_directory = Some(root.clone());

        let guard = acquire_run_spool_guard(&node, "exact-run-id").unwrap();
        let lock = root
            .join("managed-capture")
            .join("exact-run-id")
            .join("executor-spool-v1.lock");
        let alias = root.join("lock-alias");
        std::fs::hard_link(&lock, &alias).unwrap();
        let linked = acquire_run_spool_guard(&node, "exact-run-id")
            .err()
            .expect("multiply-linked lock refuses uncertain ownership");
        assert!(linked.contains("owner-private"));
        std::fs::remove_file(alias).unwrap();

        let busy = acquire_run_spool_guard(&node, "exact-run-id")
            .err()
            .expect("capture or replay cannot share an active Run guard");
        assert!(busy.contains("already in use"));
        drop(guard);
        let resumed = acquire_run_spool_guard(&node, "exact-run-id").unwrap();
        drop(resumed);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn product_spool_bounds_return_node_spool_origin_without_retaining_rejected_frame() {
        let root = std::env::temp_dir().join(format!(
            "traceweaver-product-spool-bound-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut spool = DurableNodeSpool::open(
            root.join("spool"),
            DurableNodeSpoolLimits {
                max_bytes: 1,
                max_entries: 2,
                max_entry_bytes: 8,
            },
        )
        .unwrap();

        let failure = enqueue_product_frame(
            &mut spool,
            "node-bound-test",
            "run-bound-test",
            1,
            b"frame exceeds durable spool byte budget".to_vec(),
        )
        .unwrap_err();
        assert_eq!(
            failure.classification,
            hub_run_control::CaptureFailureClass::Spool
        );
        assert_eq!(
            failure.source,
            hub_run_control::CaptureFailureSource::NodeSpool
        );
        assert!(spool.entries().is_empty());
        assert!(!root
            .join("spool")
            .join(crate::DURABLE_NODE_SPOOL_STATE_FILE)
            .exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failure_fallback_never_rewrites_pending_cancellation() {
        assert!(terminal_failure_fallback_allowed("capture_starting", false));
        assert!(terminal_failure_fallback_allowed("capture_failed", false));
        assert!(!terminal_failure_fallback_allowed("capture_starting", true));
        assert!(!terminal_failure_fallback_allowed(
            "cancel_requested",
            false
        ));
        assert!(!terminal_failure_fallback_allowed("cancel_requested", true));
    }

    #[test]
    fn spool_capacity_failure_propagates_from_queued_frame_retention() {
        let root = std::env::temp_dir().join(format!(
            "traceweaver-managed-capture-spool-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut spool = DurableNodeSpool::open(
            root.join("spool"),
            DurableNodeSpoolLimits {
                max_bytes: 1,
                max_entries: 2,
                max_entry_bytes: MAX_ADAPTER_LINE_BYTES,
            },
        )
        .unwrap();
        let mut next_sequence = 1;
        retain_capture_frame(
            &mut spool,
            "node-test",
            "run-test",
            &mut next_sequence,
            b"a".to_vec(),
        )
        .unwrap();

        let error = retain_capture_frame(
            &mut spool,
            "node-test",
            "run-test",
            &mut next_sequence,
            b"b".to_vec(),
        )
        .unwrap_err();

        assert_eq!(error, CaptureDrainError::SpoolFailure);
        assert_eq!(next_sequence, 2);
        assert_eq!(spool.entries().len(), 1);
        assert_eq!(spool.entries()[0].stream_sequence, 1);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn spool_persistence_failure_stays_node_spool_not_target_cleanup() {
        let root = std::env::temp_dir().join(format!(
            "traceweaver-managed-capture-spool-io-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut spool = DurableNodeSpool::open(
            root.join("spool"),
            DurableNodeSpoolLimits {
                max_bytes: 1024,
                max_entries: 2,
                max_entry_bytes: MAX_ADAPTER_LINE_BYTES,
            },
        )
        .unwrap();
        std::fs::write(
            root.join("spool").join(crate::DURABLE_NODE_SPOOL_TEMP_FILE),
            b"injected incomplete update",
        )
        .unwrap();
        let mut next_sequence = 1;
        let error = retain_capture_frame(
            &mut spool,
            "node-test",
            "run-test",
            &mut next_sequence,
            b"persist-failure".to_vec(),
        )
        .unwrap_err();
        assert_eq!(error, CaptureDrainError::SpoolFailure);
        assert_eq!(
            delivery_failure_disposition(
                &Err(CaptureDrainError::SpoolFailure),
                &Ok(CaptureReport {
                    frame_count: 0,
                    collector_bytes: 0,
                    bridge_exit_code: Some(0),
                    target_pid: 42,
                    session_id: "session".into(),
                    detach_reason: "fixture".into(),
                    terminal_status: None,
                    product_capture_proof: None,
                    target_exit_confirmed: true,
                    cleanup_confirmed: true,
                    diagnostics: Default::default(),
                }),
            ),
            DeliveryFailureDisposition::SpoolFailure
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failure_classifier_preserves_stable_origin_categories() {
        let cases = [
            (
                CaptureFailureCode::SpawnFailed,
                hub_run_control::CaptureFailureClass::Startup,
                hub_run_control::CaptureFailureSource::NodeAdapter,
            ),
            (
                CaptureFailureCode::MissingReadiness,
                hub_run_control::CaptureFailureClass::Readiness,
                hub_run_control::CaptureFailureSource::NodeAdapter,
            ),
            (
                CaptureFailureCode::SensorRuntimeFailure,
                hub_run_control::CaptureFailureClass::Runtime,
                hub_run_control::CaptureFailureSource::SensorControl,
            ),
            (
                CaptureFailureCode::ControlProtocol,
                hub_run_control::CaptureFailureClass::Protocol,
                hub_run_control::CaptureFailureSource::SensorControl,
            ),
            (
                CaptureFailureCode::TargetCleanupUnconfirmed,
                hub_run_control::CaptureFailureClass::Cleanup,
                hub_run_control::CaptureFailureSource::Target,
            ),
            (
                CaptureFailureCode::TargetCrashed,
                hub_run_control::CaptureFailureClass::TargetCrash,
                hub_run_control::CaptureFailureSource::Target,
            ),
            (
                CaptureFailureCode::TargetStatusUnavailable,
                hub_run_control::CaptureFailureClass::Runtime,
                hub_run_control::CaptureFailureSource::NodeAdapter,
            ),
            (
                CaptureFailureCode::CaptureTimeout,
                hub_run_control::CaptureFailureClass::Timeout,
                hub_run_control::CaptureFailureSource::NodeAdapter,
            ),
            (
                CaptureFailureCode::Cancelled,
                hub_run_control::CaptureFailureClass::Cancellation,
                hub_run_control::CaptureFailureSource::Cancellation,
            ),
        ];
        for (code, class, source) in cases {
            assert_eq!(classify_capture_failure(code), (class, source));
        }
    }

    #[test]
    fn delivery_pending_requires_confirmed_stop_and_complete_spool_retention() {
        fn clean_report() -> Result<CaptureReport, CaptureFailure> {
            Ok(CaptureReport {
                frame_count: 1,
                collector_bytes: 1,
                bridge_exit_code: Some(0),
                target_pid: 4242,
                session_id: "test-session".into(),
                detach_reason: "fixture complete".into(),
                terminal_status: None,
                product_capture_proof: None,
                target_exit_confirmed: true,
                cleanup_confirmed: true,
                diagnostics: Default::default(),
            })
        }

        let retained = Ok(());
        let clean = clean_report();
        assert_eq!(
            delivery_failure_disposition(&retained, &clean),
            DeliveryFailureDisposition::DeliveryPending
        );

        let confirmed_cancel = Err(CaptureFailure {
            code: CaptureFailureCode::Cancelled,
            target_pid: Some(4242),
            target_cleanup_confirmed: Some(true),
            bridge_forced_kill: false,
            bridge_exit_code: Some(0),
            terminal_status: None,
            product_capture_proof: None,
            diagnostics: Default::default(),
        });
        assert_eq!(
            delivery_failure_disposition(&retained, &confirmed_cancel),
            DeliveryFailureDisposition::DeliveryPending
        );

        let unconfirmed_failure = Err(CaptureFailure {
            code: CaptureFailureCode::BridgeFailed,
            target_pid: Some(4242),
            target_cleanup_confirmed: Some(false),
            bridge_forced_kill: true,
            bridge_exit_code: Some(1),
            terminal_status: None,
            product_capture_proof: None,
            diagnostics: Default::default(),
        });
        assert_eq!(
            delivery_failure_disposition(&retained, &unconfirmed_failure),
            DeliveryFailureDisposition::BackendFailure
        );

        let spool_full = Err(CaptureDrainError::SpoolFailure);
        assert_eq!(
            delivery_failure_disposition(&spool_full, &clean),
            DeliveryFailureDisposition::SpoolFailure
        );
    }

    #[test]
    fn cancellation_requires_supervisor_confirmed_cleanup() {
        let report = CaptureReport {
            frame_count: 0,
            collector_bytes: 0,
            bridge_exit_code: None,
            target_pid: 4242,
            session_id: "test-session".into(),
            detach_reason: "cancelled".into(),
            terminal_status: None,
            product_capture_proof: None,
            target_exit_confirmed: true,
            cleanup_confirmed: true,
            diagnostics: Default::default(),
        };
        assert!(capture_cleanup_confirmed_for_cancel(&Ok(report)));

        let unconfirmed = CaptureReport {
            frame_count: 0,
            collector_bytes: 0,
            bridge_exit_code: None,
            target_pid: 4242,
            session_id: "test-session".into(),
            detach_reason: "cancelled".into(),
            terminal_status: None,
            product_capture_proof: None,
            target_exit_confirmed: false,
            cleanup_confirmed: false,
            diagnostics: Default::default(),
        };
        assert!(!capture_cleanup_confirmed_for_cancel(&Ok(unconfirmed)));

        let failure = CaptureFailure {
            code: CaptureFailureCode::Cancelled,
            target_pid: Some(4242),
            target_cleanup_confirmed: Some(true),
            bridge_forced_kill: false,
            bridge_exit_code: Some(0),
            terminal_status: None,
            product_capture_proof: None,
            diagnostics: Default::default(),
        };
        assert!(capture_cleanup_confirmed_for_cancel(&Err(failure)));

        let uncertain_failure = CaptureFailure {
            code: CaptureFailureCode::BridgeFailed,
            target_pid: Some(4242),
            target_cleanup_confirmed: Some(false),
            bridge_forced_kill: true,
            bridge_exit_code: Some(1),
            terminal_status: None,
            product_capture_proof: None,
            diagnostics: Default::default(),
        };
        assert!(!capture_cleanup_confirmed_for_cancel(&Err(
            uncertain_failure
        )));
    }

    #[test]
    fn positive_capture_failure_diagnostic_renders_allowlisted_metadata() {
        let failure = CaptureFailure {
            code: CaptureFailureCode::BridgeFailed,
            target_pid: Some(1234),
            target_cleanup_confirmed: None,
            bridge_forced_kill: false,
            bridge_exit_code: Some(7),
            terminal_status: None,
            product_capture_proof: None,
            diagnostics: crate::AdapterDiagnostics {
                stderr_tail: "must-not-appear".into(),
                stderr_bytes_seen: 150,
                stderr_bytes_omitted: 50,
            },
        };

        assert_eq!(
            format_capture_failure_diagnostic(&failure),
            "Frida bridge exited unsuccessfully [adapter metadata: code=BridgeFailed; bridge_exit_code=7; bridge_forced_kill=false; target_cleanup_confirmed=unavailable; stderr_bytes_seen=150; stderr_bytes_omitted=50]"
        );
    }
}
