use super::*;
use crate::enrollment_invitation::{HubProvisioningOwner, InvitationState};
use crate::enrollment_request::{prepare_node_enrollment, NodeEnrollmentInvitation};
use crate::managed_pki::{self, HubInitOptions};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UnixStream;

const PRIVATE_TERMINAL_DIAGNOSTIC: &str =
    "controlled failure /private/runtime/diagnostic-sentinel secret-like-sentinel";

fn owner_run_list_page_store_fixture() -> crate::hub_run_control::RunStore {
    use crate::hub_run_control::{assignment_fingerprint, RunRecord, RunStore, TargetIntent};
    let mut store = RunStore::empty("hub-page-fixture");
    for index in 0..5 {
        let mut record = RunRecord {
            run_id: format!("run-page-{index}"),
            node_id: "node-page-fixture".into(),
            target: TargetIntent {
                target_id: "dynamic_loading_linux_x86_64".into(),
            },
            recipe: tw_core::AnalysisRecipe {
                target: "dynamic_loading_linux_x86_64".into(),
                requested_capabilities: vec!["unknown.feature".into()],
                string_bytes: 4096,
                memory_bytes: 1024,
                stack_frames: 16,
                timeout_seconds: 600,
            },
            capture_request: None,
            execution_authorization: None,
            product_planning_identity: None,
            created_at_unix: 1_800_000_000 + index,
            assignment_fingerprint: String::new(),
            status: crate::HubRunState::Created,
            plan: None,
            result_reason: None,
            accepted_node_model: None,
            terminal_outcome: None,
            product_readiness_proof: None,
            compatibility_marker: None,
        };
        record.assignment_fingerprint = assignment_fingerprint(&record).unwrap();
        if index == 2 {
            record.status = crate::HubRunState::Rejected;
            record.result_reason =
                Some(crate::hub_run_control::RejectionReason::RuntimeUnavailable);
        }
        store.runs.push(record);
    }
    store.validate().unwrap();
    store
}

fn owner_run_list_page_fixture_reply(
    store: &crate::hub_run_control::RunStore,
    size: Option<u32>,
    cursor: Option<&str>,
) -> HubRunListPage {
    let (size, cursor) = prepare_run_list_page(size, cursor).unwrap();
    match run_list_page_from_store(store, size, cursor).unwrap() {
        ControlReply::RunListPage { page } => *page,
        _ => panic!("page fixture returned a different operation"),
    }
}

#[test]
fn owner_run_list_page_empty_and_repeat_are_stable() {
    let store = crate::hub_run_control::RunStore::empty("hub-page-empty");
    store.validate().unwrap();
    let first = owner_run_list_page_fixture_reply(&store, None, None);
    let repeated = owner_run_list_page_fixture_reply(&store, None, None);
    assert_eq!(first, repeated);
    assert!(first.runs.is_empty());
    assert_eq!(first.next_cursor, None);
    assert_eq!(first.hub_id, store.hub_id);
    assert_eq!(first.schema_version, 1);
    assert_eq!(first.page_size, 16);
    let body = serde_json::to_vec(&(
        CONTROL_VERSION,
        ControlReply::RunListPage {
            page: Box::new(first),
        },
    ))
    .unwrap();
    let repeated_body = serde_json::to_vec(&(
        CONTROL_VERSION,
        ControlReply::RunListPage {
            page: Box::new(repeated),
        },
    ))
    .unwrap();
    assert_eq!(body, repeated_body);
    assert!(body.len() <= MAX_RESPONSE_FRAME);
}

#[test]
fn owner_run_list_page_valid_rows_keep_order_and_projection() {
    let store = owner_run_list_page_store_fixture();
    let expected = store
        .runs
        .iter()
        .map(|record| {
            crate::hub_run_control::HubRunReview::from_record(
                record,
                crate::hub_run_control::PublicationReview::not_inspected(),
            )
        })
        .collect::<Vec<_>>();
    let first = owner_run_list_page_fixture_reply(&store, Some(2), None);
    let second = owner_run_list_page_fixture_reply(&store, None, first.next_cursor.as_deref());
    let last = owner_run_list_page_fixture_reply(&store, None, second.next_cursor.as_deref());
    assert_eq!(
        [first.runs.len(), second.runs.len(), last.runs.len()],
        [2, 2, 1]
    );
    assert_eq!(second.page_size, 2);
    assert_eq!(last.page_size, 2);
    assert_eq!(first.snapshot_sha256, second.snapshot_sha256);
    assert_eq!(second.snapshot_sha256, last.snapshot_sha256);
    assert_eq!(last.next_cursor, None);
    let collected = first
        .runs
        .into_iter()
        .chain(second.runs)
        .chain(last.runs)
        .collect::<Vec<_>>();
    assert_eq!(collected, expected);
}

#[test]
fn owner_run_list_page_valid_cursor_and_wire_roundtrip() {
    let store = owner_run_list_page_store_fixture();
    let first = owner_run_list_page_fixture_reply(&store, Some(2), None);
    let token = first.next_cursor.as_ref().unwrap();
    let (_, decoded) = prepare_run_list_page(None, Some(token)).unwrap();
    let decoded = decoded.unwrap();
    assert_eq!(decoded.next_index, 2);
    assert_eq!(encode_run_list_cursor(&decoded).unwrap(), *token);
    assert!(token.len() <= MAX_RUN_LIST_CURSOR_BYTES);
    let continued = owner_run_list_page_fixture_reply(&store, None, Some(token));
    assert_eq!(
        continued,
        owner_run_list_page_fixture_reply(&store, Some(2), Some(token))
    );
    let request = ControlRequest::RunListPage {
        version: CONTROL_VERSION,
        page_size: None,
        cursor: Some(token.clone()),
    };
    let request_bytes = serde_json::to_vec(&request).unwrap();
    let parsed: ControlRequest = serde_json::from_slice(&request_bytes).unwrap();
    assert_eq!(serde_json::to_vec(&parsed).unwrap(), request_bytes);
    let reply = ControlReply::RunListPage {
        page: Box::new(continued.clone()),
    };
    let body = serde_json::to_vec(&(CONTROL_VERSION, &reply)).unwrap();
    assert!(body.len() <= MAX_RESPONSE_FRAME);
    let (version, reply): (u16, ControlReply) = serde_json::from_slice(&body).unwrap();
    assert_eq!(version, CONTROL_VERSION);
    match reply {
        ControlReply::RunListPage { page } => assert_eq!(*page, continued),
        _ => panic!("wrong roundtrip operation"),
    }
    assert_eq!(
        serde_json::to_string(&ControlRequest::RunList {
            version: CONTROL_VERSION
        })
        .unwrap(),
        r#"{"operation":"RunList","version":1}"#
    );
    let old_reply = ControlReply::Runs {
        runs: first.runs.clone(),
    };
    assert_eq!(
        serde_json::to_value(old_reply).unwrap(),
        serde_json::json!({"result":"Runs","runs":first.runs})
    );
}

fn test_root(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "tw-hub-owner-{label}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    root
}

fn initialize(root: &Path) -> PathBuf {
    let config = root.join("hub.json");
    let probe = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let enrollment_address = probe.local_addr().unwrap();
    drop(probe);
    let mut options = HubInitOptions::loopback(config.clone());
    options.enrollment_listen_address = Some(enrollment_address);
    managed_pki::initialize_hub(&options, "test-secret-passphrase").unwrap();
    config
}

fn assert_finalized_replay(
    directory: &Path,
    expected_records: &[tw_core::TraceRecord],
    completed: bool,
) -> tw_core::BundleContentIdentity {
    let (bundle, identity) = tw_core::TraceBundle::load_with_content_identity(directory)
        .expect("published bundle must pass bounded structural validation and replay");
    assert_eq!(bundle.records, expected_records);
    assert_eq!(bundle.manifest.completed, completed);
    assert_eq!(identity.algorithm, "sha256");
    assert_eq!(identity.digest.len(), 64);
    let (reloaded, repeated_identity) =
        tw_core::TraceBundle::load_with_content_identity(directory).unwrap();
    assert_eq!(reloaded, bundle);
    assert_eq!(repeated_identity, identity);
    // Generated PKI and provisioning secrets are outside the bundle contract.
    let manifest_bytes = fs::read(directory.join("manifest.json")).unwrap();
    let manifest_text = std::str::from_utf8(&manifest_bytes).unwrap();
    assert!(!manifest_text.contains("PRIVATE KEY"));
    assert!(!manifest_text.contains("test-secret-passphrase"));
    assert!(!manifest_text.contains("diagnostic-sentinel"));
    assert!(!manifest_text.contains("secret-like-sentinel"));
    identity
}

async fn wait_for_owner_socket(config: &Path) {
    let socket = managed_pki::enrollment_bootstrap_info(config)
        .unwrap()
        .paths
        .operator_socket;
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(stream) = UnixStream::connect(&socket).await {
                drop(stream);
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("owner socket did not become ready");
}

async fn start_owner(
    config: &Path,
) -> (
    Arc<HubProvisioningOwner>,
    tokio::task::JoinHandle<Result<(), String>>,
) {
    let owner =
        Arc::new(HubProvisioningOwner::acquire(config, current_unix_time().unwrap()).unwrap());
    let task = tokio::spawn(serve_owner(owner.clone()));
    wait_for_owner_socket(config).await;
    (owner, task)
}

async fn create(config: &Path, name: &str) -> OwnedCreatedInvitation {
    match call_operator(
        config,
        OperatorRequest::Create {
            display_name: Some(name.to_owned()),
        },
    )
    .await
    .unwrap()
    {
        OperatorResponse::Created(created) => created,
        _ => panic!("create returned the wrong response"),
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
async fn create_product_replay_assignment(
    owner: &crate::enrollment_invitation::HubProvisioningOwner,
    client: &mut crate::managed_capture::RegistryClient,
    node_config: &crate::identity_config::NodeConfig,
    policy_path: &Path,
    node_model: &tw_core::NodeCapabilityModel,
    target_path: &Path,
    expected_state: crate::HubRunState,
) -> crate::hub_run_control::RunRecord {
    use crate::protocol::{CaptureLifecycleEventV1 as Event, CaptureLifecycleReasonV1 as Reason};

    let target = tw_core::capture_profile::ProductTargetSpec::new(
        target_path.to_string_lossy().into_owned(),
        "traceweaver_smoke_selected".into(),
        Vec::new(),
        Some(60),
    )
    .unwrap();
    let request =
        crate::hub_run_control::CaptureRequest::builtin(node_config.node_id.clone(), target)
            .unwrap();
    let created =
        crate::hub_run_control::create_product_run(owner, request, current_unix_time().unwrap())
            .unwrap();
    let assignment = crate::hub_run_control::assign(owner, &created.run_id).unwrap();
    let checkpoint = crate::hub_run_control::prepare_node_planning_result(
        node_config,
        policy_path,
        &assignment,
        node_model,
    )
    .unwrap();
    let plan = checkpoint.result.as_ref().unwrap();
    assert!(plan
        .enabled_capabilities
        .iter()
        .any(|capability| capability == "calls.selected"));
    assert!(plan
        .enabled_capabilities
        .iter()
        .any(|capability| capability == "modules.lifecycle"));
    let identity = checkpoint.product_planning_identity.as_ref().unwrap();
    let planned = client
        .report_run_planning_result(crate::protocol::ReportRunPlanningResultRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: node_config.node_id.clone(),
            run_id: assignment.run_id.clone(),
            assignment_fingerprint: assignment.assignment_fingerprint.clone(),
            disposition: crate::protocol::RunPlanningDisposition::Accepted as i32,
            reason: crate::protocol::RunPlanningReason::Unspecified as i32,
            plan: Some(crate::hub_run_control::plan_to_proto(plan)),
            product_planning_identity_json: serde_json::to_vec(identity).unwrap(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(planned.state, "accepted");
    crate::hub_run_control::authorize_product_execution(
        owner,
        &assignment.run_id,
        current_unix_time().unwrap(),
    )
    .unwrap();
    let claimed = client
        .claim_run_capture(crate::protocol::ClaimRunCaptureRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: node_config.node_id.clone(),
            run_id: assignment.run_id.clone(),
            assignment_fingerprint: assignment.assignment_fingerprint.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(claimed.state, "capture_starting");

    let readiness = tw_core::ManagedProductReadinessProof {
        schema_version: tw_core::ManagedProductReadinessProof::VERSION,
        target_binding: tw_core::ManagedProductTargetBindingProof {
            pid: 4242,
            ppid: std::process::id(),
            start_time: 9_876,
            target_sha256: plan
                .capture_truth
                .as_ref()
                .and_then(|truth| truth.target_sha256.clone())
                .unwrap(),
            binding_token_sha256: "b".repeat(64),
        },
        observation_epoch: tw_core::ManagedProductObservationEpochProof {
            binding_token_sha256: "b".repeat(64),
            epoch_token_sha256: "c".repeat(64),
            sensor_ack_sha256: "d".repeat(64),
            accepted_before_resume: true,
        },
    };
    if matches!(
        expected_state,
        crate::HubRunState::Capturing | crate::HubRunState::DeliveryPending
    ) {
        let ready = client
            .report_run_capture_lifecycle(crate::protocol::ReportRunCaptureLifecycleRequest {
                protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
                control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
                node_id: node_config.node_id.clone(),
                run_id: assignment.run_id.clone(),
                assignment_fingerprint: assignment.assignment_fingerprint.clone(),
                event: Event::BackendReady as i32,
                reason: Reason::Unspecified as i32,
                product_readiness_proof: Some(crate::product_readiness_proof_to_proto(&readiness)),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(ready.state, "capturing");
    }
    if expected_state == crate::HubRunState::DeliveryPending {
        let pending = client
            .report_run_capture_lifecycle(crate::protocol::ReportRunCaptureLifecycleRequest {
                protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
                control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
                node_id: node_config.node_id.clone(),
                run_id: assignment.run_id.clone(),
                assignment_fingerprint: assignment.assignment_fingerprint.clone(),
                event: Event::DeliveryPending as i32,
                reason: Reason::DeliveryFailure as i32,
                product_readiness_proof: None,
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(pending.state, "delivery_pending");
    }
    let current = crate::hub_run_control::list(owner)
        .unwrap()
        .into_iter()
        .find(|run| run.run_id == assignment.run_id)
        .unwrap();
    assert_eq!(current.status, expected_state);
    current
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn product_replay_fixture_entry(
    node_id: &str,
    run_id: &str,
    stream_sequence: u64,
) -> crate::DurableNodeSpoolEntry {
    let payload = if stream_sequence == 1 {
        serde_json::json!({
            "event_type": "session_started",
            "sequence": 1,
            "observed_at": "2026-09-15T12:00:00Z",
            "agent_version": "replay-race-test",
            "process_id": 4242,
            "executable_path": "benign-product-fixture"
        })
    } else {
        serde_json::json!({
            "event_type": "session_ended",
            "sequence": 2,
            "observed_at": "2026-09-15T12:00:01Z",
            "agent_version": "replay-race-test",
            "process_id": 4242,
            "reason": "fixture complete"
        })
    };
    let collector_message = serde_json::to_vec(&serde_json::json!({
        "protocol_version": 2,
        "message_type": "traceweaver.event",
        "payload": payload
    }))
    .unwrap();
    crate::DurableNodeSpoolEntry {
        node_id: node_id.into(),
        run_id: run_id.into(),
        stream_sequence,
        payload_sha256: tw_core::sha256_hex(&collector_message),
        collector_message,
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
async fn enqueue_product_replay_pair(
    endpoint: &str,
    transport: &crate::MtlsNodeTransportConfig,
    node_config: &crate::identity_config::NodeConfig,
    assignment: &crate::hub_run_control::RunRecord,
) -> crate::DurableNodeSpool {
    let first = product_replay_fixture_entry(&node_config.node_id, &assignment.run_id, 1);
    let suffix = product_replay_fixture_entry(&node_config.node_id, &assignment.run_id, 2);
    let mut spool =
        crate::managed_capture::open_capture_spool(node_config, &assignment.run_id).unwrap();
    spool.enqueue(first.clone()).unwrap();
    spool.enqueue(suffix).unwrap();
    let accepted =
        crate::submit_sequenced_spool_entry_mtls_client(endpoint.to_owned(), transport, &first)
            .await
            .unwrap();
    assert_eq!(accepted.last_contiguous_accepted_sequence, 1);
    assert_eq!(
        spool.entries().len(),
        2,
        "the first ACK is intentionally unretired"
    );
    spool
}

async fn exercise_issued_certificate_rpc(
    config: &Path,
    root: &Path,
    issued: &crate::enrollment_invitation::IssuedInvitationView,
    owner: &Arc<HubProvisioningOwner>,
    owner_task: &mut tokio::task::JoinHandle<Result<(), String>>,
) {
    let recipe = tw_core::AnalysisRecipe {
        target: "dynamic_loading_linux_x86_64".into(),
        requested_capabilities: vec!["unknown.feature".into()],
        string_bytes: 4096,
        memory_bytes: 1024,
        stack_frames: 16,
        timeout_seconds: 600,
    };
    let run = match call_operator(
        config,
        OperatorRequest::RunCreate {
            node_id: issued.node_id.clone(),
            target_id: "dynamic_loading_linux_x86_64".into(),
            recipe,
        },
    )
    .await
    .unwrap()
    {
        OperatorResponse::Run(run) => run,
        _ => panic!("Run creation returned the wrong response"),
    };
    assert_eq!(run.status, crate::HubRunState::Created);
    let run = match call_operator(
        config,
        OperatorRequest::RunAssign {
            run_id: run.run_id.clone(),
        },
    )
    .await
    .unwrap()
    {
        OperatorResponse::Run(run) => run,
        _ => panic!("Run assignment returned the wrong response"),
    };
    assert_eq!(run.status, crate::HubRunState::Assigned);
    let assigned_retry = match call_operator(
        config,
        OperatorRequest::RunAssign {
            run_id: run.run_id.clone(),
        },
    )
    .await
    .unwrap()
    {
        OperatorResponse::Run(run) => run,
        _ => panic!("exact assignment retry returned the wrong response"),
    };
    assert_eq!(assigned_retry.as_ref(), run.as_ref());
    let node_state: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("pending.node-state.json")).unwrap()).unwrap();
    let private_key_der = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(node_state["private_key_pkcs8_base64url"].as_str().unwrap())
        .unwrap();
    let private_key = rcgen::KeyPair::try_from(private_key_der.as_slice()).unwrap();
    let bootstrap = managed_pki::enrollment_bootstrap_info(config).unwrap();
    let provisioning: serde_json::Value =
        serde_json::from_slice(&fs::read(&bootstrap.paths.provisioning_state).unwrap()).unwrap();
    let certificate_der = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(
            provisioning["invitations"]
                .as_array()
                .unwrap()
                .iter()
                .find(|record| record["invitation_id"] == issued.invitation_id)
                .and_then(|record| record["issued"]["certificate_der_base64url"].as_str())
                .unwrap(),
        )
        .unwrap();
    let config_state = managed_pki::inspect_hub_init(config).unwrap().unwrap();
    let node_config = crate::MtlsNodeTransportConfig {
        hub_ca_pem: fs::read(config_state.trusted_node_ca.unwrap().as_path()).unwrap(),
        node_certificate_pem: pem::encode(&pem::Pem::new("CERTIFICATE", certificate_der))
            .into_bytes(),
        node_private_key_pem: private_key.serialize_pem().into_bytes(),
        expected_server_name: "localhost".into(),
        managed_identity: None,
    };
    let hub_config = crate::MtlsHubTransportConfig {
        server_certificate_pem: fs::read(config_state.server_certificate.unwrap().as_path())
            .unwrap(),
        server_private_key_pem: fs::read(config_state.server_private_key.unwrap().as_path())
            .unwrap(),
        trusted_node_ca_pem: node_config.hub_ca_pem.clone(),
        node_certificate_sha256: Default::default(),
    };
    let transport = node_config.clone();
    let probe = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = probe.local_addr().unwrap();
    drop(probe);
    let delivery_root = root.join("hub-capture-delivery");
    fs::create_dir(&delivery_root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&delivery_root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let service = crate::HubService::with_bundle_root(&delivery_root);
    let delivery_state_root = service.delivery_state_root.as_ref().unwrap();
    fs::create_dir_all(delivery_state_root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(delivery_state_root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let service = service
        .with_run_control_owner(owner.clone())
        .expect("managed delivery writer lease");
    let service_observer = service.clone();
    let (shutdown_sender, shutdown_receiver) = tokio::sync::oneshot::channel();
    let mut server = tokio::spawn(crate::serve_mtls_with_live_auth_bindings_until(
        address,
        service,
        hub_config.clone(),
        owner.live_bindings(),
        async move {
            let _ = shutdown_receiver.await;
        },
    ));
    let endpoint = format!("https://localhost:{}", address.port());
    let mut client = None;
    let mut last_connect_error = None;
    for _ in 0..100 {
        match crate::connect_mtls_node_registry_client(endpoint.clone(), &node_config).await {
            Ok(connected) => {
                client = Some(connected);
                break;
            }
            Err(error) => {
                last_connect_error = Some(error.to_string());
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
    if client.is_none() {
        let server_state = if server.is_finished() {
            format!(
                "finished: {:?}",
                tokio::time::timeout(Duration::from_secs(1), &mut server).await
            )
        } else {
            "still running".to_owned()
        };
        panic!(
            "issued guided certificate did not authenticate: {}; server {server_state}",
            last_connect_error.as_deref().unwrap_or("no error recorded")
        );
    }
    let mut client = client.unwrap();
    let registered = client
        .register_node(crate::protocol::RegisterNodeRequest {
            supported_run_control_versions: Vec::new(),
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            node_id: issued.node_id.clone(),
            node_version: "test".into(),
            platform: "linux".into(),
            architecture: "x86_64".into(),
            capture_adapters: vec!["frida".into()],
            capture_capabilities: vec![
                crate::protocol::RegistrationCapability {
                    name: "modules.lifecycle".into(),
                    status: crate::protocol::CapabilityStatus::Available as i32,
                    detail: "fixture".into(),
                },
                crate::protocol::RegistrationCapability {
                    name: "calls.selected".into(),
                    status: crate::protocol::CapabilityStatus::Available as i32,
                    detail: "fixture".into(),
                },
                crate::protocol::RegistrationCapability {
                    name: tw_core::NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS.into(),
                    status: crate::protocol::CapabilityStatus::Available as i32,
                    detail: "fixture".into(),
                },
            ],
            environment_capabilities: Vec::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(registered.node_id, issued.node_id);

    // An owner-present managed Hub fails closed on an unknown Run before any
    // legacy ingestion or sequenced cursor can be created. The ownerless legacy
    // compatibility path is exercised separately by the existing transport tests.
    let unknown_run_id = "run-not-in-managed-store".to_owned();
    let unknown_message = b"{}".to_vec();
    let unknown_legacy = client
        .submit_event_batch(crate::protocol::EventBatchRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: unknown_run_id.clone(),
            collector_messages: vec![unknown_message.clone()],
        })
        .await
        .unwrap_err();
    assert_eq!(unknown_legacy.code(), tonic::Code::FailedPrecondition);
    let unknown_sequenced = client
        .submit_sequenced_event_batch(crate::protocol::SequencedEventBatchRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: unknown_run_id.clone(),
            deliveries: vec![crate::protocol::SequencedCollectorMessage {
                stream_sequence: 1,
                payload_sha256: tw_core::sha256_hex(&unknown_message),
                collector_message: unknown_message,
            }],
        })
        .await
        .unwrap_err();
    assert_eq!(unknown_sequenced.code(), tonic::Code::FailedPrecondition);
    let unknown_resume = client
        .resume_run(crate::protocol::ResumeRunRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: unknown_run_id,
            node_session_id: "unknown-run-probe".into(),
            local_through_sequence: 0,
        })
        .await
        .unwrap_err();
    assert_eq!(unknown_resume.code(), tonic::Code::FailedPrecondition);
    assert!(service_observer
        .ingestion_sessions
        .lock()
        .unwrap()
        .is_empty());
    assert!(service_observer.transport_runs.lock().unwrap().is_empty());

    // Exercise the same passive query/checkpoint/report sequence used by the
    // one-shot Node command, over the issued certificate's authenticated RPC.
    let acquired = client
        .acquire_assigned_run(crate::protocol::AcquireAssignedRunRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: issued.node_id.clone(),
            requested_run_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    let unsupported_version = client
        .acquire_assigned_run(crate::protocol::AcquireAssignedRunRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION + 1,
            node_id: issued.node_id.clone(),
            requested_run_id: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(unsupported_version.code(), tonic::Code::FailedPrecondition);
    let wrong_node = client
        .acquire_assigned_run(crate::protocol::AcquireAssignedRunRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: "node-claimed-other".into(),
            requested_run_id: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(wrong_node.code(), tonic::Code::PermissionDenied);
    let assignment = crate::hub_run_control::decode_assignment(acquired, &issued.node_id)
        .unwrap()
        .expect("assigned Run should be available");
    assert_eq!(assignment.status, crate::HubRunState::Assigned);

    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let bridge_path = repository.join("integrations/frida/bridge.py");
    let sensor_path = repository.join("integrations/frida/agent/traceweaver-agent.js");
    let target_path = root.join("allowlisted-target.fixture");
    let plugin_path = root.join("allowlisted-plugin.fixture");
    fs::write(&target_path, b"benign allowlisted target fixture").unwrap();
    fs::write(&plugin_path, b"benign allowlisted plugin fixture").unwrap();
    let target_sha256 = tw_core::sha256_hex(&fs::read(&target_path).unwrap());
    let plugin_sha256 = tw_core::sha256_hex(&fs::read(&plugin_path).unwrap());
    let bridge_sha256 = tw_core::sha256_hex(&fs::read(&bridge_path).unwrap());
    let sensor_sha256 = tw_core::sha256_hex(&fs::read(&sensor_path).unwrap());
    let policy_path = root.join("node-run-policy.json");
    let fake_python = root.join("fake-python");
    fs::write(
        &fake_python,
        r#"#!/bin/sh
if [ "$1" = "-B" ] && [ "$2" = "-I" ] && [ "$3" = "-c" ]; then
  printf '%s' '{"status":"available","version":"test-runtime","pidfd_get_info_status":"available"}'
  exit 0
fi
run_id=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--run-id" ]; then shift; run_id="$1"; fi
  shift
done
printf '{"type":"ready","run_id":"%s","pid":4242,"session_id":"fake-session","target_exit":"unknown"}\n' "$run_id" >&3
printf '%s\n' '{"protocol_version":2,"message_type":"traceweaver.event","payload":{"event_type":"session_started","sequence":7,"observed_at":"2026-09-15T12:00:00Z","agent_version":"loopback-test","process_id":4242,"executable_path":"fixture"}}'
printf '%s\n' '{"protocol_version":2,"message_type":"traceweaver.event","payload":{"event_type":"module_loaded","sequence":8,"observed_at":"2026-09-15T12:00:01Z","agent_version":"loopback-test","process_id":4242,"module":{"name":"fixture","path":"fixture","base_address":"0x1000","size":4096}}}'
printf '%s\n' '{"protocol_version":2,"message_type":"traceweaver.event","payload":{"event_type":"call_observed","sequence":9,"observed_at":"2026-09-15T12:00:02Z","agent_version":"loopback-test","process_id":4242,"thread_id":7,"hook_name":"traceweaver_consume","abi":"sysv64","pointer_width_bits":64,"runtime_address":"0x1010","module":{"name":"fixture","path":"fixture","base_address":"0x1000","size":4096},"data":{"phase":"enter","arguments":{"plan_id":"consume-v1","pointer_width_bits":64,"selected":[]}}}}'
printf '%s\n' '{"protocol_version":2,"message_type":"traceweaver.event","payload":{"event_type":"call_observed","sequence":10,"observed_at":"2026-09-15T12:00:03Z","agent_version":"loopback-test","process_id":4242,"thread_id":7,"hook_name":"traceweaver_consume","abi":"sysv64","pointer_width_bits":64,"runtime_address":"0x1010","module":{"name":"fixture","path":"fixture","base_address":"0x1000","size":4096},"data":{"phase":"return","entry_sequence":9,"value":{"kind":"unsigned","width_bits":32,"capture":{"status":"captured","value":"0x2a"}}}}}'
printf '%s\n' '{"protocol_version":2,"message_type":"traceweaver.diagnostic","payload":{"message":"hook unavailable"}}'
if [ -f "$0.fail-after-records" ]; then
  attempts=0
  while [ ! -f "$0.accepted" ] && [ "$attempts" -lt 3000 ]; do
    attempts=$((attempts + 1))
    sleep 0.01
  done
fi
printf '{"type":"finished","run_id":"%s","pid":4242,"session_id":"fake-session","target_exit":"confirmed","cleanup_confirmed":true,"detached":true,"crashed":false,"reason":"fixture_complete"}\n' "$run_id" >&3
if [ -f "$0.fail-after-records" ]; then exit 7; fi
"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_python, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let policy = crate::hub_run_control::NodeRunPolicy {
        schema_version: 1,
        python: fake_python.clone(),
        bridge_path,
        bridge_sha256,
        sensor_path,
        sensor_sha256,
        target_path,
        target_sha256,
        plugin_path,
        plugin_sha256,
        target_exports: vec!["traceweaver_consume".into()],
    };
    crate::identity_config::write_replace_atomic(&policy_path, &policy).unwrap();
    let mut node_config = crate::identity_config::NodeConfig::for_initialization().unwrap();
    node_config.node_id = issued.node_id.clone();
    node_config.spool_directory = Some(root.join("node-spool"));
    let node_model = tw_core::NodeCapabilityModel {
        node_id: tw_core::NodeId(issued.node_id.clone()),
        platform: tw_core::NodePlatform::Linux,
        architecture: "x86_64".into(),
        adapters: vec![tw_core::CaptureAdapterKind::Frida],
        capture_capabilities: vec![
            tw_core::NodeCapability {
                name: "modules.lifecycle".into(),
                status: tw_core::CapabilityStatus::Available,
                detail: Some("fixture".into()),
            },
            tw_core::NodeCapability {
                name: "calls.selected".into(),
                status: tw_core::CapabilityStatus::Available,
                detail: Some("fixture".into()),
            },
            tw_core::NodeCapability {
                name: tw_core::NODE_CAPABILITY_AUTHORITATIVE_TARGET_STATUS.into(),
                status: tw_core::CapabilityStatus::Available,
                detail: Some("fixture".into()),
            },
        ],
        environment_capabilities: Vec::new(),
    };
    let checkpoint = crate::hub_run_control::prepare_node_planning_result(
        &node_config,
        &policy_path,
        &assignment,
        &node_model,
    )
    .unwrap();
    assert!(
        !checkpoint
            .result
            .as_ref()
            .unwrap()
            .capture_truth
            .as_ref()
            .unwrap()
            .execution_ready
    );
    assert_eq!(
        crate::hub_run_control::cached_result(
            &node_config,
            &assignment.run_id,
            &assignment.assignment_fingerprint,
        )
        .unwrap(),
        Some(checkpoint.clone()),
        "the passive plan must be durably checkpointed before reporting"
    );
    let (disposition, reason, plan) = match &checkpoint.result {
        Ok(plan) => (
            crate::protocol::RunPlanningDisposition::Accepted as i32,
            crate::protocol::RunPlanningReason::Unspecified as i32,
            Some(crate::hub_run_control::plan_to_proto(plan)),
        ),
        Err(reason) => panic!("passive planning unexpectedly rejected: {reason:?}"),
    };
    let report_request = crate::protocol::ReportRunPlanningResultRequest {
        protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
        control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
        node_id: issued.node_id.clone(),
        run_id: assignment.run_id.clone(),
        assignment_fingerprint: assignment.assignment_fingerprint.clone(),
        disposition,
        reason,
        plan,
        product_planning_identity_json: Vec::new(),
    };
    let reported = client
        .report_run_planning_result(report_request.clone())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(reported.state, "accepted");
    let store_path = owner.run_state_path();
    let accepted_store_bytes = fs::read(&store_path).unwrap();
    let exact_retry = client
        .report_run_planning_result(report_request.clone())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(exact_retry.state, "accepted");
    assert_eq!(fs::read(&store_path).unwrap(), accepted_store_bytes);
    let accepted_assignment = client
        .acquire_assigned_run(crate::protocol::AcquireAssignedRunRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: issued.node_id.clone(),
            requested_run_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    let accepted_assignment =
        crate::hub_run_control::decode_assignment(accepted_assignment, &issued.node_id)
            .unwrap()
            .expect("accepted retry should return its stored planning result");
    assert_eq!(accepted_assignment.status, crate::HubRunState::Accepted);
    assert_eq!(accepted_assignment.plan, checkpoint.result.clone().ok());

    let mut wrong_fingerprint = report_request.clone();
    wrong_fingerprint.assignment_fingerprint = "b".repeat(64);
    assert_eq!(
        client
            .report_run_planning_result(wrong_fingerprint)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    let mut wrong_node = report_request.clone();
    wrong_node.node_id = "node-claimed-other".into();
    assert_eq!(
        client
            .report_run_planning_result(wrong_node)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    let mut unsupported_version = report_request.clone();
    unsupported_version.control_version += 1;
    assert_eq!(
        client
            .report_run_planning_result(unsupported_version)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    let mut conflicting_recipe = report_request.clone();
    let conflicting_plan = conflicting_recipe.plan.as_mut().unwrap();
    conflicting_plan
        .requested_limits
        .as_mut()
        .unwrap()
        .string_bytes += 4096;
    conflicting_plan.reasons.push("limit_reduced".into());
    assert_eq!(
        client
            .report_run_planning_result(conflicting_recipe)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    assert_eq!(fs::read(&store_path).unwrap(), accepted_store_bytes);
    let mut forged_platform = report_request.clone();
    forged_platform.plan.as_mut().unwrap().node_platform = "windows".into();
    assert_eq!(
        client
            .report_run_planning_result(forged_platform)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    let mut forged_capability = report_request.clone();
    let plan = forged_capability.plan.as_mut().unwrap();
    plan.requested_capabilities = vec!["strings.transform".into()];
    plan.enabled_capabilities = vec!["strings.transform".into()];
    plan.unavailable_capabilities.clear();
    plan.features = vec![crate::protocol::CapturePlanFeatureResult {
        name: "strings.transform".into(),
        requested: true,
        sensor_supported: true,
        available: true,
        enabled: true,
        reason: String::new(),
    }];
    for layer in &mut plan.layers {
        layer.available = true;
        layer.reason.clear();
    }
    plan.reasons.clear();
    assert_eq!(
        client
            .report_run_planning_result(forged_capability)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    let mut conflicting_terminal = report_request.clone();
    conflicting_terminal.disposition = crate::protocol::RunPlanningDisposition::Rejected as i32;
    conflicting_terminal.reason = crate::protocol::RunPlanningReason::RuntimeUnavailable as i32;
    conflicting_terminal.plan = None;
    assert_eq!(
        client
            .report_run_planning_result(conflicting_terminal)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    assert_eq!(fs::read(&store_path).unwrap(), accepted_store_bytes);
    let stored = match call_operator(config, OperatorRequest::RunList)
        .await
        .unwrap()
    {
        OperatorResponse::Runs(runs) => runs,
        _ => panic!("Run list returned the wrong response"),
    };
    let stored = stored
        .iter()
        .find(|run| run.run_id == assignment.run_id)
        .unwrap();
    assert_eq!(stored.control_state, crate::HubRunState::Accepted);
    match &stored.planning {
        crate::hub_run_control::RunPlanningReview::Accepted { plan, .. } => {
            assert_eq!(Some(plan.as_ref()), checkpoint.result.as_ref().ok());
        }
        other => panic!("stored accepted M8 plan was not reviewable: {other:?}"),
    }
    assert_eq!(
        stored.publication.state,
        crate::hub_run_control::PublicationReviewState::NotInspected
    );
    assert!(service_observer
        .ingestion_sessions
        .lock()
        .unwrap()
        .is_empty());
    assert!(service_observer.transport_runs.lock().unwrap().is_empty());

    let cancellation_run = match call_operator(
        config,
        OperatorRequest::RunCreate {
            node_id: issued.node_id.clone(),
            target_id: "dynamic_loading_linux_x86_64".into(),
            recipe: assignment.recipe.clone(),
        },
    )
    .await
    .unwrap()
    {
        OperatorResponse::Run(run) => run,
        _ => panic!("cancellation race Run creation returned the wrong response"),
    };
    let cancellation_run = match call_operator(
        config,
        OperatorRequest::RunAssign {
            run_id: cancellation_run.run_id.clone(),
        },
    )
    .await
    .unwrap()
    {
        OperatorResponse::Run(run) => run,
        _ => panic!("cancellation race assignment returned the wrong response"),
    };
    let pending_cancel = client
        .acquire_assigned_run(crate::protocol::AcquireAssignedRunRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: issued.node_id.clone(),
            requested_run_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    let pending_cancel = crate::hub_run_control::decode_assignment(pending_cancel, &issued.node_id)
        .unwrap()
        .unwrap();
    assert_eq!(pending_cancel.run_id, cancellation_run.run_id);
    let cancelled = call_operator(
        config,
        OperatorRequest::RunCancel {
            run_id: pending_cancel.run_id.clone(),
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(cancelled, OperatorResponse::Run(ref run) if run.status == crate::HubRunState::Cancelled)
    );
    let cancelled_bytes = fs::read(&store_path).unwrap();
    let mut late_report = report_request.clone();
    late_report.run_id = pending_cancel.run_id;
    late_report.assignment_fingerprint = pending_cancel.assignment_fingerprint;
    assert_eq!(
        client
            .report_run_planning_result(late_report)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    assert_eq!(fs::read(&store_path).unwrap(), cancelled_bytes);

    // Exercise the actual supervised adapter with a bounded fake backend,
    // retain raw frames in the durable Node spool, and deliver them through
    // the issued certificate's real mTLS sequenced RPC into tw-ingest.
    let capture_recipe = tw_core::AnalysisRecipe {
        target: "dynamic_loading_linux_x86_64".into(),
        requested_capabilities: vec!["calls.selected".into(), "modules.lifecycle".into()],
        string_bytes: 4096,
        memory_bytes: 1024,
        stack_frames: 16,
        timeout_seconds: 600,
    };
    let capture_created = crate::hub_run_control::create_run(
        owner,
        issued.node_id.clone(),
        capture_recipe.target.clone(),
        capture_recipe.clone(),
        current_unix_time().unwrap(),
    )
    .unwrap();
    let capture_assignment =
        crate::hub_run_control::assign(owner, &capture_created.run_id).unwrap();
    let capture_checkpoint = crate::hub_run_control::prepare_node_planning_result(
        &node_config,
        &policy_path,
        &capture_assignment,
        &node_model,
    )
    .unwrap();
    let capture_plan = capture_checkpoint.result.as_ref().unwrap().clone();
    assert_eq!(
        capture_plan.enabled_capabilities,
        ["calls.selected", "modules.lifecycle"]
    );
    let planned = client
        .report_run_planning_result(crate::protocol::ReportRunPlanningResultRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: capture_assignment.run_id.clone(),
            assignment_fingerprint: capture_assignment.assignment_fingerprint.clone(),
            disposition: crate::protocol::RunPlanningDisposition::Accepted as i32,
            reason: crate::protocol::RunPlanningReason::Unspecified as i32,
            plan: Some(crate::hub_run_control::plan_to_proto(&capture_plan)),
            product_planning_identity_json: Vec::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(planned.state, "accepted");
    let accepted_before_claim = client
        .submit_sequenced_event_batch(crate::protocol::SequencedEventBatchRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: capture_assignment.run_id.clone(),
            deliveries: vec![crate::protocol::SequencedCollectorMessage {
                stream_sequence: 1,
                payload_sha256: tw_core::sha256_hex(b"pre-claim frame"),
                collector_message: b"pre-claim frame".to_vec(),
            }],
        })
        .await
        .unwrap_err();
    assert_eq!(
        accepted_before_claim.code(),
        tonic::Code::FailedPrecondition
    );
    let resume_before_claim = client
        .resume_run(crate::protocol::ResumeRunRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: capture_assignment.run_id.clone(),
            node_session_id: "accepted-before-claim".into(),
            local_through_sequence: 0,
        })
        .await
        .unwrap_err();
    assert_eq!(resume_before_claim.code(), tonic::Code::FailedPrecondition);
    assert!(!service_observer
        .transport_runs
        .lock()
        .unwrap()
        .contains_key(&(issued.node_id.clone(), capture_assignment.run_id.clone())));
    assert!(!service_observer
        .ingestion_sessions
        .lock()
        .unwrap()
        .contains_key(&(issued.node_id.clone(), capture_assignment.run_id.clone())));
    let claim = client
        .claim_run_capture(crate::protocol::ClaimRunCaptureRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: capture_assignment.run_id.clone(),
            assignment_fingerprint: capture_assignment.assignment_fingerprint.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(claim.state, "capture_starting");

    let capture_assignment = crate::hub_run_control::list(owner)
        .unwrap()
        .into_iter()
        .find(|run| run.run_id == capture_assignment.run_id)
        .unwrap();
    let mut capture_spool =
        crate::managed_capture::open_capture_spool(&node_config, &capture_assignment.run_id)
            .unwrap();
    crate::managed_capture::execute_claimed_capture(
        &mut client,
        crate::managed_capture::ClaimedCaptureExecution {
            endpoint: &endpoint,
            transport: &transport,
            node: &node_config,
            assignment: &capture_assignment,
            plan: &capture_plan,
            policy: &policy,
        },
        &mut capture_spool,
    )
    .await
    .unwrap();
    assert!(capture_spool.entries().is_empty());
    let stored_capture = crate::hub_run_control::list(owner)
        .unwrap()
        .into_iter()
        .find(|run| run.run_id == capture_assignment.run_id)
        .unwrap();
    assert_eq!(stored_capture.status, crate::HubRunState::CaptureEnded);
    let outcome = stored_capture.terminal_outcome.as_ref().unwrap();
    assert_eq!(
        outcome.outcome,
        crate::hub_run_control::CaptureOutcome::Succeeded
    );
    assert!(outcome.accepted_evidence);
    assert!(outcome.backend_ready && outcome.delivery_drained && outcome.cleanup_confirmed);
    assert_eq!(outcome.final_sequence, Some(5));

    let ingested = service_observer.ingested_records(&issued.node_id, &capture_assignment.run_id);
    let evidence = ingested.iter().find_map(|record| match record {
        tw_core::TraceRecord::Lifecycle(lifecycle) => Some(lifecycle),
        _ => None,
    });
    assert_eq!(evidence.map(|record| record.sequence), Some(7));
    let evidence_count = ingested
        .iter()
        .filter(|record| !matches!(record, tw_core::TraceRecord::Diagnostic(_)))
        .count();
    let diagnostic_count = ingested
        .iter()
        .filter(|record| matches!(record, tw_core::TraceRecord::Diagnostic(_)))
        .count();
    assert!(evidence_count > 0);
    assert_eq!(diagnostic_count, 1);
    let calls: Vec<_> = ingested
        .iter()
        .filter_map(|record| match record {
            tw_core::TraceRecord::CallObservation(value) => Some(value),
            _ => None,
        })
        .collect();
    assert_eq!(calls.len(), 2);
    calls[1].validate_return_for(calls[0]).unwrap();
    let terminal_request = crate::protocol::ReportRunCaptureTerminalRequest {
        protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
        control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
        terminal_version: outcome.schema_version,
        node_id: issued.node_id.clone(),
        run_id: capture_assignment.run_id.clone(),
        assignment_fingerprint: capture_assignment.assignment_fingerprint.clone(),
        outcome: crate::capture_outcome_to_proto(outcome.outcome),
        classification: crate::capture_class_to_proto(outcome.classification),
        source: crate::capture_source_to_proto(outcome.source),
        reported_at_unix: outcome.reported_at_unix,
        accepted_evidence: false,
        backend_ready: outcome.backend_ready,
        has_final_sequence: true,
        final_sequence: outcome.final_sequence.unwrap(),
        delivery_drained: outcome.delivery_drained,
        cleanup_confirmed: outcome.cleanup_confirmed,
        diagnostics: outcome.diagnostics.clone(),
        product_capture_proof: None,
    };
    let terminal_bytes = fs::read(&store_path).unwrap();
    let terminal_retry = client
        .report_run_capture_terminal(terminal_request.clone())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        terminal_retry.outcome,
        crate::protocol::CaptureOutcomeV1::Succeeded as i32
    );
    assert_eq!(fs::read(&store_path).unwrap(), terminal_bytes);
    let mut conflicting_terminal = terminal_request.clone();
    conflicting_terminal.outcome = crate::protocol::CaptureOutcomeV1::Failed as i32;
    conflicting_terminal.classification = crate::protocol::CaptureFailureClassV1::Runtime as i32;
    assert_eq!(
        client
            .report_run_capture_terminal(conflicting_terminal)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    assert_eq!(fs::read(&store_path).unwrap(), terminal_bytes);
    let mut wrong_claim = terminal_request.clone();
    wrong_claim.assignment_fingerprint = "f".repeat(64);
    assert_eq!(
        client
            .report_run_capture_terminal(wrong_claim)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    let success_retry_request = terminal_request.clone();
    let mut wrong_node = terminal_request;
    wrong_node.node_id = "another-node".into();
    assert_eq!(
        client
            .report_run_capture_terminal(wrong_node)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );

    // Exercise partial-evidence outcomes through the production owner,
    // authenticated control RPC, durable spool and sequenced receiver. These
    // terminal reports simulate an adapter failure/cancel; replay uses the
    // actual Node recovery operation without starting another adapter.
    let mut partial_runs = Vec::new();
    for (expected, cancel_cleanup_failure) in [
        (crate::hub_run_control::CaptureOutcome::Failed, false),
        (crate::hub_run_control::CaptureOutcome::Cancelled, false),
        (crate::hub_run_control::CaptureOutcome::Interrupted, false),
        (crate::hub_run_control::CaptureOutcome::Failed, true),
    ] {
        let created = crate::hub_run_control::create_run(
            owner,
            issued.node_id.clone(),
            capture_recipe.target.clone(),
            capture_recipe.clone(),
            current_unix_time().unwrap(),
        )
        .unwrap();
        let assignment = crate::hub_run_control::assign(owner, &created.run_id).unwrap();
        let checkpoint = crate::hub_run_control::prepare_node_planning_result(
            &node_config,
            &policy_path,
            &assignment,
            &node_model,
        )
        .unwrap();
        let plan = checkpoint.result.as_ref().unwrap();
        client
            .report_run_planning_result(crate::protocol::ReportRunPlanningResultRequest {
                protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
                control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
                node_id: issued.node_id.clone(),
                run_id: assignment.run_id.clone(),
                assignment_fingerprint: assignment.assignment_fingerprint.clone(),
                disposition: crate::protocol::RunPlanningDisposition::Accepted as i32,
                reason: crate::protocol::RunPlanningReason::Unspecified as i32,
                plan: Some(crate::hub_run_control::plan_to_proto(plan)),
                product_planning_identity_json: Vec::new(),
            })
            .await
            .unwrap();
        client
            .claim_run_capture(crate::protocol::ClaimRunCaptureRequest {
                protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
                control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
                node_id: issued.node_id.clone(),
                run_id: assignment.run_id.clone(),
                assignment_fingerprint: assignment.assignment_fingerprint.clone(),
            })
            .await
            .unwrap();
        client
            .report_run_capture_lifecycle(crate::protocol::ReportRunCaptureLifecycleRequest {
                protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
                control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
                node_id: issued.node_id.clone(),
                run_id: assignment.run_id.clone(),
                assignment_fingerprint: assignment.assignment_fingerprint.clone(),
                event: crate::protocol::CaptureLifecycleEventV1::BackendReady as i32,
                reason: crate::protocol::CaptureLifecycleReasonV1::Unspecified as i32,
                product_readiness_proof: None,
            })
            .await
            .unwrap();
        let raw = br#"{"protocol_version":2,"message_type":"traceweaver.event","payload":{"event_type":"session_started","sequence":7,"observed_at":"2026-09-15T12:00:00Z","agent_version":"loopback-test","process_id":4242,"executable_path":"fixture"}}"#.to_vec();
        let entry = crate::DurableNodeSpoolEntry {
            node_id: issued.node_id.clone(),
            run_id: assignment.run_id.clone(),
            stream_sequence: 1,
            payload_sha256: tw_core::sha256_hex(&raw),
            collector_message: raw,
        };
        let mut spool =
            crate::managed_capture::open_capture_spool(&node_config, &assignment.run_id).unwrap();
        spool.enqueue(entry.clone()).unwrap();
        crate::submit_sequenced_spool_entry_mtls_client(endpoint.clone(), &transport, &entry)
            .await
            .unwrap();
        let accepted_records =
            service_observer.ingested_records(&issued.node_id, &assignment.run_id);
        assert!(!accepted_records.is_empty());
        let current = crate::hub_run_control::list(owner)
            .unwrap()
            .into_iter()
            .find(|run| run.run_id == assignment.run_id)
            .unwrap();
        if expected == crate::hub_run_control::CaptureOutcome::Interrupted {
            // Simulate process replacement after an ACK was lost. Reopen and
            // retire the existing spool; do not rerun the target or Sensor.
            drop(spool);
            crate::managed_capture::replay_claimed_capture_spool(
                &mut client,
                &endpoint,
                &transport,
                &node_config,
                &current,
            )
            .await
            .unwrap();
            assert!(
                crate::managed_capture::open_capture_spool(&node_config, &assignment.run_id)
                    .unwrap()
                    .entries()
                    .is_empty()
            );
        } else {
            let cancelled = expected == crate::hub_run_control::CaptureOutcome::Cancelled;
            if cancelled || cancel_cleanup_failure {
                crate::hub_run_control::cancel(owner, &assignment.run_id).unwrap();
            }
            let request = crate::protocol::ReportRunCaptureTerminalRequest {
                protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
                control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
                terminal_version: crate::hub_run_control::TERMINAL_OUTCOME_VERSION,
                node_id: issued.node_id.clone(),
                run_id: assignment.run_id.clone(),
                assignment_fingerprint: assignment.assignment_fingerprint.clone(),
                outcome: if cancelled {
                    crate::protocol::CaptureOutcomeV1::Cancelled as i32
                } else {
                    crate::protocol::CaptureOutcomeV1::Failed as i32
                },
                classification: if cancel_cleanup_failure {
                    crate::protocol::CaptureFailureClassV1::Cleanup as i32
                } else if cancelled {
                    crate::protocol::CaptureFailureClassV1::Cancellation as i32
                } else {
                    crate::protocol::CaptureFailureClassV1::Runtime as i32
                },
                source: if cancel_cleanup_failure {
                    crate::protocol::CaptureFailureSourceV1::Target as i32
                } else if cancelled {
                    crate::protocol::CaptureFailureSourceV1::Cancellation as i32
                } else {
                    crate::protocol::CaptureFailureSourceV1::NodeAdapter as i32
                },
                reported_at_unix: current_unix_time().unwrap(),
                accepted_evidence: false,
                backend_ready: true,
                has_final_sequence: true,
                final_sequence: 1,
                delivery_drained: true,
                cleanup_confirmed: !cancel_cleanup_failure,
                diagnostics: PRIVATE_TERMINAL_DIAGNOSTIC.into(),
                product_capture_proof: None,
            };
            client
                .report_run_capture_terminal(request.clone())
                .await
                .unwrap();
            client.report_run_capture_terminal(request).await.unwrap();
            // Even with terminal execution, the exact prior accepted item may
            // be replayed and ACKed without authorizing a forward suffix.
            crate::flush_durable_node_spool_mtls(
                &mut spool,
                endpoint.clone(),
                &transport,
                format!("terminal-replay-{}", assignment.run_id),
            )
            .await
            .unwrap();
            assert!(spool.entries().is_empty());
        }
        let ended = crate::hub_run_control::list(owner)
            .unwrap()
            .into_iter()
            .find(|run| run.run_id == assignment.run_id)
            .unwrap();
        let terminal = ended.terminal_outcome.as_ref().unwrap();
        assert_eq!(terminal.outcome, expected);
        assert!(terminal.accepted_evidence);
        if cancel_cleanup_failure {
            assert_eq!(
                terminal.classification,
                crate::hub_run_control::CaptureFailureClass::Cleanup
            );
            assert_eq!(
                terminal.source,
                crate::hub_run_control::CaptureFailureSource::Target
            );
            assert!(!terminal.cleanup_confirmed);
        }
        assert_eq!(
            service_observer.ingested_records(&issued.node_id, &assignment.run_id),
            accepted_records
        );
        let suffix = crate::DurableNodeSpoolEntry {
            stream_sequence: 2,
            ..entry.clone()
        };
        assert_eq!(
            crate::submit_sequenced_spool_entry_mtls_client(endpoint.clone(), &transport, &suffix)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );
        assert_eq!(
            crate::submit_sequenced_spool_entry_mtls_client(endpoint.clone(), &transport, &entry)
                .await
                .unwrap()
                .result,
            crate::DeliveryResult::Duplicate as i32
        );
        partial_runs.push((assignment.run_id, expected, accepted_records));
    }

    // A real supervised fake bridge fails only after the production Hub has
    // accepted evidence. Synchronize via test-only files, not timing luck or a
    // mocked delivery layer; never execute the allowlisted target fixture.
    let failed_bridge_created = crate::hub_run_control::create_run(
        owner,
        issued.node_id.clone(),
        capture_recipe.target.clone(),
        capture_recipe.clone(),
        current_unix_time().unwrap(),
    )
    .unwrap();
    let failed_bridge_assignment =
        crate::hub_run_control::assign(owner, &failed_bridge_created.run_id).unwrap();
    let failed_bridge_checkpoint = crate::hub_run_control::prepare_node_planning_result(
        &node_config,
        &policy_path,
        &failed_bridge_assignment,
        &node_model,
    )
    .unwrap();
    let failed_bridge_plan = failed_bridge_checkpoint.result.as_ref().unwrap();
    client
        .report_run_planning_result(crate::protocol::ReportRunPlanningResultRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: failed_bridge_assignment.run_id.clone(),
            assignment_fingerprint: failed_bridge_assignment.assignment_fingerprint.clone(),
            disposition: crate::protocol::RunPlanningDisposition::Accepted as i32,
            reason: crate::protocol::RunPlanningReason::Unspecified as i32,
            plan: Some(crate::hub_run_control::plan_to_proto(failed_bridge_plan)),
            product_planning_identity_json: Vec::new(),
        })
        .await
        .unwrap();
    client
        .claim_run_capture(crate::protocol::ClaimRunCaptureRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: failed_bridge_assignment.run_id.clone(),
            assignment_fingerprint: failed_bridge_assignment.assignment_fingerprint.clone(),
        })
        .await
        .unwrap();
    let failed_bridge_assignment = crate::hub_run_control::list(owner)
        .unwrap()
        .into_iter()
        .find(|run| run.run_id == failed_bridge_assignment.run_id)
        .unwrap();
    let failure_mode = policy.python.with_extension("fail-after-records");
    let accepted_marker = policy.python.with_extension("accepted");
    fs::write(&failure_mode, b"controlled failure").unwrap();
    let observer = service_observer.clone();
    let failure_node = issued.node_id.clone();
    let failure_run = failed_bridge_assignment.run_id.clone();
    let monitor_marker = accepted_marker.clone();
    let monitor = tokio::spawn(async move {
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            while observer
                .ingested_records(&failure_node, &failure_run)
                .is_empty()
            {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            fs::write(monitor_marker, b"accepted").unwrap();
        })
        .await
        .expect("bridge failure fixture never delivered its accepted prefix");
    });
    let mut failed_bridge_spool =
        crate::managed_capture::open_capture_spool(&node_config, &failed_bridge_assignment.run_id)
            .unwrap();
    assert!(crate::managed_capture::execute_claimed_capture(
        &mut client,
        crate::managed_capture::ClaimedCaptureExecution {
            endpoint: &endpoint,
            transport: &transport,
            node: &node_config,
            assignment: &failed_bridge_assignment,
            plan: failed_bridge_plan,
            policy: &policy,
        },
        &mut failed_bridge_spool,
    )
    .await
    .is_err());
    monitor.await.unwrap();
    fs::remove_file(failure_mode).unwrap();
    fs::remove_file(accepted_marker).unwrap();
    let failed_bridge_run = crate::hub_run_control::list(owner)
        .unwrap()
        .into_iter()
        .find(|run| run.run_id == failed_bridge_assignment.run_id)
        .unwrap();
    let failure = failed_bridge_run.terminal_outcome.as_ref().unwrap();
    assert_eq!(
        failure.outcome,
        crate::hub_run_control::CaptureOutcome::Failed
    );
    assert_eq!(
        failure.classification,
        crate::hub_run_control::CaptureFailureClass::Runtime
    );
    assert_eq!(
        failure.source,
        crate::hub_run_control::CaptureFailureSource::NodeAdapter
    );
    assert!(failure.accepted_evidence);
    let failed_bridge_records =
        service_observer.ingested_records(&issued.node_id, &failed_bridge_run.run_id);
    assert!(!failed_bridge_records.is_empty());
    partial_runs.push((
        failed_bridge_run.run_id,
        failure.outcome,
        failed_bridge_records,
    ));

    // Exercise constructor failure and spool refusal through the same Node
    // executor, rather than testing only a manually supplied terminal report.
    let mut empty_failure_runs = Vec::new();
    for missing_python in [true, false] {
        let created = crate::hub_run_control::create_run(
            owner,
            issued.node_id.clone(),
            capture_recipe.target.clone(),
            capture_recipe.clone(),
            current_unix_time().unwrap(),
        )
        .unwrap();
        let assignment = crate::hub_run_control::assign(owner, &created.run_id).unwrap();
        let checkpoint = crate::hub_run_control::prepare_node_planning_result(
            &node_config,
            &policy_path,
            &assignment,
            &node_model,
        )
        .unwrap();
        let plan = checkpoint.result.as_ref().unwrap();
        client
            .report_run_planning_result(crate::protocol::ReportRunPlanningResultRequest {
                protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
                control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
                node_id: issued.node_id.clone(),
                run_id: assignment.run_id.clone(),
                assignment_fingerprint: assignment.assignment_fingerprint.clone(),
                disposition: crate::protocol::RunPlanningDisposition::Accepted as i32,
                reason: crate::protocol::RunPlanningReason::Unspecified as i32,
                plan: Some(crate::hub_run_control::plan_to_proto(plan)),
                product_planning_identity_json: Vec::new(),
            })
            .await
            .unwrap();
        client
            .claim_run_capture(crate::protocol::ClaimRunCaptureRequest {
                protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
                control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
                node_id: issued.node_id.clone(),
                run_id: assignment.run_id.clone(),
                assignment_fingerprint: assignment.assignment_fingerprint.clone(),
            })
            .await
            .unwrap();
        let assignment = crate::hub_run_control::list(owner)
            .unwrap()
            .into_iter()
            .find(|run| run.run_id == assignment.run_id)
            .unwrap();
        let mut spool = if missing_python {
            crate::managed_capture::open_capture_spool(&node_config, &assignment.run_id).unwrap()
        } else {
            crate::DurableNodeSpool::open(
                root.join("bounded-spool-refusal"),
                crate::DurableNodeSpoolLimits {
                    max_bytes: 1,
                    max_entries: 1,
                    max_entry_bytes: 1,
                },
            )
            .unwrap()
        };
        let unavailable_python = policy.python.with_extension("temporarily-unavailable");
        if missing_python {
            fs::rename(&policy.python, &unavailable_python).unwrap();
        }
        let result = crate::managed_capture::execute_claimed_capture(
            &mut client,
            crate::managed_capture::ClaimedCaptureExecution {
                endpoint: &endpoint,
                transport: &transport,
                node: &node_config,
                assignment: &assignment,
                plan,
                policy: &policy,
            },
            &mut spool,
        )
        .await;
        if missing_python {
            fs::rename(unavailable_python, &policy.python).unwrap();
        }
        assert!(result.is_err());
        crate::managed_capture::mark_claimed_capture_failure(
            &mut client,
            &issued.node_id,
            &assignment,
        )
        .await
        .unwrap();
        let record = crate::hub_run_control::list(owner)
            .unwrap()
            .into_iter()
            .find(|run| run.run_id == assignment.run_id)
            .unwrap();
        let terminal = record.terminal_outcome.as_ref().unwrap();
        assert_eq!(
            terminal.outcome,
            crate::hub_run_control::CaptureOutcome::Failed
        );
        let (class, source) = if missing_python {
            (
                crate::hub_run_control::CaptureFailureClass::Startup,
                crate::hub_run_control::CaptureFailureSource::NodeAdapter,
            )
        } else {
            (
                crate::hub_run_control::CaptureFailureClass::Spool,
                crate::hub_run_control::CaptureFailureSource::NodeSpool,
            )
        };
        assert_eq!(terminal.classification, class);
        assert_eq!(terminal.source, source);
        assert!(!terminal.accepted_evidence);
        assert!(spool.entries().is_empty());
        assert!(service_observer
            .ingested_records(&issued.node_id, &assignment.run_id)
            .is_empty());
        empty_failure_runs.push((assignment.run_id, class, source));
    }

    // A known post-claim input mismatch must report failure instead of
    // leaving the durable Run permanently in CaptureStarting.
    let failed_created = crate::hub_run_control::create_run(
        owner,
        issued.node_id.clone(),
        capture_recipe.target.clone(),
        capture_recipe.clone(),
        current_unix_time().unwrap(),
    )
    .unwrap();
    let failed_assignment = crate::hub_run_control::assign(owner, &failed_created.run_id).unwrap();
    let failed_checkpoint = crate::hub_run_control::prepare_node_planning_result(
        &node_config,
        &policy_path,
        &failed_assignment,
        &node_model,
    )
    .unwrap();
    let failed_plan = failed_checkpoint.result.as_ref().unwrap().clone();
    client
        .report_run_planning_result(crate::protocol::ReportRunPlanningResultRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: failed_assignment.run_id.clone(),
            assignment_fingerprint: failed_assignment.assignment_fingerprint.clone(),
            disposition: crate::protocol::RunPlanningDisposition::Accepted as i32,
            reason: crate::protocol::RunPlanningReason::Unspecified as i32,
            plan: Some(crate::hub_run_control::plan_to_proto(&failed_plan)),
            product_planning_identity_json: Vec::new(),
        })
        .await
        .unwrap();
    client
        .claim_run_capture(crate::protocol::ClaimRunCaptureRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: failed_assignment.run_id.clone(),
            assignment_fingerprint: failed_assignment.assignment_fingerprint.clone(),
        })
        .await
        .unwrap();
    let failed_assignment = crate::hub_run_control::list(owner)
        .unwrap()
        .into_iter()
        .find(|run| run.run_id == failed_assignment.run_id)
        .unwrap();
    let mut mismatched_plan = failed_plan;
    mismatched_plan.timeout_seconds -= 1;
    let mut failed_spool =
        crate::managed_capture::open_capture_spool(&node_config, &failed_assignment.run_id)
            .unwrap();
    assert!(crate::managed_capture::execute_claimed_capture(
        &mut client,
        crate::managed_capture::ClaimedCaptureExecution {
            endpoint: &endpoint,
            transport: &transport,
            node: &node_config,
            assignment: &failed_assignment,
            plan: &mismatched_plan,
            policy: &policy,
        },
        &mut failed_spool,
    )
    .await
    .is_err());
    crate::managed_capture::mark_claimed_capture_failure(
        &mut client,
        &issued.node_id,
        &failed_assignment,
    )
    .await
    .unwrap();
    let input_failure = crate::hub_run_control::list(owner)
        .unwrap()
        .into_iter()
        .find(|run| run.run_id == failed_assignment.run_id)
        .unwrap();
    assert_eq!(input_failure.status, crate::HubRunState::CaptureFailed);
    let input_outcome = input_failure.terminal_outcome.as_ref().unwrap();
    assert_eq!(
        input_outcome.classification,
        crate::hub_run_control::CaptureFailureClass::Protocol
    );
    assert_eq!(
        input_outcome.source,
        crate::hub_run_control::CaptureFailureSource::NodeAdapter
    );
    // A malformed collector frame is a Hub-owned ingestion failure. It must
    // not advance the accepted cursor and this failed probe is never reused
    // for a later capture Run or the independently failed input-mismatch Run.
    let ingestion_created = crate::hub_run_control::create_run(
        owner,
        issued.node_id.clone(),
        capture_recipe.target.clone(),
        capture_recipe.clone(),
        current_unix_time().unwrap(),
    )
    .unwrap();
    let failed_assignment =
        crate::hub_run_control::assign(owner, &ingestion_created.run_id).unwrap();
    let checkpoint = crate::hub_run_control::prepare_node_planning_result(
        &node_config,
        &policy_path,
        &failed_assignment,
        &node_model,
    )
    .unwrap();
    client
        .report_run_planning_result(crate::protocol::ReportRunPlanningResultRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: failed_assignment.run_id.clone(),
            assignment_fingerprint: failed_assignment.assignment_fingerprint.clone(),
            disposition: crate::protocol::RunPlanningDisposition::Accepted as i32,
            reason: crate::protocol::RunPlanningReason::Unspecified as i32,
            plan: Some(crate::hub_run_control::plan_to_proto(
                checkpoint.result.as_ref().unwrap(),
            )),
            product_planning_identity_json: Vec::new(),
        })
        .await
        .unwrap();
    client
        .claim_run_capture(crate::protocol::ClaimRunCaptureRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: failed_assignment.run_id.clone(),
            assignment_fingerprint: failed_assignment.assignment_fingerprint.clone(),
        })
        .await
        .unwrap();
    let malformed = crate::DurableNodeSpoolEntry {
        node_id: issued.node_id.clone(),
        run_id: failed_assignment.run_id.clone(),
        stream_sequence: 1,
        payload_sha256: tw_core::sha256_hex(b"{\"malformed\":true}"),
        collector_message: b"{\"malformed\":true}".to_vec(),
    };
    let malformed_error =
        crate::submit_sequenced_spool_entry_mtls_client(endpoint.clone(), &transport, &malformed)
            .await
            .unwrap_err();
    assert_eq!(malformed_error.code(), tonic::Code::InvalidArgument);
    assert_eq!(
        service_observer
            .transport_runs
            .lock()
            .unwrap()
            .get(&(issued.node_id.clone(), failed_assignment.run_id.clone()))
            .unwrap()
            .last_contiguous_sequence,
        0
    );
    assert!(service_observer
        .ingested_records(&issued.node_id, &failed_assignment.run_id)
        .is_empty());
    let ingestion_failure = crate::hub_run_control::list(owner)
        .unwrap()
        .into_iter()
        .find(|run| run.run_id == failed_assignment.run_id)
        .unwrap();
    let outcome = ingestion_failure.terminal_outcome.as_ref().unwrap();
    assert_eq!(
        outcome.outcome,
        crate::hub_run_control::CaptureOutcome::Failed
    );
    assert_eq!(
        outcome.classification,
        crate::hub_run_control::CaptureFailureClass::Ingestion
    );
    assert_eq!(
        outcome.source,
        crate::hub_run_control::CaptureFailureSource::HubIngestion
    );
    assert!(!outcome.accepted_evidence);
    crate::managed_capture::mark_claimed_capture_failure(
        &mut client,
        &issued.node_id,
        &failed_assignment,
    )
    .await
    .unwrap();
    assert_eq!(
        crate::hub_run_control::list(owner)
            .unwrap()
            .into_iter()
            .find(|run| run.run_id == failed_assignment.run_id)
            .unwrap()
            .status,
        crate::HubRunState::CaptureFailed
    );
    // An exact retry after the Node loses its ACK is acknowledged without
    // duplicating the runtime observation or its malformed-input diagnostic.
    let first_frame = br#"{"protocol_version":2,"message_type":"traceweaver.event","payload":{"event_type":"session_started","sequence":7,"observed_at":"2026-09-15T12:00:00Z","agent_version":"loopback-test","process_id":4242,"executable_path":"fixture"}}"#.to_vec();
    let first_entry = crate::DurableNodeSpoolEntry {
        node_id: issued.node_id.clone(),
        run_id: capture_assignment.run_id.clone(),
        stream_sequence: 1,
        payload_sha256: tw_core::sha256_hex(&first_frame),
        collector_message: first_frame,
    };
    let before_duplicate = ingested.len();
    let duplicate =
        crate::submit_sequenced_spool_entry_mtls_client(endpoint.clone(), &transport, &first_entry)
            .await
            .unwrap();
    assert_eq!(duplicate.result, crate::DeliveryResult::Duplicate as i32);
    assert_eq!(
        service_observer
            .ingested_records(&issued.node_id, &capture_assignment.run_id)
            .len(),
        before_duplicate
    );
    let conflict = crate::submit_sequenced_spool_entry_mtls_client(
        endpoint.clone(),
        &transport,
        &crate::DurableNodeSpoolEntry {
            payload_sha256: tw_core::sha256_hex(b"different raw collector payload"),
            collector_message: b"different raw collector payload".to_vec(),
            ..first_entry.clone()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(conflict.code(), tonic::Code::AlreadyExists);
    assert_eq!(
        service_observer
            .ingested_records(&issued.node_id, &capture_assignment.run_id)
            .len(),
        before_duplicate
    );

    // A completed managed capture still acknowledges exact prior deliveries,
    // but must not ingest a previously unseen suffix.
    let cursor_before_suffix = service_observer
        .transport_runs
        .lock()
        .unwrap()
        .get(&(issued.node_id.clone(), capture_assignment.run_id.clone()))
        .unwrap()
        .last_contiguous_sequence;
    let suffix = crate::DurableNodeSpoolEntry {
        node_id: issued.node_id.clone(),
        run_id: capture_assignment.run_id.clone(),
        stream_sequence: cursor_before_suffix + 1,
        payload_sha256: tw_core::sha256_hex(&[0x7f]),
        collector_message: vec![0x7f],
    };
    let records_before_suffix = service_observer
        .ingested_records(&issued.node_id, &capture_assignment.run_id)
        .len();
    let suffix_error =
        crate::submit_sequenced_spool_entry_mtls_client(endpoint.clone(), &transport, &suffix)
            .await
            .unwrap_err();
    assert_eq!(suffix_error.code(), tonic::Code::FailedPrecondition);
    assert_eq!(
        service_observer
            .transport_runs
            .lock()
            .unwrap()
            .get(&(issued.node_id.clone(), capture_assignment.run_id.clone()))
            .unwrap()
            .last_contiguous_sequence,
        cursor_before_suffix
    );
    assert_eq!(
        service_observer
            .ingested_records(&issued.node_id, &capture_assignment.run_id)
            .len(),
        records_before_suffix
    );

    // A completed execution cannot be rewritten as interrupted by a late
    // lifecycle report. Delivery retries remain independent of terminal truth.
    let interrupted = client
        .report_run_capture_lifecycle(crate::protocol::ReportRunCaptureLifecycleRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: capture_assignment.run_id.clone(),
            assignment_fingerprint: capture_assignment.assignment_fingerprint.clone(),
            event: crate::protocol::CaptureLifecycleEventV1::Interrupted as i32,
            reason: crate::protocol::CaptureLifecycleReasonV1::ProcessRestart as i32,
            product_readiness_proof: None,
        })
        .await
        .unwrap_err();
    assert_eq!(interrupted.code(), tonic::Code::FailedPrecondition);
    let interrupted_duplicate =
        crate::submit_sequenced_spool_entry_mtls_client(endpoint.clone(), &transport, &first_entry)
            .await
            .unwrap();
    assert_eq!(
        interrupted_duplicate.result,
        crate::DeliveryResult::Duplicate as i32
    );
    let interrupted_suffix = crate::DurableNodeSpoolEntry {
        node_id: issued.node_id.clone(),
        run_id: capture_assignment.run_id.clone(),
        stream_sequence: cursor_before_suffix + 1,
        payload_sha256: tw_core::sha256_hex(&[0x7e]),
        collector_message: vec![0x7e],
    };
    assert_eq!(
        crate::submit_sequenced_spool_entry_mtls_client(
            endpoint.clone(),
            &transport,
            &interrupted_suffix,
        )
        .await
        .unwrap_err()
        .code(),
        tonic::Code::FailedPrecondition
    );
    assert_eq!(
        service_observer
            .transport_runs
            .lock()
            .unwrap()
            .get(&(issued.node_id.clone(), capture_assignment.run_id.clone()))
            .unwrap()
            .last_contiguous_sequence,
        cursor_before_suffix
    );
    assert_eq!(
        service_observer
            .ingested_records(&issued.node_id, &capture_assignment.run_id)
            .len(),
        records_before_suffix
    );

    // Retry and restart semantics use a separate still-capturing Run. The
    // already-ended capture above remains sealed against any new suffix.
    let delivery_created = crate::hub_run_control::create_run(
        owner,
        issued.node_id.clone(),
        capture_recipe.target.clone(),
        capture_recipe.clone(),
        current_unix_time().unwrap(),
    )
    .unwrap();
    let delivery_assignment =
        crate::hub_run_control::assign(owner, &delivery_created.run_id).unwrap();
    let delivery_checkpoint = crate::hub_run_control::prepare_node_planning_result(
        &node_config,
        &policy_path,
        &delivery_assignment,
        &node_model,
    )
    .unwrap();
    let delivery_plan = delivery_checkpoint.result.as_ref().unwrap();
    client
        .report_run_planning_result(crate::protocol::ReportRunPlanningResultRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: delivery_assignment.run_id.clone(),
            assignment_fingerprint: delivery_assignment.assignment_fingerprint.clone(),
            disposition: crate::protocol::RunPlanningDisposition::Accepted as i32,
            reason: crate::protocol::RunPlanningReason::Unspecified as i32,
            plan: Some(crate::hub_run_control::plan_to_proto(delivery_plan)),
            product_planning_identity_json: Vec::new(),
        })
        .await
        .unwrap();
    client
        .claim_run_capture(crate::protocol::ClaimRunCaptureRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: delivery_assignment.run_id.clone(),
            assignment_fingerprint: delivery_assignment.assignment_fingerprint.clone(),
        })
        .await
        .unwrap();
    client
        .report_run_capture_lifecycle(crate::protocol::ReportRunCaptureLifecycleRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: delivery_assignment.run_id.clone(),
            assignment_fingerprint: delivery_assignment.assignment_fingerprint.clone(),
            event: crate::protocol::CaptureLifecycleEventV1::BackendReady as i32,
            reason: crate::protocol::CaptureLifecycleReasonV1::Unspecified as i32,
            product_readiness_proof: None,
        })
        .await
        .unwrap();
    let delivery_assignment = crate::hub_run_control::list(owner)
        .unwrap()
        .into_iter()
        .find(|run| run.run_id == delivery_assignment.run_id)
        .unwrap();
    let mut delivery_spool =
        crate::managed_capture::open_capture_spool(&node_config, &delivery_assignment.run_id)
            .unwrap();

    // Simulate an ACK lost after the Hub committed stream seq 1. Reconnect
    // through the existing resume path and retire the exact durable entry without reingestion.
    let lost_ack_frame = serde_json::to_vec(&serde_json::json!({
        "protocol_version": 2,
        "message_type": "traceweaver.event",
        "payload": {
            "event_type": "session_started",
            "sequence": 8,
            "observed_at": "2026-09-15T12:00:01Z",
            "agent_version": "loopback-test",
            "process_id": 4243,
            "executable_path": "fixture"
        }
    }))
    .unwrap();
    let lost_ack_entry = crate::DurableNodeSpoolEntry {
        node_id: issued.node_id.clone(),
        run_id: delivery_assignment.run_id.clone(),
        stream_sequence: 1,
        payload_sha256: tw_core::sha256_hex(&lost_ack_frame),
        collector_message: lost_ack_frame,
    };
    delivery_spool.enqueue(lost_ack_entry.clone()).unwrap();
    let sent_without_ack = crate::submit_sequenced_spool_entry_mtls_client(
        endpoint.clone(),
        &transport,
        &lost_ack_entry,
    )
    .await
    .unwrap();
    assert_eq!(sent_without_ack.accepted_messages, 1);
    crate::flush_durable_node_spool_mtls(
        &mut delivery_spool,
        endpoint.clone(),
        &transport,
        "capture-after-lost-ack".into(),
    )
    .await
    .unwrap();
    assert!(delivery_spool.entries().is_empty());
    let unacked_frame = serde_json::to_vec(&serde_json::json!({
        "protocol_version": 2,
        "message_type": "traceweaver.event",
        "payload": {
            "event_type": "session_ended",
            "sequence": 9,
            "observed_at": "2026-09-15T12:00:02Z",
            "agent_version": "loopback-test",
            "process_id": 4243,
            "reason": "fixture complete"
        }
    }))
    .unwrap();
    let unacked_after_restart = crate::DurableNodeSpoolEntry {
        node_id: issued.node_id.clone(),
        run_id: delivery_assignment.run_id.clone(),
        stream_sequence: 2,
        payload_sha256: tw_core::sha256_hex(&unacked_frame),
        collector_message: unacked_frame,
    };
    delivery_spool
        .enqueue(unacked_after_restart.clone())
        .unwrap();
    crate::submit_sequenced_spool_entry_mtls_client(
        endpoint.clone(),
        &transport,
        &unacked_after_restart,
    )
    .await
    .unwrap();
    assert_eq!(delivery_spool.entries().len(), 1);

    // A claimed Run whose managed evidence extension is lost must recover as
    // interrupted, not as a fresh stream or ownerless legacy delivery row.
    let missing_session_created = crate::hub_run_control::create_run(
        owner,
        issued.node_id.clone(),
        capture_recipe.target.clone(),
        capture_recipe.clone(),
        current_unix_time().unwrap(),
    )
    .unwrap();
    let missing_session_assignment =
        crate::hub_run_control::assign(owner, &missing_session_created.run_id).unwrap();
    let missing_session_checkpoint = crate::hub_run_control::prepare_node_planning_result(
        &node_config,
        &policy_path,
        &missing_session_assignment,
        &node_model,
    )
    .unwrap();
    let missing_session_plan = missing_session_checkpoint.result.unwrap();
    client
        .report_run_planning_result(crate::protocol::ReportRunPlanningResultRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: missing_session_assignment.run_id.clone(),
            assignment_fingerprint: missing_session_assignment.assignment_fingerprint.clone(),
            disposition: crate::protocol::RunPlanningDisposition::Accepted as i32,
            reason: crate::protocol::RunPlanningReason::Unspecified as i32,
            plan: Some(crate::hub_run_control::plan_to_proto(&missing_session_plan)),
            product_planning_identity_json: Vec::new(),
        })
        .await
        .unwrap();
    client
        .claim_run_capture(crate::protocol::ClaimRunCaptureRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            control_version: crate::hub_run_control::RUN_CONTROL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: missing_session_assignment.run_id.clone(),
            assignment_fingerprint: missing_session_assignment.assignment_fingerprint.clone(),
        })
        .await
        .unwrap();
    let missing_key = (
        issued.node_id.clone(),
        missing_session_assignment.run_id.clone(),
    );
    {
        let mut runs = service_observer.transport_runs.lock().unwrap();
        assert!(runs.remove(&missing_key).is_some());
        service_observer
            .ingestion_sessions
            .lock()
            .unwrap()
            .remove(&missing_key);
        service_observer
            .persist_managed_candidate(&runs, owner.hub_id())
            .unwrap();
    }
    let records_before_hub_restart =
        service_observer.ingested_records(&issued.node_id, &delivery_assignment.run_id);
    assert_eq!(records_before_hub_restart.len(), 2);

    // Finalization consumes the canonical accepted state, not Node-local output
    // or a newly supplied manifest. It must not alter execution truth.
    assert!(service_observer
        .finalize_managed_run("another-node", &capture_assignment.run_id)
        .is_err());
    assert!(service_observer
        .finalize_managed_run(&issued.node_id, "unknown-managed-run")
        .is_err());
    assert!(service_observer
        .finalize_managed_run(&issued.node_id, &delivery_assignment.run_id)
        .is_err());
    assert!(service_observer
        .finalize_managed_run(&issued.node_id, &missing_session_assignment.run_id)
        .is_err());
    let outcomes_before_finalization = fs::read(&store_path).unwrap();
    let conflict_run = &partial_runs[0].0;
    let conflict_directory = delivery_root.join(&issued.node_id).join(conflict_run);
    let conflicting_manifest = tw_core::RunManifest::new(
        conflict_run.clone(),
        "different immutable publication input".into(),
        "fixture".into(),
        "0".repeat(64),
    );
    crate::persist_run(
        &conflict_directory,
        &partial_runs[0].2,
        conflicting_manifest,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            conflict_directory.parent().unwrap(),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::set_permissions(&conflict_directory, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let conflict_identity = tw_core::TraceBundle::load_with_content_identity(&conflict_directory)
        .unwrap()
        .1;
    assert!(service_observer
        .finalize_managed_run(&issued.node_id, conflict_run)
        .is_err());
    assert_eq!(
        tw_core::TraceBundle::load_with_content_identity(&conflict_directory)
            .unwrap()
            .1,
        conflict_identity,
        "conflicting publication must never be overwritten"
    );
    assert_eq!(fs::read(&store_path).unwrap(), outcomes_before_finalization);
    fs::rename(&conflict_directory, root.join("conflicting-publication")).unwrap();
    let mut finalized_runs = Vec::new();
    for (run_id, expected, records) in std::iter::once((
        capture_assignment.run_id.clone(),
        crate::hub_run_control::CaptureOutcome::Succeeded,
        ingested.clone(),
    ))
    .chain(partial_runs.iter().cloned())
    {
        let result = service_observer
            .finalize_managed_run(&issued.node_id, &run_id)
            .expect("terminal authorized accepted evidence should finalize");
        let completed = expected == crate::hub_run_control::CaptureOutcome::Succeeded;
        let identity = assert_finalized_replay(&result.bundle_directory, &records, completed);
        assert_eq!(identity, result.content_identity);
        assert_eq!(result.manifest.run_id, run_id);
        let provenance = serde_json::to_value(&result.manifest).unwrap();
        assert_eq!(provenance["managed_capture"]["node_id"], issued.node_id);
        assert_eq!(provenance["managed_capture"]["run_id"], run_id);
        assert_eq!(
            provenance["managed_capture"]["terminal_outcome"]["outcome"],
            serde_json::to_value(expected).unwrap()
        );
        let exact = service_observer
            .finalize_managed_run(&issued.node_id, &run_id)
            .unwrap();
        assert_eq!(exact.content_identity, identity);
        assert_eq!(exact.bundle_directory, result.bundle_directory);
        finalized_runs.push((
            run_id,
            identity,
            result.bundle_directory,
            records,
            completed,
        ));
    }
    assert_eq!(fs::read(&store_path).unwrap(), outcomes_before_finalization);
    assert!(std::str::from_utf8(&fs::read(&store_path).unwrap())
        .unwrap()
        .contains(PRIVATE_TERMINAL_DIAGNOSTIC));
    let published_success = finalized_runs[0].2.clone();
    // Existing analyst derivation copies source provenance to a new bundle;
    // it must not mutate or be mistaken for the canonical Hub publication.
    let original_bundle = tw_core::TraceBundle::load(&published_success).unwrap();
    let correlations = tw_core::derive_deterministic_correlations(&original_bundle.records);
    assert!(!correlations.is_empty());
    let mut derived_records = original_bundle.records.clone();
    derived_records.extend(
        correlations
            .into_iter()
            .map(tw_core::TraceRecord::Correlation),
    );
    let derived_directory = root.join("derived-managed-bundle");
    crate::persist_run(
        &derived_directory,
        &derived_records,
        original_bundle.manifest.clone(),
    )
    .unwrap();
    let (derived_bundle, derived_identity) =
        tw_core::TraceBundle::load_with_content_identity(&derived_directory).unwrap();
    assert_eq!(derived_bundle.records, derived_records);
    assert_eq!(
        derived_bundle.manifest.managed_capture,
        original_bundle.manifest.managed_capture
    );
    assert_ne!(derived_identity, finalized_runs[0].1);
    assert_eq!(
        assert_finalized_replay(&published_success, &finalized_runs[0].3, true),
        finalized_runs[0].1
    );
    let checkpoint_directory = published_success
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join(".traceweaver-finalization-v1")
        .join(&issued.node_id)
        .join(&capture_assignment.run_id);
    let checkpoint_path = checkpoint_directory.join("checkpoint.json");
    let staging_path = checkpoint_directory.join("staging");
    let published_checkpoint_bytes = fs::read(&checkpoint_path).unwrap();
    let mut prepared_checkpoint: serde_json::Value =
        serde_json::from_slice(&published_checkpoint_bytes).unwrap();
    prepared_checkpoint["publication"] = serde_json::json!("prepared");
    let prepared_checkpoint_bytes = serde_json::to_vec(&prepared_checkpoint).unwrap();

    // Crash cut after publication but before the Published checkpoint.
    fs::write(&checkpoint_path, &prepared_checkpoint_bytes).unwrap();
    let recovered_publication = service_observer
        .finalize_managed_run(&issued.node_id, &capture_assignment.run_id)
        .unwrap();
    assert_eq!(recovered_publication.content_identity, finalized_runs[0].1);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&fs::read(&checkpoint_path).unwrap()).unwrap()
            ["publication"],
        "published"
    );

    // Crash cut after a validated staging checkpoint but before publication.
    fs::write(&checkpoint_path, &prepared_checkpoint_bytes).unwrap();
    fs::rename(&published_success, &staging_path).unwrap();
    let saved_staged_manifest = fs::read(staging_path.join("manifest.json")).unwrap();
    let mut altered_staged_manifest: serde_json::Value =
        serde_json::from_slice(&saved_staged_manifest).unwrap();
    altered_staged_manifest["modules"] = serde_json::json!([]);
    fs::write(
        staging_path.join("manifest.json"),
        serde_json::to_vec_pretty(&altered_staged_manifest).unwrap(),
    )
    .unwrap();
    let (_, altered_stage_identity) =
        tw_core::TraceBundle::load_with_content_identity(&staging_path).unwrap();
    let mut altered_prepared_checkpoint = prepared_checkpoint.clone();
    altered_prepared_checkpoint["content_identity"] =
        serde_json::to_value(altered_stage_identity).unwrap();
    fs::write(
        &checkpoint_path,
        serde_json::to_vec(&altered_prepared_checkpoint).unwrap(),
    )
    .unwrap();
    assert!(service_observer
        .finalize_managed_run(&issued.node_id, &capture_assignment.run_id)
        .is_err());
    assert!(!published_success.exists());
    fs::write(staging_path.join("manifest.json"), &saved_staged_manifest).unwrap();
    fs::write(&checkpoint_path, &prepared_checkpoint_bytes).unwrap();
    fs::write(staging_path.join("manifest.json"), b"{").unwrap();
    assert!(service_observer
        .finalize_managed_run(&issued.node_id, &capture_assignment.run_id)
        .is_err());
    assert!(!published_success.exists());
    fs::write(staging_path.join("manifest.json"), saved_staged_manifest).unwrap();
    let recovered_staging = service_observer
        .finalize_managed_run(&issued.node_id, &capture_assignment.run_id)
        .unwrap();
    assert_eq!(recovered_staging.content_identity, finalized_runs[0].1);
    assert!(!staging_path.exists());

    // A writer interrupted before its first checkpoint can retry from the
    // authoritative records, never from the incomplete staged bytes.
    let old_checkpoint = root.join("pre-checkpoint-backup");
    let old_publication = root.join("pre-publication-backup");
    fs::rename(&checkpoint_path, &old_checkpoint).unwrap();
    fs::rename(&published_success, &old_publication).unwrap();
    fs::create_dir(&staging_path).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staging_path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(staging_path.join("events.jsonl"), b"{").unwrap();
    let recovered_partial_stage = service_observer
        .finalize_managed_run(&issued.node_id, &capture_assignment.run_id)
        .unwrap();
    assert_eq!(
        recovered_partial_stage.content_identity,
        finalized_runs[0].1
    );
    assert!(!staging_path.exists());

    // Recovery must not recursively delete unknown or linked staging content.
    let unsafe_stage_checkpoint = root.join("unsafe-stage-checkpoint-backup");
    fs::rename(&checkpoint_path, &unsafe_stage_checkpoint).unwrap();
    fs::create_dir(&staging_path).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staging_path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let unknown_stage_entry = staging_path.join("unrecognized-state");
    fs::write(&unknown_stage_entry, b"must remain intact").unwrap();
    assert!(service_observer
        .finalize_managed_run(&issued.node_id, &capture_assignment.run_id)
        .is_err());
    assert_eq!(
        fs::read(&unknown_stage_entry).unwrap(),
        b"must remain intact"
    );
    fs::remove_file(&unknown_stage_entry).unwrap();
    fs::remove_dir(&staging_path).unwrap();
    {
        use std::os::unix::fs::symlink;
        let external_stage = root.join("external-staging-sentinel");
        fs::create_dir(&external_stage).unwrap();
        let sentinel = external_stage.join("events.jsonl");
        fs::write(&sentinel, b"external state must remain intact").unwrap();
        symlink(&external_stage, &staging_path).unwrap();
        assert!(service_observer
            .finalize_managed_run(&issued.node_id, &capture_assignment.run_id)
            .is_err());
        assert_eq!(
            fs::read(&sentinel).unwrap(),
            b"external state must remain intact"
        );
        fs::remove_file(&staging_path).unwrap();
    }
    fs::rename(&unsafe_stage_checkpoint, &checkpoint_path).unwrap();
    assert_eq!(
        assert_finalized_replay(&published_success, &finalized_runs[0].3, true),
        finalized_runs[0].1
    );

    // A Published marker cannot repair missing files or silently republish.
    let missing_publication = root.join("missing-publication-backup");
    fs::rename(&published_success, &missing_publication).unwrap();
    assert!(service_observer
        .finalize_managed_run(&issued.node_id, &capture_assignment.run_id)
        .is_err());
    assert!(!published_success.exists());
    fs::rename(&missing_publication, &published_success).unwrap();

    // A checkpoint itself is untrusted, including versions and bindings.
    for field in [
        "schema_version",
        "node_id",
        "accepted_state_sha256",
        "plan_sha256",
        "terminal_diagnostics_sha256",
    ] {
        let mut corrupt: serde_json::Value =
            serde_json::from_slice(&published_checkpoint_bytes).unwrap();
        corrupt[field] = if field == "schema_version" {
            serde_json::json!(99)
        } else {
            serde_json::json!("conflicting-state")
        };
        fs::write(&checkpoint_path, serde_json::to_vec(&corrupt).unwrap()).unwrap();
        assert!(service_observer
            .finalize_managed_run(&issued.node_id, &capture_assignment.run_id)
            .is_err());
    }
    fs::write(&checkpoint_path, published_checkpoint_bytes).unwrap();
    assert_eq!(
        assert_finalized_replay(&published_success, &finalized_runs[0].3, true),
        finalized_runs[0].1
    );
    let published_bytes = (
        fs::read(published_success.join("manifest.json")).unwrap(),
        fs::read(published_success.join("events.jsonl")).unwrap(),
    );
    let published_manifest = published_success.join("manifest.json");
    let original_permissions = fs::metadata(&published_manifest).unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&published_manifest, fs::Permissions::from_mode(0o600)).unwrap();
    }
    {
        use std::os::unix::fs::symlink;
        let external_manifest = root.join("external-valid-manifest.json");
        fs::rename(&published_manifest, &external_manifest).unwrap();
        symlink(&external_manifest, &published_manifest).unwrap();
        // Matching bytes behind a symlink are still not managed publication.
        assert!(service_observer
            .finalize_managed_run(&issued.node_id, &capture_assignment.run_id)
            .is_err());
        assert_eq!(fs::read(&external_manifest).unwrap(), published_bytes.0);
        fs::remove_file(&published_manifest).unwrap();
        fs::rename(&external_manifest, &published_manifest).unwrap();
    }
    assert!(
        !serde_json::from_slice::<serde_json::Value>(&published_bytes.0).unwrap()["modules"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    for corrupted_field in ["observation_count", "created_at", "modules"] {
        let mut corrupt: serde_json::Value = serde_json::from_slice(&published_bytes.0).unwrap();
        if corrupted_field == "observation_count" {
            corrupt["observation_count"] =
                serde_json::json!(corrupt["observation_count"].as_u64().unwrap() + 1);
        } else if corrupted_field == "modules" {
            corrupt["modules"] = serde_json::json!([]);
        } else {
            // A structurally valid file still cannot replace committed content.
            corrupt["created_at"] = serde_json::json!("different publication time");
        }
        fs::write(
            &published_manifest,
            serde_json::to_vec_pretty(&corrupt).unwrap(),
        )
        .unwrap();
        assert!(service_observer
            .finalize_managed_run(&issued.node_id, &capture_assignment.run_id)
            .is_err());
        if corrupted_field != "observation_count" {
            // Even mutually consistent modified files and checkpoint are not
            // authoritative replacements for immutable Run creation metadata.
            let (_, altered_identity) =
                tw_core::TraceBundle::load_with_content_identity(&published_success).unwrap();
            let original_checkpoint = fs::read(&checkpoint_path).unwrap();
            let mut altered_checkpoint: serde_json::Value =
                serde_json::from_slice(&original_checkpoint).unwrap();
            altered_checkpoint["content_identity"] =
                serde_json::to_value(altered_identity).unwrap();
            fs::write(
                &checkpoint_path,
                serde_json::to_vec(&altered_checkpoint).unwrap(),
            )
            .unwrap();
            assert!(service_observer
                .finalize_managed_run(&issued.node_id, &capture_assignment.run_id)
                .is_err());
            fs::write(&checkpoint_path, original_checkpoint).unwrap();
        }
        fs::write(&published_manifest, &published_bytes.0).unwrap();
    }
    fs::set_permissions(&published_manifest, original_permissions).unwrap();
    assert_eq!(
        assert_finalized_replay(&published_success, &ingested, true),
        finalized_runs[0].1
    );
    let late_suffix = crate::submit_sequenced_spool_entry_mtls_client(
        endpoint.clone(),
        &transport,
        &crate::DurableNodeSpoolEntry {
            stream_sequence: 6,
            ..first_entry.clone()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(late_suffix.code(), tonic::Code::FailedPrecondition);
    let published_retry =
        crate::submit_sequenced_spool_entry_mtls_client(endpoint.clone(), &transport, &first_entry)
            .await
            .unwrap();
    assert_eq!(
        published_retry.result,
        crate::DeliveryResult::Duplicate as i32
    );
    assert_eq!(
        (
            fs::read(published_success.join("manifest.json")).unwrap(),
            fs::read(published_success.join("events.jsonl")).unwrap(),
        ),
        published_bytes
    );

    // Enrollment-only owner contexts must not create an independent evidence
    // writer. The running managed service supplies the canonical context.
    assert!(call_operator(
        config,
        OperatorRequest::RunFinalize {
            run_id: capture_assignment.run_id.clone(),
        },
    )
    .await
    .is_err());
    owner_task.abort();
    let _ = (&mut *owner_task).await;
    *owner_task = tokio::spawn(serve_owner_with_service(
        owner.clone(),
        Some(service_observer.clone()),
    ));
    wait_for_owner_socket(config).await;
    let authoritative_runs = crate::hub_run_control::load(owner).unwrap();
    for (run_id, expected_identity, _, _, expected_completed) in &finalized_runs {
        let stored = authoritative_runs
            .runs
            .iter()
            .find(|run| &run.run_id == run_id)
            .unwrap();
        let review = match call_operator(
            config,
            OperatorRequest::RunShow {
                run_id: run_id.clone(),
            },
        )
        .await
        .unwrap()
        {
            OperatorResponse::RunReview(review) => review,
            _ => panic!("RunShow returned the wrong owner response"),
        };
        assert_eq!(review.run_id, stored.run_id);
        assert_eq!(review.node_id, stored.node_id);
        assert_eq!(review.assignment_fingerprint, stored.assignment_fingerprint);
        assert_eq!(review.control_state, stored.status);
        assert_eq!(
            review.outcome.as_ref().map(|value| value.outcome),
            stored.terminal_outcome.as_ref().map(|value| value.outcome)
        );
        assert_eq!(review.completeness, Some(*expected_completed));
        assert_eq!(
            review.publication.state,
            crate::hub_run_control::PublicationReviewState::Published
        );
        assert_eq!(review.publication.completed, Some(*expected_completed));
        assert_eq!(
            review.publication.content_identity.as_ref(),
            Some(expected_identity)
        );
        assert!(review.capture_request.is_none());
        match &review.planning {
            crate::hub_run_control::RunPlanningReview::Accepted {
                node_capture_capabilities,
                plan,
            } => {
                assert_eq!(Some(plan.as_ref()), stored.plan.as_ref());
                assert_eq!(
                    Some(node_capture_capabilities),
                    stored
                        .accepted_node_model
                        .as_ref()
                        .map(|model| &model.capture_capabilities)
                );
            }
            other => panic!("accepted historical M8 plan was not reviewable: {other:?}"),
        }
        if run_id == &capture_assignment.run_id {
            let checkpoint_path = root
                .join("hub-capture-delivery")
                .join(".traceweaver-finalization-v1")
                .join(&issued.node_id)
                .join(run_id)
                .join("checkpoint.json");
            let canonical_bytes = fs::read(&checkpoint_path).unwrap();
            let canonical: serde_json::Value = serde_json::from_slice(&canonical_bytes).unwrap();
            for field in ["accepted_state_sha256", "accepted_through_sequence"] {
                let mut tampered = canonical.clone();
                if field == "accepted_state_sha256" {
                    let current = tampered[field].as_str().unwrap();
                    tampered[field] = serde_json::json!(if current == "f".repeat(64) {
                        "e".repeat(64)
                    } else {
                        "f".repeat(64)
                    });
                } else {
                    let current = tampered[field].as_u64().unwrap();
                    tampered[field] = serde_json::json!(current + 1);
                }
                let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
                fs::write(&checkpoint_path, &tampered_bytes).unwrap();
                let error = match call_operator(
                    config,
                    OperatorRequest::RunShow {
                        run_id: run_id.clone(),
                    },
                )
                .await
                {
                    Err(error) => error,
                    Ok(_) => panic!("tampered canonical receipt was accepted"),
                };
                assert_eq!(error, "managed publication receipt is unavailable");
                assert_eq!(fs::read(&checkpoint_path).unwrap(), tampered_bytes);
                fs::write(&checkpoint_path, &canonical_bytes).unwrap();
            }
        }
    }
    match call_operator(
        config,
        OperatorRequest::RunFinalize {
            run_id: capture_assignment.run_id.clone(),
        },
    )
    .await
    .unwrap()
    {
        OperatorResponse::Finalized(receipt) => {
            assert_eq!(receipt.node_id, issued.node_id);
            assert_eq!(receipt.run_id, capture_assignment.run_id);
            assert_eq!(receipt.content_identity, finalized_runs[0].1);
            assert!(receipt.completed);
        }
        _ => panic!("finalization returned the wrong owner response"),
    }
    // Release the service context before reopening the durable root; retain
    // the original owner for the remaining enrollment-control checks.
    owner_task.abort();
    let _ = (&mut *owner_task).await;
    *owner_task = tokio::spawn(serve_owner(owner.clone()));
    wait_for_owner_socket(config).await;

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use crate::managed_capture::replay_claimed_capture_spool_with_hooks;

        let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let source_bridge = repository.join("integrations/frida/bridge.py");
        let source_sensor = repository.join("integrations/frida/agent/traceweaver-agent.js");
        let trusted_assets = root.join("trusted-product-assets");
        let frida_assets = trusted_assets.join("integrations/frida");
        let sensor_assets = frida_assets.join("agent");
        fs::create_dir_all(&sensor_assets).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for directory in [
                &trusted_assets,
                &trusted_assets.join("integrations"),
                &frida_assets,
                &sensor_assets,
            ] {
                fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        let bridge_path = frida_assets.join("bridge.py");
        let sensor_path = sensor_assets.join("traceweaver-agent.js");
        fs::copy(source_bridge, &bridge_path).unwrap();
        fs::copy(source_sensor, &sensor_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bridge_path, fs::Permissions::from_mode(0o600)).unwrap();
            fs::set_permissions(&sensor_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let product_policy_path = crate::hub_run_control::create_node_product_runtime_policy(
            &node_config,
            fake_python.clone(),
            bridge_path,
            sensor_path,
        )
        .unwrap();
        let smoke_source = repository.join("integrations/frida/product_smoke_target.c");
        let smoke_target = root.join("managed-replay-smoke-target");
        let build = std::process::Command::new("cc")
            .args(["-rdynamic", "-Wl,--hash-style=both", "-fPIE", "-pie"])
            .arg(&smoke_source)
            .args(["-ldl", "-o"])
            .arg(&smoke_target)
            .output()
            .unwrap();
        assert!(
            build.status.success(),
            "benign product replay fixture compilation failed: {}",
            String::from_utf8_lossy(&build.stderr)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&smoke_target, fs::Permissions::from_mode(0o700)).unwrap();
        }

        // These replay-only assignments never start the product adapter, so
        // they remain pre-readiness and cannot claim an accepted Sensor epoch
        // or target cleanup proof. Replay still exercises the durable suffix
        // ACK and Interrupted cursor through the real mTLS Hub.
        let pending = create_product_replay_assignment(
            owner,
            &mut client,
            &node_config,
            &product_policy_path,
            &node_model,
            &smoke_target,
            crate::HubRunState::CaptureStarting,
        )
        .await;
        let pending_spool =
            enqueue_product_replay_pair(&endpoint, &transport, &node_config, &pending).await;
        drop(pending_spool);
        crate::managed_capture::replay_claimed_capture_spool(
            &mut client,
            &endpoint,
            &transport,
            &node_config,
            &pending,
        )
        .await
        .unwrap();
        let replayed = crate::hub_run_control::list(owner)
            .unwrap()
            .into_iter()
            .find(|run| run.run_id == pending.run_id)
            .unwrap();
        let interrupted = replayed.terminal_outcome.as_ref().unwrap();
        assert_eq!(replayed.status, crate::HubRunState::CaptureInterrupted);
        assert_eq!(
            interrupted.outcome,
            crate::hub_run_control::CaptureOutcome::Interrupted
        );
        assert!(!interrupted.backend_ready);
        assert!(!interrupted.cleanup_confirmed);
        assert_eq!(interrupted.final_sequence, Some(2));
        assert!(interrupted.delivery_drained);
        assert_eq!(
            interrupted.diagnostics,
            "product capture process was interrupted; retained delivery was replayed and capture was not relaunched; target exit status remains unproven"
        );
        assert_eq!(
            service_observer
                .ingested_records(&issued.node_id, &pending.run_id)
                .len(),
            2
        );
        assert!(
            crate::managed_capture::open_capture_spool(&node_config, &pending.run_id)
                .unwrap()
                .entries()
                .is_empty()
        );

        // Cancellation lands after the one preflush state query and before
        // the first replay write. With no product execution/readiness proof,
        // Hub fencing rejects sequence 2 and recovery records unknown cleanup,
        // retires only sequence 1, and preserves the suffix.
        let flush_race = create_product_replay_assignment(
            owner,
            &mut client,
            &node_config,
            &product_policy_path,
            &node_model,
            &smoke_target,
            crate::HubRunState::CaptureStarting,
        )
        .await;
        let pending_spool =
            enqueue_product_replay_pair(&endpoint, &transport, &node_config, &flush_race).await;
        drop(pending_spool);
        let cancel_owner = Arc::clone(owner);
        let cancel_run_id = flush_race.run_id.clone();
        let replay_error = replay_claimed_capture_spool_with_hooks(
            &mut client,
            &endpoint,
            &transport,
            &node_config,
            &flush_race,
            move || async move {
                crate::hub_run_control::cancel(&cancel_owner, &cancel_run_id).unwrap();
            },
            || async {},
        )
        .await
        .unwrap_err();
        assert!(replay_error.to_string().contains("owner cancellation"));
        let cancelled = crate::hub_run_control::list(owner)
            .unwrap()
            .into_iter()
            .find(|run| run.run_id == flush_race.run_id)
            .unwrap();
        let terminal = cancelled.terminal_outcome.as_ref().unwrap();
        assert_eq!(cancelled.status, crate::HubRunState::CaptureFailed);
        assert_eq!(
            terminal.outcome,
            crate::hub_run_control::CaptureOutcome::Failed
        );
        assert_eq!(
            terminal.classification,
            crate::hub_run_control::CaptureFailureClass::Cleanup
        );
        assert_eq!(
            terminal.source,
            crate::hub_run_control::CaptureFailureSource::Target
        );
        assert!(!terminal.backend_ready);
        assert!(!terminal.cleanup_confirmed);
        assert_eq!(terminal.final_sequence, Some(1));
        assert!(!terminal.delivery_drained);
        assert_eq!(
            service_observer
                .ingested_records(&issued.node_id, &flush_race.run_id)
                .len(),
            1,
            "no suffix may be accepted after owner cancellation"
        );
        let retained_spool =
            crate::managed_capture::open_capture_spool(&node_config, &flush_race.run_id).unwrap();
        let retained = retained_spool.entries();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].stream_sequence, 2);

        // Cancellation after a complete suffix ACK but before the Interrupted
        // terminal CAS must report the exact postflush cursor, not the stale
        // preflush assignment. Since replay never launched the product target,
        // the terminal remains a cleanup failure with no readiness claim.
        let terminal_race = create_product_replay_assignment(
            owner,
            &mut client,
            &node_config,
            &product_policy_path,
            &node_model,
            &smoke_target,
            crate::HubRunState::CaptureStarting,
        )
        .await;
        let pending_spool =
            enqueue_product_replay_pair(&endpoint, &transport, &node_config, &terminal_race).await;
        drop(pending_spool);
        let cancel_owner = Arc::clone(owner);
        let cancel_run_id = terminal_race.run_id.clone();
        replay_claimed_capture_spool_with_hooks(
            &mut client,
            &endpoint,
            &transport,
            &node_config,
            &terminal_race,
            || async {},
            move || async move {
                crate::hub_run_control::cancel(&cancel_owner, &cancel_run_id).unwrap();
            },
        )
        .await
        .unwrap_err();
        let cancelled = crate::hub_run_control::list(owner)
            .unwrap()
            .into_iter()
            .find(|run| run.run_id == terminal_race.run_id)
            .unwrap();
        let terminal = cancelled.terminal_outcome.as_ref().unwrap();
        assert_eq!(cancelled.status, crate::HubRunState::CaptureFailed);
        assert_eq!(
            terminal.outcome,
            crate::hub_run_control::CaptureOutcome::Failed
        );
        assert_eq!(
            terminal.classification,
            crate::hub_run_control::CaptureFailureClass::Cleanup
        );
        assert_eq!(
            terminal.source,
            crate::hub_run_control::CaptureFailureSource::Target
        );
        assert!(!terminal.backend_ready);
        assert!(!terminal.cleanup_confirmed);
        assert_eq!(terminal.final_sequence, Some(2));
        assert!(!terminal.delivery_drained);
        assert_eq!(
            service_observer
                .ingested_records(&issued.node_id, &terminal_race.run_id)
                .len(),
            2
        );
        assert!(
            crate::managed_capture::open_capture_spool(&node_config, &terminal_race.run_id)
                .unwrap()
                .entries()
                .is_empty()
        );

        // A cancel while still pre-readiness cannot establish target cleanup.
        let unknown_cleanup = create_product_replay_assignment(
            owner,
            &mut client,
            &node_config,
            &product_policy_path,
            &node_model,
            &smoke_target,
            crate::HubRunState::CaptureStarting,
        )
        .await;
        let cancel_owner = Arc::clone(owner);
        let cancel_run_id = unknown_cleanup.run_id.clone();
        replay_claimed_capture_spool_with_hooks(
            &mut client,
            &endpoint,
            &transport,
            &node_config,
            &unknown_cleanup,
            || async {},
            move || async move {
                crate::hub_run_control::cancel(&cancel_owner, &cancel_run_id).unwrap();
            },
        )
        .await
        .unwrap_err();
        let failed = crate::hub_run_control::list(owner)
            .unwrap()
            .into_iter()
            .find(|run| run.run_id == unknown_cleanup.run_id)
            .unwrap();
        let terminal = failed.terminal_outcome.as_ref().unwrap();
        assert_eq!(failed.status, crate::HubRunState::CaptureFailed);
        assert_eq!(
            terminal.outcome,
            crate::hub_run_control::CaptureOutcome::Failed
        );
        assert_eq!(
            terminal.classification,
            crate::hub_run_control::CaptureFailureClass::Cleanup
        );
        assert_eq!(
            terminal.source,
            crate::hub_run_control::CaptureFailureSource::Target
        );
        assert!(!terminal.backend_ready);
        assert!(!terminal.cleanup_confirmed);
        assert_eq!(terminal.final_sequence, None);
        assert!(!terminal.delivery_drained);
    }

    drop(client);
    drop(service_observer);
    shutdown_sender.send(()).unwrap();
    server.await.unwrap().unwrap();
    // Structurally valid saved outcomes must agree with reconstructed durable
    // evidence. Corrupt only this isolated test root, with no Hub serving or
    // competing writer; restore the original bytes before normal reopen.
    let saved_run_bytes = fs::read(&store_path).unwrap();
    let saved_runs: crate::hub_run_control::RunStore =
        serde_json::from_slice(&saved_run_bytes).unwrap();
    for corruption in 0..3 {
        let mut corrupt = saved_runs.clone();
        let run_id = if corruption == 0 {
            &capture_assignment.run_id
        } else {
            &partial_runs[0].0
        };
        let record = corrupt
            .runs
            .iter_mut()
            .find(|record| record.run_id == *run_id)
            .unwrap();
        let outcome = record.terminal_outcome.as_mut().unwrap();
        match corruption {
            0 => outcome.final_sequence = Some(outcome.final_sequence.unwrap() + 1),
            1 => outcome.accepted_evidence = false,
            _ => {
                record.status = crate::HubRunState::CaptureEnded;
                outcome.outcome = crate::hub_run_control::CaptureOutcome::Succeeded;
                outcome.classification = crate::hub_run_control::CaptureFailureClass::None;
                outcome.backend_ready = true;
                outcome.final_sequence = Some(1);
                outcome.delivery_drained = true;
                outcome.cleanup_confirmed = true;
            }
        }
        assert!(
            corrupt.validate().is_ok(),
            "mutation must exercise cross-checkpoint coherence"
        );
        fs::write(&store_path, serde_json::to_vec(&corrupt).unwrap()).unwrap();
        let mut probe = crate::HubService::with_bundle_root(&delivery_root)
            .with_run_control_owner(owner.clone())
            .unwrap();
        assert!(probe.recover_managed_evidence_sessions().is_err());
        drop(probe);
        fs::write(&store_path, &saved_run_bytes).unwrap();
    }
    let mut missing_prefix_probe = crate::HubService::with_bundle_root(&delivery_root)
        .with_run_control_owner(owner.clone())
        .unwrap();
    missing_prefix_probe
        .transport_runs
        .lock()
        .unwrap()
        .remove(&(issued.node_id.clone(), partial_runs[0].0.clone()));
    assert!(missing_prefix_probe
        .recover_managed_evidence_sessions()
        .is_err());
    drop(missing_prefix_probe);
    let recovered_service = crate::HubService::with_bundle_root(&delivery_root)
        .with_run_control_owner(owner.clone())
        .expect("managed delivery writer lease after restart");
    let recovered_observer = recovered_service.clone();
    let (recovered_shutdown_sender, recovered_shutdown_receiver) = tokio::sync::oneshot::channel();
    let recovered_server = tokio::spawn(crate::serve_mtls_with_live_auth_bindings_until(
        address,
        recovered_service,
        hub_config,
        owner.live_bindings(),
        async move {
            let _ = recovered_shutdown_receiver.await;
        },
    ));
    for _ in 0..100 {
        if crate::connect_mtls_node_registry_client(endpoint.clone(), &transport)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut recovered_client =
        crate::connect_mtls_node_registry_client(endpoint.clone(), &transport)
            .await
            .expect("restarted managed Hub should accept the issued Node certificate");
    recovered_client
        .register_node(crate::protocol::RegisterNodeRequest {
            supported_run_control_versions: Vec::new(),
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            node_id: issued.node_id.clone(),
            node_version: "test".into(),
            platform: "linux".into(),
            architecture: "x86_64".into(),
            capture_adapters: vec!["frida".into()],
            capture_capabilities: vec![
                crate::protocol::RegistrationCapability {
                    name: "modules.lifecycle".into(),
                    status: crate::protocol::CapabilityStatus::Available as i32,
                    detail: "fixture".into(),
                },
                crate::protocol::RegistrationCapability {
                    name: "calls.selected".into(),
                    status: crate::protocol::CapabilityStatus::Available as i32,
                    detail: "fixture".into(),
                },
            ],
            environment_capabilities: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(
        recovered_client
            .report_run_capture_terminal(success_retry_request)
            .await
            .unwrap()
            .into_inner()
            .outcome,
        crate::protocol::CaptureOutcomeV1::Succeeded as i32
    );
    for (run_id, identity, directory, records, completed) in &finalized_runs {
        let retry = recovered_observer
            .finalize_managed_run(&issued.node_id, run_id)
            .expect("identical publication must recover after Hub reopen");
        assert_eq!(&retry.content_identity, identity);
        assert_eq!(&retry.bundle_directory, directory);
        assert_eq!(
            assert_finalized_replay(directory, records, *completed),
            *identity
        );
    }
    for (run_id, expected, records) in &partial_runs {
        assert_eq!(
            recovered_observer.ingested_records(&issued.node_id, run_id),
            *records
        );
        let record = crate::hub_run_control::list(owner)
            .unwrap()
            .into_iter()
            .find(|record| record.run_id == *run_id)
            .unwrap();
        assert_eq!(record.terminal_outcome.as_ref().unwrap().outcome, *expected);
        assert!(record.terminal_outcome.as_ref().unwrap().accepted_evidence);
    }
    for (run_id, class, source) in &empty_failure_runs {
        assert!(recovered_observer
            .ingested_records(&issued.node_id, run_id)
            .is_empty());
        let record = crate::hub_run_control::list(owner)
            .unwrap()
            .into_iter()
            .find(|record| record.run_id == *run_id)
            .unwrap();
        let terminal = record.terminal_outcome.as_ref().unwrap();
        assert_eq!(terminal.classification, *class);
        assert_eq!(terminal.source, *source);
        assert!(!terminal.accepted_evidence);
    }
    let recovered_missing_run = crate::hub_run_control::list(owner)
        .unwrap()
        .into_iter()
        .find(|run| run.run_id == missing_session_assignment.run_id)
        .unwrap();
    assert_eq!(
        recovered_missing_run.status,
        crate::HubRunState::CaptureInterrupted
    );
    let missing_session_resume = recovered_client
        .resume_run(crate::protocol::ResumeRunRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            node_id: issued.node_id.clone(),
            run_id: missing_session_assignment.run_id.clone(),
            node_session_id: "missing-managed-session".into(),
            local_through_sequence: 0,
        })
        .await
        .unwrap_err();
    assert_eq!(
        missing_session_resume.code(),
        tonic::Code::FailedPrecondition
    );
    assert!(!recovered_observer
        .transport_runs
        .lock()
        .unwrap()
        .contains_key(&missing_key));
    let replay_after_hub_restart = crate::flush_durable_node_spool_mtls(
        &mut delivery_spool,
        endpoint.clone(),
        &transport,
        "capture-after-hub-restart".into(),
    )
    .await
    .unwrap();
    assert_eq!(replay_after_hub_restart, 0);
    assert!(delivery_spool.entries().is_empty());
    let recovered_records =
        recovered_observer.ingested_records(&issued.node_id, &delivery_assignment.run_id);
    assert_eq!(recovered_records, records_before_hub_restart);
    let recovered_duplicate = crate::submit_sequenced_spool_entry_mtls_client(
        endpoint.clone(),
        &transport,
        &unacked_after_restart,
    )
    .await
    .unwrap();
    assert_eq!(
        recovered_duplicate.result,
        crate::DeliveryResult::Duplicate as i32
    );
    assert_eq!(
        recovered_observer.ingested_records(&issued.node_id, &delivery_assignment.run_id),
        records_before_hub_restart
    );
    let recovered_conflict = crate::submit_sequenced_spool_entry_mtls_client(
        endpoint.clone(),
        &transport,
        &crate::DurableNodeSpoolEntry {
            collector_message: b"conflicting replay frame".to_vec(),
            payload_sha256: tw_core::sha256_hex(b"conflicting replay frame"),
            ..unacked_after_restart
        },
    )
    .await
    .unwrap_err();
    assert_eq!(recovered_conflict.code(), tonic::Code::AlreadyExists);
    let heartbeat = recovered_client
        .heartbeat(crate::protocol::HeartbeatRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            node_id: issued.node_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(heartbeat.node_id, issued.node_id);
    let impersonation = recovered_client
        .heartbeat(crate::protocol::HeartbeatRequest {
            protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
            node_id: "node-claimed-other".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(impersonation.code(), tonic::Code::PermissionDenied);
    drop(recovered_client);
    drop(recovered_observer);
    recovered_shutdown_sender.send(()).unwrap();
    recovered_server.await.unwrap().unwrap();
    // Offline replay needs no live Hub, Node, bridge, Sensor or target.
    for (_, identity, directory, records, completed) in finalized_runs {
        assert_eq!(
            assert_finalized_replay(&directory, &records, completed),
            identity
        );
    }
}
fn begin_request(
    root: &Path,
    created: &OwnedCreatedInvitation,
    state_name: &str,
) -> BeginEnrollmentRequest {
    let invitation = NodeEnrollmentInvitation::new(
        created.bootstrap.clone(),
        created.invitation_id.clone(),
        created.code.to_string(),
    )
    .unwrap();
    prepare_node_enrollment(&root.join(state_name), &invitation, "node-a").unwrap()
}

fn replace_test_certificate(
    result: &mut crate::enrollment_invitation::DeliveredEnrollmentResult,
    certificate: crate::managed_pki::SignedNodeCertificate,
) {
    result.certificate_der = certificate.der;
    result.certificate_sha256 = certificate.certificate_sha256;
    result.serial_hex = certificate.serial_hex;
    result.not_before_unix = certificate.not_before_unix;
    result.not_after_unix = certificate.not_after_unix;
}
struct TestCertificateVariant<'a> {
    config_path: &'a Path,
    csr_der: &'a [u8],
    node_id: &'a str,
    validity: (i64, i64),
    passphrase: &'a str,
    ca_capable: bool,
    client_auth: bool,
    serial_byte: u8,
}

fn sign_test_certificate_variant(variant: TestCertificateVariant<'_>) -> Vec<u8> {
    let TestCertificateVariant {
        config_path,
        csr_der,
        node_id,
        validity: (not_before_unix, not_after_unix),
        passphrase,
        ca_capable,
        client_auth,
        serial_byte,
    } = variant;
    use pkcs8::der::Decode;
    use rcgen::{
        BasicConstraints, CertificateParams, CertificateSigningRequestParams,
        ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
    };
    use time::OffsetDateTime;
    use zeroize::Zeroizing;

    let config = managed_pki::inspect_hub_init(config_path)
        .unwrap()
        .expect("managed test Hub");
    let ca_der = ::pem::parse(fs::read(config.trusted_node_ca.unwrap().as_path()).unwrap())
        .unwrap()
        .into_contents();
    let encrypted_ca_pem =
        fs::read_to_string(config.managed_ca_private_key.unwrap().as_path()).unwrap();
    let encrypted_ca = ::pem::parse(encrypted_ca_pem).unwrap();
    let encrypted_key = pkcs8::EncryptedPrivateKeyInfo::from_der(encrypted_ca.contents()).unwrap();
    let unlocked = encrypted_key.decrypt(passphrase.as_bytes()).unwrap();
    let ca_key_pem = Zeroizing::new(
        unlocked
            .to_pem("PRIVATE KEY", pkcs8::der::pem::LineEnding::LF)
            .unwrap(),
    );
    let ca_key = KeyPair::from_pem(&ca_key_pem).unwrap();
    let ca_params = CertificateParams::from_ca_cert_der(&ca_der.as_slice().into()).unwrap();
    let ca_certificate = ca_params.self_signed(&ca_key).unwrap();
    let csr = CertificateSigningRequestParams::from_der(&csr_der.into()).unwrap();

    let mut params = CertificateParams::default();
    params.is_ca = if ca_capable {
        IsCa::Ca(BasicConstraints::Unconstrained)
    } else {
        IsCa::ExplicitNoCa
    };
    params.key_usages = if ca_capable {
        vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
        ]
    } else {
        vec![KeyUsagePurpose::DigitalSignature]
    };
    params.extended_key_usages = if client_auth {
        vec![ExtendedKeyUsagePurpose::ClientAuth]
    } else {
        vec![ExtendedKeyUsagePurpose::ServerAuth]
    };
    let uri = crate::enrollment_invitation::node_uri_san(node_id)
        .try_into()
        .unwrap();
    params.subject_alt_names = vec![SanType::URI(uri)];
    params.not_before = OffsetDateTime::from_unix_timestamp(not_before_unix).unwrap();
    params.not_after = OffsetDateTime::from_unix_timestamp(not_after_unix).unwrap();
    params.serial_number = Some(SerialNumber::from_slice(&[serial_byte; 20]));
    params.use_authority_key_identifier_extension = true;
    params
        .signed_by(&csr.public_key, &ca_certificate, &ca_key)
        .unwrap()
        .der()
        .as_ref()
        .to_vec()
}

fn replace_test_certificate_der(
    result: &mut crate::enrollment_invitation::DeliveredEnrollmentResult,
    der: Vec<u8>,
) {
    let (_, certificate) = x509_parser::parse_x509_certificate(&der).unwrap();
    result.certificate_sha256 = tw_core::sha256_hex(&der);
    result.serial_hex = certificate
        .raw_serial()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    result.not_before_unix = certificate.validity().not_before.timestamp();
    result.not_after_unix = certificate.validity().not_after.timestamp();
    result.certificate_der = der;
}

async fn stop_owner(task: tokio::task::JoinHandle<Result<(), String>>) {
    task.abort();
    let _ = task.await;
}

#[cfg(unix)]
#[tokio::test]
async fn owner_socket_routes_enrollment_lifecycle_begin_and_issue_retry_after_restart() {
    let root = test_root("lifecycle");
    let config = initialize(&root);
    let passphrase_file = root.join("ca-passphrase");
    fs::write(&passphrase_file, b"test-secret-passphrase\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&passphrase_file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let (owner, mut task) = start_owner(&config).await;
    let cancel_candidate = create(&config, "cancel me").await;
    let listed = match call_operator(&config, OperatorRequest::List).await.unwrap() {
        OperatorResponse::List(items) => items,
        _ => panic!("list returned the wrong response"),
    };
    assert!(listed
        .iter()
        .any(|item| item.invitation_id == cancel_candidate.invitation_id));
    let shown = match call_operator(
        &config,
        OperatorRequest::Show {
            invitation_id: cancel_candidate.invitation_id.clone(),
        },
    )
    .await
    .unwrap()
    {
        OperatorResponse::Invitation(item) => item,
        _ => panic!("show returned the wrong response"),
    };
    assert_eq!(shown.display_name.as_deref(), Some("cancel me"));
    let cancelled = match call_operator(
        &config,
        OperatorRequest::Cancel {
            invitation_id: cancel_candidate.invitation_id.clone(),
        },
    )
    .await
    .unwrap()
    {
        OperatorResponse::Invitation(item) => item,
        _ => panic!("cancel returned the wrong response"),
    };
    assert_eq!(cancelled.state, InvitationState::Cancelled);

    let created = create(&config, "pending node").await;
    let request = begin_request(&root, &created, "pending.node-state.json");
    let retry_request = begin_request(&root, &created, "pending.node-state.json");
    let approved_csr_der = retry_request.csr_der.clone();
    let node_state_path = root.join("pending.node-state.json");
    // Race a network Begin with a local Create. Both records must survive the
    // owner's serialized load/modify/replace sequence.
    let (receipt, concurrent_create) = tokio::join!(
        call_begin(&config, request),
        call_operator(
            &config,
            OperatorRequest::Create {
                display_name: Some("raced create".into()),
            },
        )
    );
    let receipt = receipt.unwrap();
    let concurrent_create = match concurrent_create.unwrap() {
        OperatorResponse::Created(value) => value,
        _ => panic!("concurrent create returned the wrong response"),
    };
    crate::enrollment_request::confirm_pending_enrollment(&node_state_path, &receipt).unwrap();
    assert_eq!(
        call_begin(&config, retry_request).await.unwrap(),
        receipt,
        "exact Begin retry must preserve the durable receipt"
    );

    let pending = match call_operator(
        &config,
        OperatorRequest::Show {
            invitation_id: created.invitation_id.clone(),
        },
    )
    .await
    .unwrap()
    {
        OperatorResponse::Invitation(item) => item,
        _ => panic!("show returned the wrong response"),
    };
    let public_key_sha256 = pending.pending.unwrap().public_key_sha256;
    let approved = match call_operator(
        &config,
        OperatorRequest::Approve {
            invitation_id: created.invitation_id.clone(),
            request_id: receipt.request_id.clone(),
            public_key_sha256: public_key_sha256.clone(),
        },
    )
    .await
    .unwrap()
    {
        OperatorResponse::Invitation(item) => item,
        _ => panic!("approve returned the wrong response"),
    };
    assert_eq!(approved.state, InvitationState::Approved);
    let invalid_result_proof = crate::enrollment_invitation::fetch_issued_result_owned(
        &owner,
        &config,
        &receipt.request_id,
        &[0u8; 32],
        &[0u8; 64],
        current_unix_time().unwrap(),
    )
    .unwrap_err();
    assert_eq!(invalid_result_proof, "invalid result proof");

    let bootstrap = managed_pki::enrollment_bootstrap_info(&config)
        .unwrap()
        .view;
    let ca_config = managed_pki::inspect_hub_init(&config).unwrap().unwrap();
    let hub_ca_pem = fs::read(ca_config.trusted_node_ca.unwrap().as_path()).unwrap();
    let enrollment_address = bootstrap
        .endpoint
        .strip_prefix("https://")
        .unwrap()
        .parse::<std::net::SocketAddr>()
        .unwrap();
    let enrollment_listener = tokio::net::TcpListener::bind(enrollment_address)
        .await
        .unwrap();
    let enrollment_server = tokio::spawn(crate::enrollment_transport::serve_enrollment_transport(
        enrollment_listener,
        config.clone(),
    ));

    let issued = match call_operator(
        &config,
        OperatorRequest::Issue {
            invitation_id: created.invitation_id.clone(),
            request_id: receipt.request_id.clone(),
            public_key_sha256: public_key_sha256.clone(),
            ca_passphrase_file: passphrase_file.clone(),
        },
    )
    .await
    .unwrap()
    {
        OperatorResponse::Issued(item) => item,
        _ => panic!("issue returned the wrong response"),
    };
    let nonce = [0x42u8; crate::enrollment_request::RESULT_CHALLENGE_NONCE_BYTES];
    let proof =
        crate::enrollment_request::sign_result_challenge_proof(&node_state_path, &nonce).unwrap();
    let committed = crate::enrollment_invitation::fetch_issued_result_owned(
        &owner,
        &config,
        &receipt.request_id,
        &nonce,
        &proof,
        current_unix_time().unwrap(),
    )
    .unwrap();
    let ca_der = pem::parse(&hub_ca_pem).unwrap().contents().to_vec();
    let mut wrong_request = committed.clone();
    wrong_request.request_id.push_str("-wrong");
    let mut wrong_key = committed.clone();
    wrong_key.public_key_sha256 = "00".repeat(32);
    let mut invalid_certificate = committed.clone();
    invalid_certificate.certificate_der[0] ^= 1;
    for candidate in [wrong_request, wrong_key, invalid_certificate] {
        assert!(
            crate::enrollment_request::install_delivered_enrollment_result(
                &node_state_path,
                &ca_der,
                &candidate,
                current_unix_time().unwrap(),
            )
            .is_err()
        );
    }
    assert!(
        crate::enrollment_request::install_delivered_enrollment_result(
            &node_state_path,
            &[0u8],
            &committed,
            current_unix_time().unwrap(),
        )
        .is_err()
    );
    assert!(
        crate::enrollment_request::installed_enrollment_result(&node_state_path)
            .unwrap()
            .is_none()
    );
    let alternate_key_request = begin_request(&root, &created, "alternate.key-state.json");
    let alternate_key_sha256 = tw_core::sha256_hex(
        &crate::enrollment_request::csr_subject_public_key_info(&alternate_key_request.csr_der)
            .unwrap(),
    );
    let wrong_key_certificate = crate::managed_pki::sign_enrollment_certificate(
        &config,
        &alternate_key_request.csr_der,
        &alternate_key_sha256,
        &committed.node_id,
        current_unix_time().unwrap(),
        "test-secret-passphrase",
    )
    .unwrap();
    let mut wrong_key_certificate_result = committed.clone();
    replace_test_certificate(&mut wrong_key_certificate_result, wrong_key_certificate);
    assert!(
        crate::enrollment_request::install_delivered_enrollment_result(
            &node_state_path,
            &ca_der,
            &wrong_key_certificate_result,
            current_unix_time().unwrap(),
        )
        .is_err(),
        "a Hub-CA-signed leaf for another key must not install"
    );

    let alternate_node_id = "node-00000000000000000000000000000000";
    assert_ne!(alternate_node_id, committed.node_id);
    let wrong_san_certificate = crate::managed_pki::sign_enrollment_certificate(
        &config,
        &approved_csr_der,
        &public_key_sha256,
        alternate_node_id,
        current_unix_time().unwrap(),
        "test-secret-passphrase",
    )
    .unwrap();
    let mut wrong_san_result = committed.clone();
    replace_test_certificate(&mut wrong_san_result, wrong_san_certificate);
    assert!(
        crate::enrollment_request::install_delivered_enrollment_result(
            &node_state_path,
            &ca_der,
            &wrong_san_result,
            current_unix_time().unwrap(),
        )
        .is_err(),
        "a Hub-CA-signed leaf with another Node URI SAN must not install"
    );
    assert!(
        crate::enrollment_request::installed_enrollment_result(&node_state_path)
            .unwrap()
            .is_none()
    );
    let ca_capable_certificate = sign_test_certificate_variant(TestCertificateVariant {
        config_path: &config,
        csr_der: &approved_csr_der,
        node_id: &committed.node_id,
        validity: (committed.not_before_unix, committed.not_after_unix),
        passphrase: "test-secret-passphrase",
        ca_capable: true,
        client_auth: true,
        serial_byte: 0x31,
    });
    let mut ca_capable_result = committed.clone();
    replace_test_certificate_der(&mut ca_capable_result, ca_capable_certificate);
    assert!(
        crate::enrollment_request::install_delivered_enrollment_result(
            &node_state_path,
            &ca_der,
            &ca_capable_result,
            current_unix_time().unwrap(),
        )
        .is_err(),
        "a validly Hub-CA-signed CA-capable leaf must not install"
    );

    let wrong_eku_certificate = sign_test_certificate_variant(TestCertificateVariant {
        config_path: &config,
        csr_der: &approved_csr_der,
        node_id: &committed.node_id,
        validity: (committed.not_before_unix, committed.not_after_unix),
        passphrase: "test-secret-passphrase",
        ca_capable: false,
        client_auth: false,
        serial_byte: 0x32,
    });
    let mut wrong_eku_result = committed.clone();
    replace_test_certificate_der(&mut wrong_eku_result, wrong_eku_certificate);
    assert!(
        crate::enrollment_request::install_delivered_enrollment_result(
            &node_state_path,
            &ca_der,
            &wrong_eku_result,
            current_unix_time().unwrap(),
        )
        .is_err(),
        "a validly Hub-CA-signed leaf without clientAuth EKU must not install"
    );

    let delivered = crate::enrollment_transport::fetch_enrollment_result(
        &bootstrap.endpoint,
        &bootstrap,
        &hub_ca_pem,
        &node_state_path,
    )
    .await
    .unwrap();
    assert_eq!(delivered.hub_id, bootstrap.hub_id);
    assert_eq!(delivered.invitation_id, created.invitation_id);
    assert_eq!(delivered.request_id, receipt.request_id);
    assert_eq!(delivered.node_id, issued.node_id);
    assert_eq!(delivered.certificate_sha256, issued.certificate_sha256);
    assert!(!delivered.certificate_der.is_empty());
    let mut conflicting_retry = committed.clone();
    conflicting_retry.node_id.push_str("-other");
    let conflict = crate::enrollment_request::install_delivered_enrollment_result(
        &node_state_path,
        &ca_der,
        &conflicting_retry,
        current_unix_time().unwrap(),
    )
    .unwrap_err();
    assert!(conflict.contains("conflicts"));
    assert_eq!(
        crate::enrollment_request::installed_enrollment_result(&node_state_path).unwrap(),
        Some(delivered.clone())
    );
    assert_eq!(
        crate::enrollment_transport::fetch_enrollment_result(
            &bootstrap.endpoint,
            &bootstrap,
            &hub_ca_pem,
            &node_state_path,
        )
        .await
        .unwrap(),
        delivered,
        "a lost delivery response must be recoverable from the exact protected Node result"
    );
    enrollment_server.abort();
    let _ = enrollment_server.await;
    let published = owner.live_bindings();
    exercise_issued_certificate_rpc(&config, &root, &issued, &owner, &mut task).await;
    // An exact Issued retry must not need the CA passphrase source again.
    fs::remove_file(&passphrase_file).unwrap();
    assert_eq!(
        published.read().unwrap().get(&issued.certificate_sha256),
        Some(&(issued.node_id.clone(), true))
    );
    assert_eq!(
        match call_operator(
            &config,
            OperatorRequest::Issue {
                invitation_id: created.invitation_id.clone(),
                request_id: receipt.request_id.clone(),
                public_key_sha256: public_key_sha256.clone(),
                ca_passphrase_file: passphrase_file.clone(),
            },
        )
        .await
        .unwrap()
        {
            OperatorResponse::Issued(item) => item,
            _ => panic!("issue retry returned the wrong response"),
        },
        issued,
        "exact issue retry must reuse the committed certificate"
    );

    let rejected_candidate = create(&config, "reject me").await;
    let rejected_request = begin_request(&root, &rejected_candidate, "reject.node-state.json");
    let rejected_receipt = call_begin(&config, rejected_request).await.unwrap();
    let rejected = match call_operator(
        &config,
        OperatorRequest::Reject {
            invitation_id: rejected_candidate.invitation_id.clone(),
            request_id: rejected_receipt.request_id.clone(),
            public_key_sha256: rejected_receipt.public_key_sha256.clone(),
        },
    )
    .await
    .unwrap()
    {
        OperatorResponse::Invitation(item) => item,
        _ => panic!("reject returned the wrong response"),
    };
    assert_eq!(rejected.state, InvitationState::Rejected);
    let candidate = create(&config, "approved without unlock").await;
    let request = begin_request(&root, &candidate, "no-unlock.node-state.json");
    let no_unlock_receipt = call_begin(&config, request).await.unwrap();
    let approval = call_operator(
        &config,
        OperatorRequest::Approve {
            invitation_id: candidate.invitation_id.clone(),
            request_id: no_unlock_receipt.request_id.clone(),
            public_key_sha256: no_unlock_receipt.public_key_sha256.clone(),
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(approval, OperatorResponse::Invitation(view) if view.state == InvitationState::Approved)
    );
    let error = call_operator(
        &config,
        OperatorRequest::Issue {
            invitation_id: candidate.invitation_id.clone(),
            request_id: no_unlock_receipt.request_id,
            public_key_sha256: no_unlock_receipt.public_key_sha256,
            ca_passphrase_file: root.join("missing-passphrase"),
        },
    )
    .await
    .err()
    .unwrap();
    assert!(error.contains("passphrase"));
    let view = match call_operator(
        &config,
        OperatorRequest::Show {
            invitation_id: candidate.invitation_id,
        },
    )
    .await
    .unwrap()
    {
        OperatorResponse::Invitation(view) => view,
        _ => panic!("show returned the wrong response"),
    };
    assert_eq!(view.state, InvitationState::Approved);
    let after_race = match call_operator(&config, OperatorRequest::List).await.unwrap() {
        OperatorResponse::List(items) => items,
        _ => panic!("list returned the wrong response"),
    };
    assert!(after_race
        .iter()
        .any(|item| item.invitation_id == concurrent_create.invitation_id));

    stop_owner(task).await;
    drop(owner);
    drop(published);
    let restarted =
        Arc::new(HubProvisioningOwner::acquire(&config, current_unix_time().unwrap()).unwrap());
    assert_eq!(
        restarted
            .live_bindings()
            .read()
            .unwrap()
            .get(&issued.certificate_sha256),
        Some(&(issued.node_id.clone(), true)),
        "startup must rebuild live guided authorization from durable Issued state"
    );
    let second_task = tokio::spawn(serve_owner(restarted));
    wait_for_owner_socket(&config).await;
    let retry = call_operator(
        &config,
        OperatorRequest::Issue {
            invitation_id: created.invitation_id,
            request_id: receipt.request_id,
            public_key_sha256,
            ca_passphrase_file: passphrase_file,
        },
    )
    .await
    .unwrap();
    assert!(matches!(retry, OperatorResponse::Issued(item) if item == issued));
    stop_owner(second_task).await;
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn missing_owner_never_falls_back_to_direct_file_mutation() {
    let root = test_root("missing-owner");
    let config = initialize(&root);
    let bootstrap = managed_pki::enrollment_bootstrap_info(&config).unwrap();
    let before = fs::read(&bootstrap.paths.provisioning_state).unwrap();
    let error = call_operator(&config, OperatorRequest::Create { display_name: None })
        .await
        .err()
        .unwrap();
    assert!(error.contains("no direct-file fallback"));
    assert_eq!(
        fs::read(&bootstrap.paths.provisioning_state).unwrap(),
        before
    );
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn unsafe_owner_socket_path_is_preserved_and_stale_socket_is_recovered() {
    use std::os::unix::fs::{symlink, FileTypeExt, PermissionsExt};
    use tokio::net::UnixListener;

    let root = test_root("socket-safety");
    let config = initialize(&root);
    let bootstrap = managed_pki::enrollment_bootstrap_info(&config).unwrap();
    let directory = &bootstrap.paths.operator_control_directory;
    fs::create_dir(directory).unwrap();
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
    let target = root.join("do-not-touch");
    fs::write(&target, b"keep").unwrap();
    symlink(&target, &bootstrap.paths.operator_socket).unwrap();
    let owner =
        Arc::new(HubProvisioningOwner::acquire(&config, current_unix_time().unwrap()).unwrap());
    let error = serve_owner(owner.clone()).await.unwrap_err();
    assert!(error.contains("not a socket"));
    assert!(fs::symlink_metadata(&bootstrap.paths.operator_socket)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(fs::read(&target).unwrap(), b"keep");
    fs::remove_file(&bootstrap.paths.operator_socket).unwrap();

    let stale_listener = UnixListener::bind(&bootstrap.paths.operator_socket).unwrap();
    drop(stale_listener);
    let task = tokio::spawn(serve_owner(owner));
    tokio::time::timeout(Duration::from_secs(2), async {
        while !bootstrap.paths.operator_socket.exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        loop {
            match UnixStream::connect(&bootstrap.paths.operator_socket).await {
                Ok(stream) => {
                    drop(stream);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    })
    .await
    .expect("owner did not replace stale socket");
    assert!(fs::symlink_metadata(&bootstrap.paths.operator_socket)
        .unwrap()
        .file_type()
        .is_socket());
    task.abort();
    let _ = task.await;
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn socket_cleanup_removes_only_its_same_inode_and_preserves_replacements() {
    use std::os::unix::fs::{symlink, FileTypeExt, MetadataExt};
    use tokio::net::UnixListener;

    let root = test_root("cleanup-guard");
    let owned_path = root.join("owned.sock");
    let (owned_listener, owned_cleanup) = bind_protected_socket(&owned_path, "test owned")
        .await
        .unwrap();
    assert!(std::fs::symlink_metadata(&owned_path)
        .unwrap()
        .file_type()
        .is_socket());
    drop(owned_listener);
    drop(owned_cleanup);
    assert!(
        !owned_path.exists(),
        "same-inode owned socket was not removed"
    );

    let replacement_path = root.join("replacement.sock");
    let (original_listener, original_cleanup) =
        bind_protected_socket(&replacement_path, "test original")
            .await
            .unwrap();
    let original = std::fs::symlink_metadata(&replacement_path).unwrap();
    std::fs::remove_file(&replacement_path).unwrap();
    let replacement_listener = UnixListener::bind(&replacement_path).unwrap();
    let replacement = std::fs::symlink_metadata(&replacement_path).unwrap();
    assert_ne!(
        (original.dev(), original.ino()),
        (replacement.dev(), replacement.ino())
    );
    drop(original_cleanup);
    let after_guard = std::fs::symlink_metadata(&replacement_path).unwrap();
    assert_eq!(
        (after_guard.dev(), after_guard.ino()),
        (replacement.dev(), replacement.ino())
    );
    drop(original_listener);
    drop(replacement_listener);
    std::fs::remove_file(&replacement_path).unwrap();

    let unsafe_path = root.join("unsafe.sock");
    let target = root.join("target");
    std::fs::write(&target, b"preserve target").unwrap();
    let (unsafe_original_listener, unsafe_cleanup) =
        bind_protected_socket(&unsafe_path, "test unsafe replacement")
            .await
            .unwrap();
    std::fs::remove_file(&unsafe_path).unwrap();
    symlink(&target, &unsafe_path).unwrap();
    drop(unsafe_cleanup);
    assert!(std::fs::symlink_metadata(&unsafe_path)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(std::fs::read(&target).unwrap(), b"preserve target");
    drop(unsafe_original_listener);

    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn owner_socket_rejects_a_different_peer_uid() {
    let current = unsafe { libc::geteuid() };
    assert!(peer_uid_is_authorized(current));
    assert!(!peer_uid_is_authorized(current ^ 1));
}

#[cfg(unix)]
#[tokio::test]
async fn owner_socket_rejects_oversized_and_unknown_operation_frames() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let root = test_root("bad-frames");
    let config = initialize(&root);
    let bootstrap = managed_pki::enrollment_bootstrap_info(&config).unwrap();
    let (_owner, task) = start_owner(&config).await;
    // Owner acquisition may advance the persisted monotonic wall-clock
    // observation. Snapshot only after startup so this assertion isolates the
    // malformed frames rather than racing a legitimate owner-state update.
    let before = fs::read(&bootstrap.paths.provisioning_state).unwrap();

    let mut oversized = UnixStream::connect(&bootstrap.paths.operator_socket)
        .await
        .unwrap();
    oversized
        .write_u32((MAX_REQUEST_FRAME as u32) + 1)
        .await
        .unwrap();
    let mut byte = [0u8; 1];
    assert!(oversized.read_exact(&mut byte).await.is_err());

    let mut unknown = UnixStream::connect(&bootstrap.paths.operator_socket)
        .await
        .unwrap();
    let request = br#"{"operation":"Erase","version":1}"#;
    unknown.write_u32(request.len() as u32).await.unwrap();
    unknown.write_all(request).await.unwrap();
    unknown.flush().await.unwrap();
    assert!(unknown.read_exact(&mut byte).await.is_err());
    assert_eq!(
        fs::read(&bootstrap.paths.provisioning_state).unwrap(),
        before
    );

    stop_owner(task).await;
    fs::remove_dir_all(root).unwrap();
}
