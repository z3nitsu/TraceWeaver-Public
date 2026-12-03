use super::*;

#[cfg(unix)]
struct TestRoot(std::path::PathBuf);

#[cfg(unix)]
impl TestRoot {
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "traceweaver-analyst-query-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}

#[cfg(unix)]
impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
struct ManagedAnalystFixture {
    service: HubService,
    owner: Option<std::sync::Arc<enrollment_invitation::HubProvisioningOwner>>,
    config_path: std::path::PathBuf,
    bundle_root: std::path::PathBuf,
    _root: TestRoot,
}

#[cfg(unix)]
#[derive(Clone, Copy)]
enum TestOutcome {
    Succeeded,
    Failed,
    Cancelled,
    Interrupted,
}

#[cfg(unix)]
impl ManagedAnalystFixture {
    async fn new() -> Self {
        use std::os::unix::fs::PermissionsExt;

        let root = TestRoot::new();
        let config_path = root.0.join("hub.json");
        let mut options = managed_pki::HubInitOptions::loopback(config_path.clone());
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        options.enrollment_listen_address = Some(probe.local_addr().unwrap());
        drop(probe);
        managed_pki::initialize_hub(&options, "analyst-query-test-passphrase").unwrap();
        let owner = std::sync::Arc::new(
            enrollment_invitation::HubProvisioningOwner::acquire(&config_path, 1_800_000_000)
                .unwrap(),
        );
        enrollment_control::ensure_private_directory(owner.run_state_path().parent().unwrap())
            .unwrap();
        owner
            .live_bindings()
            .write()
            .unwrap()
            .insert("c".repeat(64), ("node-a".to_owned(), true));
        let bundle_root = root.0.join("bundles");
        std::fs::create_dir(&bundle_root).unwrap();
        std::fs::set_permissions(
            &bundle_root,
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let service = HubService::with_bundle_root(&bundle_root);
        let delivery_state_root = service.delivery_state_root.as_ref().unwrap();
        std::fs::create_dir_all(delivery_state_root).unwrap();
        std::fs::set_permissions(
            delivery_state_root,
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let mut service = service
            .with_run_control_owner(owner.clone())
            .unwrap();
        service.prepare_delivery_state_writer().unwrap();
        register_test_node(&service).await;
        Self {
            service,
            owner: Some(owner),
            config_path,
            bundle_root,
            _root: root,
        }
    }

    fn add_live_run(&self, modules: &[(&str, &str, Option<&str>)]) -> hub_run_control::RunRecord {
        self.add_run(modules, None)
    }

    fn add_preexecution_run(&self, rejected: bool) -> hub_run_control::RunRecord {
        let node_id = "node-a";
        let recipe = test_recipe();
        let created = hub_run_control::create_run(
            self.owner(),
            node_id.to_owned(),
            recipe.target.clone(),
            recipe,
            1_800_000_000,
        )
        .unwrap();
        if !rejected {
            return hub_run_control::cancel(self.owner(), &created.run_id).unwrap();
        }
        let assigned = hub_run_control::assign(self.owner(), &created.run_id).unwrap();
        hub_run_control::record_result(
            self.owner(),
            node_id,
            &assigned.run_id,
            &assigned.assignment_fingerprint,
            &test_node_model(node_id),
            Err(hub_run_control::RejectionReason::RuntimeUnavailable),
        )
        .unwrap()
    }

    fn add_run(
        &self,
        modules: &[(&str, &str, Option<&str>)],
        outcome: Option<TestOutcome>,
    ) -> hub_run_control::RunRecord {
        self.add_run_with_plan(
            modules,
            outcome,
            test_recipe(),
            test_node_model("node-a"),
            test_plan(),
        )
    }

    fn add_run_with_plan(
        &self,
        modules: &[(&str, &str, Option<&str>)],
        outcome: Option<TestOutcome>,
        recipe: tw_core::AnalysisRecipe,
        node_model: tw_core::NodeCapabilityModel,
        plan: tw_core::EffectiveCapturePlan,
    ) -> hub_run_control::RunRecord {
        let owner = self.owner();
        let node_id = "node-a";
        let created = hub_run_control::create_run(
            owner,
            node_id.to_owned(),
            recipe.target.clone(),
            recipe,
            1_800_000_000,
        )
        .unwrap();
        let assigned = hub_run_control::assign(owner, &created.run_id).unwrap();
        let accepted = hub_run_control::record_result(
            owner,
            node_id,
            &assigned.run_id,
            &assigned.assignment_fingerprint,
            &node_model,
            Ok(plan),
        )
        .unwrap();
        let claimed = hub_run_control::claim_capture(
            owner,
            node_id,
            &accepted.run_id,
            &accepted.assignment_fingerprint,
        )
        .unwrap();
        self.service
            .create_managed_evidence_session(&claimed, owner.hub_id())
            .unwrap();
        hub_run_control::report_capture_state(
            owner,
            node_id,
            &claimed.run_id,
            &claimed.assignment_fingerprint,
            HubRunState::Capturing,
        )
        .unwrap();

        let authority = ManagedCaptureAuthority {
            state: HubRunState::Capturing,
            hub_id: owner.hub_id().to_owned(),
            assignment_fingerprint: accepted.assignment_fingerprint.clone(),
            plan_sha256: accepted_plan_sha256(&accepted).unwrap(),
            product_capture: false,
            product_readiness_proof: None,
        };
        for (index, (name, path, sha256)) in modules.iter().enumerate() {
            let sequence = index as u64 + 1;
            let message = module_loaded_frame(sequence, name, path, *sha256);
            let response = self
                .service
                .submit_sequenced_event_batch_with_capture_state(
                    SequencedEventBatchRequest {
                        protocol_version: HUB_NODE_PROTOCOL_VERSION,
                        node_id: node_id.to_owned(),
                        run_id: accepted.run_id.clone(),
                        deliveries: vec![SequencedCollectorMessage {
                            stream_sequence: sequence,
                            payload_sha256: tw_core::sha256_hex(&message),
                            collector_message: message,
                        }],
                    },
                    false,
                    Some(&authority),
                )
                .unwrap();
            assert_eq!(response.result, DeliveryResult::Accepted as i32);
        }
        if let Some(outcome) = outcome {
            if matches!(outcome, TestOutcome::Cancelled) {
                let cancelled = hub_run_control::cancel(owner, &accepted.run_id).unwrap();
                assert_eq!(cancelled.status, HubRunState::CancelRequested);
            }
            let (terminal, classification, source, delivery_drained, cleanup_confirmed) =
                match outcome {
                    TestOutcome::Succeeded => (
                        hub_run_control::CaptureOutcome::Succeeded,
                        hub_run_control::CaptureFailureClass::None,
                        hub_run_control::CaptureFailureSource::NodeAdapter,
                        true,
                        true,
                    ),
                    TestOutcome::Failed => (
                        hub_run_control::CaptureOutcome::Failed,
                        hub_run_control::CaptureFailureClass::Runtime,
                        hub_run_control::CaptureFailureSource::NodeAdapter,
                        true,
                        true,
                    ),
                    TestOutcome::Cancelled => (
                        hub_run_control::CaptureOutcome::Cancelled,
                        hub_run_control::CaptureFailureClass::Cancellation,
                        hub_run_control::CaptureFailureSource::Cancellation,
                        true,
                        true,
                    ),
                    TestOutcome::Interrupted => (
                        hub_run_control::CaptureOutcome::Interrupted,
                        hub_run_control::CaptureFailureClass::Interruption,
                        hub_run_control::CaptureFailureSource::Recovery,
                        false,
                        false,
                    ),
                };
            let final_sequence = (!modules.is_empty()).then_some(modules.len() as u64);
            hub_run_control::report_terminal_outcome(
                owner,
                node_id,
                &accepted.run_id,
                &accepted.assignment_fingerprint,
                hub_run_control::CaptureTerminalOutcome {
                    schema_version: hub_run_control::TERMINAL_OUTCOME_VERSION,
                    node_id: node_id.to_owned(),
                    run_id: accepted.run_id.clone(),
                    assignment_fingerprint: accepted.assignment_fingerprint.clone(),
                    outcome: terminal,
                    classification,
                    source,
                    reported_at_unix: 1_800_000_001,
                    accepted_evidence: !modules.is_empty(),
                    backend_ready: true,
                    final_sequence,
                    delivery_drained: delivery_drained && final_sequence.is_some(),
                    cleanup_confirmed,
                    product_capture_proof: None,
                    diagnostics: "PRIVATE_TEST_DIAGNOSTIC /private/credential/path".into(),
                },
            )
            .unwrap();
            self.service
                .finalize_managed_run(node_id, &accepted.run_id)
                .unwrap();
        }
        accepted
    }

    fn query(
        &self,
        operation: &str,
        module_sha256: Option<&str>,
        node_id: Option<&str>,
        run_id: Option<&str>,
    ) -> analyst_query::AnalystQueryResponse {
        self.service.analyst_query_response(
            &analyst_query::AnalystQueryRequest {
                version: analyst_query::ANALYST_QUERY_PROTOCOL_VERSION,
                role: analyst_query::ANALYST_ROLE.into(),
                operation: operation.into(),
                client_name: Some("analyst-query-tests".into()),
                module_sha256: module_sha256.map(str::to_owned),
                node_id: node_id.map(str::to_owned),
                run_id: run_id.map(str::to_owned),
                page_size: None,
                cursor: None,
                module_id: None,
                expected_snapshot: None,
                expected_content_identity: None,
                rva_query: None,
                evidence_ids: None,
                evidence_filters: None,
                source_state: None,
            },
            self.owner().hub_id(),
        )
    }

    fn query_page(
        &self,
        sha256: &str,
        page_size: usize,
        cursor: Option<String>,
    ) -> analyst_query::AnalystQueryResponse {
        self.service.analyst_query_response(
            &analyst_query::AnalystQueryRequest {
                version: analyst_query::ANALYST_QUERY_PROTOCOL_VERSION,
                role: analyst_query::ANALYST_ROLE.into(),
                operation: analyst_query::ANALYST_MODULE_RUNS_OPERATION.into(),
                client_name: Some("analyst-query-tests".into()),
                module_sha256: Some(sha256.to_owned()),
                node_id: None,
                run_id: None,
                page_size: Some(page_size),
                cursor,
                module_id: None,
                expected_snapshot: None,
                expected_content_identity: None,
                rva_query: None,
                evidence_ids: None,
                evidence_filters: None,
                source_state: None,
            },
            self.owner().hub_id(),
        )
    }

    fn owner(&self) -> &std::sync::Arc<enrollment_invitation::HubProvisioningOwner> {
        self.owner.as_ref().expect("managed fixture owner")
    }

    fn add_module_to_live_run(
        &self,
        run: &hub_run_control::RunRecord,
        sequence: u64,
        name: &str,
        path: &str,
        sha256: &str,
    ) {
        self.add_module_to_live_run_at(
            run,
            sequence,
            name,
            path,
            (0x1000 + sequence * 0x1000, 4096),
            sha256,
        );
    }

    fn add_module_to_live_run_at(
        &self,
        run: &hub_run_control::RunRecord,
        sequence: u64,
        name: &str,
        path: &str,
        runtime_extent: (u64, u64),
        sha256: &str,
    ) {
        let authority = ManagedCaptureAuthority {
            state: HubRunState::Capturing,
            hub_id: self.owner().hub_id().to_owned(),
            assignment_fingerprint: run.assignment_fingerprint.clone(),
            plan_sha256: accepted_plan_sha256(run).unwrap(),
            product_capture: false,
            product_readiness_proof: None,
        };
        let message = module_loaded_frame_at(
            sequence,
            name,
            path,
            runtime_extent.0,
            runtime_extent.1,
            Some(sha256),
        );
        let response = self
            .service
            .submit_sequenced_event_batch_with_capture_state(
                SequencedEventBatchRequest {
                    protocol_version: HUB_NODE_PROTOCOL_VERSION,
                    node_id: run.node_id.clone(),
                    run_id: run.run_id.clone(),
                    deliveries: vec![SequencedCollectorMessage {
                        stream_sequence: sequence,
                        payload_sha256: tw_core::sha256_hex(&message),
                        collector_message: message,
                    }],
                },
                false,
                Some(&authority),
            )
            .unwrap();
        assert_eq!(response.result, DeliveryResult::Accepted as i32);
    }

    fn report_live_run_succeeded_without_finalize_at(
        &self,
        run: &hub_run_control::RunRecord,
        final_sequence: u64,
    ) {
        hub_run_control::report_terminal_outcome(
            self.owner(),
            &run.node_id,
            &run.run_id,
            &run.assignment_fingerprint,
            hub_run_control::CaptureTerminalOutcome {
                schema_version: hub_run_control::TERMINAL_OUTCOME_VERSION,
                node_id: run.node_id.clone(),
                run_id: run.run_id.clone(),
                assignment_fingerprint: run.assignment_fingerprint.clone(),
                outcome: hub_run_control::CaptureOutcome::Succeeded,
                classification: hub_run_control::CaptureFailureClass::None,
                source: hub_run_control::CaptureFailureSource::NodeAdapter,
                reported_at_unix: 1_800_000_003,
                accepted_evidence: true,
                backend_ready: true,
                final_sequence: Some(final_sequence),
                delivery_drained: true,
                cleanup_confirmed: true,
                product_capture_proof: None,
                diagnostics: "sanitized-live-update-test".into(),
            },
        )
        .unwrap();
    }

    fn restart_service(&mut self) {
        let old = std::mem::take(&mut self.service);
        drop(old);
        self.owner.take();
        let owner = std::sync::Arc::new(
            enrollment_invitation::HubProvisioningOwner::acquire(&self.config_path, 1_800_000_000)
                .unwrap(),
        );
        let mut service = HubService::with_bundle_root(&self.bundle_root)
            .with_run_control_owner(owner.clone())
            .unwrap();
        service.prepare_delivery_state_writer().unwrap();
        self.service = service;
        self.owner = Some(owner);
    }
}

#[cfg(unix)]
fn test_recipe() -> tw_core::AnalysisRecipe {
    tw_core::AnalysisRecipe {
        target: "dynamic_loading_linux_x86_64".into(),
        requested_capabilities: vec!["modules.lifecycle".into()],
        string_bytes: 4096,
        memory_bytes: 1024,
        stack_frames: 16,
        timeout_seconds: 600,
    }
}

#[cfg(unix)]
fn test_node_model(node_id: &str) -> tw_core::NodeCapabilityModel {
    tw_core::NodeCapabilityModel {
        node_id: tw_core::NodeId(node_id.to_owned()),
        platform: tw_core::NodePlatform::Linux,
        architecture: "x86_64".into(),
        adapters: vec![tw_core::CaptureAdapterKind::Frida],
        capture_capabilities: vec![tw_core::NodeCapability {
            name: "modules.lifecycle".into(),
            status: tw_core::CapabilityStatus::Available,
            detail: Some("sanitized-test-fixture".into()),
        }],
        environment_capabilities: Vec::new(),
    }
}

#[cfg(unix)]
fn test_plan() -> tw_core::EffectiveCapturePlan {
    let limits = tw_core::CaptureBudgetProfile::BoundedObservationV1.limits();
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
    let truth = tw_core::CapturePlanTruth {
        schema_version: tw_core::CAPTURE_PLAN_TRUTH_VERSION,
        adapter_kind: tw_core::CaptureAdapterKind::Frida,
        adapter_version: "frida-adapter-v1".into(),
        collector_version: "sensor-v1".into(),
        collector_sha256: "d".repeat(64),
        node_platform: tw_core::NodePlatform::Linux,
        node_architecture: "x86_64".into(),
        target_platform: Some(tw_core::NodePlatform::Linux),
        target_architecture: Some("x86_64".into()),
        target_sha256: Some("e".repeat(64)),
        runtime_version: Some("17.0".into()),
        target_mode: tw_core::CaptureTargetMode::Spawn,
        budget_profile: tw_core::CaptureBudgetProfile::BoundedObservationV1,
        requested_limits: limits.clone(),
        effective_limits: limits.clone(),
        features: vec![tw_core::CaptureFeatureTruth {
            name: "modules.lifecycle".into(),
            requested: true,
            sensor_supported: true,
            available: true,
            enabled: true,
            reason: None,
        }],
        layers,
        node_capability_requirements: Vec::new(),
        sensor_activation_configurable: false,
        runtime_hook_readiness_established: false,
        execution_ready: false,
        reasons: Vec::new(),
    };
    let plan = tw_core::EffectiveCapturePlan {
        requested_capabilities: vec!["modules.lifecycle".into()],
        enabled_capabilities: vec!["modules.lifecycle".into()],
        unavailable_capabilities: Vec::new(),
        string_bytes: limits.string_bytes,
        memory_bytes: limits.memory_bytes,
        stack_frames: limits.stack_frames,
        timeout_seconds: limits.timeout_seconds,
        capture_truth: Some(truth),
    };
    plan.validate().unwrap();
    plan
}

#[cfg(unix)]
fn test_plan_with_reduced_limits(
    recipe: &tw_core::AnalysisRecipe,
) -> tw_core::EffectiveCapturePlan {
    let mut plan = test_plan();
    let profile_limits = tw_core::CaptureBudgetProfile::BoundedObservationV1.limits();
    let requested_limits = tw_core::CapturePlanLimits {
        string_bytes: recipe.string_bytes,
        memory_bytes: recipe.memory_bytes,
        stack_frames: recipe.stack_frames,
        timeout_seconds: recipe.timeout_seconds,
    };
    let effective_limits = tw_core::CapturePlanLimits {
        string_bytes: requested_limits
            .string_bytes
            .min(profile_limits.string_bytes),
        memory_bytes: requested_limits
            .memory_bytes
            .min(profile_limits.memory_bytes),
        stack_frames: requested_limits
            .stack_frames
            .min(profile_limits.stack_frames),
        timeout_seconds: requested_limits
            .timeout_seconds
            .min(profile_limits.timeout_seconds),
    };
    let truth = plan.capture_truth.as_mut().unwrap();
    truth.requested_limits = requested_limits;
    truth.effective_limits = effective_limits.clone();
    truth.reasons.push(tw_core::CapturePlanReason::LimitReduced);
    plan.string_bytes = effective_limits.string_bytes;
    plan.memory_bytes = effective_limits.memory_bytes;
    plan.stack_frames = effective_limits.stack_frames;
    plan.timeout_seconds = effective_limits.timeout_seconds;
    plan.validate().unwrap();
    plan
}

#[cfg(unix)]
fn test_calls_enabled_plan() -> (
    tw_core::AnalysisRecipe,
    tw_core::NodeCapabilityModel,
    tw_core::EffectiveCapturePlan,
) {
    let mut recipe = test_recipe();
    recipe.requested_capabilities = vec!["calls.selected".into()];
    let mut node = test_node_model("node-a");
    node.capture_capabilities = vec![tw_core::NodeCapability {
        name: "calls.selected".into(),
        status: tw_core::CapabilityStatus::Available,
        detail: Some("PRIVATE_TEST_NODE_DETAIL /private/path".into()),
    }];
    let mut plan = test_plan();
    plan.requested_capabilities = recipe.requested_capabilities.clone();
    plan.enabled_capabilities = recipe.requested_capabilities.clone();
    plan.unavailable_capabilities.clear();
    plan.capture_truth.as_mut().unwrap().features = vec![tw_core::CaptureFeatureTruth {
        name: "calls.selected".into(),
        requested: true,
        sensor_supported: true,
        available: true,
        enabled: true,
        reason: None,
    }];
    plan.validate().unwrap();
    (recipe, node, plan)
}

#[cfg(unix)]
fn test_unavailable_plan(
    declaration: Option<tw_core::CapabilityStatus>,
) -> (
    tw_core::AnalysisRecipe,
    tw_core::NodeCapabilityModel,
    tw_core::EffectiveCapturePlan,
) {
    let recipe = test_recipe();
    let recipe = tw_core::AnalysisRecipe {
        requested_capabilities: vec!["calls.selected".into(), "modules.lifecycle".into()],
        ..recipe
    };
    let mut node = test_node_model("node-a");
    node.capture_capabilities = vec![tw_core::NodeCapability {
        name: "modules.lifecycle".into(),
        status: tw_core::CapabilityStatus::Available,
        detail: Some("PRIVATE_TEST_NODE_DETAIL /private/path".into()),
    }];
    if let Some(status) = declaration {
        node.capture_capabilities.push(tw_core::NodeCapability {
            name: "calls.selected".into(),
            status,
            detail: Some("PRIVATE_TEST_NODE_DETAIL /private/path".into()),
        });
    }
    let mut plan = test_plan();
    let truth = plan.capture_truth.as_mut().unwrap();
    truth.features = vec![
        tw_core::CaptureFeatureTruth {
            name: "calls.selected".into(),
            requested: true,
            sensor_supported: true,
            available: false,
            enabled: false,
            reason: Some(if declaration.is_some() {
                tw_core::CapturePlanReason::RequestedFeatureUnavailable
            } else {
                tw_core::CapturePlanReason::MissingCapabilityDeclaration
            }),
        },
        tw_core::CaptureFeatureTruth {
            name: "modules.lifecycle".into(),
            requested: true,
            sensor_supported: true,
            available: true,
            enabled: true,
            reason: None,
        },
    ];
    truth.reasons = vec![tw_core::CapturePlanReason::RequestedFeatureUnavailable];
    plan.requested_capabilities = recipe.requested_capabilities.clone();
    plan.enabled_capabilities = vec!["modules.lifecycle".into()];
    plan.unavailable_capabilities = vec!["calls.selected".into()];
    plan.validate().unwrap();
    (recipe, node, plan)
}

#[cfg(unix)]
fn test_capture_summary_request(
    module_sha256: &str,
    node_id: &str,
    run_id: &str,
    snapshot: &str,
    content_identity: Option<&str>,
) -> analyst_query::AnalystQueryRequest {
    analyst_query::AnalystQueryRequest {
        version: analyst_query::ANALYST_QUERY_PROTOCOL_VERSION,
        role: analyst_query::ANALYST_ROLE.into(),
        operation: analyst_query::ANALYST_GET_RUN_CAPTURE_SUMMARY_OPERATION.into(),
        client_name: Some("analyst-query-tests".into()),
        module_sha256: Some(module_sha256.into()),
        node_id: Some(node_id.into()),
        run_id: Some(run_id.into()),
        page_size: None,
        cursor: None,
        module_id: Some(format!("sha256:{module_sha256}")),
        expected_snapshot: Some(snapshot.into()),
        expected_content_identity: content_identity.map(str::to_owned),
        rva_query: None,
        evidence_ids: None,
        evidence_filters: None,
        source_state: None,
    }
}

#[cfg(unix)]
fn module_loaded_frame(sequence: u64, name: &str, path: &str, sha256: Option<&str>) -> Vec<u8> {
    module_loaded_frame_at(
        sequence,
        name,
        path,
        0x1000_u64 + sequence * 0x1000,
        4096,
        sha256,
    )
}

#[cfg(unix)]
fn module_loaded_frame_at(
    sequence: u64,
    name: &str,
    path: &str,
    runtime_base: u64,
    size: u64,
    sha256: Option<&str>,
) -> Vec<u8> {
    let mut module = serde_json::json!({
        "name": name,
        "path": path,
        "base_address": format!("0x{runtime_base:x}"),
        "size": size,
    });
    if let Some(sha256) = sha256 {
        module["sha256"] = serde_json::Value::String(sha256.to_owned());
    }
    collector_event(serde_json::json!({
        "event_type": "module_loaded",
        "sequence": sequence,
        "observed_at": "2026-10-03T12:00:00Z",
        "agent_version": "sanitized-analyst-query-test",
        "process_id": 42,
        "module": module,
    }))
}

#[cfg(unix)]
async fn send_protected_query(
    config_path: &std::path::Path,
    request: &analyst_query::AnalystQueryRequest,
) -> analyst_query::AnalystQueryResponse {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let socket_path = analyst_query::analyst_socket_path(config_path).unwrap();
    let mut stream = tokio::net::UnixStream::connect(socket_path).await.unwrap();
    let payload = serde_json::to_vec(request).unwrap();
    assert!(payload.len() <= analyst_query::MAX_ANALYST_REQUEST_FRAME);
    stream.write_u32(payload.len() as u32).await.unwrap();
    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();
    let response_len = stream.read_u32().await.unwrap() as usize;
    assert!(response_len > 0 && response_len <= analyst_query::MAX_ANALYST_RESPONSE_FRAME);
    let mut response = vec![0; response_len];
    stream.read_exact(&mut response).await.unwrap();
    serde_json::from_slice(&response).unwrap()
}

#[cfg(unix)]
fn module_runs_request(
    sha256: &str,
    page_size: usize,
    cursor: Option<String>,
) -> analyst_query::AnalystQueryRequest {
    analyst_query::AnalystQueryRequest {
        version: analyst_query::ANALYST_QUERY_PROTOCOL_VERSION,
        role: analyst_query::ANALYST_ROLE.into(),
        operation: analyst_query::ANALYST_MODULE_RUNS_OPERATION.into(),
        client_name: Some("analyst-query-tests".into()),
        module_sha256: Some(sha256.into()),
        node_id: None,
        run_id: None,
        page_size: Some(page_size),
        cursor,
        module_id: None,
        expected_snapshot: None,
        expected_content_identity: None,
        rva_query: None,
        evidence_ids: None,
        evidence_filters: None,
        source_state: None,
    }
}

#[cfg(unix)]
fn correlations_request(
    module_sha256: &str,
    node_run: (&str, &str),
    snapshot: &str,
    content_identity: Option<&str>,
    page_size: usize,
    evidence_ids: Vec<String>,
    cursor: Option<String>,
) -> analyst_query::AnalystQueryRequest {
    analyst_query::AnalystQueryRequest {
        version: analyst_query::ANALYST_QUERY_PROTOCOL_VERSION,
        role: analyst_query::ANALYST_ROLE.into(),
        operation: analyst_query::ANALYST_CORRELATIONS_FOR_EVIDENCE_OPERATION.into(),
        client_name: Some("analyst-query-tests".into()),
        module_sha256: Some(module_sha256.into()),
        node_id: Some(node_run.0.into()),
        run_id: Some(node_run.1.into()),
        page_size: Some(page_size),
        cursor,
        module_id: Some(format!("sha256:{module_sha256}")),
        expected_snapshot: Some(snapshot.into()),
        expected_content_identity: content_identity.map(str::to_owned),
        rva_query: None,
        evidence_ids: Some(evidence_ids),
        evidence_filters: None,
        source_state: None,
    }
}

#[cfg(unix)]
#[tokio::test]
async fn managed_discovery_uses_exact_sha_deduplicates_run_candidates_and_keeps_run_only_summary() {
    let fixture = ManagedAnalystFixture::new().await;
    let sha_a = "a".repeat(64);
    let sha_b = "b".repeat(64);
    let hashed_run = fixture.add_live_run(&[
        (
            "zeta.dll",
            "/private/analyst-query/secret/zeta.dll",
            Some(&sha_a),
        ),
        (
            "alpha.dll",
            "/private/analyst-query/secret/alpha.dll",
            Some(&sha_a),
        ),
        (
            "alpha.dll",
            "/private/analyst-query/elsewhere/alpha.dll",
            Some(&sha_b),
        ),
    ]);
    let unhashed_run = fixture.add_live_run(&[(
        "runtime-only.dll",
        "/private/analyst-query/secret/runtime-only.dll",
        None,
    )]);

    let uppercase_sha = sha_a.to_ascii_uppercase();
    let found_a = fixture.query(
        analyst_query::ANALYST_FIND_MODULES_OPERATION,
        Some(&uppercase_sha),
        None,
        None,
    );
    assert!(found_a.accepted);
    assert_eq!(found_a.module_sha256.as_deref(), Some(sha_a.as_str()));
    assert_eq!(found_a.modules.len(), 1);
    assert_eq!(found_a.modules[0].sha256, sha_a);
    assert_eq!(found_a.modules[0].label, "alpha.dll");

    let found_b = fixture.query(
        analyst_query::ANALYST_FIND_MODULES_OPERATION,
        Some(&sha_b),
        None,
        None,
    );
    assert!(found_b.accepted);
    assert_eq!(found_b.modules.len(), 1);
    assert_eq!(found_b.modules[0].sha256, sha_b);
    assert_eq!(found_b.modules[0].label, found_a.modules[0].label);

    let module_runs = fixture.query(
        analyst_query::ANALYST_MODULE_RUNS_OPERATION,
        Some(&sha_a),
        None,
        None,
    );
    assert!(module_runs.accepted);
    assert_eq!(module_runs.items.len(), 1);
    assert_eq!(module_runs.items[0].run_id, hashed_run.run_id);
    assert_eq!(
        module_runs.items[0].module_sha256.as_deref(),
        Some(sha_a.as_str())
    );
    assert_eq!(
        module_runs.items[0].module_label.as_deref(),
        Some("alpha.dll")
    );
    assert_eq!(module_runs.items[0].observed_module_count, 2);
    assert!(module_runs.items[0].live);
    assert!(!module_runs.items[0].committed);
    assert!(!serde_json::to_string(&module_runs)
        .unwrap()
        .contains("/private/analyst-query"));

    let unknown = fixture.query(
        analyst_query::ANALYST_FIND_MODULES_OPERATION,
        Some(&"f".repeat(64)),
        None,
        None,
    );
    assert!(unknown.accepted);
    assert!(unknown.modules.is_empty());
    let malformed = fixture.query(
        analyst_query::ANALYST_FIND_MODULES_OPERATION,
        Some("abc"),
        None,
        None,
    );
    assert!(!malformed.accepted);
    assert_eq!(
        malformed.error,
        Some(analyst_query::AnalystErrorCode::InvalidSha256)
    );

    let run_only = fixture.query(
        analyst_query::ANALYST_GET_RUN_SUMMARY_OPERATION,
        None,
        Some("node-a"),
        Some(&unhashed_run.run_id),
    );
    assert!(run_only.accepted);
    let summary = run_only.summary.unwrap();
    assert_eq!(summary.node_id, "node-a");
    assert_eq!(summary.run_id, unhashed_run.run_id);
    assert_eq!(summary.module_sha256, None);
    assert_eq!(summary.module_label, None);
    assert_eq!(summary.observed_module_count, 0);

    let unknown_run = fixture.query(
        analyst_query::ANALYST_GET_RUN_SUMMARY_OPERATION,
        None,
        Some("node-a"),
        Some("run-does-not-exist"),
    );
    assert!(!unknown_run.accepted);
    assert_eq!(
        unknown_run.error,
        Some(analyst_query::AnalystErrorCode::UnknownRun)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn protected_analyst_listener_accepts_v1_handshake_then_v2_query_on_separate_connections() {
    let fixture = ManagedAnalystFixture::new().await;
    let sha = "9".repeat(64);
    let run = fixture.add_live_run(&[("protected.dll", "/private/protected.dll", Some(&sha))]);

    let listener = analyst_query::bind_analyst_listener(fixture.owner())
        .await
        .unwrap();
    let server = tokio::spawn(analyst_query::serve_analyst_listener_with_service(
        listener,
        Some(fixture.service.clone()),
    ));
    let handshake = analyst_query::call_handshake(&fixture.config_path)
        .await
        .unwrap();
    assert!(handshake.accepted);
    assert_eq!(handshake.version, analyst_query::ANALYST_PROTOCOL_VERSION);
    assert_eq!(handshake.hub_id, fixture.owner().hub_id());

    let query =
        send_protected_query(&fixture.config_path, &module_runs_request(&sha, 8, None)).await;
    assert!(query.accepted);
    assert_eq!(query.version, analyst_query::ANALYST_QUERY_PROTOCOL_VERSION);
    assert_eq!(query.items.len(), 1);
    assert_eq!(query.items[0].module_sha256.as_deref(), Some(sha.as_str()));
    assert!(!query.items[0].run_id.is_empty());

    let mut owner_source_request = module_runs_request(&sha, 8, None);
    owner_source_request.role = "owner".into();
    owner_source_request.source_state = Some(analyst_query::AnalystSourceState::Active);
    let mut node_evidence_request = analyst_query::AnalystQueryRequest {
        version: analyst_query::ANALYST_QUERY_PROTOCOL_VERSION,
        role: "node".into(),
        operation: analyst_query::ANALYST_EVIDENCE_BY_RVA_OPERATION.into(),
        client_name: Some("analyst-query-tests".into()),
        module_sha256: Some(sha.clone()),
        node_id: Some(run.node_id.clone()),
        run_id: Some(run.run_id.clone()),
        page_size: Some(1),
        cursor: None,
        module_id: Some(format!("sha256:{sha}")),
        expected_snapshot: query.snapshot.clone(),
        expected_content_identity: None,
        rva_query: Some(analyst_query::AnalystRvaQuery::Point {
            rva: analyst_query::AnalystRvaAddress(0x30),
        }),
        evidence_ids: None,
        evidence_filters: Some(analyst_query::AnalystEvidenceFilters {
            record_kind: Some(analyst_query::AnalystEvidenceRecordKind::Observation),
            process_id: Some(0),
            thread_id: Some(0),
        }),
        source_state: None,
    };
    let mut enrollment_source_request = module_runs_request(&sha, 8, None);
    enrollment_source_request.role = "enrollment".into();
    enrollment_source_request.source_state = Some(analyst_query::AnalystSourceState::Finalized);
    for request in [
        owner_source_request,
        node_evidence_request.clone(),
        enrollment_source_request,
    ] {
        let denied = send_protected_query(&fixture.config_path, &request).await;
        assert!(!denied.accepted, "{denied:?}");
        assert_eq!(
            denied.error,
            Some(analyst_query::AnalystErrorCode::RoleDenied)
        );
    }
    node_evidence_request.role = "enrollment".into();
    let denied_enrollment_filter =
        send_protected_query(&fixture.config_path, &node_evidence_request).await;
    assert_eq!(
        denied_enrollment_filter.error,
        Some(analyst_query::AnalystErrorCode::RoleDenied)
    );

    let protected_capture = send_protected_query(
        &fixture.config_path,
        &test_capture_summary_request(
            &sha,
            &run.node_id,
            &run.run_id,
            query.snapshot.as_deref().unwrap(),
            None,
        ),
    )
    .await;
    assert!(protected_capture.accepted, "{protected_capture:?}");
    assert_eq!(
        protected_capture.snapshot, query.snapshot,
        "capture summary binds the same multi-Run SHA discovery snapshot"
    );
    assert!(protected_capture.summary.as_ref().unwrap().live);
    assert_eq!(
        protected_capture.summary.as_ref().unwrap().module_sha256,
        None,
        "capture summary exposes Run-only lifecycle context"
    );
    assert_eq!(
        protected_capture.summary.as_ref().unwrap().module_label,
        None,
        "selected module identity remains separate from Run-only context"
    );
    assert_eq!(
        protected_capture.module_sha256.as_deref(),
        Some(sha.as_str())
    );
    assert_eq!(
        protected_capture.module_id.as_deref(),
        Some(format!("sha256:{sha}").as_str())
    );
    assert_eq!(
        protected_capture
            .capture_summary
            .as_ref()
            .unwrap()
            .plan_sha256,
        Some(accepted_plan_sha256(&run).unwrap())
    );
    server.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn managed_query_pages_are_deterministic_and_cursors_bind_query_snapshot_and_service_epoch() {
    let mut fixture = ManagedAnalystFixture::new().await;
    let sha = "8".repeat(64);
    let other_sha = "7".repeat(64);
    let mut runs = Vec::new();
    for index in 0..4 {
        let name = format!("same-{index}.dll");
        let path = format!("/private/page-tests/{index}.dll");
        runs.push(fixture.add_live_run(&[(name.as_str(), path.as_str(), Some(&sha))]));
    }

    let first = fixture.query_page(&sha, 2, None);
    assert!(first.accepted);
    assert_eq!(first.items.len(), 2);
    let mut active_request = module_runs_request(&sha, 2, None);
    active_request.source_state = Some(analyst_query::AnalystSourceState::Active);
    let active_first = fixture
        .service
        .analyst_query_response(&active_request, fixture.owner().hub_id());
    assert!(active_first.accepted, "{active_first:?}");
    assert_eq!(active_first.items, first.items);
    assert_eq!(active_first.snapshot, first.snapshot);
    assert!(active_first
        .items
        .iter()
        .all(|summary| summary.live && !summary.committed));
    let active_cursor = active_first.next_cursor.clone().unwrap();
    let mut active_continuation = active_request.clone();
    active_continuation.cursor = Some(active_cursor);
    let active_second = fixture
        .service
        .analyst_query_response(&active_continuation, fixture.owner().hub_id());
    assert!(active_second.accepted, "{active_second:?}");
    assert_eq!(active_second.items.len(), 2);
    assert!(active_second
        .items
        .iter()
        .all(|summary| summary.live && !summary.committed));
    assert!(active_second.next_cursor.is_none());

    let repeat_first = fixture.query_page(&sha, 2, None);
    assert_eq!(repeat_first.items, first.items);
    assert_eq!(repeat_first.snapshot, first.snapshot);
    assert_eq!(repeat_first.next_cursor, first.next_cursor);
    let cursor = first.next_cursor.clone().unwrap();

    let changed_sha = fixture.query_page(&other_sha, 2, Some(cursor.clone()));
    assert_eq!(
        changed_sha.error,
        Some(analyst_query::AnalystErrorCode::SnapshotStale)
    );
    let changed_size = fixture.query_page(&sha, 3, Some(cursor.clone()));
    assert_eq!(
        changed_size.error,
        Some(analyst_query::AnalystErrorCode::SnapshotStale)
    );
    let malformed = fixture.query_page(&sha, 2, Some("not+a+cursor".into()));
    assert_eq!(
        malformed.error,
        Some(analyst_query::AnalystErrorCode::InvalidCursor)
    );
    let mut wrong_version = analyst_query::decode_cursor(&cursor).unwrap();
    wrong_version.version += 1;
    let wrong_version = analyst_query::encode_cursor(&wrong_version).unwrap();
    let wrong_version = fixture.query_page(&sha, 2, Some(wrong_version));
    assert_eq!(
        wrong_version.error,
        Some(analyst_query::AnalystErrorCode::InvalidCursor)
    );

    let second = fixture.query_page(&sha, 2, Some(cursor));
    assert!(second.accepted);
    assert_eq!(second.items.len(), 2);
    assert!(second.next_cursor.is_none());
    let mut paged_ids = first
        .items
        .iter()
        .chain(second.items.iter())
        .map(|item| item.run_id.clone())
        .collect::<Vec<_>>();
    let mut unique_ids = paged_ids.clone();
    unique_ids.sort();
    unique_ids.dedup();
    assert_eq!(unique_ids.len(), 4);
    paged_ids.sort();
    let mut expected_ids = runs
        .iter()
        .map(|run| run.run_id.clone())
        .collect::<Vec<_>>();
    expected_ids.sort();
    assert_eq!(paged_ids, expected_ids);

    let unsupported = fixture.service.analyst_query_response(
        &analyst_query::AnalystQueryRequest {
            version: analyst_query::ANALYST_PROTOCOL_VERSION,
            ..module_runs_request(&sha, 2, None)
        },
        fixture.owner().hub_id(),
    );
    assert_eq!(
        unsupported.error,
        Some(analyst_query::AnalystErrorCode::UnsupportedVersion)
    );

    let before_live_change = fixture.query_page(&sha, 2, None);
    let stale_after_module_change = before_live_change.next_cursor.clone().unwrap();
    fixture.add_module_to_live_run(
        &runs[0],
        2,
        "new-observation.dll",
        "/private/page-tests/new-observation.dll",
        &other_sha,
    );
    let stale_after_module_change = fixture.query_page(&sha, 2, Some(stale_after_module_change));
    assert_eq!(
        stale_after_module_change.error,
        Some(analyst_query::AnalystErrorCode::SnapshotStale)
    );

    let before_restart = fixture.query_page(&sha, 8, None);
    assert!(before_restart.accepted);
    let restart_cursor = fixture.query_page(&sha, 2, None).next_cursor.unwrap();
    fixture.restart_service();
    let stale_after_restart = fixture.query_page(&sha, 2, Some(restart_cursor));
    assert_eq!(
        stale_after_restart.error,
        Some(analyst_query::AnalystErrorCode::SnapshotStale)
    );
    let after_restart = fixture.query_page(&sha, 8, None);
    assert!(after_restart.accepted);
    assert_eq!(after_restart.items, before_restart.items);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn finalized_managed_outcomes_publish_safe_summaries_and_survive_owner_reopen() {
    let mut fixture = ManagedAnalystFixture::new().await;
    let sha = "6".repeat(64);
    let modules = [(
        "published.dll",
        "/private/finalized/published.dll",
        Some(sha.as_str()),
    )];
    let succeeded = fixture.add_run(&modules, Some(TestOutcome::Succeeded));
    let failed = fixture.add_run(&modules, Some(TestOutcome::Failed));
    let cancelled = fixture.add_run(&modules, Some(TestOutcome::Cancelled));
    let interrupted = fixture.add_run(&modules, Some(TestOutcome::Interrupted));

    let before = fixture.query_page(&sha, 8, None);
    assert!(before.accepted);
    assert_eq!(before.items.len(), 4);
    let mut finalized_request = module_runs_request(&sha, 2, None);
    finalized_request.source_state = Some(analyst_query::AnalystSourceState::Finalized);
    let finalized_first = fixture
        .service
        .analyst_query_response(&finalized_request, fixture.owner().hub_id());
    assert!(finalized_first.accepted, "{finalized_first:?}");
    assert_eq!(finalized_first.items.len(), 2);
    assert_eq!(finalized_first.snapshot, before.snapshot);
    assert!(finalized_first
        .items
        .iter()
        .all(|summary| summary.committed));
    let finalized_cursor = finalized_first.next_cursor.clone().unwrap();
    let mut finalized_continuation = finalized_request.clone();
    finalized_continuation.cursor = Some(finalized_cursor.clone());
    let finalized_second = fixture
        .service
        .analyst_query_response(&finalized_continuation, fixture.owner().hub_id());
    assert!(finalized_second.accepted, "{finalized_second:?}");
    assert_eq!(finalized_second.items.len(), 2);
    assert!(finalized_second
        .items
        .iter()
        .all(|summary| summary.committed));
    assert!(finalized_second.next_cursor.is_none());
    let all_finalized_ids = finalized_first
        .items
        .iter()
        .chain(finalized_second.items.iter())
        .map(|summary| summary.run_id.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(all_finalized_ids.len(), 4);

    for changed_source in [Some(analyst_query::AnalystSourceState::Active), None] {
        let mut changed_request = finalized_request.clone();
        changed_request.source_state = changed_source;
        changed_request.cursor = Some(finalized_cursor.clone());
        let changed_response = fixture
            .service
            .analyst_query_response(&changed_request, fixture.owner().hub_id());
        assert_eq!(
            changed_response.error,
            Some(analyst_query::AnalystErrorCode::SnapshotStale)
        );
    }
    let mut active_request = module_runs_request(&sha, 2, None);
    active_request.source_state = Some(analyst_query::AnalystSourceState::Active);
    let active_response = fixture
        .service
        .analyst_query_response(&active_request, fixture.owner().hub_id());
    assert!(active_response.accepted, "{active_response:?}");
    assert!(active_response.items.is_empty());
    assert_eq!(active_response.snapshot, before.snapshot);
    let by_id = before
        .items
        .iter()
        .map(|item| (item.run_id.as_str(), item))
        .collect::<std::collections::BTreeMap<_, _>>();
    for (record, expected) in [
        (&succeeded, analyst_query::AnalystRunOutcome::Succeeded),
        (&failed, analyst_query::AnalystRunOutcome::Failed),
        (&cancelled, analyst_query::AnalystRunOutcome::Cancelled),
        (&interrupted, analyst_query::AnalystRunOutcome::Interrupted),
    ] {
        let summary = by_id[record.run_id.as_str()];
        assert_eq!(summary.outcome, Some(expected));
        assert!(summary.accepted_evidence);
        assert!(!summary.live);
        assert!(summary.committed);
        assert_eq!(
            summary.completed,
            matches!(expected, analyst_query::AnalystRunOutcome::Succeeded)
        );
        assert_eq!(summary.module_sha256.as_deref(), Some(sha.as_str()));
        assert_eq!(summary.observed_module_count, 1);
        assert!(summary.content_identity.is_some());
        assert_eq!(summary.final_sequence, Some(1));

        let capture_response = fixture.service.analyst_query_response(
            &test_capture_summary_request(
                &sha,
                &record.node_id,
                &record.run_id,
                before.snapshot.as_deref().unwrap(),
                summary.content_identity.as_deref(),
            ),
            fixture.owner().hub_id(),
        );
        assert!(capture_response.accepted, "{capture_response:?}");
        let capture = capture_response.capture_summary.as_ref().unwrap();
        assert_eq!(
            capture_response.summary.as_ref().unwrap().outcome,
            Some(expected)
        );
        assert_eq!(capture.node_id, record.node_id);
        assert_eq!(capture.run_id, record.run_id);
        assert_eq!(capture.module_sha256, sha);
        assert_eq!(capture.module_id, format!("sha256:{sha}"));
        assert_eq!(capture.snapshot, before.snapshot.as_deref().unwrap());
        assert_eq!(capture.content_identity, summary.content_identity);
        assert_eq!(
            capture.assignment_fingerprint,
            record.assignment_fingerprint
        );
        assert_eq!(
            capture.plan_source,
            analyst_query::AnalystCapturePlanSource::AcceptedRunPlan
        );
        assert!(capture.plan_available);
        assert_eq!(
            capture.plan_sha256,
            Some(accepted_plan_sha256(record).unwrap())
        );
        assert!(capture.declaration_snapshot_available);
        assert_eq!(capture.declared_capture_capabilities.len(), 1);
        assert_eq!(
            capture.declared_capture_capabilities[0].status,
            tw_core::CapabilityStatus::Available
        );
        assert!(capture.features[0].requested);
        assert_eq!(
            capture.features[0].declaration,
            Some(tw_core::CapabilityStatus::Available)
        );
        assert!(capture.features[0].available);
        assert!(capture.features[0].enabled);
        let limits = tw_core::CaptureBudgetProfile::BoundedObservationV1.limits();
        assert_eq!(capture.requested_limits, Some(limits.clone()));
        assert_eq!(capture.effective_limits, Some(limits));
        assert_eq!(capture.limits_reduced, Some(false));
        let expected_target_sha = "e".repeat(64);
        assert_eq!(
            capture.target_sha256.as_deref(),
            Some(expected_target_sha.as_str())
        );
        assert_ne!(capture.target_sha256.as_deref(), Some(sha.as_str()));
        let capture_json = serde_json::to_string(capture).unwrap();
        assert!(!capture_json.contains("PRIVATE_TEST_NODE_DETAIL"));
        assert!(!capture_json.contains("requested_target"));
        assert!(!capture_json.contains("observed_module_count"));
        assert!(!capture_json.contains("/private/"));
        if expected == analyst_query::AnalystRunOutcome::Succeeded {
            let bundle_path = fixture
                .bundle_root
                .join(&record.node_id)
                .join(&record.run_id);
            let bundle = tw_core::TraceBundle::load(&bundle_path).unwrap();
            let provenance = bundle.manifest.managed_capture.as_ref().unwrap();
            assert_eq!(
                capture.plan_sha256.as_deref(),
                Some(provenance.plan_sha256.as_str())
            );
            assert_eq!(
                capture.requested_limits.as_ref(),
                Some(&provenance.requested_limits)
            );
            assert_eq!(
                capture.effective_limits.as_ref(),
                Some(&provenance.effective_limits)
            );
            assert_eq!(capture.reasons, provenance.capture_truth.reasons);
            assert_eq!(
                capture.features.len(),
                provenance.capture_truth.features.len()
            );
            for (projected, persisted) in capture
                .features
                .iter()
                .zip(provenance.capture_truth.features.iter())
            {
                assert_eq!(projected.name, persisted.name);
                assert_eq!(projected.requested, persisted.requested);
                assert_eq!(projected.sensor_supported, persisted.sensor_supported);
                assert_eq!(projected.available, persisted.available);
                assert_eq!(projected.enabled, persisted.enabled);
                assert_eq!(projected.reason, persisted.reason);
            }
        }

        let lifecycle_evidence_id = format!("evidence:{}:1:module-loaded", record.run_id);
        let correlation_response = fixture.service.analyst_query_response(
            &correlations_request(
                &sha,
                (&record.node_id, &record.run_id),
                before.snapshot.as_deref().unwrap(),
                summary.content_identity.as_deref(),
                8,
                vec![lifecycle_evidence_id.clone()],
                None,
            ),
            fixture.owner().hub_id(),
        );
        assert!(correlation_response.accepted, "{correlation_response:?}");
        assert_eq!(
            correlation_response.summary.as_ref().unwrap().outcome,
            Some(expected)
        );
        assert_eq!(
            correlation_response.summary.as_ref().unwrap().completed,
            matches!(expected, analyst_query::AnalystRunOutcome::Succeeded)
        );
        assert_eq!(
            correlation_response
                .summary
                .as_ref()
                .unwrap()
                .content_identity,
            summary.content_identity
        );
        let lifecycle_edge = correlation_response
            .correlation_items
            .as_ref()
            .unwrap()
            .iter()
            .find(|item| {
                item.correlation_id == format!("correlation:{}:1:module-process", record.run_id)
            })
            .expect("ModuleLoaded evidence has a deterministic module/process edge");
        assert_eq!(lifecycle_edge.relationship, "module_observed_in_process");
        assert_eq!(lifecycle_edge.from.kind, "module");
        assert_eq!(lifecycle_edge.to.kind, "process");
        assert_eq!(lifecycle_edge.evidence_ids, vec![lifecycle_evidence_id]);
    }

    let succeeded_identity = by_id[succeeded.run_id.as_str()]
        .content_identity
        .as_deref()
        .unwrap();
    let cross_run = fixture.service.analyst_query_response(
        &test_capture_summary_request(
            &sha,
            &failed.node_id,
            &failed.run_id,
            before.snapshot.as_deref().unwrap(),
            Some(succeeded_identity),
        ),
        fixture.owner().hub_id(),
    );
    assert_eq!(
        cross_run.error,
        Some(analyst_query::AnalystErrorCode::IdentityMismatch)
    );

    fixture.restart_service();
    let after = fixture.query_page(&sha, 8, None);
    assert!(after.accepted);
    assert_eq!(after.items, before.items);
}

#[cfg(unix)]
#[tokio::test]
async fn capture_summary_tracks_live_terminal_unpublished_and_finalized_plan_identity() {
    let fixture = ManagedAnalystFixture::new().await;
    let sha = "8".repeat(64);
    let live = fixture.add_live_run(&[("continuity.dll", "/private/continuity.dll", Some(&sha))]);
    let second = fixture.add_live_run(&[("same-sha.dll", "/private/same-sha.dll", Some(&sha))]);

    let live_selection = fixture.query_page(&sha, 8, None);
    assert!(live_selection.accepted);
    assert_eq!(live_selection.items.len(), 2);
    let live_capture = fixture.service.analyst_query_response(
        &test_capture_summary_request(
            &sha,
            &live.node_id,
            &live.run_id,
            live_selection.snapshot.as_deref().unwrap(),
            None,
        ),
        fixture.owner().hub_id(),
    );
    assert!(live_capture.accepted, "{live_capture:?}");
    assert!(live_capture.summary.as_ref().unwrap().live);
    assert!(!live_capture.summary.as_ref().unwrap().committed);
    let plan_sha256 = live_capture
        .capture_summary
        .as_ref()
        .unwrap()
        .plan_sha256
        .clone();
    assert_eq!(plan_sha256, Some(accepted_plan_sha256(&live).unwrap()));

    let mut stale = test_capture_summary_request(
        &sha,
        &live.node_id,
        &live.run_id,
        live_selection.snapshot.as_deref().unwrap(),
        None,
    );
    stale.page_size = Some(1);
    let extra_filter = fixture
        .service
        .analyst_query_response(&stale, fixture.owner().hub_id());
    assert_eq!(
        extra_filter.error,
        Some(analyst_query::AnalystErrorCode::InvalidRequest)
    );

    let mut cross_node = test_capture_summary_request(
        &sha,
        "node-b",
        &live.run_id,
        live_selection.snapshot.as_deref().unwrap(),
        None,
    );
    cross_node.role = "analyst".into();
    let cross_context = fixture
        .service
        .analyst_query_response(&cross_node, fixture.owner().hub_id());
    assert_eq!(
        cross_context.error,
        Some(analyst_query::AnalystErrorCode::UnknownRun)
    );

    let unknown_module_sha = "f".repeat(64);
    let unknown_module = fixture.service.analyst_query_response(
        &test_capture_summary_request(
            &unknown_module_sha,
            &live.node_id,
            &live.run_id,
            live_selection.snapshot.as_deref().unwrap(),
            None,
        ),
        fixture.owner().hub_id(),
    );
    assert_eq!(
        unknown_module.error,
        Some(analyst_query::AnalystErrorCode::UnknownModule)
    );

    fixture.report_live_run_succeeded_without_finalize_at(&live, 1);
    let terminal_selection = fixture.query_page(&sha, 8, None);
    assert!(terminal_selection.accepted);
    let terminal_summary = terminal_selection
        .items
        .iter()
        .find(|summary| summary.run_id == live.run_id)
        .unwrap();
    assert_eq!(
        terminal_summary.outcome,
        Some(analyst_query::AnalystRunOutcome::Succeeded)
    );
    assert!(!terminal_summary.live);
    assert!(!terminal_summary.committed);
    let mut active_source = module_runs_request(&sha, 8, None);
    active_source.source_state = Some(analyst_query::AnalystSourceState::Active);
    let active_after_terminal = fixture
        .service
        .analyst_query_response(&active_source, fixture.owner().hub_id());
    assert!(active_after_terminal.accepted, "{active_after_terminal:?}");
    assert_eq!(active_after_terminal.items.len(), 1);
    assert_eq!(active_after_terminal.items[0].run_id, second.run_id);
    let mut finalized_source = module_runs_request(&sha, 8, None);
    finalized_source.source_state = Some(analyst_query::AnalystSourceState::Finalized);
    let finalized_before_publication = fixture
        .service
        .analyst_query_response(&finalized_source, fixture.owner().hub_id());
    assert!(finalized_before_publication.accepted);
    assert!(finalized_before_publication.items.is_empty());
    let stale_live = fixture.service.analyst_query_response(
        &test_capture_summary_request(
            &sha,
            &live.node_id,
            &live.run_id,
            live_selection.snapshot.as_deref().unwrap(),
            None,
        ),
        fixture.owner().hub_id(),
    );
    assert_eq!(
        stale_live.error,
        Some(analyst_query::AnalystErrorCode::SnapshotStale)
    );
    let terminal_capture = fixture.service.analyst_query_response(
        &test_capture_summary_request(
            &sha,
            &live.node_id,
            &live.run_id,
            terminal_selection.snapshot.as_deref().unwrap(),
            None,
        ),
        fixture.owner().hub_id(),
    );
    assert!(terminal_capture.accepted, "{terminal_capture:?}");
    assert_eq!(
        terminal_capture
            .capture_summary
            .as_ref()
            .unwrap()
            .plan_sha256,
        plan_sha256
    );

    fixture
        .service
        .finalize_managed_run(&live.node_id, &live.run_id)
        .unwrap();
    let final_selection = fixture.query_page(&sha, 8, None);
    assert!(final_selection.accepted);
    let final_summary = final_selection
        .items
        .iter()
        .find(|summary| summary.run_id == live.run_id)
        .unwrap();
    assert!(final_summary.committed);
    let finalized_after_publication = fixture
        .service
        .analyst_query_response(&finalized_source, fixture.owner().hub_id());
    assert!(
        finalized_after_publication.accepted,
        "{finalized_after_publication:?}"
    );
    assert_eq!(finalized_after_publication.items.len(), 1);
    assert_eq!(finalized_after_publication.items[0].run_id, live.run_id);
    assert!(finalized_after_publication.items[0].committed);
    let final_capture = fixture.service.analyst_query_response(
        &test_capture_summary_request(
            &sha,
            &live.node_id,
            &live.run_id,
            final_selection.snapshot.as_deref().unwrap(),
            final_summary.content_identity.as_deref(),
        ),
        fixture.owner().hub_id(),
    );
    assert!(final_capture.accepted, "{final_capture:?}");
    assert_eq!(
        final_capture.capture_summary.as_ref().unwrap().plan_sha256,
        plan_sha256
    );
    assert_eq!(
        final_capture
            .capture_summary
            .as_ref()
            .unwrap()
            .content_identity,
        final_summary.content_identity
    );
    assert_eq!(final_capture.summary.as_ref().unwrap().run_id, live.run_id);
    assert_ne!(
        final_capture.summary.as_ref().unwrap().run_id,
        second.run_id
    );
}

#[cfg(unix)]
#[tokio::test]
async fn capture_summary_preserves_missing_and_unavailable_declarations_and_limit_reduction() {
    let fixture = ManagedAnalystFixture::new().await;
    let sha = "7".repeat(64);
    let modules = [(
        "capture-summary.dll",
        "/private/capture-summary.dll",
        Some(sha.as_str()),
    )];

    let (missing_recipe, missing_node, missing_plan) = test_unavailable_plan(None);
    let missing_run =
        fixture.add_run_with_plan(&modules, None, missing_recipe, missing_node, missing_plan);

    let (unavailable_recipe, mut unavailable_node, unavailable_plan) =
        test_unavailable_plan(Some(tw_core::CapabilityStatus::Unavailable));
    unavailable_node
        .capture_capabilities
        .push(tw_core::NodeCapability {
            name: "process.enumerate".into(),
            status: tw_core::CapabilityStatus::Unsupported,
            detail: Some("PRIVATE_CAPTURE_DETAIL /private/secret".into()),
        });
    unavailable_node
        .environment_capabilities
        .push(tw_core::NodeCapability {
            name: "runtime.version".into(),
            status: tw_core::CapabilityStatus::Available,
            detail: Some("PRIVATE_ENV_DETAIL /private/runtime".into()),
        });
    let unavailable_run = fixture.add_run_with_plan(
        &modules,
        None,
        unavailable_recipe,
        unavailable_node,
        unavailable_plan,
    );

    let mut reduced_recipe = test_recipe();
    reduced_recipe.string_bytes = 8192;
    reduced_recipe.memory_bytes = 2048;
    reduced_recipe.stack_frames = 32;
    reduced_recipe.timeout_seconds = 1200;
    let reduced_plan = test_plan_with_reduced_limits(&reduced_recipe);
    let reduced_run = fixture.add_run_with_plan(
        &modules,
        None,
        reduced_recipe,
        test_node_model("node-a"),
        reduced_plan,
    );

    let selection = fixture.query_page(&sha, 8, None);
    assert!(selection.accepted);
    let snapshot = selection.snapshot.as_deref().unwrap();
    for (run, expected_declaration, expected_reason) in [
        (
            &missing_run,
            None,
            tw_core::CapturePlanReason::MissingCapabilityDeclaration,
        ),
        (
            &unavailable_run,
            Some(tw_core::CapabilityStatus::Unavailable),
            tw_core::CapturePlanReason::RequestedFeatureUnavailable,
        ),
    ] {
        let run_summary = selection
            .items
            .iter()
            .find(|summary| summary.run_id == run.run_id)
            .unwrap();
        assert!(run_summary.live);
        assert!(!run_summary.committed);
        let response = fixture.service.analyst_query_response(
            &test_capture_summary_request(&sha, &run.node_id, &run.run_id, snapshot, None),
            fixture.owner().hub_id(),
        );
        assert!(response.accepted, "{response:?}");
        let capture = response.capture_summary.unwrap();
        assert!(capture.plan_available);
        assert!(capture.declaration_snapshot_available);
        assert_eq!(capture.features.len(), 2);
        assert!(!capture.features[0].available);
        assert!(!capture.features[0].enabled);
        assert!(capture.features[0].requested);
        assert!(capture.features[0].sensor_supported);
        assert_eq!(capture.features[0].declaration, expected_declaration);
        assert_eq!(capture.features[0].reason, Some(expected_reason));
        assert_eq!(capture.limits_reduced, Some(false));
        assert_eq!(
            capture.reasons,
            vec![tw_core::CapturePlanReason::RequestedFeatureUnavailable]
        );
        let capture_json = serde_json::to_string(&capture).unwrap();
        assert!(!capture_json.contains("observed_module_count"));
        assert!(!capture_json.contains("PRIVATE_"));
        assert!(!capture_json.contains("/private/"));
        if run.run_id == unavailable_run.run_id {
            assert_eq!(capture.declared_capture_capabilities.len(), 3);
            assert_eq!(capture.declared_environment_capabilities.len(), 1);
            assert!(capture
                .declared_capture_capabilities
                .iter()
                .any(|capability| capability.name == "process.enumerate"));
            assert_eq!(
                capture.declared_environment_capabilities[0].name,
                "runtime.version"
            );
        } else {
            assert_eq!(capture.declared_capture_capabilities.len(), 1);
            assert_eq!(
                capture.declared_capture_capabilities[0].name,
                "modules.lifecycle"
            );
        }
    }

    let reduced_response = fixture.service.analyst_query_response(
        &test_capture_summary_request(
            &sha,
            &reduced_run.node_id,
            &reduced_run.run_id,
            snapshot,
            None,
        ),
        fixture.owner().hub_id(),
    );
    assert!(reduced_response.accepted, "{reduced_response:?}");
    let reduced = reduced_response.capture_summary.unwrap();
    assert_eq!(
        reduced.requested_limits.as_ref().unwrap().string_bytes,
        8192
    );
    assert_eq!(
        reduced.effective_limits.as_ref().unwrap().string_bytes,
        4096
    );
    assert_eq!(
        reduced.requested_limits.as_ref().unwrap().timeout_seconds,
        1200
    );
    assert_eq!(
        reduced.effective_limits.as_ref().unwrap().timeout_seconds,
        600
    );
    assert_eq!(
        reduced.budget_profile,
        Some(tw_core::CaptureBudgetProfile::BoundedObservationV1)
    );
    assert_eq!(reduced.limits_reduced, Some(true));
    assert!(reduced
        .reasons
        .contains(&tw_core::CapturePlanReason::LimitReduced));
    assert_eq!(
        reduced.plan_sha256,
        Some(accepted_plan_sha256(&reduced_run).unwrap())
    );
}

#[cfg(unix)]
#[tokio::test]
async fn legacy_capture_summary_projection_reports_truth_unavailable_without_reconstruction() {
    let fixture = ManagedAnalystFixture::new().await;
    let recipe = test_recipe();
    let mut run = hub_run_control::create_run(
        fixture.owner(),
        "node-a".into(),
        recipe.target.clone(),
        recipe,
        1_800_000_000,
    )
    .unwrap();
    let module_sha = "a".repeat(64);
    let module_id = format!("sha256:{module_sha}");
    let snapshot = "b".repeat(64);

    // This checks only the DTO's legacy not-ready representation. Current
    // RunStore validation rejects a persisted plan without detailed truth,
    // and the managed selected-module endpoint requires existing evidence authority.
    let missing = analyst_capture_summary(&run, &module_sha, &module_id, &snapshot, None).unwrap();
    assert!(!missing.plan_available);
    assert_eq!(
        missing.plan_source,
        analyst_query::AnalystCapturePlanSource::LegacyUnavailable
    );
    assert_eq!(
        missing.plan_unavailable_reason,
        Some(analyst_query::AnalystCapturePlanUnavailableReason::AcceptedPlanMissing)
    );
    assert_eq!(
        missing.requested_capabilities,
        run.recipe.requested_capabilities
    );
    assert!(missing.plan_sha256.is_none());
    assert!(missing.requested_limits.is_none());
    assert!(missing.effective_limits.is_none());
    assert!(missing.features.is_empty());
    assert!(missing.declared_capture_capabilities.is_empty());
    assert!(!missing.declaration_snapshot_available);

    run.plan = Some(test_plan());
    run.plan.as_mut().unwrap().capture_truth = None;
    let truth_missing =
        analyst_capture_summary(&run, &module_sha, &module_id, &snapshot, None).unwrap();
    assert!(!truth_missing.plan_available);
    assert_eq!(
        truth_missing.plan_source,
        analyst_query::AnalystCapturePlanSource::LegacyUnavailable
    );
    assert_eq!(
        truth_missing.plan_unavailable_reason,
        Some(analyst_query::AnalystCapturePlanUnavailableReason::CaptureTruthMissing)
    );
    assert!(truth_missing.plan_sha256.is_none());
    assert!(truth_missing.requested_limits.is_none());
    assert!(truth_missing.features.is_empty());
    assert!(!truth_missing.declaration_snapshot_available);
}

#[cfg(unix)]
#[tokio::test]
async fn capture_summary_keeps_enabled_intent_separate_from_zero_matching_observations() {
    let fixture = ManagedAnalystFixture::new().await;
    let sha = "4".repeat(64);
    let (recipe, node, plan) = test_calls_enabled_plan();
    let run = fixture.add_run_with_plan(
        &[("call-target.dll", "/private/call-target.dll", Some(&sha))],
        None,
        recipe,
        node,
        plan,
    );
    let selection = fixture.query_page(&sha, 8, None);
    assert!(selection.accepted);
    let expected_snapshot = selection.snapshot.as_deref().unwrap();
    let empty_evidence = fixture.service.analyst_query_response(
        &analyst_query::AnalystQueryRequest {
            version: analyst_query::ANALYST_QUERY_PROTOCOL_VERSION,
            role: analyst_query::ANALYST_ROLE.into(),
            operation: analyst_query::ANALYST_EVIDENCE_BY_RVA_OPERATION.into(),
            client_name: Some("analyst-query-tests".into()),
            module_sha256: Some(sha.clone()),
            node_id: Some(run.node_id.clone()),
            run_id: Some(run.run_id.clone()),
            page_size: Some(8),
            cursor: None,
            module_id: Some(format!("sha256:{sha}")),
            expected_snapshot: Some(expected_snapshot.into()),
            expected_content_identity: None,
            rva_query: Some(analyst_query::AnalystRvaQuery::Point {
                rva: analyst_query::AnalystRvaAddress(0x200),
            }),
            evidence_ids: None,
            evidence_filters: None,
            source_state: None,
        },
        fixture.owner().hub_id(),
    );
    assert!(empty_evidence.accepted, "{empty_evidence:?}");
    assert!(empty_evidence.evidence_items.as_ref().unwrap().is_empty());

    let response = fixture.service.analyst_query_response(
        &test_capture_summary_request(&sha, &run.node_id, &run.run_id, expected_snapshot, None),
        fixture.owner().hub_id(),
    );
    assert!(response.accepted, "{response:?}");
    let capture = response.capture_summary.unwrap();
    assert_eq!(capture.features.len(), 1);
    assert_eq!(capture.features[0].name, "calls.selected");
    assert!(capture.features[0].requested);
    assert!(capture.features[0].available);
    assert!(capture.features[0].enabled);
    assert!(capture.features[0].sensor_supported);
    assert_eq!(
        capture.features[0].declaration,
        Some(tw_core::CapabilityStatus::Available)
    );
    assert!(capture.plan_available);
    assert!(!serde_json::to_string(&capture)
        .unwrap()
        .contains("observed_module_count"));
}

#[cfg(unix)]
#[tokio::test]
async fn managed_queries_bound_pages_preserve_run_state_and_index_fault_does_not_block_evidence_ack(
) {
    let fixture = ManagedAnalystFixture::new().await;
    let sha = "5".repeat(64);
    let next_sha = "4".repeat(64);
    let live = fixture.add_live_run(&[("bounded.dll", "/private/bounded.dll", Some(&sha))]);
    let cancelled = fixture.add_preexecution_run(false);
    let rejected = fixture.add_preexecution_run(true);
    assert_eq!(cancelled.status, HubRunState::Cancelled);
    assert_eq!(rejected.status, HubRunState::Rejected);

    let runs_before_queries = hub_run_control::list(fixture.owner()).unwrap();
    let maximum_page = fixture.query_page(&sha, analyst_query::MAX_ANALYST_PAGE_ITEMS, None);
    assert!(maximum_page.accepted);
    assert_eq!(maximum_page.items.len(), 1);
    let oversized_page = fixture.query_page(&sha, analyst_query::MAX_ANALYST_PAGE_ITEMS + 1, None);
    assert_eq!(
        oversized_page.error,
        Some(analyst_query::AnalystErrorCode::PageSizeLimit)
    );

    for record in [&cancelled, &rejected] {
        let response = fixture.query(
            analyst_query::ANALYST_GET_RUN_SUMMARY_OPERATION,
            None,
            Some("node-a"),
            Some(&record.run_id),
        );
        assert!(response.accepted);
        let summary = response.summary.unwrap();
        assert_eq!(summary.outcome, None);
        assert!(!summary.accepted_evidence);
        assert!(!summary.live);
        assert!(!summary.committed);
        assert!(!summary.completed);
        assert_eq!(summary.module_sha256, None);
        assert_eq!(summary.module_label, None);
        assert_eq!(summary.observed_module_count, 0);
        let serialized = serde_json::to_value(summary).unwrap();
        let keys = serialized
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            keys,
            [
                "accepted_evidence",
                "committed",
                "completed",
                "created_at_unix",
                "live",
                "node_id",
                "observed_module_count",
                "run_id",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect()
        );
    }
    assert_eq!(
        hub_run_control::list(fixture.owner()).unwrap(),
        runs_before_queries,
        "analyst queries must not mutate Hub Run control state"
    );

    let (fingerprint_records, fingerprint_bytes) = {
        let sessions = fixture.service.ingestion_sessions.lock().unwrap();
        let session = sessions
            .get(&(live.node_id.clone(), live.run_id.clone()))
            .unwrap();
        let (_, count, bytes) = analyst_records_fingerprint(
            &session.records,
            analyst_query::MAX_ANALYST_PUBLICATION_WORK_BYTES,
        )
        .unwrap();
        (count, bytes)
    };
    assert!(fingerprint_records > 0);
    assert!(fingerprint_bytes > 1);
    let fingerprint_limited = {
        let sessions = fixture.service.ingestion_sessions.lock().unwrap();
        let session = sessions
            .get(&(live.node_id.clone(), live.run_id.clone()))
            .unwrap();
        analyst_records_fingerprint(&session.records, fingerprint_bytes - 1)
    };
    assert!(fingerprint_limited
        .unwrap_err()
        .contains("fingerprint work budget"));

    fixture.service.analyst_index.lock().unwrap().module_count =
        analyst_query::MAX_ANALYST_INDEX_MODULES;
    fixture.add_module_to_live_run(
        &live,
        2,
        "acknowledged-after-index-fault.dll",
        "/private/acknowledged-after-index-fault.dll",
        &next_sha,
    );
    let unavailable = fixture.query(
        analyst_query::ANALYST_FIND_MODULES_OPERATION,
        Some(&next_sha),
        None,
        None,
    );
    assert!(!unavailable.accepted);
    assert_eq!(
        unavailable.error,
        Some(analyst_query::AnalystErrorCode::ResourceLimit)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn failed_durable_managed_delivery_persistence_does_not_expose_its_module_hash() {
    let fixture = ManagedAnalystFixture::new().await;
    let run = fixture.add_live_run(&[]);
    let new_sha = "3".repeat(64);
    let message = module_loaded_frame(
        1,
        "not-durable.dll",
        "/private/not-durable.dll",
        Some(&new_sha),
    );
    let authority = ManagedCaptureAuthority {
        state: HubRunState::Capturing,
        hub_id: fixture.owner().hub_id().to_owned(),
        assignment_fingerprint: run.assignment_fingerprint.clone(),
        plan_sha256: accepted_plan_sha256(&run).unwrap(),
        product_capture: false,
        product_readiness_proof: None,
    };

    let state_path = fixture
        .bundle_root
        .join(".traceweaver-delivery-state")
        .join(DURABLE_HUB_DELIVERY_STATE_FILE);
    std::fs::remove_file(&state_path).unwrap();
    std::fs::create_dir(&state_path).unwrap();
    let result = fixture
        .service
        .submit_sequenced_event_batch_with_capture_state(
            SequencedEventBatchRequest {
                protocol_version: HUB_NODE_PROTOCOL_VERSION,
                node_id: run.node_id.clone(),
                run_id: run.run_id.clone(),
                deliveries: vec![SequencedCollectorMessage {
                    stream_sequence: 1,
                    payload_sha256: tw_core::sha256_hex(&message),
                    collector_message: message,
                }],
            },
            false,
            Some(&authority),
        );
    assert_eq!(result.unwrap_err().code(), tonic::Code::Unavailable);

    let query = fixture.query(
        analyst_query::ANALYST_FIND_MODULES_OPERATION,
        Some(&new_sha),
        None,
        None,
    );
    assert!(query.accepted);
    assert!(query.modules.is_empty());
    assert_eq!(query.module_sha256.as_deref(), Some(new_sha.as_str()));
}

#[cfg(unix)]
fn overwrite_restoring_mtime(path: &std::path::Path, bytes: &[u8]) {
    use std::io::Write;

    let metadata = std::fs::metadata(path).unwrap();
    let modified = metadata.modified().unwrap();
    let accessed = metadata.accessed().ok();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    let mut times = std::fs::FileTimes::new().set_modified(modified);
    if let Some(accessed) = accessed {
        times = times.set_accessed(accessed);
    }
    file.set_times(times).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn published_manifest_cache_revalidates_same_size_restored_mtime_and_coordinated_checkpoint_edits(
) {
    let fixture = ManagedAnalystFixture::new().await;
    let sha = "2".repeat(64);
    let modules = [("cache.dll", "/private/cache.dll", Some(sha.as_str()))];
    let run = fixture.add_run(&modules, Some(TestOutcome::Succeeded));
    let primed = fixture.query_page(&sha, 8, None);
    assert!(primed.accepted);
    assert_eq!(primed.items.len(), 1);
    assert!(primed.items[0].committed);
    assert!(primed.items[0].completed);

    let bundle_path = fixture.bundle_root.join(&run.node_id).join(&run.run_id);
    let manifest_path = bundle_path.join("manifest.json");
    let checkpoint_path = fixture
        .bundle_root
        .join(MANAGED_FINALIZATION_CHECKPOINT_DIR)
        .join(&run.node_id)
        .join(&run.run_id)
        .join("checkpoint.json");
    let original_manifest = std::fs::read(&manifest_path).unwrap();
    let original_metadata = std::fs::metadata(&manifest_path).unwrap();
    let original_mtime = original_metadata.modified().unwrap();
    let mut corrupted = original_manifest.clone();
    let key_start = corrupted
        .windows(b"\"target_sha256\"".len())
        .position(|window| window == b"\"target_sha256\"")
        .unwrap();
    let key_end = corrupted[key_start + 1..]
        .iter()
        .position(|byte| *byte == b'"')
        .map(|offset| key_start + offset + 1)
        .unwrap();
    let colon = corrupted[key_end + 1..]
        .iter()
        .position(|byte| *byte == b':')
        .map(|offset| key_end + offset + 1)
        .unwrap();
    let value_quote = corrupted[colon + 1..]
        .iter()
        .position(|byte| *byte == b'"')
        .map(|offset| colon + offset + 2)
        .unwrap();
    let value_end = corrupted[value_quote..]
        .iter()
        .position(|byte| *byte == b'"')
        .map(|offset| value_quote + offset)
        .unwrap();
    assert_eq!(value_end - value_quote, 64);
    corrupted[value_quote..value_end].fill(b'f');
    assert_eq!(corrupted.len(), original_manifest.len());
    overwrite_restoring_mtime(&manifest_path, &corrupted);
    assert_eq!(
        std::fs::metadata(&manifest_path).unwrap().len(),
        original_metadata.len()
    );
    assert_eq!(
        std::fs::metadata(&manifest_path)
            .unwrap()
            .modified()
            .unwrap(),
        original_mtime
    );
    let rejected_after_cache_hit = fixture.query_page(&sha, 8, None);
    assert!(!rejected_after_cache_hit.accepted);
    assert_eq!(
        rejected_after_cache_hit.error,
        Some(analyst_query::AnalystErrorCode::ServiceUnavailable)
    );

    overwrite_restoring_mtime(&manifest_path, &original_manifest);
    assert!(fixture.query_page(&sha, 8, None).accepted);

    let original_checkpoint = std::fs::read(&checkpoint_path).unwrap();
    let mut canonical_edit: serde_json::Value = serde_json::from_slice(&original_manifest).unwrap();
    assert_eq!(canonical_edit["collector"], "frida");
    canonical_edit["collector"] = serde_json::Value::String("other".into());
    std::fs::write(&manifest_path, serde_json::to_vec(&canonical_edit).unwrap()).unwrap();
    let (_, coordinated_identity) =
        tw_core::TraceBundle::load_with_content_identity(&bundle_path).unwrap();
    let mut coordinated_checkpoint: serde_json::Value =
        serde_json::from_slice(&original_checkpoint).unwrap();
    coordinated_checkpoint["content_identity"] =
        serde_json::to_value(coordinated_identity).unwrap();
    std::fs::write(
        &checkpoint_path,
        serde_json::to_vec(&coordinated_checkpoint).unwrap(),
    )
    .unwrap();
    let rejected_after_coordinated_edit = fixture.query_page(&sha, 8, None);
    assert!(!rejected_after_coordinated_edit.accepted);
    assert_eq!(
        rejected_after_coordinated_edit.error,
        Some(analyst_query::AnalystErrorCode::ServiceUnavailable)
    );
}

#[cfg(unix)]
fn writer_test_module(
    module_id: String,
    name: &str,
    path: &str,
    base_address: u64,
    sha256: Option<String>,
) -> tw_core::ModuleInfo {
    tw_core::ModuleInfo {
        module_id,
        name: name.into(),
        path: path.into(),
        base_address: tw_core::HexAddress(base_address),
        size: 0x1000,
        sha256,
    }
}

#[cfg(unix)]
fn writer_test_source() -> tw_core::ObservationSource {
    tw_core::ObservationSource {
        backend: "frida".into(),
        agent_version: "sanitized-analyst-query-test".into(),
        protocol_version: tw_core::COLLECTOR_PROTOCOL_VERSION,
    }
}

#[cfg(unix)]
fn lifecycle_module_record(
    run_id: &str,
    index: usize,
    module: tw_core::ModuleInfo,
) -> tw_core::TraceRecord {
    tw_core::TraceRecord::Lifecycle(tw_core::LifecycleObservation {
        schema_version: tw_core::TRACE_SCHEMA_VERSION,
        event_id: tw_core::EventId(format!("event:{run_id}:{index}")),
        evidence_id: tw_core::EvidenceId(format!("evidence:{run_id}:{index}")),
        run_id: run_id.into(),
        sequence: index as u64 + 1,
        observed_at: "2026-10-03T12:00:00Z".into(),
        source: writer_test_source(),
        data: Box::new(tw_core::LifecycleData::ModuleLoaded {
            process_id: 42,
            module_instance_id: format!("instance-{index}"),
            module,
        }),
    })
}

#[cfg(unix)]
#[test]
fn canonical_manifest_matching_mirrors_real_writer_module_id_dedup_and_scales_by_module_count() {
    let root = TestRoot::new();
    let sha = "1".repeat(64);
    let module_id = format!("sha256:{sha}");
    let first_module = writer_test_module(
        module_id.clone(),
        "first.dll",
        "/private/first.dll",
        0x1000,
        Some(sha.clone()),
    );
    let second_module = writer_test_module(
        module_id,
        "second.dll",
        "/private/second.dll",
        0x2000,
        Some(sha),
    );
    let observation = tw_core::RuntimeObservation {
        schema_version: tw_core::TRACE_SCHEMA_VERSION,
        event_id: tw_core::EventId("event:writer-run:1".into()),
        evidence_id: tw_core::EvidenceId("evidence:writer-run:1".into()),
        run_id: "writer-run".into(),
        sequence: 1,
        observed_at: "2026-10-03T12:00:00Z".into(),
        source: writer_test_source(),
        kind: tw_core::ObservationKind::StringTransformed,
        location: tw_core::AddressNormalizer::normalize_in_module(
            &first_module,
            tw_core::HexAddress(0x1001),
        ),
        module: first_module.clone(),
        process_id: Some(42),
        thread_id: 7,
        call_stack: None,
        data: Box::new(tw_core::StringTransformation {
            transformed_string: "x".into(),
            truncated: false,
            capture: Some(tw_core::CaptureMetadata {
                requested_length: tw_core::RequestedLength::Known { bytes: 1 },
                captured_length: 1,
                truncated: false,
                redaction: tw_core::Redaction::None,
                availability: tw_core::DataAvailability::Captured,
            }),
        }),
    };
    let memory_observation = tw_core::MemoryObservation {
        schema_version: tw_core::TRACE_SCHEMA_VERSION,
        event_id: tw_core::EventId("event:writer-run:2".into()),
        evidence_id: tw_core::EvidenceId("evidence:writer-run:2".into()),
        run_id: "writer-run".into(),
        sequence: 2,
        observed_at: "2026-10-03T12:00:01Z".into(),
        source: writer_test_source(),
        location: tw_core::AddressNormalizer::normalize_in_module(
            &second_module,
            tw_core::HexAddress(0x2001),
        ),
        module: second_module,
        process_id: 42,
        thread_id: 7,
        memory_address: tw_core::HexAddress(0x3000),
        call_stack: None,
        before_hex: "00".into(),
        after_hex: "01".into(),
        capture: tw_core::CaptureMetadata {
            requested_length: tw_core::RequestedLength::Known { bytes: 1 },
            captured_length: 1,
            truncated: false,
            redaction: tw_core::Redaction::None,
            availability: tw_core::DataAvailability::Captured,
        },
    };
    let records = [
        tw_core::TraceRecord::Observation(observation),
        tw_core::TraceRecord::MemoryObservation(Box::new(memory_observation)),
    ];
    let writer_path = root.0.join("writer-produced");
    let mut writer = tw_core::TraceBundleWriter::create(&writer_path).unwrap();
    for record in &records {
        writer.append(record).unwrap();
    }
    let writer_manifest = writer
        .finish(tw_core::RunManifest::new(
            "writer-run".into(),
            "2026-10-03T12:00:00Z".into(),
            "sanitized-target".into(),
            String::new(),
        ))
        .unwrap();
    assert_eq!(writer_manifest.modules.len(), 1);
    assert_eq!(writer_manifest.modules[0], first_module);
    assert!(managed_manifest_matches_records(&writer_manifest, &records));

    let high_cardinality = 4096usize;
    let high_card_modules = (0..high_cardinality)
        .map(|index| {
            writer_test_module(
                format!("module-{index}"),
                &format!("module-{index}.dll"),
                &format!("/private/modules/{index}.dll"),
                0x1000 + index as u64 * 0x1000,
                None,
            )
        })
        .collect::<Vec<_>>();
    let high_card_records = high_card_modules
        .iter()
        .enumerate()
        .map(|(index, module)| lifecycle_module_record("large-run", index, module.clone()))
        .collect::<Vec<_>>();
    let mut high_card_manifest = tw_core::RunManifest::new(
        "large-run".into(),
        "2026-10-03T12:00:00Z".into(),
        "sanitized-target".into(),
        String::new(),
    );
    high_card_manifest.modules = high_card_modules;
    high_card_manifest.lifecycle_count = high_cardinality as u64;
    assert!(managed_manifest_matches_records(
        &high_card_manifest,
        &high_card_records
    ));
    high_card_manifest.modules.pop();
    assert!(!managed_manifest_matches_records(
        &high_card_manifest,
        &high_card_records
    ));

    let indexed_records = (0..=analyst_query::MAX_ANALYST_INDEX_MODULES)
        .map(|index| {
            let sha256 = format!("{index:064x}");
            let module = writer_test_module(
                format!("sha256:{sha256}"),
                &format!("indexed-{index}.dll"),
                &format!("/private/indexed/{index}.dll"),
                0x1000 + index as u64 * 0x1000,
                Some(sha256),
            );
            lifecycle_module_record("index-budget", index, module)
        })
        .collect::<Vec<_>>();
    let mut index = analyst_query::AnalystIndex::default();
    assert_eq!(
        index.observe_records("node-a", "index-budget", &indexed_records),
        Err(analyst_query::AnalystErrorCode::ResourceLimit)
    );
}
