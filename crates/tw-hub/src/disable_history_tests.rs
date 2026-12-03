use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

struct DisposableRoot(PathBuf);

impl Drop for DisposableRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn private_dir(path: &Path) {
    std::fs::create_dir(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

fn private_file(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn passive_disable_plan(recipe: &tw_core::AnalysisRecipe) -> tw_core::EffectiveCapturePlan {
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
        string_bytes: recipe.string_bytes,
        memory_bytes: recipe.memory_bytes,
        stack_frames: recipe.stack_frames,
        timeout_seconds: recipe.timeout_seconds,
    };
    tw_core::EffectiveCapturePlan {
        requested_capabilities: recipe.requested_capabilities.clone(),
        enabled_capabilities: Vec::new(),
        unavailable_capabilities: recipe.requested_capabilities.clone(),
        string_bytes: recipe.string_bytes,
        memory_bytes: recipe.memory_bytes,
        stack_frames: recipe.stack_frames,
        timeout_seconds: recipe.timeout_seconds,
        capture_truth: Some(tw_core::CapturePlanTruth {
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
            effective_limits: limits,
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
        }),
    }
}

#[test]
fn stopped_disable_accepts_and_rechecks_canonical_published_history_read_only() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "tw-disable-published-{}-{nonce}",
        std::process::id()
    ));
    private_dir(&root);
    let _cleanup = DisposableRoot(root.clone());
    let config_path = root.join("hub.json");
    crate::managed_pki::initialize_hub(
        &crate::managed_pki::HubInitOptions::loopback(&config_path),
        "test-secret-passphrase",
    )
    .unwrap();
    let bootstrap = crate::managed_pki::enrollment_bootstrap_info(&config_path).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let operator_dir = &bootstrap.paths.operator_control_directory;
    private_dir(operator_dir);

    let node_id = "node-disable-published-0001";
    let run_id = "run-disable-published-0001";
    let hub_id = bootstrap.view.hub_id.clone();
    let recipe = tw_core::AnalysisRecipe {
        target: "dynamic_loading_linux_x86_64".into(),
        requested_capabilities: vec!["unknown.feature".into()],
        string_bytes: 4096,
        memory_bytes: 1024,
        stack_frames: 16,
        timeout_seconds: 600,
    };
    let model = tw_core::NodeCapabilityModel {
        node_id: tw_core::NodeId(node_id.into()),
        platform: tw_core::NodePlatform::Linux,
        architecture: "x86_64".into(),
        adapters: vec![tw_core::CaptureAdapterKind::Frida],
        capture_capabilities: Vec::new(),
        environment_capabilities: Vec::new(),
    };
    let mut record = hub_run_control::RunRecord {
        run_id: run_id.into(),
        node_id: node_id.into(),
        target: hub_run_control::TargetIntent {
            target_id: recipe.target.clone(),
        },
        recipe: recipe.clone(),
        capture_request: None,
        execution_authorization: None,
        product_planning_identity: None,
        created_at_unix: now - 1,
        assignment_fingerprint: String::new(),
        status: HubRunState::CaptureFailed,
        plan: Some(passive_disable_plan(&recipe)),
        result_reason: None,
        accepted_node_model: Some(model),
        terminal_outcome: None,
        product_readiness_proof: None,
        compatibility_marker: None,
    };
    record.assignment_fingerprint =
        hub_run_control::assignment_fingerprint(&record).unwrap();
    record.terminal_outcome = Some(hub_run_control::CaptureTerminalOutcome {
        schema_version: hub_run_control::TERMINAL_OUTCOME_VERSION,
        node_id: node_id.into(),
        run_id: run_id.into(),
        assignment_fingerprint: record.assignment_fingerprint.clone(),
        outcome: hub_run_control::CaptureOutcome::Failed,
        classification: hub_run_control::CaptureFailureClass::Runtime,
        source: hub_run_control::CaptureFailureSource::NodeAdapter,
        reported_at_unix: now,
        accepted_evidence: false,
        backend_ready: false,
        final_sequence: None,
        delivery_drained: false,
        cleanup_confirmed: true,
        product_capture_proof: None,
        diagnostics: "fixture terminal failure".into(),
    });
    let run_store = hub_run_control::RunStore {
        schema_version: hub_run_control::RUN_STORE_SCHEMA_VERSION,
        hub_id: hub_id.clone(),
        runs: vec![record.clone()],
    };
    run_store.validate().unwrap();
    let run_state_path = operator_dir.join("run-control.json");
    private_file(&run_state_path, &serde_json::to_vec(&run_store).unwrap());

    let bundle_root = root.join("bundles");
    private_dir(&bundle_root);
    let delivery_root = bundle_root.join(".traceweaver-delivery-state");
    private_dir(&delivery_root);
    let plan_sha256 = accepted_plan_sha256(&record).unwrap();
    let mut transport = HubTransportRun::new();
    transport.managed_evidence = Some(ManagedEvidenceSession {
        assignment_fingerprint: record.assignment_fingerprint.clone(),
        plan_sha256,
        frames: BTreeMap::new(),
    });
    let streams = BTreeMap::from([((node_id.to_owned(), run_id.to_owned()), transport)]);
    let delivery_bytes =
        HubService::serialize_durable_delivery_state(&streams, Some(&hub_id)).unwrap();
    let delivery_path = delivery_root.join(DURABLE_HUB_DELIVERY_STATE_FILE);
    private_file(&delivery_path, &delivery_bytes);

    let owner = Arc::new(
        enrollment_invitation::HubProvisioningOwner::acquire(&config_path, now).unwrap(),
    );
    let service = HubService::with_bundle_root(&bundle_root)
        .with_run_control_owner(owner)
        .unwrap();
    service
        .ingestion_sessions
        .lock()
        .unwrap()
        .insert(
            (node_id.to_owned(), run_id.to_owned()),
            HubIngestionSession {
                ingestor: tw_ingest::Ingestor::new(run_id),
                records: Vec::new(),
            },
        );
    let finalized = service.finalize_managed_run(node_id, run_id).unwrap();
    assert!(!finalized.completed);
    assert_eq!(
        service
            .inspect_managed_publication(&record)
            .unwrap()
            .state,
        hub_run_control::PublicationReviewState::Published
    );

    let checkpoint_path = bundle_root
        .join(MANAGED_FINALIZATION_CHECKPOINT_DIR)
        .join(node_id)
        .join(run_id)
        .join("checkpoint.json");
    let checkpoint_bytes = std::fs::read(&checkpoint_path).unwrap();
    let manifest_path = finalized.bundle_directory.join("manifest.json");
    let events_path = finalized.bundle_directory.join("events.jsonl");
    let provisioning_bytes =
        std::fs::read(&bootstrap.paths.provisioning_state).unwrap();
    let run_bytes = std::fs::read(&run_state_path).unwrap();
    let delivery_before = std::fs::read(&delivery_path).unwrap();
    let manifest_bytes = std::fs::read(&manifest_path).unwrap();
    let events_bytes = std::fs::read(&events_path).unwrap();

    let digest =
        validate_node_history_for_disable(&run_state_path, &bundle_root, &hub_id, node_id)
            .unwrap();
    assert_eq!(digest.len(), 64);
    assert!(
        std::fs::read(&bootstrap.paths.provisioning_state).unwrap() == provisioning_bytes
            && std::fs::read(&run_state_path).unwrap() == run_bytes
            && std::fs::read(&delivery_path).unwrap() == delivery_before
            && std::fs::read(&checkpoint_path).unwrap() == checkpoint_bytes
            && std::fs::read(&manifest_path).unwrap() == manifest_bytes
            && std::fs::read(&events_path).unwrap() == events_bytes,
        "published history review changed canonical fixture bytes"
    );

    let mut prepared: serde_json::Value = serde_json::from_slice(&checkpoint_bytes).unwrap();
    prepared["publication"] = serde_json::json!("prepared");
    std::fs::write(&checkpoint_path, serde_json::to_vec(&prepared).unwrap()).unwrap();
    let prepared_error =
        validate_node_history_for_disable(&run_state_path, &bundle_root, &hub_id, node_id)
            .unwrap_err();
    assert!(prepared_error.contains("unpublished or unverified Run"));
    std::fs::write(&checkpoint_path, &checkpoint_bytes).unwrap();

    let mut tampered: serde_json::Value = serde_json::from_slice(&checkpoint_bytes).unwrap();
    tampered["content_identity"]["digest"] = serde_json::json!("0".repeat(64));
    std::fs::write(&checkpoint_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
    assert!(
        validate_node_history_for_disable(&run_state_path, &bundle_root, &hub_id, node_id).is_err(),
        "tampered publication checkpoint was accepted"
    );
    std::fs::write(&checkpoint_path, &checkpoint_bytes).unwrap();
    assert!(
        std::fs::read(&run_state_path).unwrap() == run_bytes
            && std::fs::read(&delivery_path).unwrap() == delivery_before
            && std::fs::read(&checkpoint_path).unwrap() == checkpoint_bytes
            && std::fs::read(&manifest_path).unwrap() == manifest_bytes
            && std::fs::read(&events_path).unwrap() == events_bytes,
        "publication refusal changed canonical history bytes"
    );
}
