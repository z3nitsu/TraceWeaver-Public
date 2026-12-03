use super::*;
use crate::hub_run_control::capacity::{
    self, ByteComparison, ConditionalModelProjection, GrowthBound, RunCapacityReport,
    RunStoreReadProvenance, RunStoreSource, UnavailableReason, UnqualifiedReason,
};

fn provenance() -> RunStoreReadProvenance {
    RunStoreReadProvenance {
        source: RunStoreSource::CurrentSchema,
        source_schema_version: Some(RUN_STORE_SCHEMA_VERSION),
        projected_schema_version: RUN_STORE_SCHEMA_VERSION,
        normalized_in_memory: false,
    }
}

fn project(
    store: &RunStore,
    observations: Option<&[capacity::RegistryModelObservation]>,
) -> RunCapacityReport {
    capacity::project_capacity(store, provenance(), observations).unwrap()
}

fn registry_with(model: tw_core::NodeCapabilityModel) -> crate::Registry {
    let registry = crate::Registry::default();
    registry.nodes.lock().unwrap().insert(
        model.node_id.0.clone(),
        crate::RegisteredNode {
            node_version: "0.1".into(),
            platform: "linux".into(),
            architecture: "x86_64".into(),
            capability_model: model,
            selected_run_control_version: RUN_CONTROL_VERSION,
            heartbeat_count: 0,
        },
    );
    registry
}

fn accepted_product() -> RunRecord {
    let request = super::product_request(
        "node-test",
        "/ordinary-fixture/selected-call",
        "selected_function",
        vec!["ordinary literal".into()],
        Some(30),
    );
    let identity = super::codec_product_identity_fixture(&request);
    let mut run = super::product_record(request.clone());
    run.status = crate::HubRunState::Accepted;
    run.plan = Some(super::product_plan_fixture(&request, &identity));
    run.accepted_node_model = Some(super::product_model());
    run.product_planning_identity = Some(identity);
    run
}

fn historical_terminal() -> RunRecord {
    let request = super::product_request(
        "node-test",
        "/ordinary-fixture/selected-call",
        "selected_function",
        vec![],
        Some(30),
    );
    let identity = super::codec_product_identity_fixture(&request);
    let mut run = super::product_record(request);
    run.status = crate::HubRunState::CaptureEnded;
    run.plan = Some(super::product_plan_fixture(
        run.capture_request.as_ref().unwrap(),
        &identity,
    ));
    run.accepted_node_model = Some(super::product_model());
    run.product_planning_identity = Some(identity);
    run.terminal_outcome = Some(CaptureTerminalOutcome {
        schema_version: TERMINAL_OUTCOME_VERSION,
        node_id: run.node_id.clone(),
        run_id: run.run_id.clone(),
        assignment_fingerprint: run.assignment_fingerprint.clone(),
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
    run.compatibility_marker = Some(RunCompatibilityMarker::HistoricalProductTerminalV1);
    run
}

#[test]
fn positive_read_provenance_tracks_missing_current_and_legacy_source() {
    let root = super::codec_fixture_directory("capacity-provenance");
    let missing_path = root.join("missing-run-control.json");
    let (missing, missing_source) =
        super::read_capacity_store(&missing_path, "hub-provenance").unwrap();
    assert!(missing.runs.is_empty());
    assert_eq!(missing_source.source, RunStoreSource::Missing);
    assert_eq!(missing_source.source_schema_version, None);
    assert_eq!(
        missing_source.projected_schema_version,
        RUN_STORE_SCHEMA_VERSION
    );
    assert!(!missing_source.normalized_in_memory);
    assert!(!missing_path.exists());

    let current_path = root.join("current-run-control.json");
    let current = RunStore::empty("hub-provenance");
    super::persistence::write_run_store_atomic(&current_path, &current).unwrap();
    let (_, current_source) = super::read_capacity_store(&current_path, "hub-provenance").unwrap();
    assert_eq!(current_source.source, RunStoreSource::CurrentSchema);
    assert_eq!(
        current_source.source_schema_version,
        Some(RUN_STORE_SCHEMA_VERSION)
    );
    assert!(!current_source.normalized_in_memory);

    let legacy_path = root.join("legacy-run-control.json");
    let mut legacy = RunStore::empty("hub-provenance");
    legacy.schema_version = LEGACY_RUN_STORE_SCHEMA_VERSION;
    super::identity_config::write_replace_atomic(&legacy_path, &legacy).unwrap();
    let bytes_before = std::fs::read(&legacy_path).unwrap();
    let (normalized, legacy_source) =
        super::read_capacity_store(&legacy_path, "hub-provenance").unwrap();
    assert_eq!(legacy_source.source, RunStoreSource::LegacyNormalized);
    assert_eq!(
        legacy_source.source_schema_version,
        Some(LEGACY_RUN_STORE_SCHEMA_VERSION)
    );
    assert_eq!(
        legacy_source.projected_schema_version,
        RUN_STORE_SCHEMA_VERSION
    );
    assert!(legacy_source.normalized_in_memory);
    assert_eq!(normalized.schema_version, RUN_STORE_SCHEMA_VERSION);
    assert_eq!(std::fs::read(&legacy_path).unwrap(), bytes_before);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn positive_created_projection_matches_pretty_codec_and_model_scenario_is_conditional() {
    let mut store = RunStore::empty("hub-projection");
    store.runs.push(super::record());
    store.validate().unwrap();
    let expected = serde_json::to_vec_pretty(&store).unwrap();
    let no_registry = project(&store, None);
    assert_eq!(
        no_registry.current_usage.normalized_canonical_pretty_bytes,
        expected.len()
    );
    assert_eq!(
        no_registry.normalized_logical_snapshot_sha256,
        tw_core::sha256_hex(&expected)
    );
    assert!(matches!(
        no_registry.unbound_lifecycle_projection.remaining_growth,
        GrowthBound::SourceUpper { .. }
    ));
    assert!(matches!(
        no_registry.conditional_current_model_projection,
        ConditionalModelProjection::Unavailable {
            reason: UnavailableReason::RegistryUnavailable
        }
    ));

    let registry = registry_with(super::model());
    let observations = registry.observe_run_capacity_models(&store).unwrap();
    let observed = project(&store, Some(&observations));
    assert_eq!(
        observed.current_usage.normalized_canonical_pretty_bytes,
        no_registry.current_usage.normalized_canonical_pretty_bytes
    );
    assert_eq!(
        observed.unbound_lifecycle_projection.remaining_growth,
        no_registry.unbound_lifecycle_projection.remaining_growth
    );
    let (first_conditional, first_projected) = match observed.conditional_current_model_projection {
        ConditionalModelProjection::Available {
            remaining_growth_bytes,
            projected_normalized_canonical_pretty_bytes,
            ..
        } => (
            remaining_growth_bytes,
            projected_normalized_canonical_pretty_bytes,
        ),
        other => panic!("expected conditional model projection, got {other:?}"),
    };
    assert!(matches!(
        observed.unbound_lifecycle_projection.byte_limit_comparison,
        Some(ByteComparison::Exceeds { .. })
    ));
    assert!(
        first_projected
            < observed
                .unbound_lifecycle_projection
                .projected_normalized_canonical_pretty_bytes
                .unwrap()
    );

    let mut changed_model = super::model();
    changed_model.architecture.push_str("-ordinary");
    let changed_registry = registry_with(changed_model);
    let changed_observations = changed_registry
        .observe_run_capacity_models(&store)
        .unwrap();
    let changed = project(&store, Some(&changed_observations));
    assert_eq!(
        changed.unbound_lifecycle_projection.remaining_growth,
        observed.unbound_lifecycle_projection.remaining_growth
    );
    assert_eq!(
        changed.current_usage.normalized_canonical_pretty_bytes,
        observed.current_usage.normalized_canonical_pretty_bytes
    );
    match changed.conditional_current_model_projection {
        ConditionalModelProjection::Available {
            remaining_growth_bytes,
            projected_normalized_canonical_pretty_bytes,
            ..
        } => {
            assert_ne!(remaining_growth_bytes, first_conditional);
            assert_ne!(projected_normalized_canonical_pretty_bytes, first_projected);
        }
        other => panic!("expected changed conditional model projection, got {other:?}"),
    }
}

#[test]
fn positive_conditional_aggregate_keeps_accepted_rows_and_unqualifies_history() {
    let accepted = accepted_product();
    let mut created_only = RunStore::empty("hub-projection");
    created_only.runs.push(super::record());
    let registry = registry_with(super::model());
    let created_observations = registry.observe_run_capacity_models(&created_only).unwrap();
    let created = project(&created_only, Some(&created_observations));
    let created_growth = match created.conditional_current_model_projection {
        ConditionalModelProjection::Available {
            remaining_growth_bytes,
            ..
        } => remaining_growth_bytes,
        other => panic!("expected Created conditional projection, got {other:?}"),
    };

    let mut accepted_only = RunStore::empty("hub-projection");
    accepted_only.runs.push(accepted.clone());
    let accepted_report = project(&accepted_only, None);
    let accepted_growth = match accepted_report
        .unbound_lifecycle_projection
        .remaining_growth
    {
        GrowthBound::SourceUpper {
            remaining_growth_bytes,
        } => remaining_growth_bytes,
        other => panic!("expected Accepted source upper, got {other:?}"),
    };

    let mut mixed = RunStore::empty("hub-projection");
    mixed.runs = vec![super::record(), accepted];
    mixed.validate().unwrap();
    let mixed_observations = registry.observe_run_capacity_models(&mixed).unwrap();
    let mixed_report = project(&mixed, Some(&mixed_observations));
    let mixed_growth = match mixed_report.conditional_current_model_projection {
        ConditionalModelProjection::Available {
            remaining_growth_bytes,
            ..
        } => remaining_growth_bytes,
        other => panic!("expected complete mixed conditional projection, got {other:?}"),
    };
    assert_eq!(
        mixed_growth,
        created_growth.checked_add(accepted_growth).unwrap()
    );

    let mut historical_and_created = RunStore::empty("hub-projection");
    historical_and_created.runs = vec![historical_terminal(), super::record()];
    historical_and_created.validate().unwrap();
    let history_observations = registry
        .observe_run_capacity_models(&historical_and_created)
        .unwrap();
    let historical_report = project(&historical_and_created, Some(&history_observations));
    assert!(matches!(
        historical_report
            .unbound_lifecycle_projection
            .remaining_growth,
        GrowthBound::Unqualified {
            reason: UnqualifiedReason::HistoricalCompatibilityMarker
        }
    ));
    assert!(matches!(
        historical_report.conditional_current_model_projection,
        ConditionalModelProjection::Unqualified {
            reason: UnqualifiedReason::HistoricalCompatibilityMarker
        }
    ));
}

#[test]
fn positive_product_created_growth_uses_qualified_model_bound_and_keeps_exact_charging() {
    let request = super::product_request(
        "node-test",
        "/ordinary-fixture/selected-call",
        "selected_function",
        vec!["ordinary literal".into()],
        Some(30),
    );
    let identity = super::codec_product_identity_fixture(&request);
    let plan = super::product_plan_fixture(&request, &identity);
    let model = super::product_model();
    super::validate_product_accepted_plan(&plan, &request, &identity, &model, "node-test").unwrap();

    let created = super::product_record(request.clone());
    assert_eq!(created.status, crate::HubRunState::Created);
    let mut created_store = RunStore::empty("hub-product-model");
    created_store.runs.push(created.clone());
    created_store.validate().unwrap();
    let created_bytes = serde_json::to_vec_pretty(&created_store).unwrap();
    let created_report = project(&created_store, None);
    assert_eq!(
        created_report
            .current_usage
            .normalized_canonical_pretty_bytes,
        created_bytes.len()
    );
    let created_growth = match created_report.unbound_lifecycle_projection.remaining_growth {
        GrowthBound::SourceUpper {
            remaining_growth_bytes,
        } => remaining_growth_bytes,
        other => panic!("expected Created source upper, got {other:?}"),
    };
    assert_eq!(created_growth, 62_690);

    let registry = registry_with(model.clone());
    let observations = registry
        .observe_run_capacity_models(&created_store)
        .unwrap();
    let conditional_report = project(&created_store, Some(&observations));
    let conditional_growth = match &conditional_report.conditional_current_model_projection {
        ConditionalModelProjection::Available {
            remaining_growth_bytes,
            ..
        } => *remaining_growth_bytes,
        other => panic!("expected numeric conditional model scenario, got {other:?}"),
    };
    let observed_field_bytes = match &conditional_report.model_observations[0] {
        capacity::ModelObservationView::Available {
            accepted_node_model_field_pretty_bytes,
            ..
        } => *accepted_node_model_field_pretty_bytes,
        other => panic!("expected valid registered model observation, got {other:?}"),
    };
    // Remove the same field-key/separator overhead charged by upper().
    let observed_embedded_value = observed_field_bytes
        .checked_sub("accepted_node_model".len() + 12)
        .unwrap();
    assert_eq!(
        created_growth - conditional_growth,
        (16 * 1024 + 8_950) - observed_embedded_value
    );
    let mut accepted = created;
    accepted.status = crate::HubRunState::Accepted;
    accepted.plan = Some(plan);
    accepted.accepted_node_model = Some(model);
    accepted.product_planning_identity = Some(identity);
    let mut accepted_store = RunStore::empty("hub-product-model");
    accepted_store.runs.push(accepted);
    accepted_store.validate().unwrap();
    let accepted_bytes = serde_json::to_vec_pretty(&accepted_store).unwrap();
    let accepted_report = project(&accepted_store, None);
    assert_eq!(
        accepted_report
            .current_usage
            .normalized_canonical_pretty_bytes,
        accepted_bytes.len()
    );
    assert!(accepted_bytes.len() - created_bytes.len() <= created_growth);

    let mut historical_store = RunStore::empty("hub-product-model");
    historical_store.runs.push(historical_terminal());
    historical_store.validate().unwrap();
    let historical_bytes = serde_json::to_vec_pretty(&historical_store).unwrap();
    let historical_report = project(&historical_store, None);
    assert_eq!(
        historical_report
            .current_usage
            .normalized_canonical_pretty_bytes,
        historical_bytes.len()
    );
    assert!(matches!(
        historical_report
            .unbound_lifecycle_projection
            .remaining_growth,
        GrowthBound::Unqualified {
            reason: UnqualifiedReason::HistoricalCompatibilityMarker
        }
    ));
}
