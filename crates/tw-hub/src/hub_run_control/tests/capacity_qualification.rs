//! Small valid metadata examples only: no capacity/admission or maximum claim.
use super::*;

type CheckedBytes = Result<usize, &'static str>;

fn add(a: usize, b: usize) -> CheckedBytes {
    a.checked_add(b)
        .ok_or("qualification byte addition overflow")
}

fn mul(a: usize, b: usize) -> CheckedBytes {
    a.checked_mul(b)
        .ok_or("qualification byte multiplication overflow")
}

fn sub(a: usize, b: usize) -> CheckedBytes {
    a.checked_sub(b)
        .ok_or("qualification byte subtraction underflow")
}

fn sum(values: &[usize]) -> CheckedBytes {
    values.iter().try_fold(0, |total, value| add(total, *value))
}

fn validated_store(runs: Vec<RunRecord>) -> RunStore {
    let mut store = RunStore::empty("hub-qualification");
    store.runs = runs;
    store.validate().unwrap();
    store
}

fn store_bytes(store: &RunStore) -> (usize, usize) {
    store.validate().unwrap();
    let pretty = serde_json::to_vec_pretty(store).unwrap();
    let compact = serde_json::to_vec(store).unwrap();
    assert_eq!(serde_json::from_slice::<RunStore>(&pretty).unwrap(), *store);
    assert_eq!(
        serde_json::from_slice::<RunStore>(&compact).unwrap(),
        *store
    );
    assert!(pretty.len() < MAX_RUN_STORE_BYTES);
    assert!(compact.len() < MAX_RUN_STORE_BYTES);
    (pretty.len(), compact.len())
}

#[derive(Serialize)]
struct ExactFixtureBytes {
    record_pretty: usize,
    record_compact: usize,
    pretty_lines: usize,
    embedded_pretty_row_weight: usize,
    owner_review_compact_row_only: usize,
}

fn measure(run: &RunRecord) -> ExactFixtureBytes {
    let store = validated_store(vec![run.clone()]);
    let actual_store_bytes = store_bytes(&store);
    let empty_bytes = store_bytes(&RunStore::empty(&store.hub_id));
    let pretty = serde_json::to_vec_pretty(run).unwrap();
    let compact = serde_json::to_vec(run).unwrap().len();
    let lines = add(pretty.iter().filter(|byte| **byte == b'\n').count(), 1).unwrap();
    let weight = sum(&[pretty.len(), mul(4, lines).unwrap(), 2]).unwrap();
    assert_eq!(
        actual_store_bytes.0,
        sum(&[empty_bytes.0, 2, weight]).unwrap()
    );
    assert_eq!(actual_store_bytes.1, add(empty_bytes.1, compact).unwrap());
    let review = HubRunReview::from_record(run, PublicationReview::not_inspected());
    ExactFixtureBytes {
        record_pretty: pretty.len(),
        record_compact: compact,
        pretty_lines: lines,
        embedded_pretty_row_weight: weight,
        // This is a pure review ROW, not an owner response frame or memory peak.
        owner_review_compact_row_only: serde_json::to_vec(&review).unwrap().len(),
    }
}

fn exact_added_field(key: &str, value: &serde_json::Value) -> CheckedBytes {
    assert!(key.is_ascii());
    let pretty = serde_json::to_vec_pretty(value).unwrap();
    let extra_indent = mul(6, pretty.iter().filter(|byte| **byte == b'\n').count())?;
    sum(&[key.len(), pretty.len(), extra_indent, 12])
}

fn upper_field(key: &str, depth_three_value_upper: usize) -> CheckedBytes {
    assert!(key.is_ascii());
    sum(&[key.len(), depth_three_value_upper, 12])
}

// These upper bounds are derived from the field shapes in the source.
// The keys below are omitted Option fields in RunRecord. Their value uppers
// are already at depth 3; existing Some values are charged in exact current W.
fn remaining_fields(run: &RunRecord) -> CheckedBytes {
    use crate::HubRunState::*;
    if run.compatibility_marker.is_some() || matches!(run.status, Active | Completed | Aborted) {
        return Err("outside this qualification fixture domain");
    }
    if run.terminal_outcome.is_some() || matches!(run.status, Rejected | Cancelled) {
        return Ok(0);
    }
    let product = run.capture_request.is_some();
    let terminal = upper_field("terminal_outcome", if product { 9405 } else { 7201 })?;
    let readiness = if product && run.product_readiness_proof.is_none() {
        upper_field("product_readiness_proof", 762)?
    } else {
        0
    };
    match run.status {
        Created | Assigned => {
            // record_result_inner fixes plan/model/product identity atomically.
            // Take branch MAX: a rejection is not added to acceptance metadata.
            let accepted = sum(&[
                upper_field("plan", if product { 25567 } else { 32987 })?,
                upper_field("accepted_node_model", if product { 25334 } else { 506639 })?,
                if product {
                    upper_field("product_planning_identity", 1043)?
                } else {
                    0
                },
                if product {
                    upper_field("execution_authorization", 385)?
                } else {
                    0
                },
                readiness,
                terminal,
            ])?;
            Ok(accepted.max(upper_field("result_reason", 23)?))
        }
        Accepted => sum(&[
            if product && run.execution_authorization.is_none() {
                upper_field("execution_authorization", 385)?
            } else {
                0
            },
            readiness,
            terminal,
        ]),
        // Authorization can first arrive only at Accepted; claim needs it.
        CaptureStarting => add(readiness, terminal),
        // BackendReady already fixed readiness, or the terminal path can no
        // longer add it. Terminal-looking states with None still need reserve.
        Capturing | DeliveryPending | CaptureEnded | CaptureFailed | CaptureInterrupted
        | CancelRequested => Ok(terminal),
        _ => Err("outside this qualification fixture domain"),
    }
}

fn remaining_status(run: &RunRecord) -> CheckedBytes {
    use crate::HubRunState::*;
    if run.compatibility_marker.is_some() || matches!(run.status, Active | Completed | Aborted) {
        return Err("outside this qualification fixture domain");
    }
    if run.terminal_outcome.is_some() {
        return Ok(0);
    }
    // Reachable longest tokens from transition_run AND the report guards.
    // In particular cancellation dominance excludes late Interrupted progress.
    let longest = match run.status {
        Created | Assigned | Accepted | CaptureStarting | Capturing | DeliveryPending
        | CaptureEnded => "capture_interrupted",
        CaptureFailed => "capture_failed",
        CaptureInterrupted => "capture_interrupted",
        CancelRequested => "cancel_requested",
        Rejected => "rejected",
        Cancelled => "cancelled",
        _ => return Err("outside this qualification fixture domain"),
    };
    sub(
        serde_json::to_vec(longest).unwrap().len(),
        serde_json::to_vec(&run.status).unwrap().len(),
    )
}

fn reserved_row(run: &RunRecord) -> CheckedBytes {
    sum(&[
        measure(run).embedded_pretty_row_weight,
        remaining_fields(run)?,
        remaining_status(run)?,
    ])
}

fn moved(run: &RunRecord, next: crate::HubRunState) -> RunRecord {
    let mut result = run.clone();
    result.status = crate::transition_run(run.status, next).unwrap();
    result
}

fn metadata_phases(product: bool) -> Vec<(&'static str, RunRecord)> {
    use crate::HubRunState::*;
    let request = product_request(
        "node-test",
        "/ordinary-fixture/selected-call",
        "selected_function",
        vec![],
        Some(30),
    );
    // Pure codec identity: do NOT use prepared_product_identity/prepare_target.
    let identity = codec_product_identity_fixture(&request);
    let plan = product_plan_fixture(&request, &identity);
    let model = product_model();
    let mut created = if product {
        product_record(request)
    } else {
        record()
    };
    if !product {
        // Ordinary supported legacy plan with consistent recipe/model bindings.
        created.recipe = AnalysisRecipe {
            target: created.target.target_id.clone(),
            requested_capabilities: plan.requested_capabilities.clone(),
            string_bytes: plan.string_bytes,
            memory_bytes: plan.memory_bytes,
            stack_frames: plan.stack_frames,
            timeout_seconds: plan.timeout_seconds,
        };
        created.assignment_fingerprint = assignment_fingerprint(&created).unwrap();
        validate_accepted_plan(
            &plan,
            &created.recipe,
            &model,
            &created.node_id,
            &created.target.target_id,
        )
        .unwrap();
    }
    let assigned = moved(&created, Assigned);
    let mut accepted = moved(&assigned, Accepted);
    accepted.plan = Some(plan);
    accepted.accepted_node_model = Some(model);
    if product {
        accepted.product_planning_identity = Some(identity.clone());
    }
    let mut phases = vec![
        ("created", created),
        ("assigned", assigned),
        ("accepted", accepted),
    ];
    if product {
        let mut authorized = phases.last().unwrap().1.clone();
        authorized.execution_authorization = Some(ProductExecutionAuthorization {
            schema_version: ProductExecutionAuthorization::VERSION,
            assignment_fingerprint: authorized.assignment_fingerprint.clone(),
            plan_sha256: accepted_plan_digest(authorized.plan.as_ref().unwrap()).unwrap(),
            planning_identity_sha256: identity.digest().unwrap(),
            authorized_at_unix: 1_800_000_001,
        });
        phases.push(("authorized", authorized));
    }
    let starting = moved(&phases.last().unwrap().1, CaptureStarting);
    // The actual claim guard requires nonempty enabled capabilities and product
    // authorization. These fixtures satisfy it; no owner/claim operation runs.
    assert!(!starting
        .plan
        .as_ref()
        .unwrap()
        .enabled_capabilities
        .is_empty());
    assert!(!product || starting.execution_authorization.is_some());
    phases.push(("capture_starting", starting));
    let mut capturing = moved(&phases.last().unwrap().1, Capturing);
    if product {
        capturing.product_readiness_proof = Some(tw_core::ManagedProductReadinessProof {
            schema_version: tw_core::ManagedProductReadinessProof::VERSION,
            target_binding: tw_core::ManagedProductTargetBindingProof {
                pid: 4242,
                ppid: 12,
                start_time: 9876,
                target_sha256: identity.target_sha256.clone(),
                binding_token_sha256: "b".repeat(64),
            },
            observation_epoch: tw_core::ManagedProductObservationEpochProof {
                binding_token_sha256: "b".repeat(64),
                epoch_token_sha256: "c".repeat(64),
                sensor_ack_sha256: "d".repeat(64),
                accepted_before_resume: true,
            },
        });
    }
    phases.push(("capturing", capturing));
    let pending = moved(&phases.last().unwrap().1, DeliveryPending);
    phases.push(("delivery_pending", pending));
    let ended = moved(&phases.last().unwrap().1, CaptureEnded);
    phases.push(("capture_ended_without_outcome", ended));
    let mut terminal = moved(&phases.last().unwrap().1, CaptureInterrupted);
    terminal.terminal_outcome = Some(CaptureTerminalOutcome {
        schema_version: TERMINAL_OUTCOME_VERSION,
        node_id: terminal.node_id.clone(),
        run_id: terminal.run_id.clone(),
        assignment_fingerprint: terminal.assignment_fingerprint.clone(),
        outcome: CaptureOutcome::Interrupted,
        classification: CaptureFailureClass::Interruption,
        source: CaptureFailureSource::Recovery,
        reported_at_unix: 1_800_000_002,
        accepted_evidence: false,
        backend_ready: true,
        final_sequence: None,
        delivery_drained: false,
        cleanup_confirmed: false,
        product_capture_proof: terminal
            .product_readiness_proof
            .as_ref()
            .map(product_terminal_proof_from_readiness),
        diagnostics: "ordinary retained metadata".into(),
    });
    phases.push(("immutable_terminal", terminal));
    for (_, run) in &phases {
        validated_store(vec![run.clone()]);
    }
    phases
}

fn assert_legal_delta(before: &RunRecord, after: &RunRecord) {
    let before_store = validated_store(vec![before.clone()]);
    let after_store = validated_store(vec![after.clone()]);
    let (before_pretty, _) = store_bytes(&before_store);
    let (after_pretty, _) = store_bytes(&after_store);
    let old = serde_json::to_value(before).unwrap();
    let new = serde_json::to_value(after).unwrap();
    let old_fields = old.as_object().unwrap();
    let new_fields = new.as_object().unwrap();
    let mut additions = 0;
    for (key, value) in new_fields {
        if let Some(previous) = old_fields.get(key) {
            if key != "status" {
                assert_eq!(value, previous, "existing {key} changed");
            }
        } else {
            additions = add(additions, exact_added_field(key, value).unwrap()).unwrap();
        }
    }
    assert!(old_fields.keys().all(|key| new_fields.contains_key(key)));
    // No invalid one-field intermediate record: acceptance is one valid endpoint.
    assert_eq!(
        add(
            after_pretty,
            serde_json::to_vec(&before.status).unwrap().len()
        )
        .unwrap(),
        sum(&[
            before_pretty,
            additions,
            serde_json::to_vec(&after.status).unwrap().len()
        ])
        .unwrap()
    );
    let prior = reserved_row(before).unwrap();
    let next = reserved_row(after).unwrap();
    assert!(sub(prior, next).is_ok());
    assert!(measure(after).embedded_pretty_row_weight <= prior);
}

#[test]
fn positive_codec_and_reachable_lifecycle_reservations() {
    use crate::HubRunState::*;
    let legacy = metadata_phases(false);
    let product = metadata_phases(true);
    let empty = validated_store(vec![]);
    let empty_bytes = store_bytes(&empty);
    let cohorts = [
        validated_store(vec![]),
        validated_store(vec![legacy[0].1.clone()]),
        validated_store(vec![product[0].1.clone()]),
        validated_store(vec![legacy[0].1.clone(), product[0].1.clone()]),
    ];
    let mut stores = Vec::new();
    for store in &cohorts {
        let (pretty, compact) = store_bytes(store);
        let measurements: Vec<_> = store.runs.iter().map(measure).collect();
        let pretty_weights: Vec<_> = measurements
            .iter()
            .map(|m| m.embedded_pretty_row_weight)
            .collect();
        let compact_rows: Vec<_> = measurements.iter().map(|m| m.record_compact).collect();
        let expected = if store.runs.is_empty() {
            empty_bytes
        } else {
            (
                sum(&[empty_bytes.0, 2, sum(&pretty_weights).unwrap()]).unwrap(),
                sum(&[
                    empty_bytes.1,
                    sum(&compact_rows).unwrap(),
                    sub(store.runs.len(), 1).unwrap(),
                ])
                .unwrap(),
            )
        };
        assert_eq!((pretty, compact), expected);
        stores.push(serde_json::json!({
            "records": store.runs.len(), "exact_pretty_bytes": pretty, "exact_compact_bytes": compact,
        }));
    }
    assert_eq!(
        sub(store_bytes(&cohorts[1]).0, empty_bytes.0).unwrap(),
        add(measure(&legacy[0].1).embedded_pretty_row_weight, 2).unwrap()
    );
    assert_eq!(
        sub(store_bytes(&cohorts[3]).0, store_bytes(&cohorts[1]).0).unwrap(),
        measure(&product[0].1).embedded_pretty_row_weight
    );

    let mut rows = Vec::new();
    for (kind, phases) in [("legacy", &legacy), ("product", &product)] {
        for pair in phases.windows(2) {
            assert_legal_delta(&pair[0].1, &pair[1].1);
        }
        // Ordinary positive branch leaves, from valid pre-authorization states.
        let mut rejected = moved(&phases[1].1, Rejected);
        rejected.result_reason = Some(RejectionReason::RuntimeUnavailable);
        let early_cancel = moved(&phases[0].1, Cancelled);
        let accepted_cancel = moved(&phases[2].1, Cancelled);
        assert!(accepted_cancel.execution_authorization.is_none());
        for (label, before, leaf) in [
            ("rejected", &phases[1].1, rejected),
            ("early_cancelled", &phases[0].1, early_cancel),
            ("accepted_cancelled", &phases[2].1, accepted_cancel),
        ] {
            assert_legal_delta(before, &leaf);
            assert_eq!(remaining_fields(&leaf).unwrap(), 0);
            assert_eq!(remaining_status(&leaf).unwrap(), 0);
            rows.push(serde_json::json!({
                "kind": kind, "phase": label, "exact_fixture_bytes": measure(&leaf),
                "theoretical_future_overbound": {
                    "fields": 0, "status": 0, "reserved_row_total": reserved_row(&leaf).unwrap(),
                },
            }));
        }
        for (phase, run) in phases {
            if run.terminal_outcome.is_some() {
                assert_eq!(remaining_fields(run).unwrap(), 0);
                assert_eq!(remaining_status(run).unwrap(), 0);
            }
            rows.push(serde_json::json!({
                "kind": kind, "phase": phase, "exact_fixture_bytes": measure(run),
                "theoretical_future_overbound": {
                    "fields": remaining_fields(run).unwrap(),
                    "status": remaining_status(run).unwrap(),
                    "reserved_row_total": reserved_row(run).unwrap(),
                },
            }));
        }
    }
    println!(
        "TRACEWEAVER_CAPACITY_QUALIFICATION {}",
        serde_json::to_string(&serde_json::json!({
            "qualification": "illustrative_valid_metadata_only_not_maxima_or_admission",
            "store_samples": stores, "record_samples": rows,
            "owner_review_metric": "compact_ROW_ONLY_not_wireframe_or_RSS",
        }))
        .unwrap()
    );
}

fn planning_cache_bytes(cache: &NodePlanningCache) -> (usize, usize) {
    validate_cache(cache, "node-test").unwrap();
    let pretty = serde_json::to_vec_pretty(cache).unwrap();
    let compact = serde_json::to_vec(cache).unwrap();
    for bytes in [&pretty, &compact] {
        let decoded: NodePlanningCache = serde_json::from_slice(bytes).unwrap();
        validate_cache(&decoded, "node-test").unwrap();
        assert_eq!(decoded.schema_version, cache.schema_version);
        assert_eq!(decoded.node_id, cache.node_id);
        assert_eq!(decoded.results, cache.results);
    }
    (pretty.len(), compact.len())
}

#[test]
fn positive_node_planning_cache_exact_bytes() {
    let legacy = metadata_phases(false)[2].1.clone();
    let product = metadata_phases(true)[2].1.clone();
    let mut rejected = moved(&metadata_phases(false)[1].1, crate::HubRunState::Rejected);
    rejected.result_reason = Some(RejectionReason::RuntimeUnavailable);
    validated_store(vec![rejected.clone()]);
    let entry = |run: &RunRecord| CachedPlanningResult {
        run_id: run.run_id.clone(),
        assignment_fingerprint: run.assignment_fingerprint.clone(),
        result: match (&run.plan, &run.result_reason) {
            (Some(plan), None) => Ok(plan.clone()),
            (None, Some(reason)) => Err(*reason),
            _ => panic!("fixture requires one immutable planning result"),
        },
        product_planning_identity: run.product_planning_identity.clone(),
    };
    let accepted_legacy = entry(&legacy);
    let accepted_product = entry(&product);
    let rejected_legacy = entry(&rejected);
    assert_eq!(accepted_legacy.product_planning_identity, None);
    assert_eq!(rejected_legacy.product_planning_identity, None);
    assert_eq!(
        accepted_product.product_planning_identity,
        product.product_planning_identity
    );
    for (run, cached) in [
        (&legacy, &accepted_legacy),
        (&product, &accepted_product),
        (&rejected, &rejected_legacy),
    ] {
        assert_eq!(
            cached.assignment_fingerprint,
            assignment_fingerprint(run).unwrap()
        );
        if let Some(request) = &run.capture_request {
            validate_cached_product_assignment(
                cached,
                request,
                run.accepted_node_model.as_ref().unwrap(),
            )
            .unwrap();
        } else {
            validate_cached_assignment(
                cached,
                &run.recipe,
                &product_model(),
                &run.target.target_id,
            )
            .unwrap();
        }
    }
    let cache = |results| NodePlanningCache {
        schema_version: 1,
        node_id: "node-test".into(),
        results,
    };
    let empty_bytes = planning_cache_bytes(&cache(vec![]));
    let mut entries = Vec::new();
    for (label, result) in [
        ("legacy_accepted", &accepted_legacy),
        ("product_accepted", &accepted_product),
        ("legacy_rejected", &rejected_legacy),
    ] {
        let pretty = serde_json::to_vec_pretty(result).unwrap();
        let compact = serde_json::to_vec(result).unwrap();
        assert_eq!(
            serde_json::from_slice::<CachedPlanningResult>(&pretty).unwrap(),
            *result
        );
        assert_eq!(
            serde_json::from_slice::<CachedPlanningResult>(&compact).unwrap(),
            *result
        );
        let lines = add(pretty.iter().filter(|byte| **byte == b'\n').count(), 1).unwrap();
        let weight = sum(&[pretty.len(), mul(4, lines).unwrap(), 2]).unwrap();
        let one = planning_cache_bytes(&cache(vec![result.clone()]));
        assert_eq!(one.0, sum(&[empty_bytes.0, 2, weight]).unwrap());
        assert_eq!(one.1, add(empty_bytes.1, compact.len()).unwrap());
        entries.push(serde_json::json!({
            "snapshot": label, "entry_pretty_bytes": pretty.len(),
            "entry_compact_bytes": compact.len(), "pretty_lines": lines,
            "embedded_pretty_row_weight": weight,
            "first_insertion_pretty_bytes": add(weight, 2).unwrap(),
            "later_insertion_pretty_bytes": weight,
        }));
    }
    let mut snapshots = Vec::new();
    for (label, results) in [
        ("empty", vec![]),
        ("legacy_accepted", vec![accepted_legacy.clone()]),
        ("product_accepted", vec![accepted_product.clone()]),
        ("legacy_rejected", vec![rejected_legacy.clone()]),
        (
            "legacy_accepted_and_product",
            vec![accepted_legacy.clone(), accepted_product.clone()],
        ),
        (
            "legacy_rejected_and_product",
            vec![rejected_legacy.clone(), accepted_product.clone()],
        ),
    ] {
        let snapshot = cache(results.clone());
        let actual = planning_cache_bytes(&snapshot);
        let mut pretty_rows = 0;
        let mut compact_rows = 0;
        for result in &results {
            let pretty = serde_json::to_vec_pretty(result).unwrap();
            let lines = add(pretty.iter().filter(|byte| **byte == b'\n').count(), 1).unwrap();
            pretty_rows = add(
                pretty_rows,
                sum(&[pretty.len(), mul(4, lines).unwrap(), 2]).unwrap(),
            )
            .unwrap();
            compact_rows = add(compact_rows, serde_json::to_vec(result).unwrap().len()).unwrap();
        }
        let pretty_nonempty_wrapper = if results.is_empty() { 0 } else { 2 };
        let compact_delimiters = if results.is_empty() {
            0
        } else {
            sub(results.len(), 1).unwrap()
        };
        assert_eq!(
            actual.0,
            sum(&[empty_bytes.0, pretty_nonempty_wrapper, pretty_rows]).unwrap()
        );
        assert_eq!(
            actual.1,
            sum(&[empty_bytes.1, compact_rows, compact_delimiters]).unwrap()
        );
        assert_eq!(snapshot.results, results);
        snapshots.push(serde_json::json!({
            "snapshot": label, "entries": results.len(),
            "exact_pretty_bytes": actual.0, "exact_compact_bytes": actual.1,
            "empty_pretty_header_bytes": empty_bytes.0,
            "empty_compact_header_bytes": empty_bytes.1,
            "pretty_nonempty_wrapper_bytes": pretty_nonempty_wrapper,
            "pretty_row_weights": pretty_rows, "compact_row_bytes": compact_rows,
            "compact_delimiter_bytes": compact_delimiters,
        }));
    }
    assert_eq!(entry(&legacy), accepted_legacy);
    assert_eq!(entry(&product), accepted_product);
    assert_eq!(entry(&rejected), rejected_legacy);
    println!(
        "NODE_CACHE_CAPACITY_QUALIFICATION {}",
        serde_json::to_string(&serde_json::json!({
            "qualification": "small_valid_metadata_only_not_maxima_or_admission",
            "entry_samples": entries, "cache_samples": snapshots,
        }))
        .unwrap()
    );
}

#[test]
fn planning_cache_current_count_edges() {
    assert_eq!(MAX_RUNS, 32);
    let mut rejected = moved(&metadata_phases(false)[1].1, crate::HubRunState::Rejected);
    rejected.result_reason = Some(RejectionReason::RuntimeUnavailable);
    assert!(rejected.plan.is_none());
    assert!(rejected.accepted_node_model.is_none());
    assert!(rejected.capture_request.is_none());
    assert!(rejected.product_planning_identity.is_none());
    let mut samples = Vec::new();
    for (count, pretty_bytes, compact_bytes, accepted) in [
        (31, 6518, 4921, true),
        (32, 6726, 5078, true),
        (33, 6934, 5235, false),
    ] {
        let mut cache = NodePlanningCache {
            schema_version: 1,
            node_id: "node-test".into(),
            results: Vec::with_capacity(count),
        };
        for index in 0..count {
            let mut reference = rejected.clone();
            reference.run_id = format!("run-count-{index:02}");
            assert_eq!(reference.run_id.len(), 12);
            reference.assignment_fingerprint = assignment_fingerprint(&reference).unwrap();
            // Each reference is valid alone; never construct a 33-record store.
            validated_store(vec![reference.clone()]);
            cache.results.push(CachedPlanningResult {
                run_id: reference.run_id,
                assignment_fingerprint: reference.assignment_fingerprint,
                result: Err(reference.result_reason.unwrap()),
                product_planning_identity: None,
            });
        }
        let pretty = serde_json::to_vec_pretty(&cache).unwrap();
        let compact = serde_json::to_vec(&cache).unwrap();
        assert_eq!(pretty.len(), pretty_bytes);
        assert_eq!(compact.len(), compact_bytes);
        for bytes in [&pretty, &compact] {
            let decoded: NodePlanningCache = serde_json::from_slice(bytes).unwrap();
            assert_eq!(decoded.schema_version, cache.schema_version);
            assert_eq!(decoded.node_id, cache.node_id);
            assert!(
                decoded.results == cache.results,
                "typed cache round trip differs"
            );
        }
        let result = validate_cache(&cache, "node-test");
        if accepted {
            assert_eq!(result, Ok(()));
        } else {
            assert_eq!(result, Err("invalid Node Run planning cache".into()));
        }
        samples.push(serde_json::json!({
            "entries": count, "pretty_bytes": pretty_bytes, "compact_bytes": compact_bytes,
            "result": if accepted { "ok" } else { "invalid Node Run planning cache" },
        }));
    }
    println!(
        "{}",
        serde_json::to_string(&serde_json::json!({
            "test": "hub_run_control::tests::capacity_qualification::planning_cache_current_count_edges",
            "limit_entries": MAX_RUNS, "samples": samples,
        }))
        .unwrap()
    );
}

#[test]
fn production_capacity_projection_matches_all_23_r5_valid_snapshots() {
    use crate::hub_run_control::capacity::{
        project_capacity, ByteComparison, GrowthBound, RunStoreReadProvenance, RunStoreSource,
    };

    let mut snapshots = Vec::with_capacity(23);
    for (_, phases) in [
        ("legacy", metadata_phases(false)),
        ("product", metadata_phases(true)),
    ] {
        for (_, run) in &phases {
            snapshots.push(run.clone());
        }
        let mut rejected = moved(&phases[1].1, crate::HubRunState::Rejected);
        rejected.result_reason = Some(RejectionReason::RuntimeUnavailable);
        let early_cancel = moved(&phases[0].1, crate::HubRunState::Cancelled);
        let accepted_cancel = moved(&phases[2].1, crate::HubRunState::Cancelled);
        snapshots.extend([rejected, early_cancel, accepted_cancel]);
    }
    assert_eq!(snapshots.len(), 23);

    for run in snapshots {
        let store = validated_store(vec![run.clone()]);
        let exact_pretty_bytes = store_bytes(&store).0;
        let remaining_growth_bytes = sum(&[
            remaining_fields(&run).unwrap(),
            remaining_status(&run).unwrap(),
        ])
        .unwrap();
        let projected_bytes = add(exact_pretty_bytes, remaining_growth_bytes).unwrap();
        let expected_comparison = if projected_bytes <= MAX_RUN_STORE_BYTES {
            ByteComparison::Within {
                slack_bytes: MAX_RUN_STORE_BYTES - projected_bytes,
            }
        } else {
            ByteComparison::Exceeds {
                excess_bytes: projected_bytes - MAX_RUN_STORE_BYTES,
            }
        };
        let report = project_capacity(
            &store,
            RunStoreReadProvenance {
                source: RunStoreSource::CurrentSchema,
                source_schema_version: Some(RUN_STORE_SCHEMA_VERSION),
                projected_schema_version: RUN_STORE_SCHEMA_VERSION,
                normalized_in_memory: false,
            },
            None,
        )
        .unwrap();

        assert_eq!(report.run_control_version, RUN_CONTROL_VERSION);
        assert_eq!(report.current_usage.run_count, 1);
        assert_eq!(
            report.current_usage.normalized_canonical_pretty_bytes,
            exact_pretty_bytes
        );
        assert_eq!(report.rows.len(), 1);
        assert_eq!(
            report.unbound_lifecycle_projection.remaining_growth,
            GrowthBound::SourceUpper {
                remaining_growth_bytes
            }
        );
        assert_eq!(
            report
                .unbound_lifecycle_projection
                .projected_normalized_canonical_pretty_bytes,
            Some(projected_bytes)
        );
        assert_eq!(
            report.unbound_lifecycle_projection.byte_limit_comparison,
            Some(expected_comparison)
        );
    }
}

#[test]
fn production_node_cache_capacity_projection_matches_r6_shapes_and_distinct_append() {
    use crate::hub_run_control::cache_capacity::{
        project_distinct_new_entry, NodeCacheByteLimitComparison,
        NODE_PLANNING_CACHE_PROJECTION_SCHEMA_VERSION,
    };
    use sha2::{Digest, Sha256};

    let legacy = metadata_phases(false)[2].1.clone();
    let product = metadata_phases(true)[2].1.clone();
    let mut rejected = moved(&metadata_phases(false)[1].1, crate::HubRunState::Rejected);
    rejected.result_reason = Some(RejectionReason::RuntimeUnavailable);
    validated_store(vec![rejected.clone()]);

    let entry = |run: &RunRecord| CachedPlanningResult {
        run_id: run.run_id.clone(),
        assignment_fingerprint: run.assignment_fingerprint.clone(),
        result: match (&run.plan, &run.result_reason) {
            (Some(plan), None) => Ok(plan.clone()),
            (None, Some(reason)) => Err(*reason),
            _ => panic!("fixture requires one immutable planning result"),
        },
        product_planning_identity: run.product_planning_identity.clone(),
    };
    let accepted_legacy = entry(&legacy);
    let accepted_product = entry(&product);
    let rejected_legacy = entry(&rejected);

    let mut candidate_run = metadata_phases(true)[2].1.clone();
    candidate_run.run_id = "run-cache-projection-candidate".into();
    candidate_run.assignment_fingerprint = assignment_fingerprint(&candidate_run).unwrap();
    validated_store(vec![candidate_run.clone()]);
    let candidate = entry(&candidate_run);
    validate_cached_product_assignment(
        &candidate,
        candidate_run.capture_request.as_ref().unwrap(),
        candidate_run.accepted_node_model.as_ref().unwrap(),
    )
    .unwrap();

    let cache = |results| NodePlanningCache {
        schema_version: 1,
        node_id: "node-test".into(),
        results,
    };
    let snapshots = [
        ("empty", vec![]),
        ("legacy_accepted", vec![accepted_legacy.clone()]),
        ("product_accepted", vec![accepted_product.clone()]),
        ("legacy_rejected", vec![rejected_legacy.clone()]),
        (
            "legacy_accepted_and_product",
            vec![accepted_legacy.clone(), accepted_product.clone()],
        ),
        (
            "legacy_rejected_and_product",
            vec![rejected_legacy.clone(), accepted_product.clone()],
        ),
    ];

    let digest = |bytes: &[u8]| format!("{:x}", Sha256::digest(bytes));
    let comparison = |bytes: usize, maximum: usize| {
        if bytes <= maximum {
            NodeCacheByteLimitComparison::Within {
                remaining_bytes: maximum - bytes,
            }
        } else {
            NodeCacheByteLimitComparison::Exceeds {
                excess_bytes: bytes - maximum,
            }
        }
    };

    for (label, results) in snapshots {
        assert!(
            results
                .iter()
                .all(|existing| existing.run_id != candidate.run_id),
            "{label} must have a distinct appended candidate"
        );

        let current = cache(results.clone());
        validate_cache(&current, "node-test").unwrap();
        let mut projected = cache(results.clone());
        projected.results.push(candidate.clone());
        validate_cache(&projected, "node-test").unwrap();

        let current_pretty = serde_json::to_vec_pretty(&current).unwrap();
        let projected_pretty = serde_json::to_vec_pretty(&projected).unwrap();
        let report = project_distinct_new_entry("node-test", &current.results, &candidate).unwrap();

        assert_eq!(
            report.schema_version,
            NODE_PLANNING_CACHE_PROJECTION_SCHEMA_VERSION
        );
        let maximum = report.current.maximum_normalized_canonical_pretty_bytes;
        assert_eq!(
            report.current.normalized_canonical_pretty_bytes,
            current_pretty.len()
        );
        assert_eq!(
            report.current.normalized_canonical_pretty_sha256,
            digest(&current_pretty)
        );
        assert_eq!(
            report.current.byte_limit_comparison,
            comparison(current_pretty.len(), maximum)
        );
        assert_eq!(
            report
                .with_distinct_new_entry
                .normalized_canonical_pretty_bytes,
            projected_pretty.len()
        );
        assert_eq!(
            report
                .with_distinct_new_entry
                .normalized_canonical_pretty_sha256,
            digest(&projected_pretty)
        );
        assert_eq!(
            report.with_distinct_new_entry.byte_limit_comparison,
            comparison(projected_pretty.len(), maximum)
        );

        let candidate_pretty = serde_json::to_vec_pretty(&candidate).unwrap();
        let line_units = add(
            candidate_pretty
                .iter()
                .filter(|byte| **byte == b'\n')
                .count(),
            1,
        )
        .unwrap();
        let row_weight = sum(&[candidate_pretty.len(), mul(4, line_units).unwrap(), 2]).unwrap();
        let expected_append = if results.is_empty() {
            add(row_weight, 2).unwrap()
        } else {
            row_weight
        };
        assert_eq!(
            sub(projected_pretty.len(), current_pretty.len()).unwrap(),
            expected_append
        );
    }
}

#[test]
fn node_cache_remaining_growth_projection_matches_full_serde_upper() {
    use crate::hub_run_control::cache_capacity::{
        project_hypothetical_valid_result_growth, NodeCacheActualRemainingWorkScope,
        NodeCacheByteLimitComparison, NodeCacheGrowthUpperProvenance,
        NodeCacheResultCountComparison,
    };
    use sha2::{Digest, Sha256};

    let legacy = metadata_phases(false)[2].1.clone();
    let product = metadata_phases(true)[2].1.clone();
    let mut rejected = moved(&metadata_phases(false)[1].1, crate::HubRunState::Rejected);
    rejected.result_reason = Some(RejectionReason::RuntimeUnavailable);
    rejected.run_id = "run-cache-growth-rejected".into();
    rejected.assignment_fingerprint = assignment_fingerprint(&rejected).unwrap();
    validated_store(vec![rejected.clone()]);

    let entry = |run: &RunRecord| CachedPlanningResult {
        run_id: run.run_id.clone(),
        assignment_fingerprint: run.assignment_fingerprint.clone(),
        result: match (&run.plan, &run.result_reason) {
            (Some(plan), None) => Ok(plan.clone()),
            (None, Some(reason)) => Err(*reason),
            _ => panic!("fixture requires one immutable planning result"),
        },
        product_planning_identity: run.product_planning_identity.clone(),
    };
    let accepted_legacy = entry(&legacy);
    let accepted_product = entry(&product);
    let rejected_legacy = entry(&rejected);

    let mut candidate_run = product.clone();
    candidate_run.run_id = "run-cache-growth-candidate".into();
    candidate_run.assignment_fingerprint = assignment_fingerprint(&candidate_run).unwrap();
    validated_store(vec![candidate_run.clone()]);
    let candidate = entry(&candidate_run);
    validate_cached_product_assignment(
        &candidate,
        candidate_run.capture_request.as_ref().unwrap(),
        candidate_run.accepted_node_model.as_ref().unwrap(),
    )
    .unwrap();

    let cache = |results| NodePlanningCache {
        schema_version: 1,
        node_id: "node-test".into(),
        results,
    };
    let current_cache = cache(vec![accepted_legacy.clone(), accepted_product.clone()]);
    let future_cache = cache(vec![
        accepted_legacy,
        accepted_product,
        rejected_legacy,
        candidate,
    ]);
    assert_eq!(
        future_cache
            .results
            .iter()
            .map(|result| result.run_id.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        4
    );
    validate_cache(&current_cache, "node-test").unwrap();
    validate_cache(&future_cache, "node-test").unwrap();

    let current_pretty = serde_json::to_vec_pretty(&current_cache).unwrap();
    let future_pretty = serde_json::to_vec_pretty(&future_cache).unwrap();
    assert!(current_pretty.len() < 2 * 1024 * 1024);
    assert!(future_pretty.len() < 2 * 1024 * 1024);
    let digest = format!("{:x}", Sha256::digest(&current_pretty));
    let projection =
        project_hypothetical_valid_result_growth("node-test", &current_cache.results, 2).unwrap();
    let maximum_bytes = projection.current.maximum_normalized_canonical_pretty_bytes;
    let projected_upper = current_pretty
        .len()
        .checked_add(2usize.checked_mul(77_031).unwrap())
        .unwrap();
    let byte_comparison = if projected_upper <= maximum_bytes {
        NodeCacheByteLimitComparison::Within {
            remaining_bytes: maximum_bytes - projected_upper,
        }
    } else {
        NodeCacheByteLimitComparison::Exceeds {
            excess_bytes: projected_upper - maximum_bytes,
        }
    };

    assert_eq!(
        projection.current.normalized_canonical_pretty_bytes,
        current_pretty.len()
    );
    assert_eq!(
        projection.current.normalized_canonical_pretty_sha256,
        digest
    );
    assert_eq!(
        projection.hypothetical_additional_distinct_valid_result_slots,
        2
    );
    assert_eq!(
        projection.actual_remaining_work_scope,
        NodeCacheActualRemainingWorkScope::UnknownNotProjected
    );
    assert_eq!(
        projection.growth_upper_provenance,
        NodeCacheGrowthUpperProvenance::ValidatedSchema1EntrySourceUpper
    );
    assert_eq!(
        projection.per_entry_embedded_pretty_growth_upper_bytes,
        77_031
    );
    assert_eq!(projection.additional_growth_upper_bytes, 2 * 77_031);
    assert_eq!(projection.projected_result_count, 4);
    assert_eq!(
        projection.result_count_comparison,
        NodeCacheResultCountComparison::Within {
            remaining_result_slots: 28
        }
    );
    assert_eq!(
        projection.projected_normalized_canonical_pretty_bytes_upper,
        projected_upper
    );
    assert_eq!(projection.byte_limit_comparison, byte_comparison);
    assert!(future_pretty.len() <= projected_upper);
    println!(
        "NODE_CACHE_GROWTH_PROJECTION {}",
        serde_json::json!({
            "current_bytes": current_pretty.len(),
            "additional_distinct_valid_slots": projection.hypothetical_additional_distinct_valid_result_slots,
            "embedded_entry_upper_bytes": projection.per_entry_embedded_pretty_growth_upper_bytes,
            "projected_upper_bytes": projection.projected_normalized_canonical_pretty_bytes_upper,
            "sample_future_bytes": future_pretty.len(),
            "total_result_count": projection.projected_result_count,
            "actual_remaining_work_scope": "unknown_not_projected"
        })
    );
}

#[cfg(unix)]
#[test]
fn node_planning_cache_write_preflight_preserves_pretty_bytes_and_retry() {
    use std::os::unix::fs::PermissionsExt;

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "tw-node-cache-preflight-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut config = identity_config::NodeConfig::for_initialization().unwrap();
    config.node_id = "node-test".into();
    config.spool_directory = Some(root.join("spool"));

    let mut legacy = metadata_phases(false)[2].1.clone();
    legacy.run_id = "run-cache-preflight-legacy".into();
    legacy.assignment_fingerprint = assignment_fingerprint(&legacy).unwrap();

    let mut product = metadata_phases(true)[2].1.clone();
    product.run_id = "run-cache-preflight-product".into();
    product.assignment_fingerprint = assignment_fingerprint(&product).unwrap();

    let mut rejected = moved(&metadata_phases(false)[1].1, crate::HubRunState::Rejected);
    rejected.result_reason = Some(RejectionReason::RuntimeUnavailable);
    rejected.run_id = "run-cache-preflight-rejected".into();
    rejected.assignment_fingerprint = assignment_fingerprint(&rejected).unwrap();
    validated_store(vec![rejected.clone()]);

    let entry = |run: &RunRecord| CachedPlanningResult {
        run_id: run.run_id.clone(),
        assignment_fingerprint: run.assignment_fingerprint.clone(),
        result: match (&run.plan, &run.result_reason) {
            (Some(plan), None) => Ok(plan.clone()),
            (None, Some(reason)) => Err(*reason),
            _ => panic!("fixture requires one immutable planning result"),
        },
        product_planning_identity: run.product_planning_identity.clone(),
    };
    let entries = vec![entry(&legacy), entry(&product), entry(&rejected)];
    assert_ne!(entries[0].run_id, entries[1].run_id);
    assert_ne!(entries[0].run_id, entries[2].run_id);
    assert_ne!(entries[1].run_id, entries[2].run_id);

    for (run, cached) in [
        (&legacy, &entries[0]),
        (&product, &entries[1]),
        (&rejected, &entries[2]),
    ] {
        assert_eq!(
            cached.assignment_fingerprint,
            assignment_fingerprint(run).unwrap()
        );
        if let Some(request) = &run.capture_request {
            validate_cached_product_assignment(
                cached,
                request,
                run.accepted_node_model.as_ref().unwrap(),
            )
            .unwrap();
        } else {
            validate_cached_assignment(
                cached,
                &run.recipe,
                &product_model(),
                &run.target.target_id,
            )
            .unwrap();
        }
    }

    let expected_cache = NodePlanningCache {
        schema_version: 1,
        node_id: config.node_id.clone(),
        results: entries.clone(),
    };
    validate_cache(&expected_cache, &config.node_id).unwrap();

    for result in &entries {
        save_cached_result(&config, result.clone()).unwrap();
    }

    let path = node_cache_path(&config).unwrap();
    let expected_pretty = serde_json::to_vec_pretty(&expected_cache).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), expected_pretty);
    let reloaded = persistence::read_node_planning_cache(&path).unwrap();
    assert_eq!(reloaded.schema_version, expected_cache.schema_version);
    assert_eq!(reloaded.node_id, expected_cache.node_id);
    assert_eq!(reloaded.results, expected_cache.results);

    let prior_bytes = std::fs::read(&path).unwrap();
    let prior_rows_and_identities = persistence::read_node_planning_cache(&path).unwrap();
    save_cached_result(&config, entries[0].clone()).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), prior_bytes);
    let reloaded_after_retry = persistence::read_node_planning_cache(&path).unwrap();
    assert_eq!(
        reloaded_after_retry.schema_version,
        prior_rows_and_identities.schema_version
    );
    assert_eq!(
        reloaded_after_retry.node_id,
        prior_rows_and_identities.node_id
    );
    assert_eq!(
        reloaded_after_retry.results,
        prior_rows_and_identities.results
    );

    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn cache_admission_refuses_invalid_candidate_preserving_existing_bytes() {
    use std::os::unix::fs::PermissionsExt;

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "tw-node-cache-admission-n1-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut config = identity_config::NodeConfig::for_initialization().unwrap();
    config.node_id = "node-test".into();
    config.spool_directory = Some(root.join("spool"));

    let seed = CachedPlanningResult {
        run_id: "run-existing".into(),
        assignment_fingerprint: "a".repeat(64),
        result: Err(RejectionReason::RuntimeUnavailable),
        product_planning_identity: None,
    };
    save_cached_result(&config, seed.clone()).unwrap();

    let path = node_cache_path(&config).unwrap();
    let prior_bytes = std::fs::read(&path).unwrap();
    let prior_rows = persistence::read_node_planning_cache(&path).unwrap();
    assert_eq!(prior_rows.results, vec![seed.clone()]);
    assert_eq!(
        prior_bytes,
        serde_json::to_vec_pretty(&NodePlanningCache {
            schema_version: 1,
            node_id: config.node_id.clone(),
            results: vec![seed.clone()],
        })
        .unwrap()
    );

    let invalid = CachedPlanningResult {
        run_id: "run-invalid".into(),
        assignment_fingerprint: "g".repeat(64),
        result: Err(RejectionReason::RuntimeUnavailable),
        product_planning_identity: None,
    };
    let candidate = NodePlanningCache {
        schema_version: 1,
        node_id: config.node_id.clone(),
        results: vec![seed, invalid.clone()],
    };
    let candidate_pretty = serde_json::to_vec_pretty(&candidate).unwrap();
    assert!(candidate_pretty.len() < persistence::MAX_NODE_PLANNING_CACHE_BYTES);
    assert!(candidate_pretty.len() < 2 * 1024 * 1024);

    let error =
        save_cached_result(&config, invalid).expect_err("invalid cache candidate must be refused");
    assert_eq!(error, "invalid or duplicate Node Run planning cache entry");
    assert_eq!(std::fs::read(&path).unwrap(), prior_bytes);
    let after_rows = persistence::read_node_planning_cache(&path).unwrap();
    assert_eq!(after_rows.results, prior_rows.results);

    println!(
        "{}",
        serde_json::json!({
            "case": "N1",
            "candidate_pretty_bytes": candidate_pretty.len(),
            "refusal": error,
            "preserved_canonical_bytes": true,
            "preserved_loaded_rows": after_rows.results.len(),
        })
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn cache_admission_preserves_byte_limit_priority_for_oversized_invalid_candidate() {
    use std::os::unix::fs::PermissionsExt;

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "tw-node-cache-admission-n2-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut config = identity_config::NodeConfig::for_initialization().unwrap();
    config.node_id = "node-test".into();
    config.spool_directory = Some(root.join("spool"));

    let seed = CachedPlanningResult {
        run_id: "run-existing".into(),
        assignment_fingerprint: "a".repeat(64),
        result: Err(RejectionReason::RuntimeUnavailable),
        product_planning_identity: None,
    };
    save_cached_result(&config, seed.clone()).unwrap();

    let path = node_cache_path(&config).unwrap();
    let prior_bytes = std::fs::read(&path).unwrap();
    let prior_rows = persistence::read_node_planning_cache(&path).unwrap();
    assert_eq!(prior_rows.results, vec![seed.clone()]);
    assert_eq!(
        prior_bytes,
        serde_json::to_vec_pretty(&NodePlanningCache {
            schema_version: 1,
            node_id: config.node_id.clone(),
            results: vec![seed.clone()],
        })
        .unwrap()
    );

    let invalid = CachedPlanningResult {
        run_id: "r".repeat(262_144),
        assignment_fingerprint: "g".repeat(64),
        result: Err(RejectionReason::RuntimeUnavailable),
        product_planning_identity: None,
    };
    let candidate = NodePlanningCache {
        schema_version: 1,
        node_id: config.node_id.clone(),
        results: vec![seed, invalid.clone()],
    };
    let candidate_pretty = serde_json::to_vec_pretty(&candidate).unwrap();
    assert!(candidate_pretty.len() > persistence::MAX_NODE_PLANNING_CACHE_BYTES);
    assert!(candidate_pretty.len() < 2 * 1024 * 1024);

    let error = save_cached_result(&config, invalid)
        .expect_err("oversized invalid candidate must be refused");
    assert_eq!(error, "serialized local state exceeds the 256 KiB limit");
    assert_eq!(std::fs::read(&path).unwrap(), prior_bytes);
    let after_rows = persistence::read_node_planning_cache(&path).unwrap();
    assert_eq!(after_rows.results, prior_rows.results);

    println!(
        "{}",
        serde_json::json!({
            "case": "N2",
            "candidate_pretty_bytes": candidate_pretty.len(),
            "refusal": error,
            "preserved_canonical_bytes": true,
            "preserved_loaded_rows": after_rows.results.len(),
        })
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
mod reserved_budget_qualification;
