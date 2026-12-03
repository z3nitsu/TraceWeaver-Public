// Small valid codec fixtures only; no service, persistence or ingestion calls.
use super::*;

fn delivery_sum(values: &[usize]) -> usize {
    values
        .iter()
        .try_fold(0usize, |total, value| total.checked_add(*value))
        .expect("qualification byte addition overflow")
}

fn delivery_difference(after: usize, before: usize) -> usize {
    after
        .checked_sub(before)
        .expect("qualification byte subtraction underflow")
}

fn delivery_delimiters(count: usize) -> usize {
    if count == 0 {
        0
    } else {
        delivery_difference(count, 1)
    }
}

fn delivery_fixture_messages() -> Vec<Vec<u8>> {
    // Exact payload shapes from tw-ingest's existing positive lifecycle fixtures.
    // Payload parsers are private behind ingestion, which this test does not run.
    let payloads = [
        serde_json::json!({
            "event_type": "session_started", "sequence": 1,
            "observed_at": "2026-09-03T12:00:00Z", "agent_version": "0.1.0",
            "process_id": 42, "executable_path": "/ordinary-fixture/program"
        }),
        serde_json::json!({
            "event_type": "session_ended", "sequence": 2,
            "observed_at": "2026-09-03T12:00:01Z", "agent_version": "0.1.0",
            "process_id": 42, "reason": "process-terminated"
        }),
    ];
    payloads
        .into_iter()
        .map(|payload| {
            let raw = collector_event(payload.clone());
            let envelope: tw_ingest::CollectorEnvelope = serde_json::from_slice(&raw).unwrap();
            assert_eq!(
                envelope.protocol_version,
                tw_core::COLLECTOR_PROTOCOL_VERSION
            );
            assert_eq!(envelope.message_type, "traceweaver.event");
            assert_eq!(envelope.payload, payload);
            assert_eq!(
                serde_json::from_slice::<tw_ingest::CollectorEnvelope>(
                    &serde_json::to_vec(&envelope).unwrap()
                )
                .unwrap(),
                envelope
            );
            raw
        })
        .collect()
}

fn delivery_fixture_run(messages: &[Vec<u8>], managed: bool) -> HubTransportRun {
    let mut run = HubTransportRun::new();
    let mut frames = BTreeMap::new();
    let deliveries: Vec<_> = messages
        .iter()
        .enumerate()
        .map(|(index, raw)| {
            let sequence = u64::try_from(index.checked_add(1).unwrap()).unwrap();
            sequenced_delivery(sequence, raw.clone())
        })
        .collect();
    // Claim initialization has no submitted batch; this validator needs nonempty input.
    if !deliveries.is_empty() {
        let validated = HubService::validate_sequenced_deliveries(&deliveries).unwrap();
        assert_eq!(validated.len(), messages.len());
        for (sequence, digest, raw) in validated {
            assert_eq!(digest, tw_core::sha256_hex(&raw));
            run.accepted.insert(
                sequence,
                AcceptedDelivery {
                    payload_sha256: digest,
                },
            );
            run.raw_bytes = delivery_sum(&[run.raw_bytes, raw.len()]);
            run.last_contiguous_sequence = sequence;
            frames.insert(sequence, raw);
        }
    }
    if managed {
        // Synthetic session bindings: shape/recovery validation, no claim authority proof.
        run.managed_evidence = Some(ManagedEvidenceSession {
            assignment_fingerprint: "a".repeat(64),
            plan_sha256: "b".repeat(64),
            frames,
        });
    }
    assert_eq!(run.state, HubDeliveryRunState::Active);
    assert_eq!(run.final_sequence, None);
    assert!(!run.finalized);
    run
}

fn delivery_snapshot(
    runs: &DurableTransportRuns,
    hub_id: Option<&str>,
) -> (Vec<u8>, DurableHubDeliveryState) {
    let bytes = HubService::serialize_durable_delivery_state(runs, hub_id).unwrap();
    let measured_length = crate::delivery_snapshot::encoded_len(runs, hub_id).unwrap();
    let typed: DurableHubDeliveryState = serde_json::from_slice(&bytes).unwrap();
    let owned_oracle = serde_json::to_vec(&typed).unwrap();
    assert_eq!(owned_oracle, bytes);
    assert_eq!(measured_length, bytes.len());
    assert_eq!(measured_length, owned_oracle.len());
    assert_eq!(typed.format_version, if hub_id.is_some() { 2 } else { 1 });
    assert_eq!(typed.managed_hub_id.as_deref(), hub_id);
    let (decoded, decoded_hub) = HubService::decode_durable_delivery_state(&bytes).unwrap();
    assert_eq!(decoded_hub.as_deref(), hub_id);
    assert_eq!(decoded.len(), runs.len());
    for (key, expected) in runs {
        let actual = decoded.get(key).unwrap();
        assert_eq!(actual.raw_bytes, expected.raw_bytes);
        assert_eq!(
            actual.last_contiguous_sequence,
            expected.last_contiguous_sequence
        );
        assert_eq!(actual.state, expected.state);
        assert_eq!(actual.final_sequence, expected.final_sequence);
        assert_eq!(actual.finalized, expected.finalized);
        assert_eq!(actual.accepted.len(), expected.accepted.len());
        for (sequence, accepted) in &expected.accepted {
            assert_eq!(
                actual.accepted[sequence].payload_sha256,
                accepted.payload_sha256
            );
        }
        match (&actual.managed_evidence, &expected.managed_evidence) {
            (Some(actual), Some(expected)) => {
                assert_eq!(
                    actual.assignment_fingerprint,
                    expected.assignment_fingerprint
                );
                assert_eq!(actual.plan_sha256, expected.plan_sha256);
                assert_eq!(actual.frames, expected.frames);
            }
            (None, None) => {}
            _ => panic!("managed evidence ownership changed during codec round trip"),
        }
    }
    assert_eq!(
        HubService::serialize_durable_delivery_state(&decoded, decoded_hub.as_deref()).unwrap(),
        bytes
    );
    (bytes, typed)
}

fn delivery_stream_components(
    stream: &DurableHubDeliveryStream,
    run: &HubTransportRun,
) -> serde_json::Value {
    let actual = serde_json::to_vec(stream).unwrap().len();
    let mut header: DurableHubDeliveryStream =
        serde_json::from_slice(&serde_json::to_vec(stream).unwrap()).unwrap();
    header.accepted.clear();
    header.raw_bytes = 0;
    header.last_contiguous_sequence = 0;
    if let Some(session) = &mut header.managed_evidence {
        session.frames.clear();
    }
    let header_bytes = serde_json::to_vec(&header).unwrap().len();
    let scalar_growth = delivery_sum(&[
        delivery_difference(
            serde_json::to_vec(&stream.raw_bytes).unwrap().len(),
            serde_json::to_vec(&0usize).unwrap().len(),
        ),
        delivery_difference(
            serde_json::to_vec(&stream.last_contiguous_sequence)
                .unwrap()
                .len(),
            serde_json::to_vec(&0u64).unwrap().len(),
        ),
    ]);
    let mut accepted_bytes = 0;
    let mut frame_bytes = 0;
    let mut frame_samples = Vec::new();
    for accepted in &stream.accepted {
        let accepted_row_bytes = serde_json::to_vec(accepted).unwrap().len();
        accepted_bytes = delivery_sum(&[accepted_bytes, accepted_row_bytes]);
        assert_eq!(
            accepted.payload_sha256,
            run.accepted[&accepted.sequence].payload_sha256
        );
        if let Some(session) = &stream.managed_evidence {
            let frame = session
                .frames
                .iter()
                .find(|frame| frame.sequence == accepted.sequence)
                .unwrap();
            let raw = &run.managed_evidence.as_ref().unwrap().frames[&accepted.sequence];
            let decoded = base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                &frame.payload_base64,
            )
            .unwrap();
            assert_eq!(decoded, *raw);
            assert_eq!(tw_core::sha256_hex(&decoded), accepted.payload_sha256);
            let base64_bytes = delivery_sum(&[raw.len(), 2])
                .checked_div(3)
                .unwrap()
                .checked_mul(4)
                .unwrap();
            assert_eq!(frame.payload_base64.len(), base64_bytes);
            let frame_row_bytes = serde_json::to_vec(frame).unwrap().len();
            frame_bytes = delivery_sum(&[frame_bytes, frame_row_bytes]);
            frame_samples.push(serde_json::json!({
                "sequence": accepted.sequence, "raw_bytes": raw.len(),
                "base64_bytes": base64_bytes, "accepted_digest_row_bytes": accepted_row_bytes,
                "managed_frame_row_bytes": frame_row_bytes,
                "paired_row_bytes": delivery_sum(&[accepted_row_bytes, frame_row_bytes]),
            }));
        }
    }
    let accepted_delimiters = delivery_delimiters(stream.accepted.len());
    let frame_delimiters = stream
        .managed_evidence
        .as_ref()
        .map_or(0, |session| delivery_delimiters(session.frames.len()));
    assert_eq!(
        actual,
        delivery_sum(&[
            header_bytes,
            scalar_growth,
            accepted_bytes,
            frame_bytes,
            accepted_delimiters,
            frame_delimiters
        ])
    );
    serde_json::json!({
        "node_id": stream.node_id, "run_id": stream.run_id,
        "persistence": if stream.managed_evidence.is_some() { "digests_and_raw_frames_base64" } else { "digests_only_no_raw_frames" },
        "exact_compact_stream_bytes": actual, "empty_stream_header_bytes": header_bytes,
        "scalar_token_growth_bytes": scalar_growth,
        "accepted_digest_rows_bytes": accepted_bytes, "managed_frame_rows_bytes": frame_bytes,
        "accepted_delimiter_bytes": accepted_delimiters, "frame_delimiter_bytes": frame_delimiters,
        "raw_bytes_counter": stream.raw_bytes,
        "decoded_managed_raw_bytes": if stream.managed_evidence.is_some() { stream.raw_bytes } else { 0 },
        "frame_samples": frame_samples,
    })
}

#[test]
fn positive_durable_delivery_snapshot_exact_bytes() {
    let messages = delivery_fixture_messages();
    let hub = "hub-qualification";
    let key_a = ("node-test".to_owned(), "run-delivery-a".to_owned());
    let key_b = ("node-test".to_owned(), "run-delivery-b".to_owned());
    let samples = [
        ("legacy_empty", None, BTreeMap::new()),
        (
            "legacy_one_digest_only",
            None,
            BTreeMap::from([(key_a.clone(), delivery_fixture_run(&messages[..1], false))]),
        ),
        ("managed_empty", Some(hub), BTreeMap::new()),
        (
            "managed_claim_initialized",
            Some(hub),
            BTreeMap::from([(key_a.clone(), delivery_fixture_run(&[], true))]),
        ),
        (
            "managed_one_frame",
            Some(hub),
            BTreeMap::from([(key_a.clone(), delivery_fixture_run(&messages[..1], true))]),
        ),
        (
            "managed_two_frames",
            Some(hub),
            BTreeMap::from([(key_a.clone(), delivery_fixture_run(&messages, true))]),
        ),
        (
            "managed_two_streams",
            Some(hub),
            BTreeMap::from([
                (key_a.clone(), delivery_fixture_run(&messages, true)),
                (key_b.clone(), delivery_fixture_run(&messages[..1], true)),
            ]),
        ),
    ];
    let mut snapshots = Vec::new();
    let mut one_stream_measurements = Vec::new();
    for (label, owner, runs) in samples {
        let (bytes, typed) = delivery_snapshot(&runs, owner);
        let wrapper = delivery_snapshot(&BTreeMap::new(), owner).0.len();
        let mut stream_bytes = 0;
        let mut components = Vec::new();
        for stream in &typed.streams {
            stream_bytes = delivery_sum(&[stream_bytes, serde_json::to_vec(stream).unwrap().len()]);
            components.push(delivery_stream_components(
                stream,
                &runs[&(stream.node_id.clone(), stream.run_id.clone())],
            ));
        }
        let delimiters = delivery_delimiters(typed.streams.len());
        assert_eq!(
            bytes.len(),
            delivery_sum(&[wrapper, stream_bytes, delimiters])
        );
        if owner.is_some() && runs.len() == 1 {
            one_stream_measurements.push((bytes.len(), components[0].clone()));
        }
        snapshots.push(serde_json::json!({
            "snapshot": label, "format_version": typed.format_version,
            "streams": typed.streams.len(), "exact_compact_snapshot_bytes": bytes.len(),
            "empty_wrapper_bytes": wrapper, "stream_rows_bytes": stream_bytes,
            "stream_delimiter_bytes": delimiters, "stream_samples": components,
        }));
    }
    let mut growth = Vec::new();
    for pair in one_stream_measurements.windows(2) {
        let before = &pair[0].1;
        let after = &pair[1].1;
        let numeric = |value: &serde_json::Value, field: &str| {
            usize::try_from(value[field].as_u64().unwrap()).unwrap()
        };
        let fields = [
            "scalar_token_growth_bytes",
            "accepted_digest_rows_bytes",
            "managed_frame_rows_bytes",
            "accepted_delimiter_bytes",
            "frame_delimiter_bytes",
        ];
        let mut deltas = serde_json::Map::new();
        let mut component_total = 0;
        for field in fields {
            let delta = delivery_difference(numeric(after, field), numeric(before, field));
            component_total = delivery_sum(&[component_total, delta]);
            deltas.insert(field.into(), serde_json::json!(delta));
        }
        assert_eq!(
            before["empty_stream_header_bytes"],
            after["empty_stream_header_bytes"]
        );
        let actual_delta = delivery_difference(pair[1].0, pair[0].0);
        assert_eq!(actual_delta, component_total);
        growth.push(serde_json::json!({"exact_snapshot_growth_bytes": actual_delta, "component_growth_bytes": deltas}));
    }
    println!("DELIVERY_CAPACITY_QUALIFICATION {}", serde_json::to_string(&serde_json::json!({
        "qualification": "small_valid_codec_metadata_only_not_maxima_RSS_or_claim_authority",
        "payload_validity": "existing_positive_payload_shapes_and_typed_envelope_not_ingestion_execution",
        "snapshot_samples": snapshots, "managed_frame_growth_samples": growth,
    })).unwrap());
}

fn delivery_owned_snapshot_reference(
    runs: &DurableTransportRuns,
    managed_hub_id: Option<&str>,
) -> Vec<u8> {
    let streams = runs
        .iter()
        .map(|((node_id, run_id), run)| DurableHubDeliveryStream {
            node_id: node_id.clone(),
            run_id: run_id.clone(),
            accepted: run
                .accepted
                .iter()
                .map(|(sequence, accepted)| DurableHubAcceptedDelivery {
                    sequence: *sequence,
                    payload_sha256: accepted.payload_sha256.clone(),
                })
                .collect(),
            raw_bytes: run.raw_bytes,
            last_contiguous_sequence: run.last_contiguous_sequence,
            state: match run.state {
                HubDeliveryRunState::Active => 0,
                HubDeliveryRunState::Completing => 1,
                HubDeliveryRunState::Completed => 2,
                HubDeliveryRunState::Incomplete => 3,
            },
            final_sequence: run.final_sequence,
            finalized: run.finalized,
            managed_evidence: run.managed_evidence.as_ref().map(|session| {
                DurableManagedEvidenceSession {
                    format_version: MANAGED_EVIDENCE_SESSION_VERSION,
                    assignment_fingerprint: session.assignment_fingerprint.clone(),
                    plan_sha256: session.plan_sha256.clone(),
                    frames: session
                        .frames
                        .iter()
                        .map(|(sequence, raw)| DurableManagedEvidenceFrame {
                            sequence: *sequence,
                            payload_base64: base64::Engine::encode(
                                &base64::engine::general_purpose::STANDARD,
                                raw,
                            ),
                        })
                        .collect(),
                }
            }),
        })
        .collect();
    serde_json::to_vec(&DurableHubDeliveryState {
        format_version: if managed_hub_id.is_some() {
            DURABLE_HUB_DELIVERY_STATE_MANAGED_VERSION
        } else {
            DURABLE_HUB_DELIVERY_STATE_LEGACY_VERSION
        },
        managed_hub_id: managed_hub_id.map(str::to_owned),
        streams,
    })
    .unwrap()
}

#[test]
fn positive_borrowed_delivery_codec_matches_owned_snapshot() {
    let messages = delivery_fixture_messages();
    let hub = "hub-qualification";
    let key_a = ("node-test".to_owned(), "run-delivery-a".to_owned());
    let key_b = ("node-test".to_owned(), "run-delivery-b".to_owned());
    let samples = [
        ("legacy_empty", None, BTreeMap::new()),
        (
            "legacy_one_digest_only",
            None,
            BTreeMap::from([(key_a.clone(), delivery_fixture_run(&messages[..1], false))]),
        ),
        ("managed_empty", Some(hub), BTreeMap::new()),
        (
            "managed_claim_initialized",
            Some(hub),
            BTreeMap::from([(key_a.clone(), delivery_fixture_run(&[], true))]),
        ),
        (
            "managed_one_frame",
            Some(hub),
            BTreeMap::from([(key_a.clone(), delivery_fixture_run(&messages[..1], true))]),
        ),
        (
            "managed_two_frames",
            Some(hub),
            BTreeMap::from([(key_a.clone(), delivery_fixture_run(&messages, true))]),
        ),
        (
            "managed_two_streams",
            Some(hub),
            BTreeMap::from([
                (key_a.clone(), delivery_fixture_run(&messages, true)),
                (key_b.clone(), delivery_fixture_run(&messages[..1], true)),
            ]),
        ),
    ];
    for (label, owner, runs) in samples {
        let expected = delivery_owned_snapshot_reference(&runs, owner);
        let (actual, _) = delivery_snapshot(&runs, owner);
        assert_eq!(actual, expected, "snapshot {label}");
    }

    // Keep this ordinary typed payload well inside limits while ensuring
    // Base64Display writes multiple encoder chunks and standard padding.
    let base_executable_path = format!("/ordinary-fixture/{}", "segment/".repeat(150));
    let mut padded_fixture = None;
    for padding_length in 0..=3 {
        let payload = serde_json::json!({
            "event_type": "session_started",
            "sequence": 1,
            "observed_at": "2026-09-03T12:00:02Z",
            "agent_version": "0.1.0",
            "process_id": 42,
            "executable_path": format!(
                "{base_executable_path}{}",
                "x".repeat(padding_length)
            )
        });
        let raw = collector_event(payload.clone());
        if !raw.len().is_multiple_of(3) {
            padded_fixture = Some((payload, raw));
            break;
        }
    }
    let (large_payload, large_message) =
        padded_fixture.expect("ordinary path padding yields standard base64 padding");
    let envelope: tw_ingest::CollectorEnvelope = serde_json::from_slice(&large_message).unwrap();
    assert_eq!(
        envelope.protocol_version,
        tw_core::COLLECTOR_PROTOCOL_VERSION
    );
    assert_eq!(envelope.message_type, "traceweaver.event");
    assert_eq!(envelope.payload, large_payload);
    assert!((1024..2048).contains(&large_message.len()));
    let encoded_large_message =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &large_message);
    assert!(encoded_large_message.len() > 1024);
    assert!(encoded_large_message.ends_with('='));

    let large_runs = BTreeMap::from([(
        ("node-test".to_owned(), "run-delivery-large".to_owned()),
        delivery_fixture_run(std::slice::from_ref(&large_message), true),
    )]);
    let expected = delivery_owned_snapshot_reference(&large_runs, Some(hub));
    let (actual, _) = delivery_snapshot(&large_runs, Some(hub));
    assert_eq!(actual, expected, "ordinary multi-chunk padded frame");

    // Legacy snapshots can contain all four persisted state codes. Managed
    // snapshots remain Active by the loader's existing compatibility rule.
    for (state, final_sequence, finalized) in [
        (HubDeliveryRunState::Active, None, false),
        (HubDeliveryRunState::Completing, Some(1), false),
        (HubDeliveryRunState::Completed, Some(1), true),
        (HubDeliveryRunState::Incomplete, Some(1), false),
    ] {
        let mut run = delivery_fixture_run(&messages[..1], false);
        run.state = state;
        run.final_sequence = final_sequence;
        run.finalized = finalized;
        let runs = BTreeMap::from([(key_a.clone(), run)]);
        let expected = delivery_owned_snapshot_reference(&runs, None);
        let (actual, _) = delivery_snapshot(&runs, None);
        assert_eq!(actual, expected, "legacy state {state:?}");
    }
}
