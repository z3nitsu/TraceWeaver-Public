use super::*;
use crate::hub_run_control::capacity::{
    project_capacity, ByteComparison, GrowthBound, RunStoreReadProvenance, RunStoreSource,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::{self, Write};

const MAX_SYNTHETIC_JSON_BYTES: usize = 2 * 1024 * 1024;
const HYPOTHETICAL_MAX_ROWS: usize = 33;
const ENGINEERING_CANDIDATE_BUDGET_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
struct HypotheticalBudgetEnvelope {
    row_count: usize,
    canonical_pretty_bytes: usize,
    remaining_growth_bytes: usize,
    reserved_total_bytes: usize,
}

#[derive(Serialize)]
struct OwnedRunStore {
    schema_version: u32,
    hub_id: String,
    runs: Vec<RunRecord>,
}

struct CappedCounter {
    bytes: usize,
}

impl Write for CappedCounter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let next = self.bytes.checked_add(bytes.len()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "synthetic JSON byte count overflow",
            )
        })?;
        if next > MAX_SYNTHETIC_JSON_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "synthetic JSON exceeds its 2 MiB qualification bound",
            ));
        }
        self.bytes = next;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn canonical_pretty_count<T: Serialize>(value: &T) -> usize {
    let mut counter = CappedCounter { bytes: 0 };
    serde_json::to_writer_pretty(&mut counter, value)
        .expect("bounded synthetic pretty serialization");
    counter.bytes
}

fn canonical_pretty_bytes<T: Serialize>(value: &T) -> Vec<u8> {
    let counted = canonical_pretty_count(value);
    assert!(counted <= MAX_SYNTHETIC_JSON_BYTES);
    let bytes = serde_json::to_vec_pretty(value).expect("bounded synthetic pretty bytes");
    assert_eq!(bytes.len(), counted);
    bytes
}

fn projection_provenance() -> RunStoreReadProvenance {
    RunStoreReadProvenance {
        source: RunStoreSource::CurrentSchema,
        source_schema_version: Some(RUN_STORE_SCHEMA_VERSION),
        projected_schema_version: RUN_STORE_SCHEMA_VERSION,
        normalized_in_memory: false,
    }
}

fn production_row_growth(run: &RunRecord) -> usize {
    let one_row = RunStore {
        schema_version: RUN_STORE_SCHEMA_VERSION,
        hub_id: "hub-qualification".into(),
        runs: vec![run.clone()],
    };
    let report = project_capacity(&one_row, projection_provenance(), None)
        .expect("production projection validates each envelope row independently");
    assert_eq!(report.current_usage.run_count, 1);
    assert_eq!(report.rows.len(), 1);
    let remaining_growth_bytes = match &report.rows[0].remaining_lifecycle_growth {
        GrowthBound::SourceUpper {
            remaining_growth_bytes,
        } => *remaining_growth_bytes,
        GrowthBound::Unqualified { .. } => {
            panic!("reference fixture row must have a qualified growth bound")
        }
    };
    assert_eq!(
        report
            .unbound_lifecycle_projection
            .projected_normalized_canonical_pretty_bytes,
        Some(
            report
                .current_usage
                .normalized_canonical_pretty_bytes
                .checked_add(remaining_growth_bytes)
                .expect("checked one-row projection")
        )
    );
    remaining_growth_bytes
}

fn hypothetical_envelope(rows: &[RunRecord]) -> (RunStore, HypotheticalBudgetEnvelope) {
    assert!(rows.len() <= HYPOTHETICAL_MAX_ROWS);
    let mut ids = BTreeSet::new();
    let mut growth = 0usize;
    for run in rows {
        assert!(
            ids.insert(run.run_id.as_str()),
            "envelope Run IDs are unique"
        );
        growth = growth
            .checked_add(production_row_growth(run))
            .expect("checked envelope growth sum");
    }
    let store = RunStore {
        schema_version: RUN_STORE_SCHEMA_VERSION,
        hub_id: "hub-qualification".into(),
        runs: rows.to_vec(),
    };
    let current = canonical_pretty_count(&store);
    let reserved = current
        .checked_add(growth)
        .expect("checked hypothetical reserved total");
    (
        store,
        HypotheticalBudgetEnvelope {
            row_count: rows.len(),
            canonical_pretty_bytes: current,
            remaining_growth_bytes: growth,
            reserved_total_bytes: reserved,
        },
    )
}

fn reidentify(mut run: RunRecord, run_id: String) -> RunRecord {
    run.run_id = run_id;
    run.assignment_fingerprint = assignment_fingerprint(&run).unwrap();
    if let Some(authorization) = &mut run.execution_authorization {
        authorization.assignment_fingerprint = run.assignment_fingerprint.clone();
    }
    if let Some(outcome) = &mut run.terminal_outcome {
        outcome.node_id = run.node_id.clone();
        outcome.run_id = run.run_id.clone();
        outcome.assignment_fingerprint = run.assignment_fingerprint.clone();
    }
    run
}

fn immutable_histories(count: usize, prefix: &str) -> Vec<RunRecord> {
    assert!(count <= HYPOTHETICAL_MAX_ROWS);
    let terminal = metadata_phases(true).pop().unwrap().1;
    (0..count)
        .map(|index| {
            let run = reidentify(terminal.clone(), format!("{prefix}-{index:02}"));
            assert_eq!(run.status, crate::HubRunState::CaptureInterrupted);
            assert!(run.terminal_outcome.is_some());
            run
        })
        .collect()
}

fn compare_to_budget(total: usize, budget: usize) -> ByteComparison {
    if total <= budget {
        ByteComparison::Within {
            slack_bytes: budget - total,
        }
    } else {
        ByteComparison::Exceeds {
            excess_bytes: total - budget,
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn q1_hypothetical_33_immutable_histories_match_owned_pretty_oracle() {
    let rows = immutable_histories(33, "run-q1");
    let expected_ids: Vec<String> = rows.iter().map(|run| run.run_id.clone()).collect();
    let expected_fingerprints: Vec<String> = rows
        .iter()
        .map(|run| run.assignment_fingerprint.clone())
        .collect();
    let (store, envelope) = hypothetical_envelope(&rows);
    assert_eq!(envelope.row_count, 33);
    assert_eq!(envelope.remaining_growth_bytes, 0);
    assert_eq!(
        envelope.reserved_total_bytes,
        envelope.canonical_pretty_bytes
    );

    let actual = canonical_pretty_bytes(&store);
    let owned = OwnedRunStore {
        schema_version: store.schema_version,
        hub_id: store.hub_id.clone(),
        runs: store.runs.clone(),
    };
    let oracle = canonical_pretty_bytes(&owned);
    assert_eq!(actual, oracle);
    assert_eq!(actual.len(), envelope.canonical_pretty_bytes);
    let decoded: RunStore = serde_json::from_slice(&actual).unwrap();
    assert_eq!(decoded, store);
    assert_eq!(
        decoded
            .runs
            .iter()
            .map(|run| run.run_id.clone())
            .collect::<Vec<_>>(),
        expected_ids
    );
    assert_eq!(
        decoded
            .runs
            .iter()
            .map(|run| run.assignment_fingerprint.clone())
            .collect::<Vec<_>>(),
        expected_fingerprints
    );
    assert!(decoded.runs.iter().all(|run| {
        run.terminal_outcome.as_ref().is_some_and(|outcome| {
            outcome.run_id == run.run_id
                && outcome.node_id == run.node_id
                && outcome.assignment_fingerprint == run.assignment_fingerprint
        })
    }));

    println!(
        "{}",
        serde_json::to_string(&serde_json::json!({
            "test": "q1_hypothetical_33_immutable_histories_match_owned_pretty_oracle",
            "rows": envelope.row_count,
            "canonical_pretty_bytes": envelope.canonical_pretty_bytes,
            "reserved_total_bytes": envelope.reserved_total_bytes,
            "sha256": sha256_hex(&actual),
        }))
        .unwrap()
    );
}

#[test]
fn q2_32_immutable_plus_pending_product_lifecycle_reserve_is_nonincreasing() {
    let immutable = immutable_histories(32, "run-q2-history");
    let historical_before = immutable.clone();
    let phases = metadata_phases(true);
    let mut previous_candidate: Option<RunRecord> = None;
    let mut previous_reserved: Option<usize> = None;
    let mut first_reserved: Option<usize> = None;
    let mut last_reserved = 0usize;

    for (phase_name, phase) in &phases {
        let pending = reidentify((*phase).clone(), "run-q2-pending".into());
        if let Some(previous) = &previous_candidate {
            assert_legal_delta(previous, &pending);
        }
        let mut rows = immutable.clone();
        rows.push(pending.clone());
        let (_, envelope) = hypothetical_envelope(&rows);
        assert_eq!(envelope.row_count, 33);
        assert_eq!(&rows[..32], historical_before.as_slice());
        if let Some(previous) = previous_reserved {
            assert!(
                envelope.reserved_total_bytes <= previous,
                "reserved total increased at {phase_name}"
            );
        }
        first_reserved.get_or_insert(envelope.reserved_total_bytes);
        previous_reserved = Some(envelope.reserved_total_bytes);
        last_reserved = envelope.reserved_total_bytes;
        previous_candidate = Some(pending);
    }

    assert_eq!(immutable, historical_before);
    assert_eq!(phases.len(), 9);
    let first_reserved = first_reserved.unwrap();
    assert!(last_reserved <= first_reserved);
    println!(
        "{}",
        serde_json::to_string(&serde_json::json!({
            "test": "q2_32_immutable_plus_pending_product_lifecycle_reserve_is_nonincreasing",
            "immutable_rows": 32,
            "lifecycle_phases": phases.len(),
            "first_reserved_total_bytes": first_reserved,
            "last_reserved_total_bytes": last_reserved,
        }))
        .unwrap()
    );
}

#[test]
fn q3_complete_candidate_exact_budget_and_one_byte_less_comparison() {
    let immutable = immutable_histories(32, "run-q3-history");
    let historical_before = immutable.clone();
    let created = metadata_phases(true).into_iter().next().unwrap().1;
    let pending = reidentify(created, "run-q3-pending".into());
    let mut rows = immutable.clone();
    rows.push(pending);
    let (_, envelope) = hypothetical_envelope(&rows);
    assert_eq!(envelope.row_count, 33);
    assert!(envelope.reserved_total_bytes <= ENGINEERING_CANDIDATE_BUDGET_BYTES);

    let exact_budget = envelope.reserved_total_bytes;
    let one_byte_less = exact_budget.checked_sub(1).unwrap();
    assert_eq!(
        compare_to_budget(envelope.reserved_total_bytes, exact_budget),
        ByteComparison::Within { slack_bytes: 0 }
    );
    assert_eq!(
        compare_to_budget(envelope.reserved_total_bytes, one_byte_less),
        ByteComparison::Exceeds { excess_bytes: 1 }
    );
    assert_eq!(immutable, historical_before);

    println!(
        "{}",
        serde_json::to_string(&serde_json::json!({
            "test": "q3_complete_candidate_exact_budget_and_one_byte_less_comparison",
            "rows": envelope.row_count,
            "canonical_pretty_bytes": envelope.canonical_pretty_bytes,
            "remaining_growth_bytes": envelope.remaining_growth_bytes,
            "exact_budget_bytes": exact_budget,
            "one_byte_less_budget_bytes": one_byte_less,
        }))
        .unwrap()
    );
}

#[test]
fn q4_repeated_immutable_projection_preserves_bytes_digest_and_zero_growth() {
    let rows = immutable_histories(33, "run-q4");
    let preserved = rows.clone();

    let (first_store, first_envelope) = hypothetical_envelope(&rows);
    let first_bytes = canonical_pretty_bytes(&first_store);
    let first_digest = sha256_hex(&first_bytes);

    let (second_store, second_envelope) = hypothetical_envelope(&rows);
    let second_bytes = canonical_pretty_bytes(&second_store);
    let second_digest = sha256_hex(&second_bytes);

    assert_eq!(first_envelope, second_envelope);
    assert_eq!(first_envelope.row_count, 33);
    assert_eq!(first_envelope.remaining_growth_bytes, 0);
    assert_eq!(
        first_envelope.reserved_total_bytes,
        first_envelope.canonical_pretty_bytes
    );
    assert_eq!(first_bytes, second_bytes);
    assert_eq!(first_digest, second_digest);
    assert_eq!(rows, preserved);

    println!(
        "{}",
        serde_json::to_string(&serde_json::json!({
            "test": "q4_repeated_immutable_projection_preserves_bytes_digest_and_zero_growth",
            "rows": first_envelope.row_count,
            "canonical_pretty_bytes": first_envelope.canonical_pretty_bytes,
            "remaining_growth_bytes": first_envelope.remaining_growth_bytes,
            "sha256": first_digest,
        }))
        .unwrap()
    );
}
