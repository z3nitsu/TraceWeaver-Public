//! Checked read-only accounting for normalized Hub Run metadata.
use super::{RunRecord, RunStore, MAX_PRODUCT_NODE_MODEL_ENVELOPE_BYTES, RUN_CONTROL_VERSION};
use crate::{HubRunState, MAX_NODE_ID_BYTES};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
};
use tw_core::NodeCapabilityModel;

pub const CAPACITY_REPORT_SCHEMA_VERSION: u16 = 1;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStoreSource {
    Missing,
    CurrentSchema,
    LegacyNormalized,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunStoreReadProvenance {
    pub source: RunStoreSource,
    pub source_schema_version: Option<u32>,
    pub projected_schema_version: u32,
    pub normalized_in_memory: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapacityCalculationError {
    InvalidSnapshot,
    InvalidObservation,
    Serialization,
    ArithmeticOverflow,
}

#[derive(Clone, Debug)]
pub struct ObservedModelSize {
    node_id: String,
    selected_run_control_version: u32,
    canonical_pretty_bytes: usize,
    sha256: String,
    accepted_node_model_field_pretty_bytes: usize,
}
impl ObservedModelSize {
    pub(crate) fn from_registered_model(
        node_id: &str,
        version: u32,
        model: &NodeCapabilityModel,
    ) -> Result<Self, CapacityCalculationError> {
        if node_id.is_empty()
            || node_id.len() > MAX_NODE_ID_BYTES
            || version != RUN_CONTROL_VERSION
            || model.node_id.0.as_str() != node_id
            || crate::validate_registered_node_model(model).is_err()
        {
            return Err(CapacityCalculationError::InvalidObservation);
        }
        let m = measure(model)?;
        let field = field_bytes("accepted_node_model", m.bytes, m.lines)?;
        Ok(Self {
            node_id: node_id.into(),
            selected_run_control_version: version,
            canonical_pretty_bytes: m.bytes,
            sha256: m.sha,
            accepted_node_model_field_pretty_bytes: field,
        })
    }
}
#[derive(Clone, Debug)]
pub(crate) enum RegistryModelObservation {
    Available(ObservedModelSize),
    Missing { node_id: String },
    IncompatibleVersion { node_id: String, version: u32 },
    InvalidModel { node_id: String },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "availability", rename_all = "snake_case", deny_unknown_fields)]
pub enum ModelObservationView {
    Available {
        node_id: String,
        selected_run_control_version: u32,
        canonical_pretty_bytes: usize,
        sha256: String,
        accepted_node_model_field_pretty_bytes: usize,
    },
    Missing {
        node_id: String,
    },
    IncompatibleVersion {
        node_id: String,
        version: u32,
    },
    InvalidModel {
        node_id: String,
    },
    RegistryUnavailable {
        node_id: String,
    },
    NotObserved {
        node_id: String,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnqualifiedReason {
    HistoricalCompatibilityMarker,
    LifecycleState,
    UnsupportedLifecycleState,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum GrowthBound {
    SourceUpper { remaining_growth_bytes: usize },
    Unqualified { reason: UnqualifiedReason },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnavailableReason {
    RegistryUnavailable,
    ModelMissing,
    IncompatibleVersion,
    ModelInvalid,
    ModelNotObserved,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum CountComparison {
    Within { remaining_run_slots: usize },
    Exceeds { excess_runs: usize },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum ByteComparison {
    Within { slack_bytes: usize },
    Exceeds { excess_bytes: usize },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentUsage {
    pub run_count: usize,
    pub maximum_runs: usize,
    pub count_comparison: CountComparison,
    pub normalized_canonical_pretty_bytes: usize,
    pub maximum_normalized_canonical_pretty_bytes: usize,
    pub byte_comparison: ByteComparison,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunCapacityRow {
    pub run_id: String,
    pub node_id: String,
    pub status: HubRunState,
    pub remaining_lifecycle_growth: GrowthBound,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LifecycleProjection {
    pub remaining_growth: GrowthBound,
    pub projected_normalized_canonical_pretty_bytes: Option<usize>,
    pub byte_limit_comparison: Option<ByteComparison>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "availability", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConditionalModelProjection {
    NotApplicable,
    Unavailable {
        reason: UnavailableReason,
    },
    Unqualified {
        reason: UnqualifiedReason,
    },
    Available {
        remaining_growth_bytes: usize,
        projected_normalized_canonical_pretty_bytes: usize,
        byte_limit_comparison: ByteComparison,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunCapacityReport {
    pub schema_version: u16,
    pub run_control_version: u32,
    pub normalized_logical_snapshot_sha256: String,
    pub source_provenance: RunStoreReadProvenance,
    pub current_usage: CurrentUsage,
    pub unbound_lifecycle_projection: LifecycleProjection,
    pub conditional_current_model_projection: ConditionalModelProjection,
    pub model_observations: Vec<ModelObservationView>,
    pub rows: Vec<RunCapacityRow>,
    pub admission_policy_status: String,
    pub other_budgets_status: String,
    pub interpretation: String,
}

pub(super) struct Measure {
    pub(super) bytes: usize,
    pub(super) lines: usize,
    pub(super) sha: String,
}
struct Writer {
    bytes: usize,
    lines: usize,
    hash: Sha256,
    overflow: bool,
}
impl Writer {
    fn new() -> Self {
        Self {
            bytes: 0,
            lines: 0,
            hash: Sha256::new(),
            overflow: false,
        }
    }
}
impl Write for Writer {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let Some(n) = self.bytes.checked_add(b.len()) else {
            self.overflow = true;
            return Err(io::Error::other("count overflow"));
        };
        let l = b.iter().filter(|x| **x == b'\n').count();
        let Some(lines) = self.lines.checked_add(l) else {
            self.overflow = true;
            return Err(io::Error::other("line overflow"));
        };
        self.bytes = n;
        self.lines = lines;
        self.hash.update(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
pub(super) fn measure<T: Serialize>(v: &T) -> Result<Measure, CapacityCalculationError> {
    let mut w = Writer::new();
    let result = {
        let mut s =
            serde_json::Serializer::with_formatter(&mut w, serde_json::ser::PrettyFormatter::new());
        v.serialize(&mut s)
    };
    if result.is_err() {
        return Err(if w.overflow {
            CapacityCalculationError::ArithmeticOverflow
        } else {
            CapacityCalculationError::Serialization
        });
    }
    Ok(Measure {
        bytes: w.bytes,
        lines: w.lines,
        sha: format!("{:x}", w.hash.finalize()),
    })
}
fn add(a: usize, b: usize) -> Result<usize, CapacityCalculationError> {
    a.checked_add(b)
        .ok_or(CapacityCalculationError::ArithmeticOverflow)
}
fn mul(a: usize, b: usize) -> Result<usize, CapacityCalculationError> {
    a.checked_mul(b)
        .ok_or(CapacityCalculationError::ArithmeticOverflow)
}
fn field_bytes(k: &str, n: usize, lines: usize) -> Result<usize, CapacityCalculationError> {
    add(add(add(k.len(), n)?, mul(6, lines)?)?, 12)
}
fn upper(k: &str, n: usize) -> Result<usize, CapacityCalculationError> {
    add(add(k.len(), n)?, 12)
}
fn missing<T>(v: &Option<T>, k: &str, n: usize) -> Result<usize, CapacityCalculationError> {
    if v.is_some() {
        Ok(0)
    } else {
        upper(k, n)
    }
}
fn token(s: HubRunState) -> &'static str {
    match s {
        HubRunState::Created => "created",
        HubRunState::Assigned => "assigned",
        HubRunState::Accepted => "accepted",
        HubRunState::Rejected => "rejected",
        HubRunState::CaptureStarting => "capture_starting",
        HubRunState::Capturing => "capturing",
        HubRunState::DeliveryPending => "delivery_pending",
        HubRunState::CaptureEnded => "capture_ended",
        HubRunState::CaptureFailed => "capture_failed",
        HubRunState::CaptureInterrupted => "capture_interrupted",
        HubRunState::CancelRequested => "cancel_requested",
        HubRunState::Cancelled => "cancelled",
        HubRunState::Active => "active",
        HubRunState::Completed => "completed",
        HubRunState::Aborted => "aborted",
    }
}
fn unqualified(r: &RunRecord) -> Option<UnqualifiedReason> {
    if r.compatibility_marker.is_some() {
        Some(UnqualifiedReason::HistoricalCompatibilityMarker)
    } else if matches!(
        r.status,
        HubRunState::Active | HubRunState::Completed | HubRunState::Aborted
    ) {
        Some(UnqualifiedReason::LifecycleState)
    } else {
        None
    }
}
// Upper bounds account for the serialized field values below.
// Values are depth-three value uppers before key/separator accounting. Present
// Option values are already charged in exact current bytes. Created/Assigned
// take max(acceptance, rejection); an immutable terminal outcome adds no growth.
// A first new product acceptance validates the registered model and its compact
// 16 KiB envelope. The pinned depth-three pretty embedding adds at most 8,950
// whitespace bytes (16,384 + 8,950 = 25,334); upper() keeps key/separator cost.
// This applies only to an absent product model. Observed overrides remain exact,
// while legacy and already-present models retain their existing exact charging.
const NEW_PRODUCT_MODEL_EMBEDDED_VALUE_UPPER: usize = MAX_PRODUCT_NODE_MODEL_ENVELOPE_BYTES + 8_950;

fn fields(r: &RunRecord, model_override: Option<usize>) -> Result<usize, CapacityCalculationError> {
    use HubRunState::*;
    if r.terminal_outcome.is_some() || matches!(r.status, Rejected | Cancelled) {
        return Ok(0);
    }
    let p = r.capture_request.is_some();
    let t = missing(
        &r.terminal_outcome,
        "terminal_outcome",
        if p { 9405 } else { 7201 },
    )?;
    let ready = if p {
        missing(&r.product_readiness_proof, "product_readiness_proof", 762)?
    } else {
        0
    };
    match r.status {
        Created | Assigned => {
            let model = if r.accepted_node_model.is_some() {
                0
            } else if let Some(n) = model_override {
                n
            } else {
                upper(
                    "accepted_node_model",
                    if p {
                        NEW_PRODUCT_MODEL_EMBEDDED_VALUE_UPPER
                    } else {
                        506639
                    },
                )?
            };
            let xs = [
                missing(&r.plan, "plan", if p { 25567 } else { 32987 })?,
                model,
                if p {
                    missing(
                        &r.product_planning_identity,
                        "product_planning_identity",
                        1043,
                    )?
                } else {
                    0
                },
                if p {
                    missing(&r.execution_authorization, "execution_authorization", 385)?
                } else {
                    0
                },
                ready,
                t,
            ];
            let accepted = xs.into_iter().try_fold(0usize, add)?;
            Ok(accepted.max(missing(&r.result_reason, "result_reason", 23)?))
        }
        Accepted => [
            if p {
                missing(&r.execution_authorization, "execution_authorization", 385)?
            } else {
                0
            },
            ready,
            t,
            0,
            0,
            0,
        ]
        .into_iter()
        .try_fold(0usize, add),
        CaptureStarting => add(ready, t),
        Capturing | DeliveryPending | CaptureEnded | CaptureFailed | CaptureInterrupted
        | CancelRequested => Ok(t),
        Rejected | Cancelled | Active | Completed | Aborted => Ok(0),
    }
}
fn status_growth(r: &RunRecord) -> Result<usize, CapacityCalculationError> {
    use HubRunState::*;
    if r.terminal_outcome.is_some() {
        return Ok(0);
    }
    let max = match r.status {
        Created | Assigned | Accepted | CaptureStarting | Capturing | DeliveryPending
        | CaptureEnded | CaptureInterrupted => "capture_interrupted",
        CaptureFailed => "capture_failed",
        CancelRequested => "cancel_requested",
        Rejected => "rejected",
        Cancelled => "cancelled",
        Active | Completed | Aborted => return Ok(0),
    };
    max.len()
        .checked_sub(token(r.status).len())
        .ok_or(CapacityCalculationError::InvalidSnapshot)
}
fn row_growth(r: &RunRecord, m: Option<usize>) -> Result<GrowthBound, CapacityCalculationError> {
    if let Some(reason) = unqualified(r) {
        return Ok(GrowthBound::Unqualified { reason });
    }
    Ok(GrowthBound::SourceUpper {
        remaining_growth_bytes: add(fields(r, m)?, status_growth(r)?)?,
    })
}
fn compare(n: usize, limit: usize) -> ByteComparison {
    if n <= limit {
        ByteComparison::Within {
            slack_bytes: limit - n,
        }
    } else {
        ByteComparison::Exceeds {
            excess_bytes: n - limit,
        }
    }
}
fn aggregate(rows: &[GrowthBound]) -> Result<GrowthBound, CapacityCalculationError> {
    let mut n = 0;
    for row in rows {
        match row {
            GrowthBound::SourceUpper {
                remaining_growth_bytes,
            } => n = add(n, *remaining_growth_bytes)?,
            GrowthBound::Unqualified { reason } => {
                return Ok(GrowthBound::Unqualified { reason: *reason })
            }
        }
    }
    Ok(GrowthBound::SourceUpper {
        remaining_growth_bytes: n,
    })
}
fn projected(
    current: usize,
    g: &GrowthBound,
) -> Result<(Option<usize>, Option<ByteComparison>), CapacityCalculationError> {
    if let GrowthBound::SourceUpper {
        remaining_growth_bytes,
    } = g
    {
        let n = add(current, *remaining_growth_bytes)?;
        Ok((Some(n), Some(compare(n, super::MAX_RUN_STORE_BYTES))))
    } else {
        Ok((None, None))
    }
}
fn view(
    id: &str,
    o: Option<&RegistryModelObservation>,
    has_registry: bool,
) -> ModelObservationView {
    match o {
        Some(RegistryModelObservation::Available(m)) => ModelObservationView::Available {
            node_id: m.node_id.clone(),
            selected_run_control_version: m.selected_run_control_version,
            canonical_pretty_bytes: m.canonical_pretty_bytes,
            sha256: m.sha256.clone(),
            accepted_node_model_field_pretty_bytes: m.accepted_node_model_field_pretty_bytes,
        },
        Some(RegistryModelObservation::Missing { node_id }) => ModelObservationView::Missing {
            node_id: node_id.clone(),
        },
        Some(RegistryModelObservation::IncompatibleVersion { node_id, version }) => {
            ModelObservationView::IncompatibleVersion {
                node_id: node_id.clone(),
                version: *version,
            }
        }
        Some(RegistryModelObservation::InvalidModel { node_id }) => {
            ModelObservationView::InvalidModel {
                node_id: node_id.clone(),
            }
        }
        None if has_registry => ModelObservationView::NotObserved {
            node_id: id.to_owned(),
        },
        None => ModelObservationView::RegistryUnavailable {
            node_id: id.to_owned(),
        },
    }
}
fn unavailable(o: Option<&RegistryModelObservation>) -> UnavailableReason {
    match o {
        Some(RegistryModelObservation::Missing { .. }) => UnavailableReason::ModelMissing,
        Some(RegistryModelObservation::IncompatibleVersion { .. }) => {
            UnavailableReason::IncompatibleVersion
        }
        Some(RegistryModelObservation::InvalidModel { .. }) => UnavailableReason::ModelInvalid,
        _ => UnavailableReason::ModelNotObserved,
    }
}

/// Calculates exact canonical pretty bytes and conservative retained-row growth.
pub(crate) fn project_capacity(
    store: &RunStore,
    provenance: RunStoreReadProvenance,
    observations: Option<&[RegistryModelObservation]>,
) -> Result<RunCapacityReport, CapacityCalculationError> {
    store
        .validate()
        .map_err(|_| CapacityCalculationError::InvalidSnapshot)?;
    if provenance.projected_schema_version != store.schema_version {
        return Err(CapacityCalculationError::InvalidSnapshot);
    }
    let measured = measure(store)?;
    let current = measured.bytes;
    let count = store.runs.len();
    let nodes: BTreeSet<&str> = store.runs.iter().map(|r| r.node_id.as_str()).collect();
    let mut by_node = BTreeMap::<&str, &RegistryModelObservation>::new();
    if let Some(os) = observations {
        for o in os {
            let id = match o {
                RegistryModelObservation::Available(m) => m.node_id.as_str(),
                RegistryModelObservation::Missing { node_id }
                | RegistryModelObservation::IncompatibleVersion { node_id, .. }
                | RegistryModelObservation::InvalidModel { node_id } => node_id.as_str(),
            };
            if !nodes.contains(id) || by_node.insert(id, o).is_some() {
                return Err(CapacityCalculationError::InvalidObservation);
            }
        }
    }
    let mut rows = Vec::with_capacity(count);
    let mut bases = Vec::with_capacity(count);
    let mut conditional_rows = Vec::with_capacity(count);
    let mut pending = 0usize;
    let mut unavailable_reason = None;
    for r in &store.runs {
        let base = row_growth(r, None)?;
        bases.push(base.clone());
        let conditional = if matches!(r.status, HubRunState::Created | HubRunState::Assigned)
            && r.accepted_node_model.is_none()
        {
            pending += 1;
            let o = by_node.get(r.node_id.as_str()).copied();
            match o {
                Some(RegistryModelObservation::Available(m)) => {
                    row_growth(r, Some(m.accepted_node_model_field_pretty_bytes))?
                }
                _ => {
                    unavailable_reason.get_or_insert(if observations.is_none() {
                        UnavailableReason::RegistryUnavailable
                    } else {
                        unavailable(o)
                    });
                    base.clone()
                }
            }
        } else {
            base.clone()
        };
        conditional_rows.push(conditional);
        rows.push(RunCapacityRow {
            run_id: r.run_id.clone(),
            node_id: r.node_id.clone(),
            status: r.status,
            remaining_lifecycle_growth: base,
        });
    }
    let growth = aggregate(&bases)?;
    let (projected_bytes, byte_limit_comparison) = projected(current, &growth)?;
    let conditional_bound = aggregate(&conditional_rows)?;
    let conditional = if pending == 0 {
        ConditionalModelProjection::NotApplicable
    } else {
        match conditional_bound {
            GrowthBound::Unqualified { reason } => {
                ConditionalModelProjection::Unqualified { reason }
            }
            GrowthBound::SourceUpper {
                remaining_growth_bytes,
            } => {
                if let Some(reason) = unavailable_reason {
                    ConditionalModelProjection::Unavailable { reason }
                } else {
                    let n = add(current, remaining_growth_bytes)?;
                    ConditionalModelProjection::Available {
                        remaining_growth_bytes,
                        projected_normalized_canonical_pretty_bytes: n,
                        byte_limit_comparison: compare(n, super::MAX_RUN_STORE_BYTES),
                    }
                }
            }
        }
    };
    let model_observations = nodes
        .iter()
        .map(|id| view(id, by_node.get(id).copied(), observations.is_some()))
        .collect();
    let count_comparison = CountComparison::Within {
        remaining_run_slots: super::MAX_RUNS - count,
    };
    Ok(RunCapacityReport{schema_version:CAPACITY_REPORT_SCHEMA_VERSION,run_control_version:RUN_CONTROL_VERSION,normalized_logical_snapshot_sha256:measured.sha,source_provenance:provenance,current_usage:CurrentUsage{run_count:count,maximum_runs:super::MAX_RUNS,count_comparison,normalized_canonical_pretty_bytes:current,maximum_normalized_canonical_pretty_bytes:super::MAX_RUN_STORE_BYTES,byte_comparison:compare(current,super::MAX_RUN_STORE_BYTES)},unbound_lifecycle_projection:LifecycleProjection{remaining_growth:growth,projected_normalized_canonical_pretty_bytes:projected_bytes,byte_limit_comparison},conditional_current_model_projection:conditional,model_observations,rows,admission_policy_status:"inactive".into(),other_budgets_status:"unqualified".into(),interpretation:"A source upper above the metadata limit means the bound does not establish fit; it does not mean the actual record cannot fit. The conditional projection is only a numeric scenario for this exact observed model, assuming it is eventually accepted with a valid plan. Product acceptance additionally requires its compact model to fit 16 KiB; an observed model may exceed that guard, so its scenario may be unsatisfiable. Reports cover retained-row metadata only, do not qualify capture resources or recovery, and ledger/registry observations are not jointly atomic.".into()})
}
