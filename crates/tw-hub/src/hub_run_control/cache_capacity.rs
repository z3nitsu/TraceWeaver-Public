//! Pure checked measurements for the schema-v1 Node planning cache.
use super::capacity::{self, CapacityCalculationError, Measure};
use super::persistence::MAX_NODE_PLANNING_CACHE_BYTES;
use super::CachedPlanningResult;
use serde::{
    ser::{SerializeSeq, SerializeStruct},
    Deserialize, Serialize, Serializer,
};

pub const NODE_PLANNING_CACHE_PROJECTION_SCHEMA_VERSION: u16 = 1;
pub const NODE_PLANNING_CACHE_GROWTH_PROJECTION_SCHEMA_VERSION: u16 = 1;
/// Source derivation bounds standalone R <= 75_217 bytes and LF <= 452; the
/// embedded weight W = R + 4 * (LF + 1) + 2 is therefore <= 77_031 bytes.
/// Applies only to schema-v1 entries that pass the current `validate_cache`. Requalify
/// if the entry type, validator, or Serde shape changes.
pub const NODE_CACHE_VALID_RESULT_ROW_WEIGHT_UPPER_BYTES: usize = 77_031;
const NODE_PLANNING_CACHE_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum NodeCacheByteLimitComparison {
    Within { remaining_bytes: usize },
    Exceeds { excess_bytes: usize },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NormalizedNodePlanningCacheMeasurement {
    pub normalized_canonical_pretty_bytes: usize,
    pub normalized_canonical_pretty_sha256: String,
    pub maximum_normalized_canonical_pretty_bytes: usize,
    pub byte_limit_comparison: NodeCacheByteLimitComparison,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodePlanningCacheCapacityProjection {
    pub schema_version: u16,
    pub current: NormalizedNodePlanningCacheMeasurement,
    pub with_distinct_new_entry: NormalizedNodePlanningCacheMeasurement,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum NodeCacheResultCountComparison {
    Within { remaining_result_slots: usize },
    Exceeds { excess_results: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeCacheGrowthUpperProvenance {
    ValidatedSchema1EntrySourceUpper,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeCacheActualRemainingWorkScope {
    UnknownNotProjected,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodePlanningCacheConditionalGrowthProjection {
    pub schema_version: u16,
    pub current: NormalizedNodePlanningCacheMeasurement,
    pub hypothetical_additional_distinct_valid_result_slots: usize,
    pub actual_remaining_work_scope: NodeCacheActualRemainingWorkScope,
    pub growth_upper_provenance: NodeCacheGrowthUpperProvenance,
    pub per_entry_embedded_pretty_growth_upper_bytes: usize,
    pub additional_growth_upper_bytes: usize,
    pub projected_result_count: usize,
    pub maximum_results: usize,
    pub result_count_comparison: NodeCacheResultCountComparison,
    pub projected_normalized_canonical_pretty_bytes_upper: usize,
    pub byte_limit_comparison: NodeCacheByteLimitComparison,
    pub interpretation: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodePlanningCacheProjectionError {
    CandidateRunIdAlreadyPresent,
    Serialization,
    ArithmeticOverflow,
    CanonicalByteProjectionMismatch,
}

/// Measure current schema-v1 cache bytes and a hypothetical distinct-entry append.
///
/// The inputs are borrowed and no cache state is changed. A candidate whose run ID
/// already exists returns CandidateRunIdAlreadyPresent; it is never treated as a
/// retry. This reports normalized serde bytes only and does not validate cache
/// contents or decide whether any operation may proceed.
pub fn project_distinct_new_entry(
    node_id: &str,
    current_results: &[CachedPlanningResult],
    candidate: &CachedPlanningResult,
) -> Result<NodePlanningCacheCapacityProjection, NodePlanningCacheProjectionError> {
    if current_results
        .iter()
        .any(|existing| existing.run_id.as_str() == candidate.run_id.as_str())
    {
        return Err(NodePlanningCacheProjectionError::CandidateRunIdAlreadyPresent);
    }

    let current = measure_cache(node_id, current_results, None)?;
    let Measure {
        bytes: candidate_bytes,
        lines: candidate_lf_count,
        ..
    } = capacity::measure(candidate).map_err(map_measure_error)?;

    let line_units = candidate_lf_count
        .checked_add(1)
        .ok_or(NodePlanningCacheProjectionError::ArithmeticOverflow)?;
    let indentation_bytes = line_units
        .checked_mul(4)
        .ok_or(NodePlanningCacheProjectionError::ArithmeticOverflow)?;
    let row_weight = candidate_bytes
        .checked_add(indentation_bytes)
        .and_then(|bytes| bytes.checked_add(2))
        .ok_or(NodePlanningCacheProjectionError::ArithmeticOverflow)?;
    let append_bytes = if current_results.is_empty() {
        row_weight
            .checked_add(2)
            .ok_or(NodePlanningCacheProjectionError::ArithmeticOverflow)?
    } else {
        row_weight
    };
    let expected_projected_bytes = current
        .bytes
        .checked_add(append_bytes)
        .ok_or(NodePlanningCacheProjectionError::ArithmeticOverflow)?;

    let projected = measure_cache(node_id, current_results, Some(candidate))?;
    if projected.bytes != expected_projected_bytes {
        return Err(NodePlanningCacheProjectionError::CanonicalByteProjectionMismatch);
    }

    Ok(NodePlanningCacheCapacityProjection {
        schema_version: NODE_PLANNING_CACHE_PROJECTION_SCHEMA_VERSION,
        current: measurement(current),
        with_distinct_new_entry: measurement(projected),
    })
}

/// Project a conditional upper for an explicit number of hypothetical future rows.
///
/// Current rows are measured as supplied and are not validated here. Each of the
/// `additional_distinct_valid_result_slots` future rows is assumed to be a distinct
/// entry that passes the current schema-v1 cache validation. The reviewed source
/// upper applies only to those hypothetical valid entries, not to arbitrary input
/// allocations or current rows. This is not an admission decision or a claim about
/// the actual remaining Hub/Node work; that scope is unknown and is not projected.
/// Only the exact current document has a digest.
pub fn project_hypothetical_valid_result_growth(
    node_id: &str,
    current_results: &[CachedPlanningResult],
    additional_distinct_valid_result_slots: usize,
) -> Result<NodePlanningCacheConditionalGrowthProjection, NodePlanningCacheProjectionError> {
    let current = measure_cache(node_id, current_results, None)?;
    let current_result_count = current_results.len();
    let projected_result_count = current_result_count
        .checked_add(additional_distinct_valid_result_slots)
        .ok_or(NodePlanningCacheProjectionError::ArithmeticOverflow)?;
    let mut additional_growth_upper_bytes = additional_distinct_valid_result_slots
        .checked_mul(NODE_CACHE_VALID_RESULT_ROW_WEIGHT_UPPER_BYTES)
        .ok_or(NodePlanningCacheProjectionError::ArithmeticOverflow)?;
    if current_result_count == 0 && additional_distinct_valid_result_slots > 0 {
        additional_growth_upper_bytes = additional_growth_upper_bytes
            .checked_add(2)
            .ok_or(NodePlanningCacheProjectionError::ArithmeticOverflow)?;
    }
    let projected_bytes = current
        .bytes
        .checked_add(additional_growth_upper_bytes)
        .ok_or(NodePlanningCacheProjectionError::ArithmeticOverflow)?;

    Ok(NodePlanningCacheConditionalGrowthProjection {
        schema_version: NODE_PLANNING_CACHE_GROWTH_PROJECTION_SCHEMA_VERSION,
        current: measurement(current),
        hypothetical_additional_distinct_valid_result_slots: additional_distinct_valid_result_slots,
        actual_remaining_work_scope: NodeCacheActualRemainingWorkScope::UnknownNotProjected,
        growth_upper_provenance: NodeCacheGrowthUpperProvenance::ValidatedSchema1EntrySourceUpper,
        per_entry_embedded_pretty_growth_upper_bytes:
            NODE_CACHE_VALID_RESULT_ROW_WEIGHT_UPPER_BYTES,
        additional_growth_upper_bytes,
        projected_result_count,
        maximum_results: super::MAX_RUNS,
        result_count_comparison: result_count_comparison(projected_result_count),
        projected_normalized_canonical_pretty_bytes_upper: projected_bytes,
        byte_limit_comparison: byte_limit_comparison(projected_bytes),
        interpretation: "Conditional upper for exactly the requested hypothetical distinct valid rows; actual remaining work and cohort completeness are unknown. This does not decide admission or qualify a capacity profile.".into(),
    })
}

fn map_measure_error(error: CapacityCalculationError) -> NodePlanningCacheProjectionError {
    match error {
        CapacityCalculationError::ArithmeticOverflow => {
            NodePlanningCacheProjectionError::ArithmeticOverflow
        }
        CapacityCalculationError::Serialization
        | CapacityCalculationError::InvalidSnapshot
        | CapacityCalculationError::InvalidObservation => {
            NodePlanningCacheProjectionError::Serialization
        }
    }
}

fn measure_cache(
    node_id: &str,
    current_results: &[CachedPlanningResult],
    candidate: Option<&CachedPlanningResult>,
) -> Result<Measure, NodePlanningCacheProjectionError> {
    let result_count = match candidate {
        Some(_) => current_results
            .len()
            .checked_add(1)
            .ok_or(NodePlanningCacheProjectionError::ArithmeticOverflow)?,
        None => current_results.len(),
    };
    let borrowed = BorrowedNodePlanningCache {
        schema_version: NODE_PLANNING_CACHE_SCHEMA_VERSION,
        node_id,
        results: BorrowedResults {
            current: current_results,
            candidate,
            length: result_count,
        },
    };
    capacity::measure(&borrowed).map_err(map_measure_error)
}

fn measurement(measure: Measure) -> NormalizedNodePlanningCacheMeasurement {
    NormalizedNodePlanningCacheMeasurement {
        normalized_canonical_pretty_bytes: measure.bytes,
        normalized_canonical_pretty_sha256: measure.sha,
        maximum_normalized_canonical_pretty_bytes: MAX_NODE_PLANNING_CACHE_BYTES,
        byte_limit_comparison: byte_limit_comparison(measure.bytes),
    }
}

fn byte_limit_comparison(bytes: usize) -> NodeCacheByteLimitComparison {
    if bytes <= MAX_NODE_PLANNING_CACHE_BYTES {
        NodeCacheByteLimitComparison::Within {
            remaining_bytes: MAX_NODE_PLANNING_CACHE_BYTES - bytes,
        }
    } else {
        NodeCacheByteLimitComparison::Exceeds {
            excess_bytes: bytes - MAX_NODE_PLANNING_CACHE_BYTES,
        }
    }
}

fn result_count_comparison(count: usize) -> NodeCacheResultCountComparison {
    if count <= super::MAX_RUNS {
        NodeCacheResultCountComparison::Within {
            remaining_result_slots: super::MAX_RUNS - count,
        }
    } else {
        NodeCacheResultCountComparison::Exceeds {
            excess_results: count - super::MAX_RUNS,
        }
    }
}

struct BorrowedNodePlanningCache<'a> {
    schema_version: u32,
    node_id: &'a str,
    results: BorrowedResults<'a>,
}

impl Serialize for BorrowedNodePlanningCache<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("NodePlanningCache", 3)?;
        state.serialize_field("schema_version", &self.schema_version)?;
        state.serialize_field("node_id", self.node_id)?;
        state.serialize_field("results", &self.results)?;
        state.end()
    }
}

struct BorrowedResults<'a> {
    current: &'a [CachedPlanningResult],
    candidate: Option<&'a CachedPlanningResult>,
    length: usize,
}

impl Serialize for BorrowedResults<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut sequence = serializer.serialize_seq(Some(self.length))?;
        for result in self.current {
            sequence.serialize_element(result)?;
        }
        if let Some(candidate) = self.candidate {
            sequence.serialize_element(candidate)?;
        }
        sequence.end()
    }
}
