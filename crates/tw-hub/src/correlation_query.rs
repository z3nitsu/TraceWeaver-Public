//! Bounded, finalized-only projection of deterministic core correlations.
//!
//! Core's public derivation helper returns an owned `Vec`; this module charges
//! the worst-case pairwise memory/call comparisons, stack expansion, edge
//! count, identity width, and response bytes before invoking it.

use crate::analyst_query::{
    AnalystCorrelationEndpoint, AnalystCorrelationItem, AnalystCorrelationSource, AnalystErrorCode,
    MAX_ANALYST_CORRELATION_CACHE_BYTES, MAX_ANALYST_CORRELATION_CACHE_ENTRIES,
    MAX_ANALYST_CORRELATION_DERIVATION_BYTES_WORK, MAX_ANALYST_CORRELATION_DERIVATION_WORK,
    MAX_ANALYST_CORRELATION_DERIVED_BYTES, MAX_ANALYST_CORRELATION_ESTIMATED_EDGE_BYTES,
    MAX_ANALYST_CORRELATION_ITEM_BYTES, MAX_ANALYST_CORRELATION_SOURCE_RECORDS,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tw_core::{AddressMapping, GraphNodeRef, TraceRecord};

const MAX_CORRELATION_IDENTITY_BYTES: usize = 256;
const MAX_CORRELATION_OUTPUT_ID_BYTES: usize = 1024;
const MAX_CORRELATION_OUTPUT_EDGES: usize = 2048;

#[derive(Clone, Debug)]
pub(crate) struct AnalystCorrelationProjection {
    pub evidence_ids: BTreeSet<String>,
    pub items: Vec<AnalystCorrelationItem>,
    pub derived_snapshot: String,
    pub bytes: usize,
}

#[derive(Default)]
pub(crate) struct AnalystCorrelationCache {
    entries: BTreeMap<String, Arc<AnalystCorrelationProjection>>,
    bytes: usize,
}

impl AnalystCorrelationCache {
    pub(crate) fn get(&self, key: &str) -> Option<Arc<AnalystCorrelationProjection>> {
        self.entries.get(key).cloned()
    }

    pub(crate) fn insert(
        &mut self,
        key: String,
        projection: AnalystCorrelationProjection,
    ) -> Result<Arc<AnalystCorrelationProjection>, AnalystErrorCode> {
        if projection.bytes > MAX_ANALYST_CORRELATION_CACHE_BYTES {
            return Err(AnalystErrorCode::ResourceLimit);
        }
        if let Some(previous) = self.entries.remove(&key) {
            self.bytes = self.bytes.saturating_sub(previous.bytes);
        }
        while self.entries.len() >= MAX_ANALYST_CORRELATION_CACHE_ENTRIES
            || self.bytes.saturating_add(projection.bytes) > MAX_ANALYST_CORRELATION_CACHE_BYTES
        {
            let Some(oldest) = self.entries.keys().next().cloned() else {
                return Err(AnalystErrorCode::ResourceLimit);
            };
            if let Some(removed) = self.entries.remove(&oldest) {
                self.bytes = self.bytes.saturating_sub(removed.bytes);
            }
        }
        let projection = Arc::new(projection);
        self.bytes = self.bytes.saturating_add(projection.bytes);
        self.entries.insert(key, projection.clone());
        Ok(projection)
    }
}

pub(crate) fn cache_key(
    hub_id: &str,
    node_id: &str,
    run_id: &str,
    module_sha256: &str,
    content_identity: &str,
) -> String {
    let canonical = serde_json::to_vec(&(hub_id, node_id, run_id, module_sha256, content_identity))
        .unwrap_or_default();
    tw_core::sha256_hex(&canonical)
}

pub(crate) fn validate_requested_evidence_ids(
    records: &[TraceRecord],
    selected_run_id: &str,
    requested: &[String],
) -> Result<(), AnalystErrorCode> {
    if records.len() > MAX_ANALYST_CORRELATION_SOURCE_RECORDS {
        return Err(AnalystErrorCode::ResourceLimit);
    }
    let requested = requested.iter().cloned().collect::<BTreeSet<_>>();
    let mut found = BTreeSet::new();
    for record in records {
        if record_run_id(record).is_some_and(|run_id| run_id != selected_run_id) {
            return Err(AnalystErrorCode::InvalidResponse);
        }
        for evidence_id in source_evidence_ids(record) {
            validate_identity(evidence_id)?;
            if requested.contains(evidence_id) {
                found.insert(evidence_id.to_owned());
            }
        }
    }
    if found.len() != requested.len() {
        return Err(AnalystErrorCode::UnknownEvidence);
    }
    Ok(())
}

pub(crate) fn validate_selected_module(
    records: &[TraceRecord],
    selected_module_id: &str,
    selected_module_sha256: &str,
) -> Result<(), AnalystErrorCode> {
    if selected_module_id != format!("sha256:{selected_module_sha256}")
        || selected_module_sha256.len() != 64
        || !selected_module_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(AnalystErrorCode::IdentityMismatch);
    }
    if records.iter().any(|record| {
        record_modules(record).into_iter().any(|module| {
            module.module_id == selected_module_id
                && module.sha256.as_deref() == Some(selected_module_sha256)
        })
    }) {
        Ok(())
    } else {
        Err(AnalystErrorCode::UnknownModule)
    }
}

fn record_modules(record: &TraceRecord) -> Vec<&tw_core::ModuleInfo> {
    use TraceRecord::*;
    match record {
        CallObservation(value) => vec![&value.context.module],
        Observation(value) => vec![&value.module],
        MemoryObservation(value) => vec![&value.module],
        Lifecycle(value) => match value.data.as_ref() {
            tw_core::LifecycleData::ModuleLoaded { module, .. }
            | tw_core::LifecycleData::ModuleUnloaded { module, .. } => vec![module],
            tw_core::LifecycleData::SessionStarted { .. }
            | tw_core::LifecycleData::SessionEnded { .. } => Vec::new(),
        },
        DynamicResolutionObservation(value) => {
            let mut modules = vec![&value.resolver.module];
            if let tw_core::ResolutionResult::Resolved { module, .. } = &value.result {
                modules.push(module);
            }
            modules
        }
        PermissionTransitionObservation(value) => vec![&value.module],
        FileActivityObservation(value) => vec![&value.module],
        RegistryWriteObservation(value) => vec![&value.module],
        NetworkActivityObservation(value) => vec![&value.module],
        ProcessActivityObservation(value) => vec![&value.module],
        Diagnostic(_) | Finding(_) | Hypothesis(_) | Correlation(_) | VerifiedStaticMapping(_) => {
            Vec::new()
        }
    }
}

pub(crate) fn derive_projection(
    records: &[TraceRecord],
    selected_run_id: &str,
) -> Result<AnalystCorrelationProjection, AnalystErrorCode> {
    if records.len() > MAX_ANALYST_CORRELATION_SOURCE_RECORDS {
        return Err(AnalystErrorCode::ResourceLimit);
    }

    let mut evidence_ids = BTreeSet::new();
    let mut frame_count = 0usize;
    let mut static_mapping_count = 0usize;
    let mut max_identity_bytes = selected_run_id.len();
    let mut record_work = 0usize;
    let mut call_count = 0usize;
    let mut memory_count = 0usize;
    let mut call_compare_bytes = 0usize;
    let mut memory_compare_bytes = 0usize;
    let mut memory_after_hex_bytes = 0usize;
    let mut transformed_string_bytes = 0usize;

    for record in records {
        let run_id = record_run_id(record);
        if run_id.is_some_and(|value| value != selected_run_id) {
            return Err(AnalystErrorCode::InvalidResponse);
        }
        if let Some(run_id) = run_id {
            validate_identity(run_id)?;
            max_identity_bytes = max_identity_bytes.max(run_id.len());
        }
        for evidence_id in source_evidence_ids(record) {
            validate_identity(evidence_id)?;
            max_identity_bytes = max_identity_bytes.max(evidence_id.len());
            evidence_ids.insert(evidence_id.to_owned());
        }
        for module_id in core_module_ids(record) {
            validate_identity(module_id)?;
            max_identity_bytes = max_identity_bytes.max(module_id.len());
        }
        match record {
            TraceRecord::CallObservation(value) => {
                call_count = call_count.saturating_add(1);
                call_compare_bytes = call_compare_bytes
                    .saturating_add(value.run_id.len())
                    .saturating_add(value.source.backend.len())
                    .saturating_add(value.source.agent_version.len())
                    .saturating_add(value.context.hook_name.len())
                    .saturating_add(value.context.abi.len())
                    .saturating_add(module_compare_bytes(&value.context.module));
                let stack = match value.data.as_ref() {
                    tw_core::calls::CallPhase::Enter { call_stack, .. } => call_stack.as_ref(),
                    tw_core::calls::CallPhase::Return { .. } => None,
                };
                add_frames(stack, &mut frame_count, &mut max_identity_bytes)?;
                record_work = record_work.saturating_add(1);
            }
            TraceRecord::Observation(value) => {
                transformed_string_bytes =
                    transformed_string_bytes.saturating_add(value.data.transformed_string.len());
                add_frames(
                    value.call_stack.as_ref(),
                    &mut frame_count,
                    &mut max_identity_bytes,
                )?;
            }
            TraceRecord::MemoryObservation(value) => {
                memory_count = memory_count.saturating_add(1);
                memory_compare_bytes = memory_compare_bytes
                    .saturating_add(value.run_id.len())
                    .saturating_add(value.source.backend.len())
                    .saturating_add(value.source.agent_version.len())
                    .saturating_add(module_compare_bytes(&value.module));
                memory_after_hex_bytes =
                    memory_after_hex_bytes.saturating_add(value.after_hex.len());
                add_frames(
                    value.call_stack.as_ref(),
                    &mut frame_count,
                    &mut max_identity_bytes,
                )?;
                record_work = record_work.saturating_add(1);
            }
            TraceRecord::VerifiedStaticMapping(value) => {
                static_mapping_count = static_mapping_count.saturating_add(1);
                validate_identity(&value.module_id)?;
                validate_identity(&value.function_id)?;
                validate_identity(&value.mapping_id)?;
                max_identity_bytes = max_identity_bytes
                    .max(value.module_id.len())
                    .max(value.function_id.len())
                    .max(value.mapping_id.len());
            }
            _ => {}
        }
    }
    if max_identity_bytes > MAX_CORRELATION_IDENTITY_BYTES {
        return Err(AnalystErrorCode::ResourceLimit);
    }

    // The existing engine compares preceding memories against every eligible
    // call, and validates static mappings against source evidence and frames.
    // Charge both conservative nested scans before invoking its Vec builder.
    let n = records.len();
    let frame_work = frame_count.saturating_mul(2);
    let pair_work = n.saturating_mul(n);
    let mapping_work = static_mapping_count.saturating_mul(frame_count.max(1));
    let estimated_work = pair_work
        .saturating_add(mapping_work)
        .saturating_add(frame_work)
        .saturating_add(record_work.saturating_mul(8));
    if estimated_work > MAX_ANALYST_CORRELATION_DERIVATION_WORK {
        return Err(AnalystErrorCode::ResourceLimit);
    }
    let comparison_bytes = call_count
        .saturating_mul(memory_compare_bytes)
        .saturating_add(memory_count.saturating_mul(call_compare_bytes))
        .saturating_add(call_count.saturating_mul(memory_after_hex_bytes));
    let byte_work = comparison_bytes.saturating_add(transformed_string_bytes);
    if byte_work > MAX_ANALYST_CORRELATION_DERIVATION_BYTES_WORK {
        return Err(AnalystErrorCode::ResourceLimit);
    }

    let edge_upper_bound = records
        .len()
        .saturating_mul(8)
        .saturating_add(frame_work)
        .saturating_add(static_mapping_count);
    if edge_upper_bound > MAX_CORRELATION_OUTPUT_EDGES
        || edge_upper_bound.saturating_mul(MAX_ANALYST_CORRELATION_ESTIMATED_EDGE_BYTES)
            > MAX_ANALYST_CORRELATION_DERIVED_BYTES
    {
        return Err(AnalystErrorCode::ResourceLimit);
    }

    let endpoint_facts = endpoint_facts(records)?;
    let core_edges = tw_core::derive_deterministic_correlations(records);
    if core_edges.len() > edge_upper_bound {
        return Err(AnalystErrorCode::ResourceLimit);
    }
    let mut by_id = BTreeMap::<String, AnalystCorrelationItem>::new();
    for edge in core_edges {
        if edge.schema_version != tw_core::TRACE_SCHEMA_VERSION
            || edge.run_id != selected_run_id
            || edge.method != tw_core::CorrelationMethod::Deterministic
            || edge.evidence_ids.is_empty()
            || edge.evidence_ids.len() > 2
        {
            return Err(AnalystErrorCode::InvalidResponse);
        }
        let tw_core::DerivationSource::DeterministicRule {
            rule_id,
            rule_version,
        } = edge.source
        else {
            return Err(AnalystErrorCode::InvalidResponse);
        };
        validate_output_text(&edge.correlation_id.0)?;
        validate_output_text(&edge.relationship)?;
        validate_output_text(&rule_id)?;
        validate_output_text(&rule_version)?;
        let mut citations = edge
            .evidence_ids
            .iter()
            .map(|value| value.0.clone())
            .collect::<Vec<_>>();
        citations.sort();
        citations.dedup();
        if citations.iter().any(|value| !evidence_ids.contains(value)) {
            return Err(AnalystErrorCode::InvalidResponse);
        }
        let item = AnalystCorrelationItem {
            schema_version: edge.schema_version,
            correlation_id: edge.correlation_id.0,
            run_id: edge.run_id,
            relationship: edge.relationship,
            from: endpoint(&edge.from, &endpoint_facts)?,
            to: endpoint(&edge.to, &endpoint_facts)?,
            method: "deterministic".to_owned(),
            source: AnalystCorrelationSource::DeterministicRule {
                rule_id,
                rule_version,
            },
            evidence_ids: citations,
        };
        if serde_json::to_vec(&item)
            .map_err(|_| AnalystErrorCode::InvalidResponse)?
            .len()
            > MAX_ANALYST_CORRELATION_ITEM_BYTES
        {
            return Err(AnalystErrorCode::ResourceLimit);
        }
        match by_id.get(&item.correlation_id) {
            Some(existing) if existing == &item => {}
            Some(_) => return Err(AnalystErrorCode::InvalidResponse),
            None => {
                by_id.insert(item.correlation_id.clone(), item);
            }
        }
    }
    let items = by_id.into_values().collect::<Vec<_>>();
    if items.len() > edge_upper_bound {
        return Err(AnalystErrorCode::InvalidResponse);
    }
    let encoded = serde_json::to_vec(&items).map_err(|_| AnalystErrorCode::InvalidResponse)?;
    if encoded.len() > MAX_ANALYST_CORRELATION_DERIVED_BYTES {
        return Err(AnalystErrorCode::ResourceLimit);
    }
    let derived_snapshot = tw_core::sha256_hex(&encoded);
    let retained_id_bytes = evidence_ids.iter().map(String::len).sum::<usize>();
    let cache_bytes = encoded
        .len()
        .saturating_add(retained_id_bytes)
        .saturating_add(evidence_ids.len().saturating_mul(128))
        .saturating_add(items.len().saturating_mul(256));
    Ok(AnalystCorrelationProjection {
        evidence_ids,
        items,
        derived_snapshot,
        bytes: cache_bytes,
    })
}

fn validate_identity(value: &str) -> Result<(), AnalystErrorCode> {
    if value.is_empty() || value.len() > MAX_CORRELATION_IDENTITY_BYTES || !safe_graph_text(value) {
        return Err(AnalystErrorCode::ResourceLimit);
    }
    Ok(())
}

fn module_compare_bytes(module: &tw_core::ModuleInfo) -> usize {
    module
        .module_id
        .len()
        .saturating_add(module.name.len())
        .saturating_add(module.path.len())
        .saturating_add(module.sha256.as_deref().map_or(0, str::len))
}

fn validate_output_text(value: &str) -> Result<(), AnalystErrorCode> {
    if value.is_empty() || value.len() > MAX_CORRELATION_OUTPUT_ID_BYTES || !safe_graph_text(value)
    {
        return Err(AnalystErrorCode::ResourceLimit);
    }
    Ok(())
}

fn safe_graph_text(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"_.:+-".contains(&byte))
}

fn record_run_id(record: &TraceRecord) -> Option<&str> {
    use TraceRecord::*;
    match record {
        CallObservation(value) => Some(&value.run_id),
        Observation(value) => Some(&value.run_id),
        MemoryObservation(value) => Some(&value.run_id),
        Lifecycle(value) => Some(&value.run_id),
        Diagnostic(value) => Some(&value.run_id),
        Finding(_) | Hypothesis(_) => None,
        Correlation(value) => Some(&value.run_id),
        VerifiedStaticMapping(value) => Some(&value.run_id),
        DynamicResolutionObservation(value) => Some(&value.run_id),
        PermissionTransitionObservation(value) => Some(&value.run_id),
        FileActivityObservation(value) => Some(&value.run_id),
        RegistryWriteObservation(value) => Some(&value.run_id),
        NetworkActivityObservation(value) => Some(&value.run_id),
        ProcessActivityObservation(value) => Some(&value.run_id),
    }
}

fn source_evidence_ids(record: &TraceRecord) -> Vec<&str> {
    use TraceRecord::*;
    match record {
        CallObservation(value) => vec![&value.evidence_id.0],
        Observation(value) => vec![&value.evidence_id.0],
        MemoryObservation(value) => vec![&value.evidence_id.0],
        Lifecycle(value) => vec![&value.evidence_id.0],
        DynamicResolutionObservation(value) => vec![&value.evidence_id.0],
        PermissionTransitionObservation(value) => vec![&value.evidence_id.0],
        FileActivityObservation(value) => vec![&value.evidence_id.0],
        RegistryWriteObservation(value) => vec![&value.evidence_id.0],
        NetworkActivityObservation(value) => vec![&value.evidence_id.0],
        ProcessActivityObservation(value) => vec![&value.evidence_id.0],
        VerifiedStaticMapping(value) => {
            vec![&value.evidence_id.0, &value.mapping_evidence_id.0]
        }
        Diagnostic(_) | Finding(_) | Hypothesis(_) | Correlation(_) => Vec::new(),
    }
}

fn core_module_ids(record: &TraceRecord) -> Vec<&str> {
    use TraceRecord::*;
    match record {
        CallObservation(value) => vec![value.context.module.module_id.as_str()],
        Observation(value) => vec![value.module.module_id.as_str()],
        MemoryObservation(value) => vec![value.module.module_id.as_str()],
        Lifecycle(value) => match value.data.as_ref() {
            tw_core::LifecycleData::ModuleLoaded { module, .. }
            | tw_core::LifecycleData::ModuleUnloaded { module, .. } => {
                vec![module.module_id.as_str()]
            }
            tw_core::LifecycleData::SessionStarted { .. }
            | tw_core::LifecycleData::SessionEnded { .. } => Vec::new(),
        },
        DynamicResolutionObservation(value) => {
            let mut ids = vec![value.resolver.module.module_id.as_str()];
            if let tw_core::ResolutionResult::Resolved { module, .. } = &value.result {
                ids.push(module.module_id.as_str());
            }
            ids
        }
        _ => Vec::new(),
    }
}

type EndpointFacts =
    BTreeMap<(String, String), (Option<String>, Option<String>, Option<tw_core::HexAddress>)>;

fn add_frames(
    stack: Option<&tw_core::CallStack>,
    frame_count: &mut usize,
    max_identity_bytes: &mut usize,
) -> Result<(), AnalystErrorCode> {
    let Some(tw_core::CallStack {
        availability: tw_core::DataAvailability::Captured,
        frames,
        ..
    }) = stack
    else {
        return Ok(());
    };
    *frame_count = frame_count.saturating_add(frames.len());
    for frame in frames {
        if let Some(module) = frame.module.as_ref() {
            *max_identity_bytes = (*max_identity_bytes).max(module.module_id.len());
        }
    }
    Ok(())
}

fn valid_module_sha(module: &tw_core::ModuleInfo) -> Result<Option<&str>, AnalystErrorCode> {
    let Some(sha) = module.sha256.as_deref() else {
        return Ok(None);
    };
    if sha.len() != 64
        || !sha.bytes().all(|byte| byte.is_ascii_hexdigit())
        || sha.bytes().any(|byte| byte.is_ascii_uppercase())
        || module.module_id != format!("sha256:{sha}")
    {
        return Err(AnalystErrorCode::InvalidResponse);
    }
    Ok(Some(sha))
}

fn endpoint_facts(records: &[TraceRecord]) -> Result<EndpointFacts, AnalystErrorCode> {
    let mut facts = BTreeMap::new();
    for record in records {
        match record {
            TraceRecord::CallObservation(value) => {
                index_module_fact(&value.context.module, &mut facts)?;
                index_location_fact(
                    &value.evidence_id.0,
                    &value.context.module,
                    &value.context.location,
                    &mut facts,
                )?;
                if let tw_core::calls::CallPhase::Enter { call_stack, .. } = value.data.as_ref() {
                    index_stack_facts(
                        &value.run_id,
                        value.sequence,
                        call_stack.as_ref(),
                        &mut facts,
                    )?;
                }
            }
            TraceRecord::Observation(value) => {
                index_module_fact(&value.module, &mut facts)?;
                index_location_fact(
                    &value.evidence_id.0,
                    &value.module,
                    &value.location,
                    &mut facts,
                )?;
                index_stack_facts(
                    &value.run_id,
                    value.sequence,
                    value.call_stack.as_ref(),
                    &mut facts,
                )?;
            }
            TraceRecord::MemoryObservation(value) => {
                index_module_fact(&value.module, &mut facts)?;
                index_location_fact(
                    &value.evidence_id.0,
                    &value.module,
                    &value.location,
                    &mut facts,
                )?;
                index_stack_facts(
                    &value.run_id,
                    value.sequence,
                    value.call_stack.as_ref(),
                    &mut facts,
                )?;
            }
            TraceRecord::Lifecycle(value) => {
                if let tw_core::LifecycleData::ModuleLoaded { module, .. }
                | tw_core::LifecycleData::ModuleUnloaded { module, .. } = value.data.as_ref()
                {
                    index_module_fact(module, &mut facts)?;
                }
            }
            TraceRecord::DynamicResolutionObservation(value) => {
                index_module_fact(&value.resolver.module, &mut facts)?;
                if let tw_core::ResolutionResult::Resolved { module, .. } = &value.result {
                    index_module_fact(module, &mut facts)?;
                }
            }
            _ => {}
        }
    }
    Ok(facts)
}

fn index_location_fact(
    evidence_id: &str,
    module: &tw_core::ModuleInfo,
    location: &AddressMapping,
    facts: &mut EndpointFacts,
) -> Result<(), AnalystErrorCode> {
    let AddressMapping::Mapped {
        module_id,
        runtime_address,
        rva,
    } = location
    else {
        return Ok(());
    };
    if module_id != &module.module_id
        || tw_core::AddressNormalizer::normalize_in_module(module, *runtime_address) != *location
    {
        return Err(AnalystErrorCode::InvalidResponse);
    }
    let Some(sha) = valid_module_sha(module)? else {
        return Ok(());
    };
    let info = (
        Some(module.module_id.clone()),
        Some(sha.to_owned()),
        Some(*rva),
    );
    insert_fact(
        facts,
        ("evidence".to_owned(), evidence_id.to_owned()),
        info.clone(),
    )?;
    let function_id = format!("runtime-function-boundary:{module_id}+rva:{rva}");
    insert_fact(facts, ("function".to_owned(), function_id), info)
}

fn index_module_fact(
    module: &tw_core::ModuleInfo,
    facts: &mut EndpointFacts,
) -> Result<(), AnalystErrorCode> {
    let Some(sha) = valid_module_sha(module)? else {
        return Ok(());
    };
    insert_fact(
        facts,
        ("module".to_owned(), module.module_id.clone()),
        (Some(module.module_id.clone()), Some(sha.to_owned()), None),
    )
}

fn insert_fact(
    facts: &mut EndpointFacts,
    key: (String, String),
    value: (Option<String>, Option<String>, Option<tw_core::HexAddress>),
) -> Result<(), AnalystErrorCode> {
    match facts.get(&key) {
        Some(existing) if existing != &value => Err(AnalystErrorCode::InvalidResponse),
        Some(_) => Ok(()),
        None => {
            facts.insert(key, value);
            Ok(())
        }
    }
}

fn index_stack_facts(
    run_id: &str,
    sequence: u64,
    stack: Option<&tw_core::CallStack>,
    facts: &mut EndpointFacts,
) -> Result<(), AnalystErrorCode> {
    let Some(tw_core::CallStack {
        availability: tw_core::DataAvailability::Captured,
        frames,
        ..
    }) = stack
    else {
        return Ok(());
    };
    for frame in frames {
        let Some(module) = frame.module.as_ref() else {
            continue;
        };
        let AddressMapping::Mapped {
            module_id,
            runtime_address,
            rva,
        } = &frame.location
        else {
            continue;
        };
        if module_id != &module.module_id
            || tw_core::AddressNormalizer::normalize_in_module(module, *runtime_address)
                != frame.location
        {
            return Err(AnalystErrorCode::InvalidResponse);
        }
        let Some(sha) = valid_module_sha(module)? else {
            continue;
        };
        let id = format!(
            "stack-frame:{run_id}:{sequence}:{}:{}+rva:{rva}",
            frame.position, module_id
        );
        insert_fact(
            facts,
            ("stack_frame".to_owned(), id),
            (
                Some(module.module_id.clone()),
                Some(sha.to_owned()),
                Some(*rva),
            ),
        )?;
    }
    Ok(())
}

fn endpoint(
    reference: &GraphNodeRef,
    facts: &EndpointFacts,
) -> Result<AnalystCorrelationEndpoint, AnalystErrorCode> {
    let (kind, id) = match reference {
        GraphNodeRef::Evidence(value) => ("evidence", value.0.clone()),
        GraphNodeRef::Module(value) => ("module", value.clone()),
        GraphNodeRef::Function(value) => ("function", value.clone()),
        GraphNodeRef::Session(value) => ("session", value.clone()),
        GraphNodeRef::Process(value) => ("process", value.clone()),
        GraphNodeRef::Thread(value) => ("thread", value.clone()),
        GraphNodeRef::StackFrame(value) => ("stack_frame", value.clone()),
        GraphNodeRef::Buffer(value) => ("buffer", value.clone()),
        GraphNodeRef::String(value) => {
            if value.len() != 78
                || !value.starts_with("string:sha256:")
                || !value[14..].bytes().all(|byte| byte.is_ascii_hexdigit())
                || value[14..].bytes().any(|byte| byte.is_ascii_uppercase())
            {
                return Err(AnalystErrorCode::InvalidResponse);
            }
            ("string", value.clone())
        }
        // Core's deterministic rules currently emit no other endpoint kind.
        // Fail closed if that contract changes instead of exposing arbitrary
        // captured paths, addresses, or user-controlled display strings.
        _ => return Err(AnalystErrorCode::InvalidResponse),
    };
    validate_output_text(&id)?;
    let facts = facts.get(&(kind.to_owned(), id.clone()));
    Ok(AnalystCorrelationEndpoint {
        kind: kind.to_owned(),
        id,
        module_id: facts.and_then(|value| value.0.clone()),
        module_sha256: facts.and_then(|value| value.1.clone()),
        rva: facts.and_then(|value| value.2),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation() -> TraceRecord {
        let sha = "a".repeat(64);
        let module = tw_core::ModuleInfo {
            module_id: format!("sha256:{sha}"),
            name: "sample.dll".to_owned(),
            path: "/private/sample.dll".to_owned(),
            base_address: tw_core::HexAddress(0x2000),
            size: 0x1000,
            sha256: Some(sha),
        };
        TraceRecord::Observation(tw_core::RuntimeObservation {
            schema_version: tw_core::TRACE_SCHEMA_VERSION,
            event_id: tw_core::EventId("event:run-a:1:string-transformed".to_owned()),
            evidence_id: tw_core::EvidenceId("evidence:run-a:1:string-transformed".to_owned()),
            run_id: "run-a".to_owned(),
            sequence: 1,
            observed_at: "2026-10-04T00:00:00Z".to_owned(),
            source: tw_core::ObservationSource {
                backend: "fixture".to_owned(),
                agent_version: "1".to_owned(),
                protocol_version: 1,
            },
            kind: tw_core::ObservationKind::StringTransformed,
            location: tw_core::AddressNormalizer::normalize_in_module(
                &module,
                tw_core::HexAddress(0x2030),
            ),
            module,
            process_id: Some(42),
            thread_id: 99,
            call_stack: None,
            data: Box::new(tw_core::StringTransformation {
                transformed_string: "PRIVATE_CAPTURE_PAYLOAD".to_owned(),
                truncated: false,
                capture: None,
            }),
        })
    }

    fn module_without_sha() -> tw_core::ModuleInfo {
        tw_core::ModuleInfo {
            module_id: "module:unidentified".to_owned(),
            name: "unidentified.dll".to_owned(),
            path: "/private/unidentified.dll".to_owned(),
            base_address: tw_core::HexAddress(0x3000),
            size: 0x1000,
            sha256: None,
        }
    }

    #[test]
    fn projection_matches_core_direction_and_only_exposes_canonical_endpoint_facts() {
        let records = vec![observation()];
        let projection = derive_projection(&records, "run-a").unwrap();
        let core = tw_core::derive_deterministic_correlations(&records);
        let endpoint_facts = endpoint_facts(&records).unwrap();
        let mut expected = core
            .into_iter()
            .map(|edge| {
                let tw_core::DerivationSource::DeterministicRule {
                    rule_id,
                    rule_version,
                } = edge.source
                else {
                    panic!("fixture should use deterministic rules");
                };
                let mut evidence_ids = edge
                    .evidence_ids
                    .into_iter()
                    .map(|evidence_id| evidence_id.0)
                    .collect::<Vec<_>>();
                evidence_ids.sort();
                evidence_ids.dedup();
                AnalystCorrelationItem {
                    schema_version: edge.schema_version,
                    correlation_id: edge.correlation_id.0,
                    run_id: edge.run_id,
                    relationship: edge.relationship,
                    from: endpoint(&edge.from, &endpoint_facts).unwrap(),
                    to: endpoint(&edge.to, &endpoint_facts).unwrap(),
                    method: "deterministic".to_owned(),
                    source: AnalystCorrelationSource::DeterministicRule {
                        rule_id,
                        rule_version,
                    },
                    evidence_ids,
                }
            })
            .collect::<Vec<_>>();
        expected.sort_by(|left, right| left.correlation_id.cmp(&right.correlation_id));
        assert_eq!(projection.items, expected);
        assert!(projection.items.iter().any(|item| {
            item.correlation_id == "correlation:run-a:1:module"
                && item.relationship == "observed_in_module"
                && item.from.kind == "evidence"
                && item.to.kind == "module"
                && item.to.module_sha256.as_deref() == Some("a".repeat(64).as_str())
                && item.evidence_ids == ["evidence:run-a:1:string-transformed"]
        }));
        let encoded = serde_json::to_string(&projection.items).unwrap();
        assert!(!encoded.contains("PRIVATE_CAPTURE_PAYLOAD"));
        assert_eq!(
            projection.derived_snapshot,
            tw_core::sha256_hex(&serde_json::to_vec(&projection.items).unwrap())
        );
        assert_eq!(
            projection.derived_snapshot,
            derive_projection(&records, "run-a")
                .unwrap()
                .derived_snapshot
        );
    }

    #[test]
    fn core_generated_ids_longer_than_source_ids_are_preserved_without_truncation() {
        let run_id = "r".repeat(MAX_CORRELATION_IDENTITY_BYTES);
        let mut record = observation();
        let TraceRecord::Observation(value) = &mut record else {
            unreachable!();
        };
        value.run_id = run_id.clone();
        let projection = derive_projection(&[record], &run_id).unwrap();
        assert!(projection
            .items
            .iter()
            .any(|item| item.correlation_id.len() > MAX_CORRELATION_IDENTITY_BYTES));
        assert!(projection
            .items
            .iter()
            .all(|item| item.correlation_id.len() <= MAX_CORRELATION_OUTPUT_ID_BYTES));
    }

    #[test]
    fn digestless_cross_module_stack_frame_stays_typed_without_guessed_facts() {
        let mut record = observation();
        let digestless_module = module_without_sha();
        let module_b_sha = "b".repeat(64);
        let module_b = tw_core::ModuleInfo {
            module_id: format!("sha256:{module_b_sha}"),
            name: "module-b.dll".to_owned(),
            path: "/private/module-b.dll".to_owned(),
            base_address: tw_core::HexAddress(0x4000),
            size: 0x1000,
            sha256: Some(module_b_sha.clone()),
        };
        let module_b_id = module_b.module_id.clone();
        let module_a_sha = "a".repeat(64);
        let module_a_id = format!("sha256:{module_a_sha}");
        let TraceRecord::Observation(value) = &mut record else {
            unreachable!();
        };
        value.call_stack = Some(tw_core::CallStack {
            availability: tw_core::DataAvailability::Captured,
            truncated: false,
            frames: vec![
                tw_core::CallStackFrame {
                    position: 0,
                    runtime_address: tw_core::HexAddress(0x3030),
                    location: tw_core::AddressNormalizer::normalize_in_module(
                        &digestless_module,
                        tw_core::HexAddress(0x3030),
                    ),
                    module: Some(digestless_module),
                },
                tw_core::CallStackFrame {
                    position: 1,
                    runtime_address: tw_core::HexAddress(0x4030),
                    location: tw_core::AddressNormalizer::normalize_in_module(
                        &module_b,
                        tw_core::HexAddress(0x4030),
                    ),
                    module: Some(module_b),
                },
            ],
        });
        let projection = derive_projection(&[record], "run-a").unwrap();
        let frame = projection
            .items
            .iter()
            .find(|item| item.to.kind == "stack_frame" && item.to.module_id.is_none())
            .unwrap();
        assert_eq!(frame.to.module_sha256, None);
        assert_eq!(frame.to.rva, None);

        let cross_module = projection
            .items
            .iter()
            .find(|item| {
                item.relationship == "has_stack_frame"
                    && item.to.kind == "stack_frame"
                    && item.to.module_sha256.as_deref() == Some(module_b_sha.as_str())
            })
            .unwrap();
        assert_eq!(
            cross_module.from.module_id.as_deref(),
            Some(module_a_id.as_str())
        );
        assert_eq!(
            cross_module.from.module_sha256.as_deref(),
            Some(module_a_sha.as_str())
        );
        assert_eq!(cross_module.from.rva, Some(tw_core::HexAddress(0x30)));
        assert_eq!(
            cross_module.to.module_id.as_deref(),
            Some(module_b_id.as_str())
        );
        assert_eq!(
            cross_module.to.module_sha256.as_deref(),
            Some(module_b_sha.as_str())
        );
        assert_eq!(cross_module.to.rva, Some(tw_core::HexAddress(0x30)));
    }

    #[test]
    fn mapped_digestless_module_is_not_misreported_as_a_verified_image() {
        let mut record = observation();
        let module = module_without_sha();
        let TraceRecord::Observation(value) = &mut record else {
            unreachable!();
        };
        value.module = module.clone();
        value.location =
            tw_core::AddressNormalizer::normalize_in_module(&module, tw_core::HexAddress(0x3030));
        let projection = derive_projection(&[record], "run-a").unwrap();
        let module_endpoint = projection
            .items
            .iter()
            .find(|item| item.to.kind == "module")
            .unwrap();
        assert_eq!(module_endpoint.to.id, "module:unidentified");
        assert_eq!(module_endpoint.to.module_id, None);
        assert_eq!(module_endpoint.to.module_sha256, None);
        assert_eq!(module_endpoint.to.rva, None);
    }

    #[test]
    fn buffer_endpoint_never_receives_hook_module_or_rva_facts() {
        let TraceRecord::Observation(observation) = observation() else {
            unreachable!();
        };
        let memory = TraceRecord::MemoryObservation(Box::new(tw_core::MemoryObservation {
            schema_version: tw_core::TRACE_SCHEMA_VERSION,
            event_id: tw_core::EventId("event:run-a:2:memory-changed".to_owned()),
            evidence_id: tw_core::EvidenceId("evidence:run-a:2:memory-changed".to_owned()),
            run_id: "run-a".to_owned(),
            sequence: 2,
            observed_at: "2026-10-04T00:00:01Z".to_owned(),
            source: observation.source,
            module: observation.module.clone(),
            location: observation.location,
            process_id: 42,
            thread_id: 99,
            memory_address: tw_core::HexAddress(0x1234_5000),
            call_stack: None,
            before_hex: "00010203".to_owned(),
            after_hex: "54524143".to_owned(),
            capture: tw_core::CaptureMetadata {
                requested_length: tw_core::RequestedLength::Known { bytes: 4 },
                captured_length: 4,
                truncated: false,
                redaction: tw_core::Redaction::None,
                availability: tw_core::DataAvailability::Captured,
            },
        }));
        let projection = derive_projection(&[memory], "run-a").unwrap();
        let buffer = projection
            .items
            .iter()
            .flat_map(|item| [&item.from, &item.to])
            .find(|endpoint| endpoint.kind == "buffer")
            .unwrap();
        assert_eq!(buffer.module_id, None);
        assert_eq!(buffer.module_sha256, None);
        assert_eq!(buffer.rva, None);
    }

    #[test]
    fn preflight_rejects_long_mapping_and_module_id_contributors() {
        let mapping = TraceRecord::VerifiedStaticMapping(tw_core::VerifiedStaticMapping {
            schema_version: tw_core::TRACE_SCHEMA_VERSION,
            mapping_id: "m".repeat(MAX_CORRELATION_IDENTITY_BYTES + 1),
            run_id: "run-a".to_owned(),
            evidence_id: tw_core::EvidenceId("evidence:runtime".to_owned()),
            mapping_evidence_id: tw_core::EvidenceId("evidence:mapping".to_owned()),
            module_id: format!("sha256:{}", "a".repeat(64)),
            rva: tw_core::HexAddress(0x30),
            frame_position: None,
            function_id: "function:canonical".to_owned(),
            mapper_backend: "test".to_owned(),
            mapper_version: "1".to_owned(),
            verification_basis: "test".to_owned(),
        });
        assert_eq!(
            derive_projection(&[mapping], "run-a").unwrap_err(),
            AnalystErrorCode::ResourceLimit
        );

        let mut module = module_without_sha();
        module.module_id = "m".repeat(MAX_CORRELATION_IDENTITY_BYTES + 1);
        let lifecycle = TraceRecord::Lifecycle(tw_core::LifecycleObservation {
            schema_version: tw_core::TRACE_SCHEMA_VERSION,
            event_id: tw_core::EventId("event:run-a:1".to_owned()),
            evidence_id: tw_core::EvidenceId("evidence:run-a:1".to_owned()),
            run_id: "run-a".to_owned(),
            sequence: 1,
            observed_at: "2026-10-04T00:00:00Z".to_owned(),
            source: tw_core::ObservationSource {
                backend: "fixture".to_owned(),
                agent_version: "1".to_owned(),
                protocol_version: 1,
            },
            data: Box::new(tw_core::LifecycleData::ModuleLoaded {
                process_id: 42,
                module_instance_id: "load:1".to_owned(),
                module,
            }),
        });
        assert_eq!(
            derive_projection(&[lifecycle], "run-a").unwrap_err(),
            AnalystErrorCode::ResourceLimit
        );

        let mut module = module_without_sha();
        module.module_id = "d".repeat(MAX_CORRELATION_IDENTITY_BYTES + 1);
        let address = tw_core::HexAddress(0x3030);
        let dynamic = TraceRecord::DynamicResolutionObservation(Box::new(
            tw_core::DynamicResolutionObservation {
                schema_version: tw_core::TRACE_SCHEMA_VERSION,
                event_id: tw_core::EventId("event:run-a:2".to_owned()),
                evidence_id: tw_core::EvidenceId("evidence:run-a:2".to_owned()),
                run_id: "run-a".to_owned(),
                sequence: 2,
                observed_at: "2026-10-04T00:00:01Z".to_owned(),
                source: tw_core::ObservationSource {
                    backend: "fixture".to_owned(),
                    agent_version: "1".to_owned(),
                    protocol_version: 1,
                },
                process_id: 42,
                thread_id: 99,
                resolver: tw_core::ResolverCall {
                    name: "resolver".to_owned(),
                    module: module.clone(),
                    runtime_address: address,
                    location: tw_core::AddressNormalizer::normalize_in_module(&module, address),
                },
                requested_module: "module".to_owned(),
                requested_symbol: "symbol".to_owned(),
                result: tw_core::ResolutionResult::Unresolved {
                    reason: "not found".to_owned(),
                },
            },
        ));
        assert_eq!(
            derive_projection(&[dynamic], "run-a").unwrap_err(),
            AnalystErrorCode::ResourceLimit
        );
    }

    #[test]
    fn contradictory_lifecycle_module_sha_is_typed_invalid_response() {
        let mut module = module_without_sha();
        module.module_id = format!("sha256:{}", "a".repeat(64));
        module.sha256 = Some("b".repeat(64));
        let lifecycle = TraceRecord::Lifecycle(tw_core::LifecycleObservation {
            schema_version: tw_core::TRACE_SCHEMA_VERSION,
            event_id: tw_core::EventId("event:run-a:1".to_owned()),
            evidence_id: tw_core::EvidenceId("evidence:run-a:1".to_owned()),
            run_id: "run-a".to_owned(),
            sequence: 1,
            observed_at: "2026-10-04T00:00:00Z".to_owned(),
            source: tw_core::ObservationSource {
                backend: "fixture".to_owned(),
                agent_version: "1".to_owned(),
                protocol_version: 1,
            },
            data: Box::new(tw_core::LifecycleData::ModuleLoaded {
                process_id: 42,
                module_instance_id: "load:1".to_owned(),
                module,
            }),
        });
        assert_eq!(
            endpoint_facts(&[lifecycle]).unwrap_err(),
            AnalystErrorCode::InvalidResponse
        );
    }

    #[test]
    fn quadratic_core_work_is_rejected_before_derivation() {
        let records = vec![observation(); 1_001];
        assert_eq!(
            derive_projection(&records, "run-a").unwrap_err(),
            AnalystErrorCode::ResourceLimit
        );
    }

    #[test]
    fn correlation_cache_evicts_within_entry_and_byte_budgets() {
        let mut cache = AnalystCorrelationCache::default();
        let make_projection = |bytes| AnalystCorrelationProjection {
            evidence_ids: BTreeSet::new(),
            items: Vec::new(),
            derived_snapshot: "0".repeat(64),
            bytes,
        };
        for index in 0..=MAX_ANALYST_CORRELATION_CACHE_ENTRIES {
            cache
                .insert(format!("key-{index:02}"), make_projection(1))
                .unwrap();
        }
        assert_eq!(cache.entries.len(), MAX_ANALYST_CORRELATION_CACHE_ENTRIES);
        assert!(cache.get("key-00").is_none());
        assert!(cache.get("key-08").is_some());
        assert!(matches!(
            cache.insert(
                "too-big".to_owned(),
                make_projection(MAX_ANALYST_CORRELATION_CACHE_BYTES + 1),
            ),
            Err(AnalystErrorCode::ResourceLimit)
        ));
    }
}
