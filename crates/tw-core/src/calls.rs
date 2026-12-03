//! Lossless selected-call scalar captures. These building blocks do not yet
//! constitute a persisted call observation or authorize pointer dereferencing.

use crate::{HexAddress, TraceError};
use serde::{Deserialize, Serialize};

/// Stable invocation context repeated at return for independent identity checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallContext {
    pub process_id: u64,
    pub thread_id: u64,
    pub hook_name: String,
    pub abi: String,
    pub pointer_width_bits: u8,
    pub runtime_address: HexAddress,
    pub module: crate::ModuleInfo,
    pub location: crate::AddressMapping,
}

/// Separate phases preserve calls without a captured return as entry-only facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
pub enum CallPhase {
    Enter {
        arguments: CallArguments,
        call_stack: Option<crate::CallStack>,
    },
    Return {
        entry_evidence_id: crate::EvidenceId,
        value: CallScalar,
    },
}

/// Selected function-boundary evidence, not an exact call-instruction claim.
/// TraceRecord integration is a separate step; this type validates its own data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallObservation {
    pub schema_version: u32,
    pub event_id: crate::EventId,
    pub evidence_id: crate::EvidenceId,
    pub run_id: String,
    pub sequence: u64,
    pub observed_at: String,
    pub source: crate::ObservationSource,
    pub context: CallContext,
    pub data: Box<CallPhase>,
}

impl CallObservation {
    /// Validate identities, mapping fidelity, ABI context, and phase payload.
    pub fn validate(&self) -> Result<(), TraceError> {
        validate_label(&self.run_id)?;
        validate_label(&self.observed_at)?;
        validate_label(&self.source.backend)?;
        validate_label(&self.source.agent_version)?;
        validate_label(&self.context.hook_name)?;
        validate_label(&self.context.abi)?;
        let phase = match self.data.as_ref() {
            CallPhase::Enter { .. } => "call-enter",
            CallPhase::Return { .. } => "call-return",
        };
        if self.schema_version != crate::TRACE_SCHEMA_VERSION
            || self.source.protocol_version != crate::COLLECTOR_PROTOCOL_VERSION
            || self.sequence == 0
            || self.context.process_id == 0
            || self.context.thread_id == 0
            || !matches!(self.context.pointer_width_bits, 32 | 64)
            || self.context.runtime_address.0 == 0
            || self.event_id.0 != format!("event:{}:{}", self.run_id, self.sequence)
            || self.evidence_id.0 != format!("evidence:{}:{}:{phase}", self.run_id, self.sequence)
            || self.context.location
                != crate::AddressNormalizer::normalize_in_module(
                    &self.context.module,
                    self.context.runtime_address,
                )
        {
            return Err(invalid(
                "invalid call identity, provenance, or normalized location",
            ));
        }
        match self.data.as_ref() {
            CallPhase::Enter {
                arguments,
                call_stack,
            } => {
                arguments.validate()?;
                if arguments.pointer_width_bits != self.context.pointer_width_bits {
                    return Err(invalid("call and argument pointer widths disagree"));
                }
                if let Some(stack) = call_stack {
                    if stack.frames.len() > 16 {
                        return Err(invalid("call stack exceeds 16 frames"));
                    }
                    crate::validate_call_stack(stack)?;
                }
            }
            CallPhase::Return {
                entry_evidence_id,
                value,
            } => {
                if entry_evidence_id.0.trim().is_empty() {
                    return Err(invalid("missing call entry reference"));
                }
                value.validate(self.context.pointer_width_bits)?;
            }
        }
        Ok(())
    }

    /// Require a prior entry from this invocation; no state is mutated on failure.
    pub fn validate_return_for(&self, entry: &Self) -> Result<(), TraceError> {
        self.validate()?;
        entry.validate()?;
        let CallPhase::Return {
            entry_evidence_id, ..
        } = self.data.as_ref()
        else {
            return Err(invalid("expected call return"));
        };
        if !matches!(entry.data.as_ref(), CallPhase::Enter { .. })
            || entry_evidence_id != &entry.evidence_id
            || self.run_id != entry.run_id
            || self.sequence <= entry.sequence
            || self.context != entry.context
            || self.source != entry.source
        {
            return Err(invalid("return does not match its preceding call entry"));
        }
        Ok(())
    }
}

/// Maximum number of explicitly selected ABI argument slots in one call.
pub const MAX_SELECTED_ARGUMENTS: usize = 8;

/// Bounded validator for one run's call stream. It never invents missing returns.
/// Callers must commit storage and this state consistently; it does not perform I/O.
#[derive(Clone, Default)]
pub struct CallTracker {
    run_id: Option<String>,
    last_sequence: u64,
    active: std::collections::HashMap<crate::EvidenceId, CallObservation>,
}

impl CallTracker {
    /// Validate before changing state. Rejected returns leave their entry pending.
    pub fn validate_next(&self, observation: &CallObservation) -> Result<(), TraceError> {
        observation.validate()?;
        if self
            .run_id
            .as_ref()
            .is_some_and(|run| run != &observation.run_id)
            || observation.sequence <= self.last_sequence
        {
            return Err(invalid("cross-run or non-increasing call sequence"));
        }
        match observation.data.as_ref() {
            CallPhase::Enter { .. } => {
                if self.active.len() >= 4096 {
                    return Err(invalid("active call tracking limit reached"));
                }
            }
            CallPhase::Return {
                entry_evidence_id, ..
            } => {
                let entry = self
                    .active
                    .get(entry_evidence_id)
                    .ok_or_else(|| invalid("unmatched call return"))?;
                observation.validate_return_for(entry)?;
            }
        }
        Ok(())
    }

    /// Commit a valid next phase. Validation failure leaves state unchanged.
    pub fn accept(&mut self, observation: &CallObservation) -> Result<(), TraceError> {
        self.validate_next(observation)?;
        match observation.data.as_ref() {
            CallPhase::Enter { .. } => {
                self.active
                    .insert(observation.evidence_id.clone(), observation.clone());
            }
            CallPhase::Return {
                entry_evidence_id, ..
            } => {
                self.active.remove(entry_evidence_id);
            }
        }
        self.run_id = Some(observation.run_id.clone());
        self.last_sequence = observation.sequence;
        Ok(())
    }

    /// Number of accepted entries with no accepted return in this stream.
    pub fn pending_count(&self) -> usize {
        self.active.len()
    }

    /// Release ended-process tracking without emitting synthetic return evidence.
    pub fn end_process(&mut self, process_id: u64) {
        self.active
            .retain(|_, entry| entry.context.process_id != process_id);
    }
}

/// Per-argument memory budget, separate from the whole-envelope transport budget.
pub const MAX_ARGUMENT_BUFFER_BYTES: usize = 1024;

/// Explicit pointer-argument snapshot; unavailable/redacted states retain no bytes.
/// Requested length uses lossless hexadecimal text, not a JavaScript number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ArgumentBuffer {
    Captured {
        requested_length: HexAddress,
        captured_length: u32,
        bytes_hex: String,
        truncated: bool,
    },
    Unavailable {
        requested_length: HexAddress,
        reason: String,
    },
    Redacted {
        requested_length: HexAddress,
        policy: String,
    },
}

impl ArgumentBuffer {
    /// Validate exact retained length and truncation without reading memory.
    pub fn validate(&self) -> Result<(), TraceError> {
        match self {
            Self::Captured {
                requested_length,
                captured_length,
                bytes_hex,
                truncated,
            } => {
                let count = *captured_length as usize;
                if count > MAX_ARGUMENT_BUFFER_BYTES
                    || bytes_hex.len() != count * 2
                    || !bytes_hex.bytes().all(|byte| byte.is_ascii_hexdigit())
                    || requested_length.0 < u64::from(*captured_length)
                    || *truncated != (requested_length.0 > u64::from(*captured_length))
                {
                    return Err(invalid("inconsistent or oversized argument buffer"));
                }
                Ok(())
            }
            Self::Unavailable { reason, .. } => validate_label(reason),
            Self::Redacted { policy, .. } => validate_label(policy),
        }
    }
}

/// Interpretation declared by the hook's capture plan, not inferred from bits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScalarKind {
    Unsigned,
    Pointer,
}

/// A captured native value is serialized as hexadecimal text even above 2^53.
/// Missing and redacted values cannot accidentally carry substitute zero bits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScalarCapture {
    Captured { value: HexAddress },
    Unavailable { reason: String },
    Redacted { policy: String },
}

/// A scalar's declared width remains available when its value was not captured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallScalar {
    pub kind: ScalarKind,
    pub width_bits: u8,
    pub capture: ScalarCapture,
}

impl CallScalar {
    /// Check ABI width and value fit without truncation or numeric coercion.
    /// Pointer width is explicit session context, never inferred from the host.
    pub fn validate(&self, pointer_width_bits: u8) -> Result<(), TraceError> {
        if !matches!(pointer_width_bits, 32 | 64)
            || !matches!(self.width_bits, 8 | 16 | 32 | 64)
            || (self.kind == ScalarKind::Pointer && self.width_bits != pointer_width_bits)
        {
            return Err(invalid("invalid scalar or pointer width"));
        }
        match &self.capture {
            ScalarCapture::Captured { value }
                if self.width_bits < 64 && value.0 >= (1_u64 << self.width_bits) =>
            {
                Err(invalid("scalar value exceeds its declared width"))
            }
            ScalarCapture::Unavailable { reason } => validate_label(reason),
            ScalarCapture::Redacted { policy } => validate_label(policy),
            ScalarCapture::Captured { .. } => Ok(()),
        }
    }
}

/// One explicitly selected zero-based ABI slot; not a claim about total arity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallArgument {
    pub index: u8,
    pub scalar: CallScalar,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffer: Option<ArgumentBuffer>,
}

/// A capture plan and its values. Every selected slot is represented, including
/// unavailable/redacted slots. Omitted slots were not selected, not read as zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallArguments {
    pub plan_id: String,
    pub pointer_width_bits: u8,
    pub selected: Vec<CallArgument>,
}

impl CallArguments {
    /// Validate bounded, strictly ordered argument selection and each raw value.
    pub fn validate(&self) -> Result<(), TraceError> {
        validate_label(&self.plan_id)?;
        if !matches!(self.pointer_width_bits, 32 | 64)
            || self.selected.len() > MAX_SELECTED_ARGUMENTS
        {
            return Err(invalid("invalid argument count or pointer width"));
        }
        let mut previous = None;
        for argument in &self.selected {
            if argument.index >= MAX_SELECTED_ARGUMENTS as u8
                || previous.is_some_and(|index| argument.index <= index)
            {
                return Err(invalid(
                    "argument indices must be unique, ordered, and below eight",
                ));
            }
            argument.scalar.validate(self.pointer_width_bits)?;
            if let Some(buffer) = &argument.buffer {
                buffer.validate()?;
                if argument.scalar.kind != ScalarKind::Pointer {
                    return Err(invalid("buffer snapshots require a pointer argument"));
                }
                if let ArgumentBuffer::Captured {
                    captured_length, ..
                } = buffer
                {
                    match &argument.scalar.capture {
                        ScalarCapture::Captured { value }
                            if value.0 != 0 || *captured_length == 0 => {}
                        _ => {
                            return Err(invalid(
                                "captured bytes require an available non-null pointer",
                            ))
                        }
                    }
                }
            }
            previous = Some(argument.index);
        }
        Ok(())
    }
}

fn validate_label(value: &str) -> Result<(), TraceError> {
    if value.trim().is_empty() || value.len() > 256 {
        Err(invalid("capture labels must contain 1..=256 UTF-8 bytes"))
    } else {
        Ok(())
    }
}

fn invalid(message: &str) -> TraceError {
    TraceError::Integrity(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(sequence: u64) -> CallObservation {
        let module = crate::ModuleInfo {
            module_id: "fixture".into(),
            name: "fixture".into(),
            path: "/fixture".into(),
            base_address: HexAddress(0x1000),
            size: 4096,
            sha256: None,
        };
        CallObservation {
            schema_version: crate::TRACE_SCHEMA_VERSION,
            event_id: crate::EventId(format!("event:run:{sequence}")),
            evidence_id: crate::EvidenceId(format!("evidence:run:{sequence}:call-enter")),
            run_id: "run".into(),
            sequence,
            observed_at: "now".into(),
            source: crate::ObservationSource {
                backend: "test".into(),
                agent_version: "1".into(),
                protocol_version: crate::COLLECTOR_PROTOCOL_VERSION,
            },
            context: CallContext {
                process_id: 42,
                thread_id: 7,
                hook_name: "consume".into(),
                abi: "sysv64".into(),
                pointer_width_bits: 64,
                runtime_address: HexAddress(0x1010),
                location: crate::AddressNormalizer::normalize_in_module(
                    &module,
                    HexAddress(0x1010),
                ),
                module,
            },
            data: Box::new(CallPhase::Enter {
                arguments: CallArguments {
                    plan_id: "consume-v1".into(),
                    pointer_width_bits: 64,
                    selected: vec![],
                },
                call_stack: None,
            }),
        }
    }

    fn returned(entry: &CallObservation, sequence: u64) -> CallObservation {
        let mut value = entry.clone();
        value.sequence = sequence;
        value.event_id = crate::EventId(format!("event:run:{sequence}"));
        value.evidence_id = crate::EvidenceId(format!("evidence:run:{sequence}:call-return"));
        value.data = Box::new(CallPhase::Return {
            entry_evidence_id: entry.evidence_id.clone(),
            value: scalar(42, 32),
        });
        value
    }

    #[test]
    fn call_linkage_rejects_orphans_duplicates_and_mismatches_without_poisoning_state() {
        let entry = entry(1);
        let result = returned(&entry, 2);
        let mut tracker = CallTracker::default();
        assert!(tracker.accept(&result).is_err());
        tracker.accept(&entry).unwrap();
        let mut wrong = result.clone();
        wrong.context.thread_id += 1;
        assert!(tracker.accept(&wrong).is_err());
        assert_eq!(tracker.pending_count(), 1);
        tracker.accept(&result).unwrap();
        assert_eq!(tracker.pending_count(), 0);
        assert!(tracker.accept(&result).is_err());
        assert_eq!(
            serde_json::from_str::<CallObservation>(&serde_json::to_string(&result).unwrap())
                .unwrap(),
            result
        );
    }

    #[test]
    fn recursive_entries_remain_distinct_and_missing_returns_stay_missing() {
        let first = entry(1);
        let second = entry(2);
        let mut tracker = CallTracker::default();
        tracker.accept(&first).unwrap();
        tracker.accept(&second).unwrap();
        tracker.accept(&returned(&second, 3)).unwrap();
        assert_eq!(tracker.pending_count(), 1);
        tracker.end_process(99);
        assert_eq!(tracker.pending_count(), 1);
        tracker.end_process(42);
        assert_eq!(tracker.pending_count(), 0);
        assert!(tracker.accept(&returned(&first, 4)).is_err());
    }

    fn scalar(value: u64, width_bits: u8) -> CallScalar {
        CallScalar {
            kind: ScalarKind::Unsigned,
            width_bits,
            capture: ScalarCapture::Captured {
                value: HexAddress(value),
            },
        }
    }

    #[test]
    fn argument_buffers_enforce_bounds_and_exact_metadata() {
        let valid = ArgumentBuffer::Captured {
            requested_length: HexAddress(u64::MAX),
            captured_length: 1024,
            bytes_hex: "ab".repeat(1024),
            truncated: true,
        };
        valid.validate().unwrap();
        let json = serde_json::to_string(&valid).unwrap();
        assert_eq!(
            serde_json::from_str::<ArgumentBuffer>(&json).unwrap(),
            valid
        );
        for (requested, count, hex, truncated) in [
            (1, 2, "abcd".into(), false),
            (2, 2, "ab".into(), false),
            (2, 2, "zzzz".into(), false),
            (2, 2, "abcd".into(), true),
            (1025, 1025, "ab".repeat(1025), false),
        ] {
            assert!(ArgumentBuffer::Captured {
                requested_length: HexAddress(requested),
                captured_length: count,
                bytes_hex: hex,
                truncated
            }
            .validate()
            .is_err());
        }
    }

    #[test]
    fn captured_buffers_cannot_hide_an_unavailable_pointer() {
        let mut arguments = CallArguments {
            plan_id: "consume-v1".into(),
            pointer_width_bits: 64,
            selected: vec![CallArgument {
                index: 0,
                scalar: scalar(0, 64),
                buffer: Some(ArgumentBuffer::Captured {
                    requested_length: HexAddress(1),
                    captured_length: 1,
                    bytes_hex: "ab".into(),
                    truncated: false,
                }),
            }],
        };
        assert!(arguments.validate().is_err());
        arguments.selected[0].scalar.kind = ScalarKind::Pointer;
        assert!(arguments.validate().is_err());
        arguments.selected[0].scalar.capture = ScalarCapture::Captured {
            value: HexAddress(0x1000),
        };
        arguments.validate().unwrap();
        arguments.selected[0].scalar.capture = ScalarCapture::Unavailable {
            reason: "missing".into(),
        };
        assert!(arguments.validate().is_err());
        arguments.selected[0].buffer = Some(ArgumentBuffer::Unavailable {
            requested_length: HexAddress(1),
            reason: "not read".into(),
        });
        arguments.validate().unwrap();
        assert!(serde_json::from_str::<ArgumentBuffer>(
            r#"{"status":"redacted","requested_length":"0x1","policy":"private","bytes_hex":"ab"}"#
        )
        .is_err());
    }

    #[test]
    fn redacted_argument_buffer_round_trips_without_bytes_and_replays() {
        use crate::{RunManifest, TraceBundle, TraceBundleWriter, TraceRecord};

        let mut entered = entry(1);
        let CallPhase::Enter { arguments, .. } = entered.data.as_mut() else {
            panic!("entry fixture must have enter data");
        };
        arguments.selected = vec![CallArgument {
            index: 0,
            scalar: CallScalar {
                kind: ScalarKind::Pointer,
                width_bits: 64,
                capture: ScalarCapture::Captured {
                    value: HexAddress(0x2000),
                },
            },
            buffer: Some(ArgumentBuffer::Redacted {
                requested_length: HexAddress(4),
                policy: "selected-call-input-buffer-v1".into(),
            }),
        }];
        entered.validate().unwrap();

        let encoded = serde_json::to_string(&entered).unwrap();
        assert!(encoded.contains("\"status\":\"redacted\""));
        assert!(!encoded.contains("bytes_hex"));
        assert_eq!(
            serde_json::from_str::<CallObservation>(&encoded).unwrap(),
            entered
        );

        let path = std::env::temp_dir().join(format!(
            "tw-redacted-call-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut writer = TraceBundleWriter::create(&path).unwrap();
        writer
            .append(&TraceRecord::CallObservation(Box::new(entered.clone())))
            .unwrap();
        writer
            .finish(RunManifest::new(
                "run".into(),
                "now".into(),
                "/fixture".into(),
                "hash".into(),
            ))
            .unwrap();
        let bundle = TraceBundle::load(&path).unwrap();
        assert_eq!(
            bundle.records,
            vec![TraceRecord::CallObservation(Box::new(entered))]
        );
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn bundles_preserve_calls_and_reject_invalid_linkage() {
        use crate::{RunManifest, TraceBundle, TraceBundleWriter, TraceRecord};
        for include_return in [false, true] {
            let path = std::env::temp_dir().join(format!(
                "tw-calls-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let entered = entry(1);
            let returned = returned(&entered, 2);
            let enter_record = TraceRecord::CallObservation(Box::new(entered.clone()));
            let return_record = TraceRecord::CallObservation(Box::new(returned.clone()));
            let mut writer = TraceBundleWriter::create(&path).unwrap();
            assert!(writer.append(&return_record).is_err());
            writer.append(&enter_record).unwrap();
            let mut wrong = returned.clone();
            wrong.context.thread_id += 1;
            assert!(writer
                .append(&TraceRecord::CallObservation(Box::new(wrong)))
                .is_err());
            let mut expected = vec![enter_record];
            if include_return {
                writer.append(&return_record).unwrap();
                assert!(writer.append(&return_record).is_err());
                expected.push(return_record);
            }
            writer
                .finish(RunManifest::new(
                    "run".into(),
                    "now".into(),
                    "/fixture".into(),
                    "hash".into(),
                ))
                .unwrap();
            let bundle = TraceBundle::load(&path).unwrap();
            assert_eq!(bundle.records, expected);
            assert_eq!(bundle.manifest.observation_count, expected.len() as u64);
            assert_eq!(bundle.manifest.modules, vec![entered.context.module]);
            assert_eq!(
                bundle.ghidra_export().call_observations.len(),
                expected.len()
            );
            if include_return {
                let mut reordered = bundle.records.clone();
                reordered.reverse();
                assert!(crate::validate_bundle_integrity(&bundle.manifest, &reordered).is_err());
            }
            std::fs::remove_dir_all(path).unwrap();
        }
    }

    #[test]
    fn tracking_exhaustion_and_process_cleanup_preserve_other_calls() {
        let mut tracker = CallTracker::default();
        for sequence in 1..=4096 {
            let mut observation = entry(sequence);
            observation.context.process_id = if sequence == 1 { 43 } else { 42 };
            tracker.accept(&observation).unwrap();
        }
        assert_eq!(tracker.pending_count(), 4096);
        assert!(tracker.accept(&entry(4097)).is_err());
        assert_eq!(tracker.pending_count(), 4096);
        let mut retained = entry(1);
        retained.context.process_id = 43;
        // Returning at the rejected sequence is valid; rejection did not advance it.
        tracker.accept(&returned(&retained, 4097)).unwrap();
        tracker.accept(&entry(4098)).unwrap();
        tracker.end_process(43);
        assert_eq!(tracker.pending_count(), 4096);
        tracker.end_process(42);
        assert_eq!(tracker.pending_count(), 0);
        assert!(tracker.accept(&returned(&entry(4098), 4099)).is_err());
        tracker.accept(&entry(4099)).unwrap();
    }

    #[test]
    fn call_graph_links_only_valid_phases_and_cites_both() {
        use crate::{derive_deterministic_correlations, GraphNodeRef, TraceRecord};
        let entered = entry(1);
        let returned = returned(&entered, 2);
        let records = vec![
            TraceRecord::CallObservation(Box::new(entered.clone())),
            TraceRecord::CallObservation(Box::new(returned.clone())),
        ];
        let edges = derive_deterministic_correlations(&records);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges, derive_deterministic_correlations(&records));
        assert_eq!(edges[0].relationship, "returned_from_call");
        assert_eq!(
            edges[0].from,
            GraphNodeRef::Evidence(returned.evidence_id.clone())
        );
        assert_eq!(
            edges[0].to,
            GraphNodeRef::Evidence(entered.evidence_id.clone())
        );
        assert_eq!(
            edges[0].evidence_ids,
            vec![entered.evidence_id, returned.evidence_id]
        );
        assert!(derive_deterministic_correlations(&records[..1]).is_empty());
        assert!(derive_deterministic_correlations(&records[1..]).is_empty());
        let mut duplicate = records.clone();
        duplicate.push(records[1].clone());
        assert_eq!(derive_deterministic_correlations(&duplicate), edges);
        let mut mismatched = records;
        if let TraceRecord::CallObservation(value) = &mut mismatched[1] {
            value.context.thread_id += 1;
        }
        assert!(derive_deterministic_correlations(&mismatched).is_empty());
    }

    #[test]
    fn full_width_values_round_trip_without_precision_loss() {
        let value = scalar(u64::MAX, 64);
        value.validate(64).unwrap();
        let json = serde_json::to_string(&value).unwrap();
        assert!(json.contains("\"0xffffffffffffffff\""));
        assert_eq!(serde_json::from_str::<CallScalar>(&json).unwrap(), value);
        assert!(scalar(256, 8).validate(64).is_err());
        assert!(scalar(255, 8).validate(64).is_ok());
    }

    #[test]
    fn null_pointer_is_distinct_from_unavailable_and_redacted() {
        let mut value = scalar(0, 64);
        value.kind = ScalarKind::Pointer;
        value.validate(64).unwrap();
        assert!(value.validate(32).is_err());
        for capture in [
            ScalarCapture::Unavailable {
                reason: "read failed".into(),
            },
            ScalarCapture::Redacted {
                policy: "omit-sensitive-values".into(),
            },
        ] {
            value.capture = capture;
            value.validate(64).unwrap();
            let json = serde_json::to_string(&value).unwrap();
            assert!(!json.contains("\"value\""));
            assert_eq!(serde_json::from_str::<CallScalar>(&json).unwrap(), value);
        }
        assert!(serde_json::from_str::<ScalarCapture>(
            r#"{"status":"unavailable","reason":"missing","value":"0x0"}"#
        )
        .is_err());
    }

    #[test]
    fn argument_plans_reject_duplicates_excess_slots_and_invalid_widths() {
        let mut arguments = CallArguments {
            plan_id: "fixture-consume-v1".into(),
            pointer_width_bits: 64,
            selected: vec![CallArgument {
                index: 0,
                scalar: scalar(42, 32),
                buffer: None,
            }],
        };
        arguments.validate().unwrap();
        arguments.selected.push(arguments.selected[0].clone());
        assert!(arguments.validate().is_err());
        arguments.selected.pop();
        arguments.selected[0].index = 8;
        assert!(arguments.validate().is_err());
        arguments.selected.clear();
        arguments.pointer_width_bits = 16;
        assert!(arguments.validate().is_err());
    }

    #[test]
    fn unavailable_reasons_are_bounded_by_utf8_bytes() {
        let mut value = scalar(0, 64);
        for reason in [" ".into(), "é".repeat(129)] {
            value.capture = ScalarCapture::Unavailable { reason };
            assert!(value.validate(64).is_err());
        }
    }
}
