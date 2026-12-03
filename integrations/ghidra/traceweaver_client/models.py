"""Immutable bounded wire models exposed by the analyst client."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Optional, Tuple, Union

from .errors import AnalystProtocolError, InvalidEvidenceFilters, InvalidRva


EVIDENCE_RECORD_KINDS = frozenset(
    {
        "observation",
        "memory_observation",
        "call_enter",
        "call_return",
        "dynamic_resolution_observation",
        "permission_transition_observation",
        "file_activity_observation",
        "registry_write_observation",
        "network_activity_observation",
        "process_activity_observation",
    }
)
SOURCE_STATES = frozenset({"active", "finalized"})


@dataclass(frozen=True)
class AnalystBudgets:
    max_request_frame_bytes: int
    max_response_frame_bytes: int
    max_metadata_bytes: int
    max_diagnostic_bytes: int
    max_filter_bytes: int
    max_continuation_bytes: int
    default_page_items: int
    max_page_items: int
    max_connections: int
    max_requests_per_connection: int
    deadline_seconds: int
    continuation: str


@dataclass(frozen=True)
class AnalystHandshake:
    version: int
    role: str
    hub_id: str
    product_version: str
    budgets: AnalystBudgets


@dataclass(frozen=True)
class AnalystModule:
    sha256: str
    label: str


@dataclass(frozen=True)
class AnalystRunSummary:
    node_id: str
    run_id: str
    module_sha256: Optional[str]
    module_label: Optional[str]
    created_at_unix: int
    outcome: Optional[str]
    accepted_evidence: bool
    completed: bool
    committed: bool
    live: bool
    final_sequence: Optional[int]
    content_identity: Optional[str]
    observed_module_count: int

    def _comparison_projection(self) -> Tuple[Any, ...]:
        """Return ordered summary fields, intentionally excluding module context."""
        return (
            self.node_id,
            self.run_id,
            self.created_at_unix,
            self.outcome,
            self.accepted_evidence,
            self.completed,
            self.committed,
            self.live,
            self.final_sequence,
            self.content_identity,
            self.observed_module_count,
        )


RUN_LIVE = "live"
RUN_TERMINAL_UNPUBLISHED = "terminal_unpublished"
RUN_FINALIZED_COMMITTED = "finalized_committed"
RUN_INACTIVE_UNPUBLISHED = "inactive_unpublished"


@dataclass(frozen=True)
class AnalystRunState:
    """One immutable Run summary plus its operation-specific change hint."""

    snapshot: str
    summary: AnalystRunSummary

    def __post_init__(self) -> None:
        if not isinstance(self.snapshot, str) or re.fullmatch(r"[0-9a-f]{64}", self.snapshot) is None:
            raise AnalystProtocolError("Run-state snapshot is not a canonical SHA-256", code="invalid_response")
        if not isinstance(self.summary, AnalystRunSummary):
            raise AnalystProtocolError("Run-state summary has an invalid type", code="invalid_response")

    @property
    def lifecycle(self) -> str:
        if self.summary.committed:
            return RUN_FINALIZED_COMMITTED
        if self.summary.outcome is not None:
            return RUN_TERMINAL_UNPUBLISHED
        if self.summary.live:
            return RUN_LIVE
        return RUN_INACTIVE_UNPUBLISHED


MAX_U64 = (1 << 64) - 1
MAX_EVIDENCE_RANGE_WIDTH = 16 * 1024 * 1024


@dataclass(frozen=True)
class EvidenceFilters:
    """Optional exact evidence predicates, combined by AND."""

    record_kind: Optional[str] = None
    process_id: Optional[int] = None
    thread_id: Optional[int] = None

    def __post_init__(self) -> None:
        if self.record_kind is not None and (
            not isinstance(self.record_kind, str) or self.record_kind not in EVIDENCE_RECORD_KINDS
        ):
            raise InvalidEvidenceFilters("record kind filter is unsupported", code="invalid_filter")
        for name in ("process_id", "thread_id"):
            value = getattr(self, name)
            if value is not None and (
                isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > MAX_U64
            ):
                raise InvalidEvidenceFilters("%s filter is outside the unsigned 64-bit range" % name, code="invalid_filter")

    @property
    def empty(self) -> bool:
        return self.record_kind is None and self.process_id is None and self.thread_id is None

    def to_wire(self) -> dict[str, object]:
        result: dict[str, object] = {}
        if self.record_kind is not None:
            result["record_kind"] = self.record_kind
        if self.process_id is not None:
            result["process_id"] = self.process_id
        if self.thread_id is not None:
            result["thread_id"] = self.thread_id
        return result


def normalize_evidence_filters(value: object) -> Optional[EvidenceFilters]:
    if value is None:
        return None
    if not isinstance(value, EvidenceFilters):
        raise InvalidEvidenceFilters("evidence filters must use the immutable typed model", code="invalid_filter")
    return None if value.empty else value


def validate_source_state(value: object) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str) or value not in SOURCE_STATES:
        raise InvalidEvidenceFilters("Run source-state filter is unsupported", code="invalid_filter")
    return value


def _rva_value(value: object, field: str) -> int:
    if isinstance(value, bool):
        raise InvalidRva("%s must be an unsigned RVA" % field, code="invalid_range")
    if isinstance(value, int):
        numeric = value
    elif isinstance(value, str):
        if not value.startswith("0x") or len(value) <= 2 or len(value) > 18:
            raise InvalidRva("%s is not a bounded hexadecimal RVA" % field, code="invalid_range")
        if any(character not in "0123456789abcdefABCDEF" for character in value[2:]):
            raise InvalidRva("%s is not a bounded hexadecimal RVA" % field, code="invalid_range")
        try:
            numeric = int(value[2:], 16)
        except ValueError as error:
            raise InvalidRva("%s is not a bounded hexadecimal RVA" % field, code="invalid_range") from error
    else:
        raise InvalidRva("%s must be an unsigned RVA" % field, code="invalid_range")
    if numeric < 0 or numeric > MAX_U64:
        raise InvalidRva("%s is outside the unsigned 64-bit range" % field, code="invalid_range")
    return numeric


@dataclass(frozen=True)
class EvidencePointQuery:
    """One exact unsigned RVA point query."""

    rva: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "rva", _rva_value(self.rva, "point RVA"))

    @property
    def kind(self) -> str:
        return "point"

    def to_wire(self) -> dict[str, str]:
        return {"kind": self.kind, "rva": "0x%x" % self.rva}


@dataclass(frozen=True)
class EvidenceRangeQuery:
    """One non-empty unsigned half-open RVA range query."""

    start_rva: int
    end_rva_exclusive: int

    def __post_init__(self) -> None:
        start = _rva_value(self.start_rva, "range start RVA")
        end = _rva_value(self.end_rva_exclusive, "range end RVA")
        if end <= start or end - start > MAX_EVIDENCE_RANGE_WIDTH:
            raise InvalidRva("RVA range is empty or exceeds its bound", code="invalid_range")
        object.__setattr__(self, "start_rva", start)
        object.__setattr__(self, "end_rva_exclusive", end)

    @property
    def kind(self) -> str:
        return "range"

    def to_wire(self) -> dict[str, str]:
        return {
            "kind": self.kind,
            "start_rva": "0x%x" % self.start_rva,
            "end_rva_exclusive": "0x%x" % self.end_rva_exclusive,
        }


EvidenceRvaQuery = Union[EvidencePointQuery, EvidenceRangeQuery]


@dataclass(frozen=True)
class AnalystEvidenceSource:
    """Validated collector provenance without payload or path data."""

    backend: str
    agent_version: str
    protocol_version: int


@dataclass(frozen=True)
class AnalystEvidenceItem:
    """Safe evidence projection returned by an exact point/range query."""

    append_index: int
    sequence: int
    observed_at: str
    event_id: str
    evidence_id: str
    record_kind: str
    relation: str
    module_id: str
    module_sha256: str
    runtime_address: str
    rva: str
    source: AnalystEvidenceSource
    process_id: Optional[int]
    thread_id: Optional[int]


@dataclass(frozen=True)
class AnalystCapabilityDeclaration:
    """Historical Node capability status without private detail text."""

    name: str
    status: str


@dataclass(frozen=True)
class CapturePlanLimits:
    """One requested or effective M8 four-field capture budget."""

    string_bytes: int
    memory_bytes: int
    stack_frames: int
    timeout_seconds: int


@dataclass(frozen=True)
class CaptureFeatureTruth:
    """One accepted feature fact, separate from its historical declaration."""

    name: str
    requested: bool
    declaration: Optional[str]
    sensor_supported: bool
    available: bool
    enabled: bool
    reason: Optional[str]


@dataclass(frozen=True)
class CaptureLayerTruth:
    """One accepted M8 planning layer and its existing reason, if unavailable."""

    layer: str
    available: bool
    reason: Optional[str]


@dataclass(frozen=True)
class AnalystCaptureSummary:
    """Immutable, context-bound projection of an accepted M8 capture plan."""

    schema_version: int
    node_id: str
    run_id: str
    module_sha256: str
    module_id: str
    snapshot: str
    content_identity: Optional[str]
    assignment_fingerprint: str
    plan_source: str
    plan_available: bool
    plan_unavailable_reason: Optional[str]
    plan_sha256: Optional[str]
    requested_capabilities: Tuple[str, ...]
    declaration_snapshot_available: bool
    declared_capture_capabilities: Tuple[AnalystCapabilityDeclaration, ...]
    declared_environment_capabilities: Tuple[AnalystCapabilityDeclaration, ...]
    features: Tuple[CaptureFeatureTruth, ...]
    requested_limits: Optional[CapturePlanLimits]
    effective_limits: Optional[CapturePlanLimits]
    budget_profile: Optional[str]
    limits_reduced: Optional[bool]
    adapter_kind: Optional[str]
    adapter_version: Optional[str]
    collector_version: Optional[str]
    collector_sha256: Optional[str]
    runtime_version: Optional[str]
    node_platform: Optional[str]
    node_architecture: Optional[str]
    target_platform: Optional[str]
    target_architecture: Optional[str]
    target_sha256: Optional[str]
    target_mode: Optional[str]
    layers: Tuple[CaptureLayerTruth, ...]
    reasons: Tuple[str, ...]
    sensor_activation_configurable: Optional[bool]
    runtime_hook_readiness_established: Optional[bool]
    execution_ready: Optional[bool]


@dataclass(frozen=True)
class CaptureSummaryResult:
    """One immutable capture summary tied to the selected Run and snapshot."""

    selection: Any
    summary: AnalystRunSummary
    capture_summary: AnalystCaptureSummary
    snapshot: str


@dataclass(frozen=True)
class Continuation:
    """Opaque continuation bound to the query that produced it."""

    token: str
    operation: str
    module_sha256: str
    page_size: int
    snapshot: str
    # Evidence continuations add query binding while preserving the original
    # discovery continuation shape and positional constructor compatibility.
    module_id: Optional[str] = None
    node_id: Optional[str] = None
    run_id: Optional[str] = None
    expected_snapshot: Optional[str] = None
    expected_content_identity: Optional[str] = None
    rva_query: Optional[EvidenceRvaQuery] = None
    # Correlation cursors are bound by the canonical evidence-ID set and the
    # finalized derived snapshot, without retaining a caller-sized ID array.
    evidence_ids_sha256: Optional[str] = None
    expected_derived_snapshot: Optional[str] = None
    # Verified-mapping continuations additionally bind the bounded inventory
    # of immutable CLI-derived mapping sources.
    expected_mapping_snapshot: Optional[str] = None
    # Contract filters are retained with their originating immutable query.
    evidence_filters: Optional[EvidenceFilters] = None
    source_state: Optional[str] = None


@dataclass(frozen=True)
class ModuleSearchResult:
    modules: Tuple[AnalystModule, ...]
    snapshot: str


@dataclass(frozen=True)
class AnalystPage:
    items: Tuple[AnalystRunSummary, ...]
    snapshot: str
    next_continuation: Optional[Continuation]
    source_state: Optional[str] = None


@dataclass(frozen=True)
class EvidencePage:
    """One bounded evidence page tied to one evidence snapshot.

    When filters are present, an empty page means no observations matched those
    exact predicates in the requested RVA scope; it does not establish that the
    scope contains no evidence of other kinds or identities.
    """

    items: Tuple[AnalystEvidenceItem, ...]
    snapshot: str
    summary: AnalystRunSummary
    next_continuation: Optional[Continuation]
    evidence_filters: Optional[EvidenceFilters] = None


@dataclass(frozen=True)
class AnalystCorrelationEndpoint:
    """A typed directed graph endpoint with only independently known module facts."""

    kind: str
    id: str
    module_id: Optional[str] = None
    module_sha256: Optional[str] = None
    rva: Optional[str] = None


@dataclass(frozen=True)
class AnalystCorrelationSource:
    """Actual deterministic-rule provenance; no inferred confidence field."""

    kind: str
    rule_id: str
    rule_version: str


@dataclass(frozen=True)
class AnalystCorrelation:
    """One directed, deterministic edge cited by exact Run evidence IDs."""

    schema_version: int
    correlation_id: str
    run_id: str
    relationship: str
    from_endpoint: AnalystCorrelationEndpoint
    to_endpoint: AnalystCorrelationEndpoint
    method: str
    source: AnalystCorrelationSource
    evidence_ids: Tuple[str, ...]


@dataclass(frozen=True)
class CorrelationPage:
    """One bounded page of derived correlations for one exact evidence-ID set."""

    items: Tuple[AnalystCorrelation, ...]
    snapshot: str
    derived_snapshot: str
    summary: AnalystRunSummary
    evidence_ids_sha256: str
    next_continuation: Optional[Continuation]


@dataclass(frozen=True)
class AnalystVerifiedMapping:
    """Sanitized exact-SHA static mapping fact tied to runtime evidence."""

    schema_version: int
    mapping_id: str
    run_id: str
    evidence_id: str
    mapping_evidence_id: str
    module_id: str
    module_sha256: str
    rva: str
    frame_position: Optional[int]
    function_id: str
    mapper_backend: str
    mapper_version: str
    verification_basis: str
    source_content_identity: str


@dataclass(frozen=True)
class VerifiedMappingsPage:
    """One page from a finalized mapping inventory snapshot."""

    items: Tuple[AnalystVerifiedMapping, ...]
    snapshot: str
    mapping_snapshot: str
    summary: AnalystRunSummary
    next_continuation: Optional[Continuation]


@dataclass(frozen=True)
class AnalystDerivationSource:
    """Stored authorship metadata; never an observation or lifecycle claim."""

    kind: str
    identifier: Optional[str] = None
    rule_id: Optional[str] = None
    rule_version: Optional[str] = None
    heuristic_id: Optional[str] = None
    heuristic_version: Optional[str] = None
    provider: Optional[str] = None
    model: Optional[str] = None


@dataclass(frozen=True)
class AnalystEvidenceReference:
    """One persisted citation with bounded existing-projector metadata."""

    evidence_id: str
    kind: str
    resolution: str
    evidence_items: Tuple[AnalystEvidenceItem, ...]
    verified_mappings: Tuple[AnalystVerifiedMapping, ...]


@dataclass(frozen=True)
class FindingItem:
    """Stored Finding fields, including its explicitly supplied severity label."""

    schema_version: int
    finding_id: str
    run_id: str
    claim: str
    severity: str
    created_at: str
    source: AnalystDerivationSource
    evidence_ids: Tuple[str, ...]
    evidence_references: Tuple[AnalystEvidenceReference, ...]
    reference_completeness: str
    source_content_identity: str


@dataclass(frozen=True)
class HypothesisItem:
    """Stored provisional interpretation; no unpersisted lifecycle is implied."""

    schema_version: int
    hypothesis_id: str
    run_id: str
    claim: str
    created_at: str
    source: AnalystDerivationSource
    evidence_ids: Tuple[str, ...]
    evidence_references: Tuple[AnalystEvidenceReference, ...]
    reference_completeness: str
    source_content_identity: str


@dataclass(frozen=True)
class FindingPage:
    """Bounded immutable Finding projection tied to the exact selected Run."""

    selection: Any
    items: Tuple[FindingItem, ...]
    snapshot: str
    derived_snapshot: str
    summary: AnalystRunSummary
    next_continuation: Optional[Continuation]

    @property
    def references_complete(self) -> bool:
        return all(item.reference_completeness == "complete" for item in self.items)


@dataclass(frozen=True)
class HypothesisPage:
    """Bounded immutable Hypothesis projection tied to the exact selected Run."""

    selection: Any
    items: Tuple[HypothesisItem, ...]
    snapshot: str
    derived_snapshot: str
    summary: AnalystRunSummary
    next_continuation: Optional[Continuation]

    @property
    def references_complete(self) -> bool:
        return all(item.reference_completeness == "complete" for item in self.items)
