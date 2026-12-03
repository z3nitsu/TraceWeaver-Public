"""Bounded, reversible, explicitly owned Ghidra evidence annotations."""

from __future__ import annotations

import hashlib
import json
import math
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, Optional, Tuple

from .annotation_adapter import GhidraAnnotationAdapter
from .discovery import BinaryRunSelection
from .errors import AnnotationBudgetExceeded, AnnotationConflict, AnnotationError, AnalystClientError
from .ghidra_adapter import GhidraProgramAdapter
from .client import EVIDENCE_RECORD_KINDS, MAX_PAGE_ITEMS
from .navigation import (
    MAX_FUNCTION_RANGES,
    MAX_FUNCTION_WIDTH,
    MAX_NAVIGATION_PAGES,
    MAX_NAVIGATION_RESULTS,
    MAX_NAVIGATION_SECONDS,
    EvidenceNavigationResult,
    ProgramLayout,
    StaticAddressRange,
    map_evidence_item,
    query_address,
    query_function,
)
from .program_adapter import canonical_sha256

BOOKMARK_TYPE = "Analysis"
BOOKMARK_CATEGORY_PREFIX = "TraceWeaver:Managed:v1:"
LEDGER_MAP_PREFIX = "TraceWeaver.AnnotationLedger.v1."
LEDGER_VERSION = 1
MAX_ANNOTATION_LOCATIONS = 256
MAX_ANNOTATION_REFERENCES = 1024
MAX_DISPLAY_REFERENCES = 16
MAX_BOOKMARK_TEXT_BYTES = 4 * 1024
MAX_LEDGER_ENTRIES = 4096
MAX_LEDGER_VALUE_BYTES = 16 * 1024
MAX_LEDGER_TOTAL_BYTES = 2 * 1024 * 1024
MAX_ANNOTATION_SECONDS = 32.0
MAX_U64 = (1 << 64) - 1
MAX_ADDRESS_END_EXCLUSIVE = MAX_U64 + 1


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _json_no_duplicates(pairs: Iterable[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _strict_u64(value: Any, field: str, *, allow_end: bool = False) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise AnnotationConflict("owned annotation %s is invalid" % field, code="annotation_conflict")
    maximum = MAX_ADDRESS_END_EXCLUSIVE if allow_end else MAX_U64
    if value < 0 or value > maximum:
        raise AnnotationConflict("owned annotation %s is outside its bound" % field, code="annotation_conflict")
    return value


def _strict_bool(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise AnnotationConflict("owned annotation %s is invalid" % field, code="annotation_conflict")
    return value


def _stable_run_context(selection: BinaryRunSelection, layout: Any) -> "AnnotationContext":
    if not isinstance(selection, BinaryRunSelection):
        raise AnnotationError("annotation requires an explicit Run selection", code="annotation_scope")
    if layout.sha256 != selection.binary_sha256:
        raise AnnotationError("current program SHA does not match selected Run", code="annotation_stale")
    return AnnotationContext(
        hub_id=selection.hub_id,
        node_id=selection.node_id,
        run_id=selection.run_id,
        module_sha256=selection.binary_sha256,
        program_id=layout.instance_id,
        program_sha256=layout.sha256,
        address_space=layout.address_space_name,
    )


@dataclass(frozen=True)
class AnnotationContext:
    """Stable Run/module/local-program identity; excludes snapshot and source hint."""

    hub_id: str
    node_id: str
    run_id: str
    module_sha256: str
    program_id: int
    program_sha256: str
    address_space: str

    def __post_init__(self) -> None:
        for name in ("hub_id", "node_id", "run_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value or len(value) > 256:
                raise AnnotationError("annotation context identifier is invalid", code="annotation_scope")
            if value in {".", ".."} or any(
                not (character.isascii() and (character.isalnum() or character in "-_.")) for character in value
            ):
                raise AnnotationError("annotation context identifier is invalid", code="annotation_scope")
        if canonical_sha256(self.module_sha256) != self.module_sha256 or self.program_sha256 != self.module_sha256:
            raise AnnotationError("annotation context SHA is invalid", code="annotation_stale")
        if (
            isinstance(self.program_id, bool)
            or not isinstance(self.program_id, int)
            or not -(1 << 63) <= self.program_id < (1 << 63)
        ):
            raise AnnotationError("local program identity is invalid", code="annotation_stale")
        if (
            not isinstance(self.address_space, str)
            or not self.address_space
            or len(self.address_space) > 128
            or any(ord(character) < 0x20 or ord(character) > 0x7E for character in self.address_space)
        ):
            raise AnnotationError("local address-space identity is invalid", code="annotation_stale")

    def to_wire(self) -> Dict[str, Any]:
        return {
            "hub_id": self.hub_id,
            "node_id": self.node_id,
            "run_id": self.run_id,
            "module_sha256": self.module_sha256,
            "program_id": self.program_id,
            "program_sha256": self.program_sha256,
            "address_space": self.address_space,
        }

    @property
    def digest(self) -> str:
        return _sha256(_canonical_json(self.to_wire()).encode("ascii"))

    @property
    def ledger_map_name(self) -> str:
        return LEDGER_MAP_PREFIX + self.digest

    def category(self, rva: int) -> str:
        return BOOKMARK_CATEGORY_PREFIX + self.digest + ":%x" % rva


@dataclass(frozen=True)
class AnnotationLocation:
    """One summary-only exact instruction location and its Run provenance."""

    rva: int
    virtual_address: int
    category: str
    bookmark_text: str
    unique_evidence_count: int
    kind_counts: Tuple[Tuple[str, int], ...]
    refs: Tuple[str, ...]
    refs_omitted: int
    fingerprint: str
    snapshot: str
    content_identity: Optional[str]
    outcome: Optional[str]
    completed: bool
    committed: bool
    live: bool

    def __post_init__(self) -> None:
        _strict_u64(self.rva, "RVA")
        _strict_u64(self.virtual_address, "address")
        if not isinstance(self.category, str) or not self.category.startswith(BOOKMARK_CATEGORY_PREFIX):
            raise AnnotationError("annotation category is invalid", code="annotation_conflict")
        try:
            text_size = len(self.bookmark_text.encode("utf-8", "strict")) if isinstance(self.bookmark_text, str) else None
        except UnicodeEncodeError as error:
            raise AnnotationError("generated bookmark text is not valid UTF-8", code="annotation_conflict") from error
        if text_size is None or text_size > MAX_BOOKMARK_TEXT_BYTES:
            raise AnnotationBudgetExceeded("generated bookmark text exceeds its bound", code="annotation_limit")
        if (
            isinstance(self.unique_evidence_count, bool)
            or not isinstance(self.unique_evidence_count, int)
            or not 0 <= self.unique_evidence_count <= MAX_ANNOTATION_REFERENCES
        ):
            raise AnnotationBudgetExceeded("annotation evidence count exceeds its bound", code="annotation_limit")
        if not isinstance(self.kind_counts, tuple) or len(self.kind_counts) > len(EVIDENCE_RECORD_KINDS):
            raise AnnotationError("annotation kind summary is invalid", code="annotation_conflict")
        prior_kind = ""
        kind_total = 0
        for pair in self.kind_counts:
            if not isinstance(pair, tuple) or len(pair) != 2:
                raise AnnotationError("annotation kind summary is invalid", code="annotation_conflict")
            kind, count = pair
            if (
                not isinstance(kind, str)
                or kind not in EVIDENCE_RECORD_KINDS
                or kind <= prior_kind
                or isinstance(count, bool)
                or not isinstance(count, int)
                or count <= 0
            ):
                raise AnnotationError("annotation kind summary is invalid", code="annotation_conflict")
            prior_kind = kind
            kind_total += count
        if kind_total != self.unique_evidence_count:
            raise AnnotationError("annotation kind counts disagree with evidence total", code="annotation_conflict")
        if not isinstance(self.refs, tuple) or len(self.refs) > MAX_DISPLAY_REFERENCES:
            raise AnnotationError("annotation reference summary exceeds its bound", code="annotation_limit")
        if (
            any(not _is_digest(ref) for ref in self.refs)
            or not isinstance(self.refs_omitted, int)
            or isinstance(self.refs_omitted, bool)
            or not 0 <= self.refs_omitted <= MAX_ANNOTATION_REFERENCES
            or tuple(sorted(set(self.refs))) != self.refs
        ):
            raise AnnotationError("annotation reference summary is invalid", code="annotation_conflict")
        if len(self.refs) + self.refs_omitted != self.unique_evidence_count:
            raise AnnotationError("annotation reference summary is inconsistent", code="annotation_conflict")
        if not _is_digest(self.fingerprint) or canonical_sha256(self.snapshot) != self.snapshot:
            raise AnnotationError("annotation provenance is invalid", code="annotation_conflict")
        if self.content_identity is not None and (
            not isinstance(self.content_identity, str)
            or not self.content_identity.startswith("sha256:")
            or len(self.content_identity) != 71
            or canonical_sha256(self.content_identity[7:]) != self.content_identity[7:]
        ):
            raise AnnotationError("annotation publication identity is invalid", code="annotation_conflict")
        if self.outcome is not None and (
            not isinstance(self.outcome, str)
            or self.outcome not in {"succeeded", "failed", "cancelled", "interrupted"}
        ):
            raise AnnotationError("annotation outcome is invalid", code="annotation_conflict")
        for name in ("completed", "committed", "live"):
            _strict_bool(getattr(self, name), name)


@dataclass(frozen=True)
class AnnotationAction:
    """One fully preflighted create/update/remove operation."""

    kind: str
    rva: int
    old_address_va: Optional[int]
    address_va: int
    expected_ledger_sha256: Optional[str]
    desired: Optional[AnnotationLocation]

    def __post_init__(self) -> None:
        if self.kind not in {"create", "update", "remove"}:
            raise AnnotationError("annotation action kind is invalid", code="annotation_conflict")
        _strict_u64(self.rva, "action RVA")
        _strict_u64(self.address_va, "action address")
        if self.old_address_va is not None:
            _strict_u64(self.old_address_va, "old action address")
        if self.expected_ledger_sha256 is not None and not _is_digest(self.expected_ledger_sha256):
            raise AnnotationError("annotation action ledger proof is invalid", code="annotation_conflict")
        if (self.kind == "create") != (self.old_address_va is None):
            raise AnnotationError("annotation action ownership proof is incomplete", code="annotation_conflict")
        if (self.kind == "remove") != (self.desired is None):
            raise AnnotationError("annotation action payload is inconsistent", code="annotation_conflict")
        if self.kind == "create":
            if self.expected_ledger_sha256 is not None or not isinstance(self.desired, AnnotationLocation):
                raise AnnotationError("create action payload is invalid", code="annotation_conflict")
        elif self.expected_ledger_sha256 is None:
            raise AnnotationError("mutating action has no ownership proof", code="annotation_conflict")
        if self.desired is not None and (self.desired.rva != self.rva or self.desired.virtual_address != self.address_va):
            raise AnnotationError("annotation action location is inconsistent", code="annotation_conflict")


@dataclass(frozen=True)
class AnnotationRefreshPlan:
    """Immutable desired diff; no Ghidra object references or raw evidence."""

    mode: str
    selection: BinaryRunSelection
    context: AnnotationContext
    program: Any
    scope_rva_ranges: Tuple[Tuple[int, int], ...]
    desired: Tuple[AnnotationLocation, ...]
    actions: Tuple[AnnotationAction, ...]
    baseline_digest: str
    source_scope: Optional[EvidenceNavigationResult]
    query_result: Optional[EvidenceNavigationResult]
    prepared_at: float
    page_size: int
    max_pages: int
    max_items: int
    deadline_seconds: float

    @property
    def ledger_map_name(self) -> str:
        return self.context.ledger_map_name

    def __post_init__(self) -> None:
        if self.mode not in {"refresh", "clear"}:
            raise AnnotationError("annotation plan mode is invalid", code="annotation_scope")
        if not isinstance(self.selection, BinaryRunSelection) or not isinstance(self.context, AnnotationContext):
            raise AnnotationError("annotation plan context is invalid", code="annotation_scope")
        if not isinstance(self.program, ProgramLayout):
            raise AnnotationError("annotation plan program layout is invalid", code="annotation_stale")
        if self.program.sha256 != self.context.program_sha256 or self.selection.binary_sha256 != self.context.module_sha256:
            raise AnnotationError("annotation plan SHA binding is invalid", code="annotation_stale")
        if _stable_run_context(self.selection, self.program) != self.context:
            raise AnnotationError("annotation plan Run/program context binding is invalid", code="annotation_scope")
        if not isinstance(self.scope_rva_ranges, tuple) or len(self.scope_rva_ranges) > MAX_FUNCTION_RANGES:
            raise AnnotationError("annotation scope exceeds its range bound", code="annotation_limit")
        for region in self.scope_rva_ranges:
            if (
                not isinstance(region, tuple)
                or len(region) != 2
                or isinstance(region[0], bool)
                or not isinstance(region[0], int)
                or not 0 <= region[0] <= MAX_U64
                or isinstance(region[1], bool)
                or not isinstance(region[1], int)
                or not region[0] < region[1] <= MAX_ADDRESS_END_EXCLUSIVE
            ):
                raise AnnotationError("annotation scope range is invalid", code="annotation_scope")
        if not isinstance(self.desired, tuple) or len(self.desired) > MAX_ANNOTATION_LOCATIONS:
            raise AnnotationBudgetExceeded("annotation location count exceeds its bound", code="annotation_limit")
        if not isinstance(self.actions, tuple) or len(self.actions) > 2 * MAX_ANNOTATION_LOCATIONS:
            raise AnnotationBudgetExceeded("annotation diff exceeds its bound", code="annotation_limit")
        if any(not isinstance(item, AnnotationLocation) for item in self.desired) or any(
            not isinstance(item, AnnotationAction) for item in self.actions
        ):
            raise AnnotationError("annotation plan contains an invalid model", code="annotation_scope")
        if len({item.rva for item in self.desired}) != len(self.desired):
            raise AnnotationError("annotation plan has duplicate desired locations", code="annotation_scope")
        if any(item.category != self.context.category(item.rva) for item in self.desired):
            raise AnnotationError("annotation plan desired location belongs to another Run", code="annotation_scope")
        if any(
            action.desired is not None and action.desired.category != self.context.category(action.rva)
            for action in self.actions
        ):
            raise AnnotationError("annotation plan action belongs to another Run", code="annotation_scope")
        if (
            isinstance(self.page_size, bool)
            or not isinstance(self.page_size, int)
            or not 1 <= self.page_size <= 256
            or isinstance(self.max_pages, bool)
            or not isinstance(self.max_pages, int)
            or not 1 <= self.max_pages <= MAX_NAVIGATION_PAGES
            or isinstance(self.max_items, bool)
            or not isinstance(self.max_items, int)
            or not 1 <= self.max_items <= MAX_NAVIGATION_RESULTS
            or isinstance(self.deadline_seconds, bool)
            or not isinstance(self.deadline_seconds, (int, float))
            or not math.isfinite(float(self.deadline_seconds))
            or not 0 < self.deadline_seconds <= MAX_ANNOTATION_SECONDS
        ):
            raise AnnotationBudgetExceeded("annotation plan query budget is invalid", code="annotation_limit")
        if not _is_digest(self.baseline_digest):
            raise AnnotationError("annotation plan baseline is invalid", code="annotation_stale")
        if self.mode == "refresh" and (not isinstance(self.source_scope, EvidenceNavigationResult) or not isinstance(self.query_result, EvidenceNavigationResult)):
            raise AnnotationError("annotation refresh plan has no complete query provenance", code="annotation_scope")
        if self.mode == "refresh":
            if (
                not _same_selected_run(self.source_scope.selection, self.selection)
                or self.query_result.selection != self.selection
                or self.source_scope.kind != self.query_result.kind
                or self.source_scope.mapping.rva != self.query_result.mapping.rva
                or _scope_rva_ranges(self.source_scope) != self.scope_rva_ranges
                or _scope_rva_ranges(self.query_result) != self.scope_rva_ranges
            ):
                raise AnnotationError("annotation plan query provenance is not bound to its scope", code="annotation_scope")
        if self.mode == "clear" and self.query_result is not None:
            raise AnnotationError("clear plans may not contain a Hub query", code="annotation_scope")
        if self.mode == "clear" and self.source_scope is not None:
            if (
                not isinstance(self.source_scope, EvidenceNavigationResult)
                or not _same_selected_run(self.source_scope.selection, self.selection)
                or _scope_rva_ranges(self.source_scope) != self.scope_rva_ranges
            ):
                raise AnnotationError("clear plan scope is not bound to its selected Run", code="annotation_scope")
        if (
            isinstance(self.prepared_at, bool)
            or not isinstance(self.prepared_at, (int, float))
            or not math.isfinite(float(self.prepared_at))
        ):
            raise AnnotationError("annotation plan timestamp is invalid", code="annotation_stale")


@dataclass(frozen=True)
class AnnotationRefreshReport:
    """Truthful point-in-time summary of one applied local diff."""

    mode: str
    selection: BinaryRunSelection
    created: int
    updated: int
    removed: int
    unchanged: int
    complete: bool = True

    def __post_init__(self) -> None:
        if self.mode not in {"refresh", "clear"} or not isinstance(self.selection, BinaryRunSelection):
            raise AnnotationError("annotation report identity is invalid", code="annotation_scope")
        for count in (self.created, self.updated, self.removed, self.unchanged):
            if isinstance(count, bool) or not isinstance(count, int) or not 0 <= count <= MAX_ANNOTATION_LOCATIONS:
                raise AnnotationError("annotation report count is invalid", code="annotation_limit")
        if self.created + self.updated + self.removed + self.unchanged > 2 * MAX_ANNOTATION_LOCATIONS:
            raise AnnotationError("annotation report exceeds its bound", code="annotation_limit")
        if self.complete is not True:
            raise AnnotationError("partial annotation reports are not exposed", code="annotation_scope")


def _is_digest(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(character in "0123456789abcdef" for character in value)


def _current_program(provider: Callable[[], Any], expected: Any = None) -> Tuple[Any, GhidraProgramAdapter, Any]:
    if not callable(provider):
        raise AnnotationError("a current-program provider is required", code="annotation_stale")
    try:
        program = provider()
    except Exception as error:
        raise AnnotationError("current program could not be obtained", code="annotation_stale") from error
    if program is None:
        raise AnnotationError("current program is unavailable", code="annotation_stale")
    adapter = GhidraProgramAdapter(program)
    layout = adapter.capture_layout()
    if expected is not None and layout != expected:
        raise AnnotationError("current program instance or layout changed", code="annotation_stale")
    return program, adapter, layout


def _same_selected_run(left: BinaryRunSelection, right: BinaryRunSelection) -> bool:
    return (
        left.hub_id == right.hub_id
        and left.node_id == right.node_id
        and left.run_id == right.run_id
        and left.binary_sha256 == right.binary_sha256
    )


def _selection_content_transition(old: BinaryRunSelection, new: BinaryRunSelection) -> None:
    if old.committed and not new.committed:
        raise AnnotationError("selected Run publication regressed", code="annotation_stale")
    if old.committed and new.committed and old.summary.content_identity != new.summary.content_identity:
        raise AnnotationConflict("finalized Run content identity changed", code="annotation_conflict")


def _scope_rva_ranges(result: EvidenceNavigationResult) -> Tuple[Tuple[int, int], ...]:
    if not isinstance(result, EvidenceNavigationResult) or not result.complete:
        raise AnnotationError("annotation requires a complete navigation result", code="annotation_scope")
    if result.kind == "address":
        return ((result.mapping.rva, result.mapping.rva + 1),)
    if result.kind != "function" or not result.ranges or len(result.ranges) > MAX_FUNCTION_RANGES:
        raise AnnotationError("annotation function scope is invalid", code="annotation_scope")
    if sum(region.width for region in result.ranges) > MAX_FUNCTION_WIDTH:
        raise AnnotationBudgetExceeded("annotation function span exceeds its bound", code="annotation_limit")
    ranges = []
    for region in result.ranges:
        if region.start_rva is None or region.end_rva_exclusive is None:
            raise AnnotationError("annotation function range lacks an RVA", code="annotation_scope")
        ranges.append((region.start_rva, region.end_rva_exclusive))
    return tuple(ranges)


def _entry_function(program: Any, ghidra: GhidraProgramAdapter, entry_rva: int) -> Any:
    layout = ghidra.capture_layout()
    mapping = ghidra.map_rva(entry_rva)
    if mapping.virtual_address < layout.image_base_va:
        raise AnnotationError("function entry RVA is not mapped", code="annotation_scope")
    address = ghidra.address_for_offset(mapping.virtual_address)
    try:
        manager = program.getFunctionManager()
        function = manager.getFunctionAt(address)
    except Exception as error:
        raise AnnotationError("current function entry could not be read", code="annotation_host") from error
    if function is None:
        raise AnnotationError("function entry no longer exists", code="annotation_stale")
    return function


def _requery_scope(
    client: Any,
    selection: BinaryRunSelection,
    provider: Callable[[], Any],
    scope: EvidenceNavigationResult,
    *,
    page_size: int,
    max_pages: int,
    max_items: int,
    deadline_seconds: float,
) -> EvidenceNavigationResult:
    if not isinstance(scope, EvidenceNavigationResult) or not scope.complete:
        raise AnnotationError("annotation refresh requires complete navigation provenance", code="annotation_scope")
    if not _same_selected_run(scope.selection, selection):
        raise AnnotationError("refresh selection does not match the scoped Run", code="annotation_scope")
    _selection_content_transition(scope.selection, selection)
    program, ghidra, layout = _current_program(provider)
    if layout.sha256 != selection.binary_sha256:
        raise AnnotationError("current program SHA does not match selected Run", code="annotation_stale")
    try:
        if scope.kind == "address":
            mapped = ghidra.map_rva(scope.mapping.rva)
            if not mapped.navigable:
                raise AnnotationError("exact point is not a defined instruction", code="annotation_scope")
            fresh = query_address(
                client,
                selection,
                provider,
                mapped.virtual_address,
                page_size=page_size,
                max_pages=max_pages,
                max_items=max_items,
                deadline_seconds=deadline_seconds,
            )
        elif scope.kind == "function":
            function = _entry_function(program, ghidra, scope.mapping.rva)
            fresh = query_function(
                client,
                selection,
                provider,
                function,
                page_size=page_size,
                max_pages=max_pages,
                max_items=max_items,
                deadline_seconds=deadline_seconds,
            )
            if not fresh.mapping.navigable:
                raise AnnotationError("function entry is not a defined instruction", code="annotation_scope")
        else:
            raise AnnotationError("navigation result scope kind is unsupported", code="annotation_scope")
    except AnalystClientError as error:
        raise AnnotationError("fresh evidence query failed; no annotations changed", code=error.code) from error
    if fresh.kind != scope.kind or fresh.mapping.rva != scope.mapping.rva:
        raise AnnotationError("fresh navigation scope changed", code="annotation_stale")
    if scope.kind == "function":
        old_rvas = tuple((item.start_rva, item.end_rva_exclusive) for item in scope.ranges)
        new_rvas = tuple((item.start_rva, item.end_rva_exclusive) for item in fresh.ranges)
        if old_rvas != new_rvas:
            raise AnnotationError("function body ranges changed since scope selection", code="annotation_stale")
    return fresh


def _evidence_ref(item: Any) -> str:
    identity = {
        "append_index": item.append_index,
        "sequence": item.sequence,
        "event_id": item.event_id,
        "evidence_id": item.evidence_id,
        "record_kind": item.record_kind,
        "relation": item.relation,
        "rva": item.rva,
    }
    return _sha256(_canonical_json(identity).encode("ascii"))


def _bookmark_payload(
    *,
    hub_id: str,
    node_id: str,
    run_id: str,
    rva: int,
    unique_count: int,
    kind_counts: Tuple[Tuple[str, int], ...],
    refs: Tuple[str, ...],
    refs_omitted: int,
    fingerprint: str,
    outcome: Optional[str],
    completed: bool,
    committed: bool,
    live: bool,
    content_identity: Optional[str],
) -> str:
    status = "FINALIZED" if committed else ("LIVE-UNCOMMITTED" if live else "TERMINAL-UNPUBLISHED" if outcome else "UNPUBLISHED")
    kinds = ",".join("%s:%d" % pair for pair in kind_counts) or "none"
    ref_text = ",".join(refs) or "none"
    if refs_omitted:
        ref_text += ",...(+%d)" % refs_omitted
    result = (
        "TraceWeaver evidence v1 | hub=%s | node=%s | run=%s | rva=0x%x | refs=%d | kinds=%s | ref-hashes=%s | "
        "fingerprint=%s | state=%s | outcome=%s | complete=%s | content=%s"
        % (
            hub_id,
            node_id,
            run_id,
            rva,
            unique_count,
            kinds,
            ref_text,
            fingerprint,
            status,
            outcome or "unknown",
            "yes" if completed else "no",
            content_identity or "uncommitted",
        )
    )
    if len(result.encode("utf-8")) > MAX_BOOKMARK_TEXT_BYTES:
        raise AnnotationBudgetExceeded("generated bookmark text exceeds its bound", code="annotation_limit")
    return result


def _location_for_group(
    result: EvidenceNavigationResult,
    provider: Callable[[], Any],
    first_item: Any,
    refs: Tuple[str, ...],
    kinds: Dict[str, int],
) -> AnnotationLocation:
    target = map_evidence_item(result, first_item, provider)
    if not target.mapping.navigable:
        raise AnnotationError("evidence RVA is not an exact defined instruction", code="annotation_scope")
    summary = result.selection.summary
    context = _stable_run_context(result.selection, result.program)
    full_refs = tuple(sorted(refs))
    kind_counts = tuple(sorted(kinds.items()))
    summary_fingerprint = _sha256(
        _canonical_json(
            {
                "rva": target.mapping.rva,
                "refs": full_refs,
                "kind_counts": kind_counts,
                "unique_evidence_count": len(full_refs),
            }
        ).encode("ascii")
    )
    shown = full_refs[:MAX_DISPLAY_REFERENCES]
    omitted = len(full_refs) - len(shown)
    payload = _bookmark_payload(
        hub_id=context.hub_id,
        node_id=context.node_id,
        run_id=context.run_id,
        rva=target.mapping.rva,
        unique_count=len(full_refs),
        kind_counts=kind_counts,
        refs=shown,
        refs_omitted=omitted,
        fingerprint=summary_fingerprint,
        outcome=summary.outcome,
        completed=summary.completed,
        committed=summary.committed,
        live=summary.live,
        content_identity=summary.content_identity,
    )
    return AnnotationLocation(
        rva=target.mapping.rva,
        virtual_address=target.mapping.virtual_address,
        category=context.category(target.mapping.rva),
        bookmark_text=payload,
        unique_evidence_count=len(full_refs),
        kind_counts=kind_counts,
        refs=shown,
        refs_omitted=omitted,
        fingerprint=summary_fingerprint,
        snapshot=result.selection.snapshot,
        content_identity=summary.content_identity,
        outcome=summary.outcome,
        completed=summary.completed,
        committed=summary.committed,
        live=summary.live,
    )


def _desired_locations(result: EvidenceNavigationResult, provider: Callable[[], Any]) -> Tuple[AnnotationLocation, ...]:
    grouped: Dict[int, Dict[str, Any]] = {}
    total_unique_refs = set()
    for item in result.items:
        rva = int(item.rva, 16)
        group = grouped.setdefault(rva, {"item": item, "refs": set(), "kinds": {}})
        ref = _evidence_ref(item)
        if ref not in group["refs"]:
            group["refs"].add(ref)
            group["kinds"][item.record_kind] = group["kinds"].get(item.record_kind, 0) + 1
            total_unique_refs.add((rva, ref))
    if len(grouped) > MAX_ANNOTATION_LOCATIONS:
        raise AnnotationBudgetExceeded("annotation location count exceeds its bound", code="annotation_limit")
    if len(total_unique_refs) > MAX_ANNOTATION_REFERENCES:
        raise AnnotationBudgetExceeded("annotation reference count exceeds its bound", code="annotation_limit")
    locations = []
    for rva in sorted(grouped):
        group = grouped[rva]
        locations.append(
            _location_for_group(
                result,
                provider,
                group["item"],
                tuple(group["refs"]),
                group["kinds"],
            )
        )
    return tuple(locations)


def _record_for(context: AnnotationContext, layout: Any, location: AnnotationLocation) -> Dict[str, Any]:
    summary = {
        "unique_evidence_count": location.unique_evidence_count,
        "kind_counts": {kind: count for kind, count in location.kind_counts},
        "refs": list(location.refs),
        "refs_omitted": location.refs_omitted,
        "fingerprint": location.fingerprint,
    }
    provenance = {
        "snapshot": location.snapshot,
        "content_identity": location.content_identity,
        "outcome": location.outcome,
        "completed": location.completed,
        "committed": location.committed,
        "live": location.live,
    }
    return {
        "version": LEDGER_VERSION,
        "context": context.to_wire(),
        "context_sha256": context.digest,
        "rva": location.rva,
        "address_va": location.virtual_address,
        "image_base_va": layout.image_base_va,
        "category": location.category,
        "bookmark_type": BOOKMARK_TYPE,
        "generated_payload": location.bookmark_text,
        "payload_sha256": _sha256(location.bookmark_text.encode("utf-8")),
        "summary": summary,
        "provenance": provenance,
    }


def _record_text(record: Dict[str, Any]) -> str:
    encoded = _canonical_json(record)
    if len(encoded.encode("utf-8")) > MAX_LEDGER_VALUE_BYTES:
        raise AnnotationBudgetExceeded("owned annotation ledger value exceeds its bound", code="annotation_limit")
    return encoded


def _record_payload(record: Dict[str, Any]) -> str:
    summary = record["summary"]
    provenance = record["provenance"]
    kinds = tuple(sorted(summary["kind_counts"].items()))
    return _bookmark_payload(
        hub_id=record["context"]["hub_id"],
        node_id=record["context"]["node_id"],
        run_id=record["context"]["run_id"],
        rva=record["rva"],
        unique_count=summary["unique_evidence_count"],
        kind_counts=kinds,
        refs=tuple(summary["refs"]),
        refs_omitted=summary["refs_omitted"],
        fingerprint=summary["fingerprint"],
        outcome=provenance["outcome"],
        completed=provenance["completed"],
        committed=provenance["committed"],
        live=provenance["live"],
        content_identity=provenance["content_identity"],
    )


def _parse_ledger(raw: str, context: AnnotationContext, address_va: int) -> Dict[str, Any]:
    if not isinstance(raw, str):
        raise AnnotationConflict("owned annotation ledger value is invalid", code="annotation_conflict")
    try:
        raw_size = len(raw.encode("utf-8", "strict"))
    except UnicodeEncodeError as error:
        raise AnnotationConflict("owned annotation ledger value is invalid", code="annotation_conflict") from error
    if raw_size > MAX_LEDGER_VALUE_BYTES:
        raise AnnotationConflict("owned annotation ledger value is invalid", code="annotation_conflict")
    try:
        record = json.loads(raw, object_pairs_hook=_json_no_duplicates)
    except (ValueError, TypeError, RecursionError) as error:
        raise AnnotationConflict("owned annotation ledger metadata is malformed", code="annotation_conflict") from error
    expected_keys = {
        "version", "context", "context_sha256", "rva", "address_va", "image_base_va", "category",
        "bookmark_type", "generated_payload", "payload_sha256", "summary", "provenance",
    }
    version = record.get("version") if isinstance(record, dict) else None
    if (
        not isinstance(record, dict)
        or set(record) != expected_keys
        or isinstance(version, bool)
        or not isinstance(version, int)
        or version != LEDGER_VERSION
    ):
        raise AnnotationConflict("owned annotation ledger schema is unsupported", code="annotation_conflict")
    stored_context = record["context"]
    context_keys = set(context.to_wire())
    if (
        not isinstance(stored_context, dict)
        or set(stored_context) != context_keys
        or any(not isinstance(stored_context[key], str) for key in ("hub_id", "node_id", "run_id", "module_sha256", "program_sha256", "address_space"))
        or isinstance(stored_context["program_id"], bool)
        or not isinstance(stored_context["program_id"], int)
        or stored_context != context.to_wire()
        or not _is_digest(record["context_sha256"])
        or record["context_sha256"] != context.digest
    ):
        raise AnnotationConflict("owned annotation ledger context does not match", code="annotation_conflict")
    rva = _strict_u64(record["rva"], "RVA")
    recorded_va = _strict_u64(record["address_va"], "address")
    image_base = _strict_u64(record["image_base_va"], "image base")
    if recorded_va != address_va or image_base > MAX_U64 - rva or image_base + rva != recorded_va:
        raise AnnotationConflict("owned annotation ledger location does not match", code="annotation_conflict")
    expected_category = context.category(rva)
    if (
        not isinstance(record["category"], str)
        or not isinstance(record["bookmark_type"], str)
        or record["category"] != expected_category
        or record["bookmark_type"] != BOOKMARK_TYPE
    ):
        raise AnnotationConflict("owned annotation ledger category does not match", code="annotation_conflict")
    summary = record["summary"]
    provenance = record["provenance"]
    if not isinstance(summary, dict) or set(summary) != {
        "unique_evidence_count", "kind_counts", "refs", "refs_omitted", "fingerprint"
    }:
        raise AnnotationConflict("owned annotation summary schema is unsupported", code="annotation_conflict")
    if not isinstance(provenance, dict) or set(provenance) != {
        "snapshot", "content_identity", "outcome", "completed", "committed", "live"
    }:
        raise AnnotationConflict("owned annotation provenance schema is unsupported", code="annotation_conflict")
    count = summary["unique_evidence_count"]
    if isinstance(count, bool) or not isinstance(count, int) or not 0 <= count <= MAX_ANNOTATION_REFERENCES:
        raise AnnotationConflict("owned annotation evidence count is invalid", code="annotation_conflict")
    kinds = summary["kind_counts"]
    if not isinstance(kinds, dict) or len(kinds) > len(EVIDENCE_RECORD_KINDS):
        raise AnnotationConflict("owned annotation kind summary is invalid", code="annotation_conflict")
    kind_total = 0
    for kind, value in kinds.items():
        if kind not in EVIDENCE_RECORD_KINDS or isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise AnnotationConflict("owned annotation kind summary is invalid", code="annotation_conflict")
        kind_total += value
    refs = summary["refs"]
    omitted = summary["refs_omitted"]
    if (
        not isinstance(refs, list)
        or len(refs) > MAX_DISPLAY_REFERENCES
        or any(not _is_digest(item) for item in refs)
        or isinstance(omitted, bool)
        or not isinstance(omitted, int)
        or omitted < 0
        or len(refs) + omitted != count
        or refs != sorted(set(refs))
        or kind_total != count
        or not _is_digest(summary["fingerprint"])
    ):
        raise AnnotationConflict("owned annotation evidence summary is invalid", code="annotation_conflict")
    try:
        snapshot = provenance["snapshot"]
        if not isinstance(snapshot, str):
            raise ValueError("non-string snapshot")
        if canonical_sha256(snapshot) != snapshot:
            raise ValueError("noncanonical snapshot")
    except (AnalystClientError, TypeError, ValueError) as error:
        raise AnnotationConflict("owned annotation snapshot is invalid", code="annotation_conflict") from error
    identity = provenance["content_identity"]
    if identity is not None and not _valid_content_identity(identity):
        raise AnnotationConflict("owned annotation publication identity is invalid", code="annotation_conflict")
    outcome = provenance["outcome"]
    if outcome is not None and (
        not isinstance(outcome, str)
        or outcome not in {"succeeded", "failed", "cancelled", "interrupted"}
    ):
        raise AnnotationConflict("owned annotation outcome is invalid", code="annotation_conflict")
    for name in ("completed", "committed", "live"):
        _strict_bool(provenance[name], name)
    if provenance["committed"] != (identity is not None) or (provenance["completed"] and provenance["outcome"] != "succeeded"):
        raise AnnotationConflict("owned annotation publication facts are inconsistent", code="annotation_conflict")
    payload = record["generated_payload"]
    if not isinstance(payload, str):
        raise AnnotationConflict("owned annotation payload is invalid", code="annotation_conflict")
    try:
        payload_bytes = payload.encode("utf-8", "strict")
    except UnicodeEncodeError as error:
        raise AnnotationConflict("owned annotation payload is invalid", code="annotation_conflict") from error
    if len(payload_bytes) > MAX_BOOKMARK_TEXT_BYTES:
        raise AnnotationConflict("owned annotation payload is invalid", code="annotation_conflict")
    if record["payload_sha256"] != _sha256(payload_bytes) or payload != _record_payload(record):
        raise AnnotationConflict("owned annotation generated payload proof does not match", code="annotation_conflict")
    try:
        canonical = _canonical_json(record)
    except (TypeError, ValueError, UnicodeError, RecursionError) as error:
        raise AnnotationConflict("owned annotation ledger serialization is unsupported", code="annotation_conflict") from error
    if raw != canonical:
        raise AnnotationConflict("owned annotation ledger serialization is unsupported", code="annotation_conflict")
    return record


def _valid_content_identity(value: Any) -> bool:
    if not isinstance(value, str) or not value.startswith("sha256:") or len(value) != 71:
        return False
    try:
        return canonical_sha256(value[7:]) == value[7:]
    except AnalystClientError:
        return False


def _range_contains(scope: Tuple[Tuple[int, int], ...], rva: int) -> bool:
    return any(start <= rva < end for start, end in scope)


def _bookmark_snapshot(adapter: GhidraAnnotationAdapter, address: Any, category: str) -> Tuple[Optional[Any], Optional[Tuple[str, str, str]]]:
    bookmark = adapter.get_bookmark(address, BOOKMARK_TYPE, category)
    if bookmark is None:
        return None, None
    return bookmark, adapter.bookmark_fields(bookmark)


def _host_address_for_va(program_adapter: GhidraProgramAdapter, value: int) -> Any:
    return program_adapter.address_for_offset(value)


def _scan_ledger(
    host: Any,
    annotation_adapter: GhidraAnnotationAdapter,
    program_adapter: GhidraProgramAdapter,
    context: AnnotationContext,
) -> Tuple[Tuple[int, str, Dict[str, Any]], ...]:
    property_map = annotation_adapter.get_ledger_map(context.ledger_map_name)
    if property_map is None:
        return ()
    addresses = annotation_adapter.ledger_addresses(property_map, limit=MAX_LEDGER_ENTRIES)
    output = []
    total_bytes = 0
    default_space = program_adapter._default_space()
    for address in addresses:
        try:
            address_space = program_adapter._address_space(address)
            if not program_adapter._same_host_object(address_space, default_space):
                raise AnnotationConflict("ledger entry uses unsupported address space", code="annotation_conflict")
            address_va = program_adapter._offset(address)
            raw = annotation_adapter.ledger_get(property_map, address)
        except AnnotationError:
            raise
        except Exception as error:
            raise AnnotationError("owned annotation ledger scan failed", code="annotation_host") from error
        if raw is None:
            raise AnnotationConflict("property iterator returned a missing ledger entry", code="annotation_conflict")
        total_bytes += len(raw.encode("utf-8"))
        if total_bytes > MAX_LEDGER_TOTAL_BYTES:
            raise AnnotationBudgetExceeded("owned annotation ledger exceeds its aggregate bound", code="annotation_limit")
        record = _parse_ledger(raw, context, address_va)
        output.append((address_va, raw, record))
    if len(output) > MAX_ANNOTATION_LOCATIONS:
        # A larger existing set cannot be fully reconciled by the bounded UI path.
        raise AnnotationBudgetExceeded("selected Run ledger exceeds annotation location bound", code="annotation_limit")
    return tuple(sorted(output, key=lambda item: (item[2]["rva"], item[0])))


def _context_marker_rva(category: str, context: AnnotationContext) -> Optional[int]:
    prefix = BOOKMARK_CATEGORY_PREFIX + context.digest + ":"
    if not category.startswith(prefix):
        return None
    suffix = category[len(prefix) :]
    if not suffix or len(suffix) > 16 or any(character not in "0123456789abcdef" for character in suffix):
        raise AnnotationConflict("managed bookmark category is malformed", code="annotation_conflict")
    rva = int(suffix, 16)
    if "%x" % rva != suffix:
        raise AnnotationConflict("managed bookmark category is noncanonical", code="annotation_conflict")
    return rva


def _assert_scoped_managed_bookmarks_have_ledgers(
    annotation_adapter: GhidraAnnotationAdapter,
    program_adapter: GhidraProgramAdapter,
    context: AnnotationContext,
    scope: Tuple[Tuple[int, int], ...],
    existing: Tuple[Tuple[int, str, Dict[str, Any]], ...],
) -> None:
    by_address = {address_va: record for address_va, _raw, record in existing}
    try:
        default_space = program_adapter._default_space()
        bookmarks = annotation_adapter.bookmarks(BOOKMARK_TYPE, limit=MAX_LEDGER_ENTRIES)
    except AnnotationError:
        raise
    except Exception as error:
        raise AnnotationError("managed bookmark scan failed", code="annotation_host") from error
    for bookmark in bookmarks:
        _bookmark_type, category = annotation_adapter.bookmark_type_category(bookmark)
        rva = _context_marker_rva(category, context)
        if rva is None or not _range_contains(scope, rva):
            continue
        address = annotation_adapter.bookmark_address(bookmark)
        try:
            space = program_adapter._address_space(address)
            address_va = program_adapter._offset(address)
        except Exception as error:
            raise AnnotationError("managed bookmark address could not be read", code="annotation_host") from error
        if not program_adapter._same_host_object(space, default_space):
            raise AnnotationConflict("managed bookmark uses an unsupported address space", code="annotation_conflict")
        record = by_address.get(address_va)
        if record is None or record["rva"] != rva or record["category"] != category:
            raise AnnotationConflict("managed bookmark has no matching ownership ledger", code="annotation_conflict")


def _baseline_and_diff(
    host: Any,
    program_adapter: GhidraProgramAdapter,
    annotation_adapter: GhidraAnnotationAdapter,
    context: AnnotationContext,
    layout: Any,
    selection: BinaryRunSelection,
    scope: Tuple[Tuple[int, int], ...],
    desired: Tuple[AnnotationLocation, ...],
    *,
    clearing: bool,
) -> Tuple[str, Tuple[AnnotationAction, ...]]:
    property_map = annotation_adapter.get_ledger_map(context.ledger_map_name)
    existing = _scan_ledger(host, annotation_adapter, program_adapter, context)
    _assert_scoped_managed_bookmarks_have_ledgers(
        annotation_adapter,
        program_adapter,
        context,
        scope,
        existing,
    )
    old_by_rva: Dict[int, Tuple[int, str, Dict[str, Any]]] = {}
    for entry in existing:
        address_va, raw, record = entry
        if not _range_contains(scope, record["rva"]):
            continue
        rva = record["rva"]
        if rva in old_by_rva:
            raise AnnotationConflict("duplicate ledger entries share one Run/RVA", code="annotation_conflict")
        old_by_rva[rva] = entry
        old_address = _host_address_for_va(program_adapter, address_va)
        bookmark, fields = _bookmark_snapshot(annotation_adapter, old_address, record["category"])
        expected_fields = (BOOKMARK_TYPE, record["category"], record["generated_payload"])
        if bookmark is None or fields != expected_fields:
            raise AnnotationConflict("owned bookmark is missing or was manually changed", code="annotation_conflict")

    old_final_ids = {
        record["provenance"]["content_identity"]
        for _address, _raw, record in existing
        if record["provenance"]["committed"]
    }
    if selection.committed:
        if any(value != selection.summary.content_identity for value in old_final_ids):
            raise AnnotationConflict("selected finalized content conflicts with the local ledger", code="annotation_conflict")
    elif old_final_ids:
        raise AnnotationConflict("selected Run regressed behind finalized local annotations", code="annotation_conflict")

    desired_by_rva = {location.rva: location for location in desired}
    if len(desired_by_rva) != len(desired):
        raise AnnotationConflict("desired annotation locations are duplicated", code="annotation_conflict")
    baseline_observations = []
    actions = []
    inspected_addresses = set()

    def ledger_at(address: Any) -> Optional[str]:
        if property_map is None:
            return None
        return annotation_adapter.ledger_get(property_map, address)

    def observe(address_va: int, rva: int, ledger_raw: Optional[str]) -> None:
        if (address_va, rva) in inspected_addresses:
            return
        inspected_addresses.add((address_va, rva))
        address = _host_address_for_va(program_adapter, address_va)
        actual_raw = ledger_at(address)
        if actual_raw != ledger_raw:
            raise AnnotationConflict("annotation ledger changed during preflight", code="annotation_stale")
        category = context.category(rva)
        _bookmark, fields = _bookmark_snapshot(annotation_adapter, address, category)
        if actual_raw is None and fields is not None:
            raise AnnotationConflict("bookmark marker has no matching ownership ledger", code="annotation_conflict")
        baseline_observations.append(
            (
                address_va,
                rva,
                _sha256(actual_raw.encode("utf-8")) if actual_raw is not None else None,
                _sha256(_canonical_json(fields).encode("ascii")) if fields is not None else None,
            )
        )

    for rva in sorted(set(old_by_rva).union(desired_by_rva)):
        old = old_by_rva.get(rva)
        new = desired_by_rva.get(rva)
        if old is None and new is not None:
            target_address = _host_address_for_va(program_adapter, new.virtual_address)
            target_ledger = ledger_at(target_address)
            if target_ledger is not None:
                raise AnnotationConflict("target address contains another ownership ledger", code="annotation_conflict")
            _bookmark, fields = _bookmark_snapshot(annotation_adapter, target_address, new.category)
            if fields is not None:
                raise AnnotationConflict("target bookmark category is already occupied", code="annotation_conflict")
            observe(new.virtual_address, rva, None)
            actions.append(AnnotationAction("create", rva, None, new.virtual_address, None, new))
            continue
        if old is not None and new is None:
            old_va, raw, _record = old
            observe(old_va, rva, raw)
            actions.append(
                AnnotationAction("remove", rva, old_va, old_va, _sha256(raw.encode("utf-8")), None)
            )
            continue
        if old is None or new is None:
            continue
        old_va, raw, old_record = old
        observe(old_va, rva, raw)
        if old_va != new.virtual_address:
            target_address = _host_address_for_va(program_adapter, new.virtual_address)
            target_ledger = ledger_at(target_address)
            if target_ledger is not None:
                raise AnnotationConflict("rebased target address contains another ledger entry", code="annotation_conflict")
            _bookmark, fields = _bookmark_snapshot(annotation_adapter, target_address, new.category)
            if fields is not None:
                raise AnnotationConflict("rebased target category is already occupied", code="annotation_conflict")
            observe(new.virtual_address, rva, None)
        new_record = _record_for(context, layout, new)
        new_raw = _record_text(new_record)
        if raw != new_raw or old_va != new.virtual_address:
            actions.append(
                AnnotationAction(
                    "update",
                    rva,
                    old_va,
                    new.virtual_address,
                    _sha256(raw.encode("utf-8")),
                    new,
                )
            )

    if clearing:
        if desired:
            raise AnnotationError("clear plan unexpectedly contains desired annotations", code="annotation_scope")
        actions = [action for action in actions if action.kind == "remove"]
    if len(actions) > 2 * MAX_ANNOTATION_LOCATIONS:
        raise AnnotationBudgetExceeded("annotation diff exceeds its bound", code="annotation_limit")
    raw_by_address = {address_va: raw for address_va, raw, _record in existing}
    projected_entries = len(existing)
    projected_bytes = sum(len(raw.encode("utf-8")) for _address, raw, _record in existing)
    for action in actions:
        if action.kind == "create":
            if action.desired is None:
                raise AnnotationError("create action lost its desired payload", code="annotation_conflict")
            projected_entries += 1
            projected_bytes += len(_record_text(_record_for(context, layout, action.desired)).encode("utf-8"))
        elif action.kind == "remove":
            old_raw = raw_by_address.get(action.old_address_va)
            if old_raw is None:
                raise AnnotationConflict("remove action lost its baseline ledger entry", code="annotation_stale")
            projected_entries -= 1
            projected_bytes -= len(old_raw.encode("utf-8"))
        else:
            if action.desired is None:
                raise AnnotationError("update action lost its desired payload", code="annotation_conflict")
            old_raw = raw_by_address.get(action.old_address_va)
            if old_raw is None:
                raise AnnotationConflict("update action lost its baseline ledger entry", code="annotation_stale")
            new_raw = _record_text(_record_for(context, layout, action.desired))
            projected_bytes += len(new_raw.encode("utf-8")) - len(old_raw.encode("utf-8"))
    if projected_entries > MAX_ANNOTATION_LOCATIONS or projected_entries < 0:
        raise AnnotationBudgetExceeded("projected selected Run ledger exceeds the location bound", code="annotation_limit")
    if projected_bytes > MAX_LEDGER_TOTAL_BYTES or projected_bytes < 0:
        raise AnnotationBudgetExceeded("projected selected Run ledger exceeds its aggregate byte bound", code="annotation_limit")
    observations = tuple(sorted(baseline_observations))
    baseline = _sha256(_canonical_json(observations).encode("ascii"))
    return baseline, tuple(actions)


def _make_plan(
    mode: str,
    selection: BinaryRunSelection,
    layout: Any,
    provider: Callable[[], Any],
    scope: Tuple[Tuple[int, int], ...],
    desired: Tuple[AnnotationLocation, ...],
    source_scope: Optional[EvidenceNavigationResult],
    query_result: Optional[EvidenceNavigationResult],
    *,
    page_size: int = 64,
    max_pages: int = MAX_NAVIGATION_PAGES,
    max_items: int = MAX_NAVIGATION_RESULTS,
    deadline_seconds: float = MAX_NAVIGATION_SECONDS,
) -> AnnotationRefreshPlan:
    _host, program_adapter, current_layout = _current_program(provider, layout)
    context = _stable_run_context(selection, current_layout)
    annotation_adapter = GhidraAnnotationAdapter(_host)
    baseline, actions = _baseline_and_diff(
        _host,
        program_adapter,
        annotation_adapter,
        context,
        current_layout,
        selection,
        scope,
        desired,
        clearing=(mode == "clear"),
    )
    return AnnotationRefreshPlan(
        mode=mode,
        selection=selection,
        context=context,
        program=current_layout,
        scope_rva_ranges=scope,
        desired=desired,
        actions=actions,
        baseline_digest=baseline,
        source_scope=source_scope,
        query_result=query_result,
        prepared_at=time.monotonic(),
        page_size=page_size,
        max_pages=max_pages,
        max_items=max_items,
        deadline_seconds=deadline_seconds,
    )


def prepare_annotation_refresh(
    client: Any,
    selection: BinaryRunSelection,
    current_program_provider: Callable[[], Any],
    scope_result: EvidenceNavigationResult,
    *,
    page_size: int = 64,
    max_pages: int = MAX_NAVIGATION_PAGES,
    max_items: int = MAX_NAVIGATION_RESULTS,
    deadline_seconds: float = MAX_NAVIGATION_SECONDS,
) -> AnnotationRefreshPlan:
    """Query afresh, build safe summaries and preflight an exact scope diff."""

    if isinstance(max_pages, bool) or not isinstance(max_pages, int) or not 1 <= max_pages <= MAX_NAVIGATION_PAGES:
        raise AnnotationBudgetExceeded("annotation page budget is invalid", code="annotation_limit")
    if isinstance(max_items, bool) or not isinstance(max_items, int) or not 1 <= max_items <= MAX_NAVIGATION_RESULTS:
        raise AnnotationBudgetExceeded("annotation evidence budget is invalid", code="annotation_limit")
    if isinstance(page_size, bool) or not isinstance(page_size, int) or not 1 <= page_size <= MAX_PAGE_ITEMS:
        raise AnnotationBudgetExceeded("annotation page size is invalid", code="annotation_limit")
    if (
        isinstance(deadline_seconds, bool)
        or not isinstance(deadline_seconds, (int, float))
        or not 0 < deadline_seconds <= MAX_ANNOTATION_SECONDS
    ):
        raise AnnotationBudgetExceeded("annotation deadline is invalid", code="annotation_limit")
    fresh = _requery_scope(
        client,
        selection,
        current_program_provider,
        scope_result,
        page_size=page_size,
        max_pages=max_pages,
        max_items=max_items,
        deadline_seconds=deadline_seconds,
    )
    desired = _desired_locations(fresh, current_program_provider)
    scope = _scope_rva_ranges(fresh)
    if any(not _range_contains(scope, item.rva) for item in desired):
        raise AnnotationError("evidence reference escaped the selected annotation scope", code="annotation_scope")
    return _make_plan(
        "refresh",
        selection,
        fresh.program,
        current_program_provider,
        scope,
        desired,
        scope_result,
        fresh,
        page_size=page_size,
        max_pages=max_pages,
        max_items=max_items,
        deadline_seconds=float(deadline_seconds),
    )


def _selection_for_clear(selection: BinaryRunSelection, layout: Any) -> AnnotationContext:
    context = _stable_run_context(selection, layout)
    return context


def prepare_clear_selected_run(
    selection: BinaryRunSelection,
    current_program_provider: Callable[[], Any],
    *,
    scope: Optional[EvidenceNavigationResult] = None,
) -> AnnotationRefreshPlan:
    """Preflight local owned-ledger removal; this operation never contacts Hub."""

    program, _adapter, layout = _current_program(current_program_provider)
    context = _selection_for_clear(selection, layout)
    if scope is None:
        rva_scope = ((0, MAX_ADDRESS_END_EXCLUSIVE),)
    else:
        if not isinstance(scope, EvidenceNavigationResult) or not _same_selected_run(scope.selection, selection):
            raise AnnotationError("clear scope belongs to another selected Run", code="annotation_scope")
        rva_scope = _scope_rva_ranges(scope)
    _ = program
    return _make_plan("clear", selection, layout, current_program_provider, rva_scope, (), scope, None)


def _refresh_before_apply(client: Any, plan: AnnotationRefreshPlan, provider: Callable[[], Any]) -> None:
    if plan.mode == "clear":
        return
    if client is None or plan.source_scope is None or plan.query_result is None:
        raise AnnotationError("refresh plan requires fresh Hub revalidation", code="annotation_stale")
    if time.monotonic() - plan.prepared_at > MAX_ANNOTATION_SECONDS:
        raise AnnotationError("annotation plan expired before apply", code="annotation_stale")
    fresh = _requery_scope(
        client,
        plan.selection,
        provider,
        plan.source_scope,
        page_size=plan.page_size,
        max_pages=plan.max_pages,
        max_items=plan.max_items,
        deadline_seconds=plan.deadline_seconds,
    )
    fresh_desired = _desired_locations(fresh, provider)
    if (
        fresh != plan.query_result
        or _scope_rva_ranges(fresh) != plan.scope_rva_ranges
        or fresh_desired != plan.desired
    ):
        raise AnnotationError("evidence snapshot changed since annotation planning", code="annotation_stale")


def _apply_actions(
    plan: AnnotationRefreshPlan,
    provider: Callable[[], Any],
    program: Any,
    program_adapter: GhidraProgramAdapter,
    annotation_adapter: GhidraAnnotationAdapter,
    property_map: Any,
    transaction_description: str,
    aggregate_id: int,
) -> Tuple[int, int, int, int]:
    created = updated = removed = 0
    for action in plan.actions:
        current, _adapter, current_layout = _current_program(provider, plan.program)
        if current is not program or current_layout != plan.program:
            raise AnnotationError("current program changed during annotation mutation", code="annotation_stale")
        annotation_adapter.ensure_transaction(transaction_description, aggregate_id)
        old_address = program_adapter.address_for_offset(action.old_address_va) if action.old_address_va is not None else None
        target_address = program_adapter.address_for_offset(action.address_va)
        if action.kind == "create":
            if annotation_adapter.ledger_get(property_map, target_address) is not None:
                raise AnnotationConflict("target ledger changed during annotation mutation", code="annotation_stale")
            desired = action.desired
            if desired is None:
                raise AnnotationError("create action lost its desired payload", code="annotation_conflict")
            if annotation_adapter.get_bookmark(target_address, BOOKMARK_TYPE, desired.category) is not None:
                raise AnnotationConflict("target bookmark changed during annotation mutation", code="annotation_stale")
            annotation_adapter.ensure_transaction(transaction_description, aggregate_id)
            annotation_adapter.set_bookmark(target_address, BOOKMARK_TYPE, desired.category, desired.bookmark_text)
            annotation_adapter.ensure_transaction(transaction_description, aggregate_id)
            annotation_adapter.ledger_add(property_map, target_address, _record_text(_record_for(plan.context, plan.program, desired)))
            created += 1
        elif action.kind == "remove":
            if old_address is None or action.expected_ledger_sha256 is None:
                raise AnnotationError("remove action lost its ownership proof", code="annotation_conflict")
            raw = annotation_adapter.ledger_get(property_map, old_address)
            if raw is None or _sha256(raw.encode("utf-8")) != action.expected_ledger_sha256:
                raise AnnotationConflict("owned ledger changed during annotation mutation", code="annotation_stale")
            record = _parse_ledger(raw, plan.context, action.old_address_va)
            bookmark, fields = _bookmark_snapshot(annotation_adapter, old_address, record["category"])
            if bookmark is None or fields != (BOOKMARK_TYPE, record["category"], record["generated_payload"]):
                raise AnnotationConflict("owned bookmark changed during annotation mutation", code="annotation_stale")
            annotation_adapter.ensure_transaction(transaction_description, aggregate_id)
            annotation_adapter.remove_bookmark(bookmark)
            annotation_adapter.ensure_transaction(transaction_description, aggregate_id)
            annotation_adapter.ledger_remove(property_map, old_address)
            removed += 1
        else:
            if old_address is None or action.expected_ledger_sha256 is None or action.desired is None:
                raise AnnotationError("update action lost its ownership proof", code="annotation_conflict")
            raw = annotation_adapter.ledger_get(property_map, old_address)
            if raw is None or _sha256(raw.encode("utf-8")) != action.expected_ledger_sha256:
                raise AnnotationConflict("owned ledger changed during annotation mutation", code="annotation_stale")
            old_record = _parse_ledger(raw, plan.context, action.old_address_va)
            old_bookmark, fields = _bookmark_snapshot(annotation_adapter, old_address, old_record["category"])
            if old_bookmark is None or fields != (BOOKMARK_TYPE, old_record["category"], old_record["generated_payload"]):
                raise AnnotationConflict("owned bookmark changed during annotation mutation", code="annotation_stale")
            desired = action.desired
            new_raw = _record_text(_record_for(plan.context, plan.program, desired))
            if action.old_address_va != action.address_va:
                if annotation_adapter.get_bookmark(target_address, BOOKMARK_TYPE, desired.category) is not None:
                    raise AnnotationConflict("rebased bookmark target changed during annotation mutation", code="annotation_stale")
                if annotation_adapter.ledger_get(property_map, target_address) is not None:
                    raise AnnotationConflict("rebased ledger target changed during annotation mutation", code="annotation_stale")
                annotation_adapter.ensure_transaction(transaction_description, aggregate_id)
                annotation_adapter.set_bookmark(target_address, BOOKMARK_TYPE, desired.category, desired.bookmark_text)
                annotation_adapter.ensure_transaction(transaction_description, aggregate_id)
                annotation_adapter.ledger_add(property_map, target_address, new_raw)
                annotation_adapter.ensure_transaction(transaction_description, aggregate_id)
                annotation_adapter.remove_bookmark(old_bookmark)
                annotation_adapter.ensure_transaction(transaction_description, aggregate_id)
                annotation_adapter.ledger_remove(property_map, old_address)
            else:
                if old_record["generated_payload"] != desired.bookmark_text:
                    annotation_adapter.ensure_transaction(transaction_description, aggregate_id)
                    annotation_adapter.set_bookmark(target_address, BOOKMARK_TYPE, desired.category, desired.bookmark_text)
                if raw != new_raw:
                    annotation_adapter.ensure_transaction(transaction_description, aggregate_id)
                    annotation_adapter.ledger_add(property_map, target_address, new_raw)
            updated += 1
    current, _adapter, current_layout = _current_program(provider, plan.program)
    if current is not program or current_layout != plan.program:
        raise AnnotationError("current program changed before annotation commit", code="annotation_stale")
    annotation_adapter.ensure_transaction(transaction_description, aggregate_id)
    return created, updated, removed, 0


def apply_annotation_plan(
    plan: AnnotationRefreshPlan,
    current_program_provider: Callable[[], Any],
    *,
    transaction_guard: Any,
    client: Any = None,
) -> AnnotationRefreshReport:
    """Revalidate, then apply a prepared diff inside explicit host coordination."""

    if not isinstance(plan, AnnotationRefreshPlan):
        raise AnnotationError("annotation apply requires a validated plan", code="annotation_scope")
    _program, _program_adapter, current_layout = _current_program(current_program_provider, plan.program)
    if _stable_run_context(plan.selection, current_layout) != plan.context:
        raise AnnotationError("annotation plan Run/program context changed", code="annotation_stale")
    _refresh_before_apply(client, plan, current_program_provider)
    program, program_adapter, layout = _current_program(current_program_provider, plan.program)
    annotation_adapter = GhidraAnnotationAdapter(program)
    baseline, actions = _baseline_and_diff(
        program,
        program_adapter,
        annotation_adapter,
        plan.context,
        layout,
        plan.selection,
        plan.scope_rva_ranges,
        plan.desired,
        clearing=(plan.mode == "clear"),
    )
    if baseline != plan.baseline_digest or actions != plan.actions:
        raise AnnotationError("annotation state changed after planning", code="annotation_stale")
    if not plan.actions:
        annotation_adapter.ensure_idle_unlocked()
        return AnnotationRefreshReport(plan.mode, plan.selection, 0, 0, 0, len(plan.desired), True)
    if not callable(transaction_guard):
        raise AnnotationError("an explicit host-exclusive transaction guard is required", code="annotation_transaction")
    try:
        guard_context = transaction_guard(program)
    except Exception as error:
        raise AnnotationError("host-exclusive transaction guard failed", code="annotation_transaction") from error
    if guard_context is None or not callable(getattr(guard_context, "__enter__", None)) or not callable(
        getattr(guard_context, "__exit__", None)
    ):
        raise AnnotationError("host-exclusive transaction guard is unsupported", code="annotation_transaction")
    with guard_context:
        current, program_adapter, current_layout = _current_program(current_program_provider, plan.program)
        if current is not program or current_layout != plan.program:
            raise AnnotationError("current program changed before annotation transaction", code="annotation_stale")
        annotation_adapter.ensure_idle_unlocked()
        # Re-scan after acquiring host coordination; no mutation occurs if a user
        # edited a bookmark or ledger while the diff was being prepared.
        baseline, actions = _baseline_and_diff(
            program,
            program_adapter,
            annotation_adapter,
            plan.context,
            current_layout,
            plan.selection,
            plan.scope_rva_ranges,
            plan.desired,
            clearing=(plan.mode == "clear"),
        )
        if baseline != plan.baseline_digest or actions != plan.actions:
            raise AnnotationError("annotation state changed before transaction", code="annotation_stale")
        description = "TraceWeaver annotation v1 %s" % plan.mode
        transaction_id = None
        transaction_open = False
        committed = False
        created = updated = removed = 0
        try:
            transaction_id, aggregate_id = annotation_adapter.start_transaction(description)
            transaction_open = True
            current, program_adapter, current_layout = _current_program(current_program_provider, plan.program)
            if current is not program or current_layout != plan.program:
                raise AnnotationError("current program changed inside annotation transaction", code="annotation_stale")
            annotation_adapter.ensure_transaction(description, aggregate_id)
            property_map = annotation_adapter.get_ledger_map(plan.context.ledger_map_name)
            if property_map is None:
                if plan.mode == "clear":
                    raise AnnotationError("selected Run ledger disappeared before clear", code="annotation_stale")
                property_map = annotation_adapter.create_ledger_map(plan.context.ledger_map_name)
            created, updated, removed, _ = _apply_actions(
                plan,
                current_program_provider,
                program,
                program_adapter,
                annotation_adapter,
                property_map,
                description,
                aggregate_id,
            )
            # Revalidate the provider and transaction ownership immediately before
            # ending our own transaction. Network calls never occur in this scope.
            current, _adapter, current_layout = _current_program(current_program_provider, plan.program)
            if current is not program or current_layout != plan.program:
                raise AnnotationError("current program changed before annotation commit", code="annotation_stale")
            annotation_adapter.ensure_transaction(description, aggregate_id)
            commit_result = annotation_adapter.end_transaction(transaction_id, True)
            transaction_open = False
            if not commit_result or annotation_adapter.current_transaction_info() is not None:
                raise AnnotationError("Ghidra did not commit the exclusive annotation transaction", code="annotation_transaction")
            committed = True
        except Exception as error:
            if transaction_open and transaction_id is not None:
                try:
                    annotation_adapter.ensure_transaction(description, aggregate_id)
                except Exception:
                    # A foreign participant may have joined despite the required
                    # host guard. Roll back across that aggregate would damage
                    # analyst work, so close only our own subtransaction as
                    # committed and report the coordination breach explicitly.
                    try:
                        annotation_adapter.end_transaction(transaction_id, True)
                    except Exception as close_error:
                        raise AnnotationError(
                            "host transaction coordination was lost; own subtransaction could not be safely closed",
                            code="annotation_transaction",
                        ) from close_error
                    raise AnnotationError(
                        "host transaction coordination was lost after mutation; own subtransaction was closed without rolling back other work",
                        code="annotation_transaction",
                    ) from error
                try:
                    annotation_adapter.rollback_transaction(transaction_id)
                except Exception as rollback_error:
                    raise AnnotationError("annotation failed and Ghidra rollback could not be confirmed", code="annotation_transaction") from rollback_error
            if isinstance(error, AnnotationError):
                raise
            if isinstance(error, AnalystClientError):
                raise AnnotationError("annotation transaction failed", code=error.code) from error
            raise AnnotationError("annotation transaction failed and was rolled back", code="annotation_host") from error
        if not committed:
            raise AnnotationError("annotation transaction did not commit", code="annotation_transaction")
    unchanged = max(0, len(plan.desired) - created - updated)
    return AnnotationRefreshReport(plan.mode, plan.selection, created, updated, removed, unchanged, True)


def refresh_annotations(
    client: Any,
    selection: BinaryRunSelection,
    current_program_provider: Callable[[], Any],
    scope_result: EvidenceNavigationResult,
    *,
    transaction_guard: Any,
    page_size: int = 64,
    max_pages: int = MAX_NAVIGATION_PAGES,
    max_items: int = MAX_NAVIGATION_RESULTS,
    deadline_seconds: float = MAX_NAVIGATION_SECONDS,
) -> AnnotationRefreshReport:
    """Fresh-query and atomically reconcile one explicit point/function scope."""

    plan = prepare_annotation_refresh(
        client,
        selection,
        current_program_provider,
        scope_result,
        page_size=page_size,
        max_pages=max_pages,
        max_items=max_items,
        deadline_seconds=deadline_seconds,
    )
    return apply_annotation_plan(plan, current_program_provider, transaction_guard=transaction_guard, client=client)


def clear_selected_run_annotations(
    selection: BinaryRunSelection,
    current_program_provider: Callable[[], Any],
    *,
    transaction_guard: Any,
    scope: Optional[EvidenceNavigationResult] = None,
) -> AnnotationRefreshReport:
    """Clear only locally proven-owned entries for the explicitly selected Run."""

    plan = prepare_clear_selected_run(selection, current_program_provider, scope=scope)
    return apply_annotation_plan(plan, current_program_provider, transaction_guard=transaction_guard)
