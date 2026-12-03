"""Bounded, immutable read-only presentations for stored Findings and Hypotheses.

These views preserve Hub-returned interpretation records and their provenance.
They do not derive interpretations, map citations, or mutate a Program or bundle.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Callable, Optional, Tuple

from .discovery import BinaryRunSelection
from .errors import AnalystClientError, NavigationError, SnapshotStale
from .ghidra_adapter import GhidraProgramAdapter
from .models import (
    AnalystEvidenceItem,
    AnalystEvidenceReference,
    AnalystVerifiedMapping,
    Continuation,
    EvidencePointQuery,
    FindingItem,
    FindingPage,
    HypothesisItem,
    HypothesisPage,
)
from .navigation import (
    EvidenceNavigationTarget,
    ProgramLayout,
    map_evidence_item,
    query_address,
)

MAX_INTERPRETATION_VIEW_PAGE_SIZE = 64
MAX_INTERPRETATION_VIEW_PAGES = 4
MAX_INTERPRETATION_VIEW_ITEMS = 256
MAX_INTERPRETATION_VIEW_TEXT_BYTES = 64 * 1024
MAX_INTERPRETATION_CLAIM_BYTES = 4096

VIEW_READY = "ready"
VIEW_EMPTY = "empty"
VIEW_MORE_AVAILABLE = "more_available"
VIEW_LIMIT_REACHED = "limit_reached"
VIEW_UNAVAILABLE = "unavailable"
VIEW_STALE = "stale"
VIEW_ERROR = "error"
VIEW_BUDGET_EXCEEDED = "budget_exceeded"
_VIEW_STATUSES = frozenset(
    {
        VIEW_READY,
        VIEW_EMPTY,
        VIEW_MORE_AVAILABLE,
        VIEW_LIMIT_REACHED,
        VIEW_UNAVAILABLE,
        VIEW_STALE,
        VIEW_ERROR,
        VIEW_BUDGET_EXCEEDED,
    }
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ID_RE = re.compile(r"^[A-Za-z0-9_.:+-]{1,256}$")
MAX_INTERPRETATION_ID_BYTES = 256
_ERROR_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_SOURCE_KINDS = frozenset({"analyst", "deterministic_rule", "heuristic", "ai"})
_REFERENCE_COMPLETENESS = frozenset({"complete", "partial", "unavailable"})


class InterpretationViewError(AnalystClientError):
    """An interpretation view or host action violated its presentation contract."""


def _safe_id(value: Any, field: str) -> str:
    if not isinstance(value, str) or _ID_RE.fullmatch(value) is None:
        raise InterpretationViewError("interpretation view contains an invalid %s" % field, code="invalid_response")
    return value


def _safe_interpretation_id(value: Any, field: str) -> str:
    """Validate an opaque UTF-8 record identity while preserving its exact spelling."""

    if not isinstance(value, str) or not value.strip():
        raise InterpretationViewError("interpretation view contains an invalid %s" % field, code="invalid_response")
    try:
        encoded = value.encode("utf-8", "strict")
    except UnicodeEncodeError as error:
        raise InterpretationViewError("interpretation view contains an invalid %s" % field, code="invalid_response") from error
    if len(encoded) > MAX_INTERPRETATION_ID_BYTES:
        raise InterpretationViewError("interpretation view %s exceeds its byte bound" % field, code="resource_limit")
    return value


def _selection_for(client: Any, selection: Any, current_selection: Any) -> BinaryRunSelection:
    if not isinstance(selection, BinaryRunSelection) or selection != current_selection:
        raise InterpretationViewError("the active Run selection differs from the requested view", code="selection_changed")
    if getattr(client, "expected_hub_id", None) != selection.hub_id:
        raise InterpretationViewError("interpretation client is not pinned to the selected Hub", code="hub_mismatch")
    if not selection.summary.committed or selection.summary.live:
        raise InterpretationViewError("stored interpretations require a finalized Run", code="run_not_finalized")
    return selection


def _program_layout(
    current_program_provider: Callable[[], Any],
    selection: BinaryRunSelection,
) -> ProgramLayout:
    if not callable(current_program_provider):
        raise InterpretationViewError("current Program provider is unavailable", code="program_unavailable")
    try:
        layout = GhidraProgramAdapter(current_program_provider()).capture_layout()
    except NavigationError:
        raise
    except Exception as error:
        raise NavigationError("current Program could not be inspected", code="program_unavailable") from error
    if layout.sha256 != selection.binary_sha256:
        raise NavigationError("current Program SHA differs from the selected Run", code="identity_mismatch")
    return layout


def _validate_context(
    selection: BinaryRunSelection,
    program: ProgramLayout,
    current_selection: Any,
    current_program_provider: Callable[[], Any],
) -> None:
    if not isinstance(current_selection, BinaryRunSelection) or current_selection != selection:
        raise NavigationError("the active Run selection differs from this pinned view", code="selection_changed")
    fresh = _program_layout(current_program_provider, selection)
    if fresh != program:
        raise NavigationError("the selected Program or its layout changed", code="layout_changed")


def validate_interpretation_view_context(
    view: Any,
    current_selection: BinaryRunSelection,
    current_program_provider: Callable[[], Any],
) -> None:
    """Recheck the exact Hub/Run snapshot and selected Ghidra Program without I/O."""

    if not isinstance(view, (FindingView, HypothesisView)):
        raise InterpretationViewError("context validation requires a typed interpretation view", code="selection_invalid")
    _validate_context(view.selection, view.program, current_selection, current_program_provider)


def _continuation_for(
    continuation: Any,
    *,
    operation: str,
    selection: BinaryRunSelection,
    page_size: int,
    derived_snapshot: str,
) -> Continuation:
    if not isinstance(continuation, Continuation):
        raise InterpretationViewError("interpretation continuation has an invalid type", code="invalid_cursor")
    if (
        not isinstance(continuation.token, str)
        or not continuation.token
        or len(continuation.token) > 4096
        or continuation.operation != operation
        or continuation.module_sha256 != selection.binary_sha256
        or continuation.module_id != selection.module_id
        or continuation.node_id != selection.node_id
        or continuation.run_id != selection.run_id
        or continuation.page_size != page_size
        or continuation.snapshot != selection.snapshot
        or continuation.expected_snapshot != selection.snapshot
        or continuation.expected_content_identity != selection.summary.content_identity
        or continuation.expected_derived_snapshot != derived_snapshot
    ):
        raise InterpretationViewError("interpretation continuation lost its query binding", code="invalid_cursor")
    return continuation


def _validate_source(source: Any) -> None:
    if not hasattr(source, "kind") or not isinstance(source.kind, str) or source.kind not in _SOURCE_KINDS:
        raise InterpretationViewError("interpretation derivation source is unsupported", code="invalid_response")
    fields = {
        "analyst": ("identifier",),
        "deterministic_rule": ("rule_id", "rule_version"),
        "heuristic": ("heuristic_id", "heuristic_version"),
        "ai": ("provider", "model"),
    }[source.kind]
    for field in fields:
        value = getattr(source, field, None)
        if not isinstance(value, str) or not value or len(value.encode("utf-8", "replace")) > 256:
            raise InterpretationViewError("interpretation source metadata is invalid", code="invalid_response")


def _validate_item(item: Any, selection: BinaryRunSelection, *, hypothesis: bool) -> str:
    item_type = HypothesisItem if hypothesis else FindingItem
    if not isinstance(item, item_type):
        raise InterpretationViewError("interpretation page contains an invalid typed item", code="invalid_response")
    if (
        isinstance(item.schema_version, bool)
        or not isinstance(item.schema_version, int)
        or item.schema_version != 1
        or item.run_id != selection.run_id
        or not isinstance(item.claim, str)
        or not item.claim.strip()
        or len(item.claim.encode("utf-8", "replace")) > MAX_INTERPRETATION_CLAIM_BYTES
        or not isinstance(item.created_at, str)
        or not item.created_at
        or len(item.created_at.encode("utf-8", "replace")) > 256
        or not isinstance(item.evidence_ids, tuple)
        or not 1 <= len(item.evidence_ids) <= 64
        or not isinstance(item.evidence_references, tuple)
        or len(item.evidence_references) > 64
        or not isinstance(item.reference_completeness, str)
        or item.reference_completeness not in _REFERENCE_COMPLETENESS
        or not isinstance(item.source_content_identity, str)
        or not item.source_content_identity.startswith("sha256:")
        or _SHA256_RE.fullmatch(item.source_content_identity.removeprefix("sha256:")) is None
    ):
        raise InterpretationViewError("interpretation item fields are malformed or unbounded", code="invalid_response")
    identity = item.hypothesis_id if hypothesis else item.finding_id
    _safe_interpretation_id(identity, "hypothesis ID" if hypothesis else "finding ID")
    for evidence_id in item.evidence_ids:
        _safe_id(evidence_id, "evidence citation")
    if len(set(item.evidence_ids)) != len(item.evidence_ids):
        raise InterpretationViewError("interpretation citations repeat an identity", code="invalid_response")
    reference_ids = []
    for reference in item.evidence_references:
        if not isinstance(reference, AnalystEvidenceReference):
            raise InterpretationViewError("interpretation reference has an invalid type", code="invalid_response")
        evidence_id = _safe_id(getattr(reference, "evidence_id", None), "evidence reference")
        kind = getattr(reference, "kind", None)
        if not isinstance(kind, str) or kind not in {"runtime_evidence", "mapping_evidence"}:
            raise InterpretationViewError("interpretation reference kind is unsupported", code="invalid_response")
        resolution = getattr(reference, "resolution", None)
        if not isinstance(resolution, str) or resolution not in {"projected", "validated_only"}:
            raise InterpretationViewError("interpretation reference resolution is unsupported", code="invalid_response")
        if (
            not isinstance(reference.evidence_items, tuple)
            or not isinstance(reference.verified_mappings, tuple)
            or len(reference.evidence_items) > 64
            or len(reference.verified_mappings) > 64
        ):
            raise InterpretationViewError("interpretation reference metadata exceeds its bound", code="resource_limit")
        for evidence in reference.evidence_items:
            if (
                not isinstance(evidence, AnalystEvidenceItem)
                or evidence.evidence_id != evidence_id
                or not isinstance(evidence.module_sha256, str)
                or _SHA256_RE.fullmatch(evidence.module_sha256) is None
                or evidence.module_id != "sha256:" + evidence.module_sha256
            ):
                raise InterpretationViewError("projected runtime evidence changed its citation identity", code="invalid_response")
            evidence_rva = EvidencePointQuery(evidence.rva).rva
            if evidence.rva != "0x%x" % evidence_rva:
                raise InterpretationViewError("projected runtime evidence RVA is not canonical", code="invalid_response")
        for mapping in reference.verified_mappings:
            if (
                not isinstance(mapping, AnalystVerifiedMapping)
                or mapping.mapping_evidence_id != evidence_id
                or mapping.run_id != selection.run_id
                or mapping.module_id != selection.module_id
                or mapping.module_sha256 != selection.binary_sha256
                or not isinstance(mapping.source_content_identity, str)
                or not mapping.source_content_identity.startswith("sha256:")
                or _SHA256_RE.fullmatch(mapping.source_content_identity.removeprefix("sha256:")) is None
            ):
                raise InterpretationViewError("verified mapping changed its citation identity", code="invalid_response")
        if kind == "runtime_evidence" and reference.verified_mappings:
            raise InterpretationViewError("runtime evidence contains mapping-only metadata", code="invalid_response")
        if kind == "mapping_evidence" and reference.evidence_items:
            raise InterpretationViewError("mapping evidence contains runtime-only metadata", code="invalid_response")
        reference_ids.append(evidence_id)
    if tuple(reference_ids) != item.evidence_ids:
        raise InterpretationViewError("interpretation reference projection changed its citations", code="invalid_response")
    if item.reference_completeness == "complete" and len(item.evidence_references) != len(item.evidence_ids):
        raise InterpretationViewError("complete interpretation references are incomplete", code="invalid_response")
    _validate_source(item.source)
    if not hypothesis:
        if not isinstance(item.severity, str) or item.severity not in {
            "unspecified",
            "informational",
            "low",
            "medium",
            "high",
            "critical",
        }:
            raise InterpretationViewError("finding severity is unsupported", code="invalid_response")
    return identity


def _validate_page(
    page: Any,
    selection: BinaryRunSelection,
    page_size: int,
    *,
    hypothesis: bool,
    expected_derived_snapshot: Optional[str] = None,
) -> Any:
    page_type = HypothesisPage if hypothesis else FindingPage
    operation = "hypotheses_for_run" if hypothesis else "findings_for_run"
    if not isinstance(page, page_type) or page.selection is not selection or page.summary != selection.summary:
        raise InterpretationViewError("interpretation page changed its pinned selection", code="selection_changed")
    if (
        page.snapshot != selection.snapshot
        or not isinstance(page.derived_snapshot, str)
        or _SHA256_RE.fullmatch(page.derived_snapshot) is None
        or (expected_derived_snapshot is not None and page.derived_snapshot != expected_derived_snapshot)
        or not isinstance(page.references_complete, bool)
        or not isinstance(page.items, tuple)
        or len(page.items) > page_size
        or len(page.items) > MAX_INTERPRETATION_VIEW_PAGE_SIZE
    ):
        raise InterpretationViewError("interpretation page exceeds or changed its pinned query bounds", code="invalid_response")
    identities = []
    for item in page.items:
        identities.append(_validate_item(item, selection, hypothesis=hypothesis))
    if len(identities) != len(set(identities)):
        raise InterpretationViewError("interpretation page repeats a stored identity", code="invalid_response")
    if identities != sorted(identities):
        raise InterpretationViewError("interpretation page is not in canonical identity order", code="invalid_response")
    if page.next_continuation is not None:
        _continuation_for(
            page.next_continuation,
            operation=operation,
            selection=selection,
            page_size=page_size,
            derived_snapshot=page.derived_snapshot,
        )
    return page


def _page_size(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_INTERPRETATION_VIEW_PAGE_SIZE:
        raise InterpretationViewError("interpretation page size must be between 1 and 64", code="resource_limit")
    return value


def _status_for(pages: Tuple[Any, ...], *, hypothesis: bool) -> Tuple[str, bool]:
    total = sum(len(page.items) for page in pages)
    continuation = pages[-1].next_continuation if pages else None
    if continuation is not None:
        if len(pages) < MAX_INTERPRETATION_VIEW_PAGES and total < MAX_INTERPRETATION_VIEW_ITEMS:
            return VIEW_MORE_AVAILABLE, True
        return VIEW_LIMIT_REACHED, False
    return (VIEW_READY if total else VIEW_EMPTY), False


def _safe_error(error: BaseException) -> Tuple[str, str, str]:
    code = getattr(error, "code", "client_error")
    if not isinstance(code, str) or _ERROR_RE.fullmatch(code) is None:
        code = "client_error"
    if isinstance(error, SnapshotStale) or code in {"snapshot_stale", "invalid_cursor"}:
        status = VIEW_STALE
    elif code in {"resource_limit", "page_limit", "item_limit"}:
        status = VIEW_BUDGET_EXCEEDED
    elif code in {"interpretation_unavailable", "run_not_finalized"}:
        status = VIEW_UNAVAILABLE
    else:
        status = VIEW_ERROR
    # Exception messages can contain paths or other host/Hub details. Keep a
    # stable diagnostic while preserving the bounded machine-readable code.
    return status, code, "the read-only interpretation query did not complete"


def _make_view(
    view_type: Any,
    selection: BinaryRunSelection,
    program: ProgramLayout,
    page_size: int,
    pages: Tuple[Any, ...],
    *,
    hypothesis: bool,
    error: Optional[BaseException] = None,
) -> Any:
    if error is None:
        status, more = _status_for(pages, hypothesis=hypothesis)
        code = message = None
    else:
        status, code, message = _safe_error(error)
        more = False
    return view_type(
        selection=selection,
        program=program,
        page_size=page_size,
        pages=pages,
        status=status,
        error_code=code,
        error_message=message,
        more_available=more,
    )


@dataclass(frozen=True)
class FindingView:
    """One pinned, transient view of stored Finding records."""

    selection: BinaryRunSelection
    program: ProgramLayout
    page_size: int
    pages: Tuple[FindingPage, ...]
    status: str
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    more_available: bool = False

    def __post_init__(self) -> None:
        _validate_view(self, hypothesis=False)

    @property
    def items(self) -> Tuple[FindingItem, ...]:
        return tuple(item for page in self.pages for item in page.items)

    @property
    def derived_snapshot(self) -> Optional[str]:
        return self.pages[0].derived_snapshot if self.pages else None


@dataclass(frozen=True)
class HypothesisView:
    """One pinned, transient view of stored Hypothesis records."""

    selection: BinaryRunSelection
    program: ProgramLayout
    page_size: int
    pages: Tuple[HypothesisPage, ...]
    status: str
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    more_available: bool = False

    def __post_init__(self) -> None:
        _validate_view(self, hypothesis=True)

    @property
    def items(self) -> Tuple[HypothesisItem, ...]:
        return tuple(item for page in self.pages for item in page.items)

    @property
    def derived_snapshot(self) -> Optional[str]:
        return self.pages[0].derived_snapshot if self.pages else None


def _validate_view(view: Any, *, hypothesis: bool) -> None:
    view_type = HypothesisView if hypothesis else FindingView
    if not isinstance(view, view_type):
        raise InterpretationViewError("view type does not match its interpretation kind", code="selection_invalid")
    if not isinstance(view.selection, BinaryRunSelection) or not isinstance(view.program, ProgramLayout):
        raise InterpretationViewError("view lost its exact Run or Program binding", code="selection_changed")
    if view.program.sha256 != view.selection.binary_sha256:
        raise InterpretationViewError("view Program SHA differs from its selected Run", code="selection_changed")
    size = _page_size(view.page_size)
    if not isinstance(view.pages, tuple) or len(view.pages) > MAX_INTERPRETATION_VIEW_PAGES:
        raise InterpretationViewError("view page collection exceeds its bound", code="resource_limit")
    total = 0
    previous: set[str] = set()
    previous_last: Optional[str] = None
    derived_snapshot: Optional[str] = None
    for page in view.pages:
        _validate_page(
            page,
            view.selection,
            size,
            hypothesis=hypothesis,
            expected_derived_snapshot=derived_snapshot,
        )
        if derived_snapshot is None:
            derived_snapshot = page.derived_snapshot
        identities = {
            item.hypothesis_id if hypothesis else item.finding_id
            for item in page.items
        }
        ordered_page_ids = [item.hypothesis_id if hypothesis else item.finding_id for item in page.items]
        if previous_last is not None and ordered_page_ids and ordered_page_ids[0] <= previous_last:
            raise InterpretationViewError("interpretation continuation is not in canonical identity order", code="invalid_response")
        if previous.intersection(identities):
            raise InterpretationViewError("interpretation continuation repeated a stored identity", code="invalid_response")
        previous.update(identities)
        if ordered_page_ids:
            previous_last = ordered_page_ids[-1]
        total += len(page.items)
    if total > MAX_INTERPRETATION_VIEW_ITEMS:
        raise InterpretationViewError("view item collection exceeds its bound", code="resource_limit")
    if not isinstance(view.status, str) or view.status not in _VIEW_STATUSES or not isinstance(view.more_available, bool):
        raise InterpretationViewError("view status is invalid", code="invalid_response")
    if view.error_code is None:
        if view.error_message is not None or view.status in {VIEW_UNAVAILABLE, VIEW_STALE, VIEW_ERROR, VIEW_BUDGET_EXCEEDED}:
            raise InterpretationViewError("view error state lost its diagnostic", code="invalid_response")
    else:
        if _ERROR_RE.fullmatch(view.error_code) is None or not isinstance(view.error_message, str) or len(view.error_message) > 256:
            raise InterpretationViewError("view error diagnostic is invalid", code="invalid_response")
        if view.status not in {VIEW_UNAVAILABLE, VIEW_STALE, VIEW_ERROR, VIEW_BUDGET_EXCEEDED}:
            raise InterpretationViewError("successful view contains an error", code="invalid_response")
    continuation = view.pages[-1].next_continuation if view.pages else None
    loadable = len(view.pages) < MAX_INTERPRETATION_VIEW_PAGES and total < MAX_INTERPRETATION_VIEW_ITEMS
    if view.more_available:
        if (
            not view.pages
            or continuation is None
            or view.status != VIEW_MORE_AVAILABLE
            or not loadable
        ):
            raise InterpretationViewError("view continuation state is inconsistent", code="invalid_response")
    elif view.status == VIEW_MORE_AVAILABLE:
        raise InterpretationViewError("view omitted an available continuation", code="invalid_response")
    if view.status in {VIEW_READY, VIEW_EMPTY} and continuation is not None:
        raise InterpretationViewError("view omitted its continuation state", code="invalid_response")
    if view.status == VIEW_LIMIT_REACHED:
        if continuation is None or loadable or view.more_available:
            raise InterpretationViewError("view limit state disagrees with its continuation", code="invalid_response")
    elif continuation is not None and not view.more_available and view.error_code is None:
        raise InterpretationViewError("view omitted its continuation state", code="invalid_response")
    if view.status == VIEW_READY and total == 0:
        raise InterpretationViewError("ready view contains no interpretations", code="invalid_response")
    if view.status == VIEW_EMPTY and total != 0:
        raise InterpretationViewError("empty view contains interpretations", code="invalid_response")


def _query_page(
    client: Any,
    selection: BinaryRunSelection,
    current_program_provider: Callable[[], Any],
    current_selection: BinaryRunSelection,
    page_size: int,
    *,
    hypothesis: bool,
    continuation: Optional[Continuation] = None,
    program_binding: Optional[ProgramLayout] = None,
) -> Tuple[Any, ProgramLayout]:
    selection = _selection_for(client, selection, current_selection)
    before = _program_layout(current_program_provider, selection)
    if program_binding is not None and before != program_binding:
        raise NavigationError("the selected Program changed before interpretation query", code="layout_changed")
    operation = "hypotheses_for_run" if hypothesis else "findings_for_run"
    method = getattr(client, operation, None)
    if not callable(method):
        raise InterpretationViewError("protected interpretation query is unavailable", code="interpretation_unavailable")
    page = method(selection, page_size=page_size, continuation=continuation)
    _validate_page(page, selection, page_size, hypothesis=hypothesis)
    after = _program_layout(current_program_provider, selection)
    if after != before or current_selection != selection:
        raise NavigationError("the selected Program or Run changed during interpretation query", code="layout_changed")
    return page, before


def _query_view(
    client: Any,
    selection: BinaryRunSelection,
    current_program_provider: Callable[[], Any],
    *,
    current_selection: BinaryRunSelection,
    page_size: int,
    hypothesis: bool,
) -> Any:
    view_type = HypothesisView if hypothesis else FindingView
    size = _page_size(page_size)
    if not isinstance(selection, BinaryRunSelection):
        raise InterpretationViewError("an explicit selected Run is required", code="selection_invalid")
    try:
        page, program = _query_page(
            client,
            selection,
            current_program_provider,
            current_selection,
            size,
            hypothesis=hypothesis,
        )
    except (AnalystClientError, NavigationError) as error:
        try:
            program = _program_layout(current_program_provider, selection)
        except (AnalystClientError, NavigationError):
            raise
        return _make_view(view_type, selection, program, size, (), hypothesis=hypothesis, error=error)
    return _make_view(view_type, selection, program, size, (page,), hypothesis=hypothesis)


def query_finding_view(
    client: Any,
    selection: BinaryRunSelection,
    current_program_provider: Callable[[], Any],
    *,
    current_selection: BinaryRunSelection,
    page_size: int = 32,
) -> FindingView:
    """Load exactly one explicitly bounded page of stored Findings."""

    return _query_view(
        client,
        selection,
        current_program_provider,
        current_selection=current_selection,
        page_size=page_size,
        hypothesis=False,
    )


def query_hypothesis_view(
    client: Any,
    selection: BinaryRunSelection,
    current_program_provider: Callable[[], Any],
    *,
    current_selection: BinaryRunSelection,
    page_size: int = 32,
) -> HypothesisView:
    """Load exactly one explicitly bounded page of stored Hypotheses."""

    return _query_view(
        client,
        selection,
        current_program_provider,
        current_selection=current_selection,
        page_size=page_size,
        hypothesis=True,
    )


def _load_more(
    client: Any,
    view: Any,
    current_program_provider: Callable[[], Any],
    *,
    current_selection: BinaryRunSelection,
    hypothesis: bool,
) -> Any:
    view_type = HypothesisView if hypothesis else FindingView
    if not isinstance(view, view_type):
        raise InterpretationViewError("load more requires the matching interpretation view", code="selection_invalid")
    if not view.more_available or not view.pages or view.pages[-1].next_continuation is None:
        raise InterpretationViewError("the view has no loadable continuation", code="no_more_results")
    total = len(view.items)
    if len(view.pages) >= MAX_INTERPRETATION_VIEW_PAGES or total >= MAX_INTERPRETATION_VIEW_ITEMS:
        return _make_view(
            view_type,
            view.selection,
            view.program,
            view.page_size,
            view.pages,
            hypothesis=hypothesis,
            error=NavigationError("interpretation view page/item budget reached", code="resource_limit"),
        )
    try:
        _validate_context(view.selection, view.program, current_selection, current_program_provider)
        if getattr(client, "expected_hub_id", None) != view.selection.hub_id:
            raise NavigationError("interpretation client Hub differs from pinned view", code="hub_mismatch")
        previous = view.pages[-1]
        cursor = _continuation_for(
            previous.next_continuation,
            operation="hypotheses_for_run" if hypothesis else "findings_for_run",
            selection=view.selection,
            page_size=view.page_size,
            derived_snapshot=previous.derived_snapshot,
        )
        page, _program = _query_page(
            client,
            view.selection,
            current_program_provider,
            current_selection,
            view.page_size,
            hypothesis=hypothesis,
            continuation=cursor,
            program_binding=view.program,
        )
        _validate_page(
            page,
            view.selection,
            view.page_size,
            hypothesis=hypothesis,
            expected_derived_snapshot=previous.derived_snapshot,
        )
        existing_ids = {
            item.hypothesis_id if hypothesis else item.finding_id
            for item in view.items
        }
        new_ids = {
            item.hypothesis_id if hypothesis else item.finding_id
            for item in page.items
        }
        last_retained_id = (
            view.items[-1].hypothesis_id if hypothesis else view.items[-1].finding_id
        ) if view.items else None
        first_new_id = (
            page.items[0].hypothesis_id if hypothesis else page.items[0].finding_id
        ) if page.items else None
        if last_retained_id is not None and first_new_id is not None and first_new_id <= last_retained_id:
            raise InterpretationViewError("interpretation continuation is not in canonical identity order", code="invalid_response")
        if existing_ids.intersection(new_ids):
            raise InterpretationViewError("interpretation continuation overlaps retained identities", code="invalid_response")
        if total + len(page.items) > MAX_INTERPRETATION_VIEW_ITEMS:
            raise NavigationError("interpretation view item budget reached", code="resource_limit")
    except (AnalystClientError, NavigationError) as error:
        return _make_view(view_type, view.selection, view.program, view.page_size, view.pages, hypothesis=hypothesis, error=error)
    return _make_view(view_type, view.selection, view.program, view.page_size, view.pages + (page,), hypothesis=hypothesis)


def load_more_finding_view(
    client: Any,
    view: FindingView,
    current_program_provider: Callable[[], Any],
    *,
    current_selection: BinaryRunSelection,
) -> FindingView:
    """Load one explicit Finding continuation page, never the entire query."""

    return _load_more(client, view, current_program_provider, current_selection=current_selection, hypothesis=False)


def load_more_hypothesis_view(
    client: Any,
    view: HypothesisView,
    current_program_provider: Callable[[], Any],
    *,
    current_selection: BinaryRunSelection,
) -> HypothesisView:
    """Load one explicit Hypothesis continuation page, never the entire query."""

    return _load_more(client, view, current_program_provider, current_selection=current_selection, hypothesis=True)


def refresh_finding_view(
    client: Any,
    view: FindingView,
    current_program_provider: Callable[[], Any],
    *,
    current_selection: BinaryRunSelection,
) -> FindingView:
    """Replace a Finding view from page one; pages are never merged across refreshes."""

    if not isinstance(view, FindingView):
        raise InterpretationViewError("refresh requires a Finding view", code="selection_invalid")
    return query_finding_view(
        client,
        view.selection,
        current_program_provider,
        current_selection=current_selection,
        page_size=view.page_size,
    )


def refresh_hypothesis_view(
    client: Any,
    view: HypothesisView,
    current_program_provider: Callable[[], Any],
    *,
    current_selection: BinaryRunSelection,
) -> HypothesisView:
    """Replace a Hypothesis view from page one; pages are never merged across refreshes."""

    if not isinstance(view, HypothesisView):
        raise InterpretationViewError("refresh requires a Hypothesis view", code="selection_invalid")
    return query_hypothesis_view(
        client,
        view.selection,
        current_program_provider,
        current_selection=current_selection,
        page_size=view.page_size,
    )


def _escape(value: Any, max_bytes: int = 2048) -> str:
    if not isinstance(value, str):
        value = "<invalid>"
    output = []
    size = 0
    consumed = 0
    for character in value:
        codepoint = ord(character)
        if 0x20 <= codepoint <= 0x7E and character not in "\\<>&\"'":
            escaped = character
        elif codepoint <= 0xFF:
            escaped = "\\x%02x" % codepoint
        elif codepoint <= 0xFFFF:
            escaped = "\\u%04x" % codepoint
        else:
            escaped = "\\U%08x" % codepoint
        if size + len(escaped) > max_bytes:
            break
        output.append(escaped)
        size += len(escaped)
        consumed += 1
    result = "".join(output)
    if consumed < len(value):
        result = result[: max(0, max_bytes - 3)] + "..."
    return result


def _source_text(source: Any) -> str:
    values = [("kind", source.kind)]
    for name in {
        "analyst": ("identifier",),
        "deterministic_rule": ("rule_id", "rule_version"),
        "heuristic": ("heuristic_id", "heuristic_version"),
        "ai": ("provider", "model"),
    }[source.kind]:
        values.append((name, getattr(source, name)))
    return "origin_source_metadata=" + ",".join("%s:%s" % (name, _escape(value, 256)) for name, value in values)


def _references_text(item: Any) -> str:
    reference_map = {reference.evidence_id: reference for reference in item.evidence_references}
    summaries = []
    for evidence_id in item.evidence_ids:
        reference = reference_map.get(evidence_id)
        if reference is None:
            summaries.append("%s:unresolved" % _escape(evidence_id, 256))
            continue
        prefix = "%s:%s[%s" % (
            _escape(evidence_id, 256),
            _escape(reference.kind, 32),
            _escape(reference.resolution, 32),
        )
        if reference.kind == "runtime_evidence" and reference.evidence_items:
            evidence = reference.evidence_items[0]
            suffix = ";module_id=%s;sha256=%s;rva=%s;projected_items=%d" % (
                _escape(evidence.module_id or "unresolved", 80),
                _escape(evidence.module_sha256 or "unresolved", 64),
                _escape(evidence.rva or "unresolved", 18),
                len(reference.evidence_items),
            )
        elif reference.kind == "mapping_evidence" and reference.verified_mappings:
            mapping = reference.verified_mappings[0]
            suffix = ";mapping_id=%s;source_evidence_id=%s;module_id=%s;sha256=%s;rva=%s;verified_mappings=%d" % (
                _escape(mapping.mapping_id, 256),
                _escape(mapping.evidence_id, 256),
                _escape(mapping.module_id, 80),
                _escape(mapping.module_sha256, 64),
                _escape(mapping.rva, 18),
                len(reference.verified_mappings),
            )
        else:
            suffix = ";no_projected_address"
        summaries.append(prefix + suffix + "]")
    return ",".join(summaries)


def _run_header(view: Any, *, kind: str) -> list[str]:
    summary = view.selection.summary
    if summary.live:
        publication = "live/unpublished"
    elif summary.committed:
        publication = "finalized/committed"
    elif summary.outcome is not None:
        publication = "terminal/unpublished"
    else:
        publication = "unpublished"
    return [
        "TraceWeaver %s status=%s publication=%s outcome=%s complete=%s" % (
            kind,
            view.status,
            publication,
            _escape(summary.outcome or "none", 128),
            str(summary.completed).lower(),
        ),
        "hub=%s node=%s run=%s module=%s sha256=%s content_identity=%s query_snapshot=%s derived_snapshot=%s" % (
            _escape(view.selection.hub_id, 256),
            _escape(view.selection.node_id, 256),
            _escape(view.selection.run_id, 256),
            _escape(view.selection.module_id, 80),
            _escape(view.selection.binary_sha256, 64),
            _escape(summary.content_identity or "unpublished", 80),
            _escape(view.selection.snapshot, 64),
            _escape(view.derived_snapshot or "unavailable", 64),
        ),
        "pages=%d items=%d more_available=%s references_complete=%s" % (
            len(view.pages),
            len(view.items),
            str(view.more_available).lower(),
            str(all(page.references_complete for page in view.pages)).lower() if view.pages else "unknown",
        ),
    ]


def _format_items(items: Tuple[Any, ...], *, hypothesis: bool) -> list[str]:
    lines = []
    for index, item in enumerate(items, 1):
        evidence = _references_text(item)
        reference_state = _escape(item.reference_completeness, 32)
        source_content = _escape(item.source_content_identity, 80)
        source = _source_text(item.source)
        common = "created_at=%s claim=%s %s source_content_identity=%s reference_completeness=%s citations={%s}" % (
            _escape(item.created_at, 256),
            _escape(item.claim, MAX_INTERPRETATION_CLAIM_BYTES),
            source,
            source_content,
            reference_state,
            evidence,
        )
        if hypothesis:
            lines.append(
                "%03d hypothesis id=%s kind=provisional interpretation, not observed fact lifecycle=Open (implicit; lifecycle not persisted) %s" % (
                    index,
                    _escape(item.hypothesis_id, 256),
                    common,
                )
            )
        else:
            lines.append(
                "%03d finding id=%s severity=%s %s" % (
                    index,
                    _escape(item.finding_id, 256),
                    _escape(item.severity, 32) + " (stored label; not a computed risk score)",
                    common,
                )
            )
    return lines


def _format_view(view: Any, *, hypothesis: bool, max_bytes: int) -> str:
    view_type = HypothesisView if hypothesis else FindingView
    if not isinstance(view, view_type):
        raise InterpretationViewError("formatter requires the matching typed view", code="presentation_invalid")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 128 <= max_bytes <= MAX_INTERPRETATION_VIEW_TEXT_BYTES:
        raise InterpretationViewError("interpretation text bound is invalid", code="resource_limit")
    kind = "hypotheses" if hypothesis else "findings"
    lines = _run_header(view, kind=kind)
    if view.error_code is not None:
        lines.append("error=%s %s" % (_escape(view.error_code, 64), _escape(view.error_message or "", 256)))
    elif not view.items:
        lines.append("No stored %s in this selected Run; this does not establish absence of suspicious behavior." % kind)
    if view.items:
        lines.append("Evidence citations are contextual support; related correlations are not stored interpretation fields.")
        lines.append("Source fields are origin metadata only; this view does not execute analysis.")
    if view.status == VIEW_LIMIT_REACHED:
        lines.append(
            "More stored interpretations may exist; the local page/item limit was reached and no further page was loaded."
        )
    item_lines = _format_items(view.items, hypothesis=hypothesis)
    lines.extend(item_lines)
    text = "\n".join(lines)
    encoded = text.encode("ascii", "strict")
    if len(encoded) <= max_bytes:
        return text
    marker = "presentation truncated; rendered_rows=%d total_rows=%d; remaining rows not rendered or selectable"
    prefix_lines = lines[: len(lines) - len(item_lines)]
    rendered: list[str] = []
    used = 0
    reserve = 128
    prefix_complete = True
    for line in prefix_lines:
        needed = len(line.encode("ascii")) + (1 if rendered else 0)
        if used + needed + reserve > max_bytes:
            prefix_complete = False
            break
        rendered.append(line)
        used += needed
    rendered_rows: list[str] = []
    if prefix_complete:
        for line in item_lines:
            needed = len(line.encode("ascii")) + 1
            if used + needed + reserve > max_bytes:
                break
            rendered.append(line)
            rendered_rows.append(line)
            used += needed
    status = marker % (len(rendered_rows), len(item_lines))
    output = "\n".join(rendered + [status])
    if len(output.encode("ascii")) <= max_bytes:
        return output
    # Small caller-provided caps may not fit the full context prefix. In that
    # case show an inert truncation notice without any selectable row identity.
    fallback = "presentation truncated; no rows rendered or selectable"
    return fallback if len(fallback) <= max_bytes else fallback[:max_bytes]


def format_finding_view(view: FindingView, *, max_bytes: int = MAX_INTERPRETATION_VIEW_TEXT_BYTES) -> str:
    """Format stored Finding fields as bounded inert ASCII, preserving severity and citations."""

    return _format_view(view, hypothesis=False, max_bytes=max_bytes)


def format_hypothesis_view(
    view: HypothesisView,
    *,
    max_bytes: int = MAX_INTERPRETATION_VIEW_TEXT_BYTES,
) -> str:
    """Format stored Hypothesis fields without implying a persisted lifecycle decision."""

    return _format_view(view, hypothesis=True, max_bytes=max_bytes)


def interpretation_view_binding(view: Any) -> str:
    """Hash the exact typed view, selected Run, page snapshots and Program layout."""

    if not isinstance(view, (FindingView, HypothesisView)):
        raise InterpretationViewError("binding requires a typed interpretation view", code="selection_invalid")
    is_hypothesis = isinstance(view, HypothesisView)
    value = {
        "kind": "hypothesis" if is_hypothesis else "finding",
        "hub_id": view.selection.hub_id,
        "node_id": view.selection.node_id,
        "run_id": view.selection.run_id,
        "module_id": view.selection.module_id,
        "module_sha256": view.selection.binary_sha256,
        "selection_snapshot": view.selection.snapshot,
        "content_identity": view.selection.summary.content_identity,
        "program_instance_id": view.program.instance_id,
        "program_object_token": view.program.object_token,
        "program_sha256": view.program.sha256,
        "page_size": view.page_size,
        "pages": [page.derived_snapshot for page in view.pages],
        "status": view.status,
        "items": [
            item.hypothesis_id if is_hypothesis else item.finding_id
            for item in view.items
        ],
    }
    canonical = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class FindingViewAction:
    """An indexed local action bound to the exact Finding view object."""

    kind: str
    view_binding_sha256: str
    bound_view: FindingView
    record_id: Optional[str] = None
    evidence_id: Optional[str] = None
    reference_kind: Optional[str] = None


@dataclass(frozen=True)
class HypothesisViewAction:
    """An indexed local action bound to the exact Hypothesis view object."""

    kind: str
    view_binding_sha256: str
    bound_view: HypothesisView
    record_id: Optional[str] = None
    evidence_id: Optional[str] = None
    reference_kind: Optional[str] = None


def _validate_view_action(action: Any, view: Any, *, hypothesis: bool) -> None:
    action_type = HypothesisViewAction if hypothesis else FindingViewAction
    if not isinstance(action, action_type) or action.bound_view is not view:
        raise InterpretationViewError("host action is detached from its original view", code="selection_changed")
    if action.kind not in {"load_more", "refresh", "close", "context_changed", "select_citation"}:
        raise InterpretationViewError("host action is unsupported", code="host_view_error")
    if action.view_binding_sha256 != interpretation_view_binding(view):
        raise InterpretationViewError("host action binding changed", code="selection_changed")
    citation_fields = (action.record_id, action.evidence_id, action.reference_kind)
    if action.kind == "select_citation":
        if any(not isinstance(value, str) for value in citation_fields):
            raise InterpretationViewError("citation action omitted its exact reference identity", code="host_view_error")
    elif any(value is not None for value in citation_fields):
        raise InterpretationViewError("non-citation action contains citation identity", code="host_view_error")


def resolve_finding_view_action(action: FindingViewAction, view: FindingView) -> str:
    """Validate an action against the precise Finding view that was displayed."""

    _validate_view_action(action, view, hypothesis=False)
    return action.kind


def resolve_hypothesis_view_action(action: HypothesisViewAction, view: HypothesisView) -> str:
    """Validate an action against the precise Hypothesis view that was displayed."""

    _validate_view_action(action, view, hypothesis=True)
    return action.kind


@dataclass(frozen=True)
class InterpretationCitationSelection:
    """One exact stored interpretation citation selected from its original view."""

    view: Any
    item: Any
    reference: AnalystEvidenceReference

    def __post_init__(self) -> None:
        hypothesis = isinstance(self.view, HypothesisView)
        expected_view = HypothesisView if hypothesis else FindingView
        expected_item = HypothesisItem if hypothesis else FindingItem
        if not isinstance(self.view, expected_view) or not isinstance(self.item, expected_item):
            raise InterpretationViewError("citation selection lost its typed view or interpretation", code="selection_invalid")
        identity = self.item.hypothesis_id if hypothesis else self.item.finding_id
        if not any(item is self.item for item in self.view.items) or not any(
            reference is self.reference for reference in self.item.evidence_references
        ):
            raise InterpretationViewError("citation is detached from its retained interpretation", code="selection_changed")
        if self.reference.evidence_id not in self.item.evidence_ids:
            raise InterpretationViewError("citation is not one of the interpretation's exact stored IDs", code="selection_changed")
        _safe_interpretation_id(identity, "interpretation identity")


def _resolve_citation_action(action: Any, view: Any, *, hypothesis: bool) -> InterpretationCitationSelection:
    _validate_view_action(action, view, hypothesis=hypothesis)
    if action.kind != "select_citation":
        raise InterpretationViewError("host action did not select a citation", code="selection_invalid")
    expected_kind = HypothesisItem if hypothesis else FindingItem
    identity_name = "hypothesis_id" if hypothesis else "finding_id"
    matches = [item for item in view.items if getattr(item, identity_name) == action.record_id]
    if len(matches) != 1:
        raise InterpretationViewError("selected interpretation is absent or ambiguous", code="selection_changed")
    references = [
        reference
        for reference in matches[0].evidence_references
        if reference.evidence_id == action.evidence_id and reference.kind == action.reference_kind
    ]
    if len(references) != 1:
        raise InterpretationViewError("selected citation is absent or ambiguous", code="selection_changed")
    if not isinstance(matches[0], expected_kind):
        raise InterpretationViewError("selected interpretation kind changed", code="selection_changed")
    return InterpretationCitationSelection(view=view, item=matches[0], reference=references[0])


def resolve_finding_citation_action(
    action: FindingViewAction,
    view: FindingView,
) -> InterpretationCitationSelection:
    """Resolve a selected Finding citation only against the exact displayed view."""

    return _resolve_citation_action(action, view, hypothesis=False)


def resolve_hypothesis_citation_action(
    action: HypothesisViewAction,
    view: HypothesisView,
) -> InterpretationCitationSelection:
    """Resolve a selected Hypothesis citation only against the exact displayed view."""

    return _resolve_citation_action(action, view, hypothesis=True)


@dataclass(frozen=True)
class RuntimeEvidenceCitation:
    """A selected runtime citation returned as the existing exact navigation target."""

    citation: InterpretationCitationSelection
    target: EvidenceNavigationTarget


@dataclass(frozen=True)
class VerifiedMappingCitation:
    """Selected mapping-evidence provenance; mapping IDs are never runtime IDs."""

    citation: InterpretationCitationSelection
    mappings: Tuple[AnalystVerifiedMapping, ...]

    def __post_init__(self) -> None:
        if self.citation.reference.kind != "mapping_evidence" or not isinstance(self.mappings, tuple):
            raise InterpretationViewError("mapping citation is invalid", code="selection_invalid")
        if self.mappings != self.citation.reference.verified_mappings:
            raise InterpretationViewError("mapping facts detached from the selected citation", code="selection_changed")


def inspect_interpretation_citation(
    client: Any,
    citation: InterpretationCitationSelection,
    current_program_provider: Callable[[], Any],
    *,
    current_selection: BinaryRunSelection,
) -> RuntimeEvidenceCitation | VerifiedMappingCitation:
    """Resolve one selected citation through existing evidence or mapping facts.

    Runtime evidence is re-queried by its projected selected-module RVA through
    the existing exact evidence query. Mapping references return the already
    verified mapping projection and are never sent to runtime correlation APIs.
    """

    if not isinstance(citation, InterpretationCitationSelection):
        raise InterpretationViewError("citation inspection requires a bound selection", code="selection_invalid")
    view = citation.view
    validate_interpretation_view_context(view, current_selection, current_program_provider)
    if getattr(client, "expected_hub_id", None) != view.selection.hub_id:
        raise NavigationError("citation client is not pinned to the selected Hub", code="hub_mismatch")
    reference = citation.reference
    if reference.kind == "mapping_evidence":
        return VerifiedMappingCitation(citation=citation, mappings=reference.verified_mappings)
    if reference.kind != "runtime_evidence":
        raise NavigationError("citation kind has no supported inspection path", code="not_navigable")
    if reference.resolution != "projected" or len(reference.evidence_items) != 1:
        raise NavigationError("runtime citation has no unique projected evidence location", code="not_navigable")
    evidence = reference.evidence_items[0]
    if (
        evidence.evidence_id != reference.evidence_id
        or evidence.module_id != view.selection.module_id
        or evidence.module_sha256 != view.selection.binary_sha256
    ):
        raise NavigationError("runtime citation lacks exact selected-module identity", code="identity_mismatch")
    point = EvidencePointQuery(evidence.rva)
    program = current_program_provider()
    adapter = GhidraProgramAdapter(program)
    layout = adapter.capture_layout()
    if layout != view.program:
        raise NavigationError("selected Program changed before citation inspection", code="layout_changed")
    virtual_address = layout.image_base_va + point.rva
    if virtual_address > layout.address_max_va:
        raise NavigationError("citation RVA exceeds the selected Program address space", code="address_unmapped")
    result = query_address(client, view.selection, current_program_provider, adapter.address_for_offset(virtual_address))
    matches = [item for item in result.items if item.evidence_id == reference.evidence_id]
    if len(matches) != 1:
        raise NavigationError("existing evidence query did not return the selected citation", code="citation_mismatch")
    target = map_evidence_item(result, matches[0], current_program_provider)
    return RuntimeEvidenceCitation(citation=citation, target=target)
