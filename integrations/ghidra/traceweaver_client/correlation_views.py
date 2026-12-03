"""Immutable, evidence-centered views over the protected correlation query.

This module only presents the Hub's existing deterministic edges. It never
derives correlations locally, recursively expands peers, or mutates a program.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass
from typing import Any, Callable, Optional, Tuple

from .errors import (
    AnalystClientError,
    CorrelationUnavailable,
    CorrelationViewError,
    NavigationBudgetExceeded,
    NavigationError,
    SnapshotStale,
)
from .models import (
    AnalystCorrelation,
    AnalystCorrelationEndpoint,
    AnalystCorrelationSource,
    AnalystRunSummary,
    CorrelationPage,
    Continuation,
    EvidencePointQuery,
)
from .navigation import (
    EvidenceNavigationTarget,
    ProgramLayout,
    StaticAddressMapping,
    map_evidence_item,
    map_selected_rva,
    navigate_to_static_mapping,
)
from .discovery import BinaryRunSelection

MAX_CORRELATION_VIEW_PAGE_SIZE = 64
MAX_CORRELATION_VIEW_PAGES = 4
MAX_CORRELATION_VIEW_ITEMS = 256
MAX_CORRELATION_VIEW_TEXT_BYTES = 64 * 1024
MAX_CORRELATION_REVALIDATION_SECONDS = 32.0
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CORRELATION_ID_RE = re.compile(r"^[A-Za-z0-9_.:+-]{1,1024}$")
_SOURCE_ID_RE = re.compile(r"^[A-Za-z0-9_.:+-]{1,256}$")
_RELATION_RE = re.compile(r"^[a-z0-9_]{1,128}$")
_RULE_RE = re.compile(r"^[A-Za-z0-9_.:+-]{1,256}$")
_ENDPOINT_KINDS = frozenset(
    {"evidence", "module", "function", "session", "process", "thread", "stack_frame", "buffer", "string"}
)

VIEW_READY = "ready"
VIEW_EMPTY = "empty"
VIEW_MORE_AVAILABLE = "more_available"
VIEW_UNAVAILABLE = "unavailable"
VIEW_STALE = "stale"
VIEW_ERROR = "error"
VIEW_BUDGET_EXCEEDED = "budget_exceeded"
_VIEW_STATUSES = frozenset(
    {
        VIEW_READY,
        VIEW_EMPTY,
        VIEW_MORE_AVAILABLE,
        VIEW_UNAVAILABLE,
        VIEW_STALE,
        VIEW_ERROR,
        VIEW_BUDGET_EXCEEDED,
    }
)

_NAV_SUPPORTING = "supporting_only"
_NAV_UNRESOLVED = "unresolved"
_NAV_OTHER_MODULE = "other_module"
_NAV_SAME_MODULE = "same_module_candidate"
_NAV_STATUSES = frozenset({_NAV_SUPPORTING, _NAV_UNRESOLVED, _NAV_OTHER_MODULE, _NAV_SAME_MODULE})


def _safe_ascii(value: Any, pattern: re.Pattern[str], field: str) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise CorrelationViewError("correlation view contains invalid %s" % field, code="invalid_response")
    return value


def _canonical_rva(value: Any) -> int:
    if not isinstance(value, str) or len(value) > 18 or not value.startswith("0x"):
        raise CorrelationViewError("correlation endpoint RVA is malformed", code="invalid_response")
    try:
        numeric = EvidencePointQuery(value).rva
    except AnalystClientError as error:
        raise CorrelationViewError("correlation endpoint RVA is malformed", code="invalid_response") from error
    if value != "0x%x" % numeric:
        raise CorrelationViewError("correlation endpoint RVA is not canonical", code="invalid_response")
    return numeric


def _validate_endpoint(endpoint: Any) -> AnalystCorrelationEndpoint:
    if not isinstance(endpoint, AnalystCorrelationEndpoint):
        raise CorrelationViewError("correlation endpoint has an invalid type", code="invalid_response")
    if not isinstance(endpoint.kind, str) or endpoint.kind not in _ENDPOINT_KINDS:
        raise CorrelationViewError("correlation endpoint kind is unsupported", code="invalid_response")
    _safe_ascii(endpoint.id, _CORRELATION_ID_RE, "endpoint identity")
    if endpoint.module_id is not None:
        _safe_ascii(endpoint.module_id, _SOURCE_ID_RE, "endpoint module ID")
    if endpoint.module_sha256 is not None:
        if not isinstance(endpoint.module_sha256, str) or _SHA256_RE.fullmatch(endpoint.module_sha256) is None:
            raise CorrelationViewError("correlation endpoint SHA-256 is malformed", code="invalid_response")
        if endpoint.module_id != "sha256:" + endpoint.module_sha256:
            raise CorrelationViewError("correlation endpoint module/SHA binding is inconsistent", code="invalid_response")
    if endpoint.rva is not None:
        _canonical_rva(endpoint.rva)
        if endpoint.module_id is None or endpoint.module_sha256 is None:
            raise CorrelationViewError("correlation endpoint RVA has no verified module identity", code="invalid_response")
    return endpoint


def _validate_correlation(item: Any, selection: Any, selected_evidence_id: str) -> AnalystCorrelation:
    if not isinstance(item, AnalystCorrelation):
        raise CorrelationViewError("correlation page contains an invalid item", code="invalid_response")
    if (
        isinstance(item.schema_version, bool)
        or not isinstance(item.schema_version, int)
        or item.schema_version != 1
        or not isinstance(item.run_id, str)
        or item.run_id != selection.run_id
        or item.method != "deterministic"
    ):
        raise CorrelationViewError("correlation item is not bound to the selected Run", code="selection_changed")
    _safe_ascii(item.correlation_id, _CORRELATION_ID_RE, "correlation ID")
    if not isinstance(item.relationship, str) or _RELATION_RE.fullmatch(item.relationship) is None:
        raise CorrelationViewError("correlation relationship is malformed", code="invalid_response")
    if not isinstance(item.source, AnalystCorrelationSource):
        raise CorrelationViewError("correlation source provenance has an invalid type", code="invalid_response")
    if (
        not isinstance(item.source.kind, str)
        or item.source.kind != "deterministic_rule"
        or not isinstance(item.source.rule_id, str)
        or _RULE_RE.fullmatch(item.source.rule_id) is None
        or not isinstance(item.source.rule_version, str)
        or _RULE_RE.fullmatch(item.source.rule_version) is None
    ):
        raise CorrelationViewError("correlation rule provenance is malformed", code="invalid_response")
    from_endpoint = _validate_endpoint(item.from_endpoint)
    to_endpoint = _validate_endpoint(item.to_endpoint)
    if not isinstance(item.evidence_ids, tuple) or not 1 <= len(item.evidence_ids) <= 2:
        raise CorrelationViewError("correlation citations are not an immutable bounded tuple", code="resource_limit")
    for evidence_id in item.evidence_ids:
        _safe_ascii(evidence_id, _SOURCE_ID_RE, "evidence citation")
    if tuple(sorted(set(item.evidence_ids))) != item.evidence_ids:
        raise CorrelationViewError("correlation citations are not canonical", code="invalid_response")
    if selected_evidence_id not in item.evidence_ids:
        raise CorrelationViewError("correlation does not cite the selected evidence", code="selection_changed")
    if from_endpoint.kind == "evidence" and from_endpoint.id not in item.evidence_ids:
        raise CorrelationViewError("correlation source evidence lacks its citation", code="invalid_response")
    if to_endpoint.kind == "evidence" and to_endpoint.id not in item.evidence_ids:
        raise CorrelationViewError("correlation destination evidence lacks its citation", code="invalid_response")
    return item


def _evidence_ids_digest(evidence_id: str) -> str:
    canonical = json.dumps([evidence_id], ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(canonical).hexdigest()


def _validate_page(
    page: Any,
    target: EvidenceNavigationTarget,
    page_size: int,
) -> CorrelationPage:
    if not isinstance(page, CorrelationPage) or not isinstance(page.items, tuple):
        raise CorrelationViewError("Hub returned an invalid correlation page", code="invalid_response")
    selection = target.result.selection
    evidence_id = target.item.evidence_id
    digest = _evidence_ids_digest(evidence_id)
    if not isinstance(page.summary, AnalystRunSummary) or (
        page.snapshot != selection.snapshot
        or page.summary != selection.summary
        or page.summary.node_id != selection.node_id
        or page.summary.run_id != selection.run_id
        or page.summary.content_identity != selection.summary.content_identity
        or page.evidence_ids_sha256 != digest
    ):
        raise CorrelationViewError("correlation page changed its pinned query context", code="selection_changed")
    if not isinstance(page.derived_snapshot, str) or _SHA256_RE.fullmatch(page.derived_snapshot) is None:
        raise CorrelationViewError("correlation derived snapshot is malformed", code="invalid_response")
    if len(page.items) > page_size or len(page.items) > MAX_CORRELATION_VIEW_PAGE_SIZE:
        raise CorrelationViewError("correlation page exceeds its visible-item budget", code="resource_limit")
    previous: Optional[str] = None
    for item in page.items:
        _validate_correlation(item, selection, evidence_id)
        if previous is not None and item.correlation_id <= previous:
            raise CorrelationViewError("correlation page order is not canonical", code="invalid_response")
        previous = item.correlation_id
    continuation = page.next_continuation
    if continuation is not None and (
        not isinstance(continuation, Continuation)
        or
        continuation.operation != "correlations_for_evidence"
        or continuation.module_sha256 != selection.binary_sha256
        or continuation.module_id != selection.module_id
        or continuation.node_id != selection.node_id
        or continuation.run_id != selection.run_id
        or continuation.page_size != page_size
        or continuation.snapshot != selection.snapshot
        or continuation.expected_snapshot != selection.snapshot
        or continuation.expected_content_identity != selection.summary.content_identity
        or continuation.evidence_ids_sha256 != digest
        or continuation.expected_derived_snapshot != page.derived_snapshot
    ):
        raise CorrelationViewError("correlation continuation lost its query binding", code="invalid_cursor")
    return page


def _endpoint_status(endpoint: AnalystCorrelationEndpoint, selection: Any) -> str:
    if endpoint.module_id is None or endpoint.module_sha256 is None or endpoint.rva is None:
        return _NAV_UNRESOLVED
    if endpoint.module_id != selection.module_id or endpoint.module_sha256 != selection.binary_sha256:
        return _NAV_OTHER_MODULE
    return _NAV_SAME_MODULE


@dataclass(frozen=True)
class CorrelationViewRow:
    """One presentation row for a directed edge or citation-only support."""

    correlation: AnalystCorrelation
    selected_evidence_id: str
    direction: str
    peer_endpoint: Optional[AnalystCorrelationEndpoint]
    navigation_status: str

    def __post_init__(self) -> None:
        _safe_ascii(self.selected_evidence_id, _SOURCE_ID_RE, "selected evidence ID")
        if not isinstance(self.correlation, AnalystCorrelation):
            raise CorrelationViewError("correlation row lost its typed edge", code="invalid_response")
        if not isinstance(self.direction, str) or self.direction not in {"incoming", "outgoing", "supporting"}:
            raise CorrelationViewError("correlation row direction is invalid", code="invalid_response")
        if not isinstance(self.navigation_status, str) or self.navigation_status not in _NAV_STATUSES:
            raise CorrelationViewError("correlation row navigation status is invalid", code="invalid_response")
        from_endpoint = _validate_endpoint(self.correlation.from_endpoint)
        to_endpoint = _validate_endpoint(self.correlation.to_endpoint)
        if self.direction == "outgoing":
            if from_endpoint.kind != "evidence" or from_endpoint.id != self.selected_evidence_id:
                raise CorrelationViewError("outgoing row is not directed from selected evidence", code="invalid_response")
            if self.peer_endpoint != to_endpoint:
                raise CorrelationViewError("outgoing row peer does not match its destination", code="invalid_response")
        elif self.direction == "incoming":
            if to_endpoint.kind != "evidence" or to_endpoint.id != self.selected_evidence_id:
                raise CorrelationViewError("incoming row is not directed to selected evidence", code="invalid_response")
            if self.peer_endpoint != from_endpoint:
                raise CorrelationViewError("incoming row peer does not match its source", code="invalid_response")
        else:
            if self.selected_evidence_id not in self.correlation.evidence_ids:
                raise CorrelationViewError("supporting row lacks its selected citation", code="invalid_response")
            if (
                (from_endpoint.kind == "evidence" and from_endpoint.id == self.selected_evidence_id)
                or (to_endpoint.kind == "evidence" and to_endpoint.id == self.selected_evidence_id)
                or self.peer_endpoint is not None
            ):
                raise CorrelationViewError("supporting row fabricates an evidence direction or peer", code="invalid_response")
            if self.navigation_status != _NAV_SUPPORTING:
                raise CorrelationViewError("supporting row has an invalid navigation status", code="invalid_response")


def _rows_for_pages(
    target: EvidenceNavigationTarget,
    pages: Tuple[CorrelationPage, ...],
) -> Tuple[CorrelationViewRow, ...]:
    selection = target.result.selection
    evidence_id = target.item.evidence_id
    rows = []
    for page in pages:
        for item in page.items:
            from_selected = item.from_endpoint.kind == "evidence" and item.from_endpoint.id == evidence_id
            to_selected = item.to_endpoint.kind == "evidence" and item.to_endpoint.id == evidence_id
            if from_selected:
                rows.append(
                    CorrelationViewRow(
                        item,
                        evidence_id,
                        "outgoing",
                        item.to_endpoint,
                        _endpoint_status(item.to_endpoint, selection),
                    )
                )
            if to_selected and not from_selected:
                rows.append(
                    CorrelationViewRow(
                        item,
                        evidence_id,
                        "incoming",
                        item.from_endpoint,
                        _endpoint_status(item.from_endpoint, selection),
                    )
                )
            if not from_selected and not to_selected and evidence_id in item.evidence_ids:
                rows.append(CorrelationViewRow(item, evidence_id, "supporting", None, _NAV_SUPPORTING))
    return tuple(rows)


@dataclass(frozen=True)
class CorrelationView:
    """Pinned point-in-time correlation pages and their evidence-centered rows."""

    target: EvidenceNavigationTarget
    page_size: int
    pages: Tuple[CorrelationPage, ...]
    rows: Tuple[CorrelationViewRow, ...]
    status: str
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    more_available: bool = False

    def __post_init__(self) -> None:
        _validate_target(self.target)
        if isinstance(self.page_size, bool) or not isinstance(self.page_size, int) or not 1 <= self.page_size <= MAX_CORRELATION_VIEW_PAGE_SIZE:
            raise CorrelationViewError("correlation view page size is invalid", code="resource_limit")
        if not isinstance(self.pages, tuple) or not isinstance(self.rows, tuple):
            raise CorrelationViewError("correlation view collections must be immutable tuples", code="invalid_response")
        if len(self.pages) > MAX_CORRELATION_VIEW_PAGES:
            raise CorrelationViewError("correlation view exceeded its page bound", code="resource_limit")
        total = 0
        derived_snapshot: Optional[str] = None
        previous_id: Optional[str] = None
        for page in self.pages:
            _validate_page(page, self.target, self.page_size)
            if derived_snapshot is None:
                derived_snapshot = page.derived_snapshot
            elif page.derived_snapshot != derived_snapshot:
                raise CorrelationViewError("correlation pages have different derived snapshots", code="snapshot_stale")
            if page.items and previous_id is not None and page.items[0].correlation_id <= previous_id:
                raise CorrelationViewError("correlation pages are not in one strict Hub order", code="invalid_response")
            if page.items:
                previous_id = page.items[-1].correlation_id
            total += len(page.items)
        if total > MAX_CORRELATION_VIEW_ITEMS:
            raise CorrelationViewError("correlation view exceeded its item bound", code="resource_limit")
        expected_rows = _rows_for_pages(self.target, self.pages)
        if any(not isinstance(row, CorrelationViewRow) for row in self.rows) or self.rows != expected_rows:
            raise CorrelationViewError("correlation rows are detached from retained pages", code="selection_changed")
        if not isinstance(self.status, str) or self.status not in _VIEW_STATUSES or not isinstance(self.more_available, bool):
            raise CorrelationViewError("correlation view status is invalid", code="invalid_response")
        if self.error_code is None:
            if self.error_message is not None or self.status in {
                VIEW_UNAVAILABLE,
                VIEW_STALE,
                VIEW_ERROR,
                VIEW_BUDGET_EXCEEDED,
            }:
                raise CorrelationViewError("correlation error state lost its diagnostic", code="invalid_response")
        else:
            _safe_ascii(self.error_code, re.compile(r"^[a-z0-9_]{1,64}$"), "error code")
            if (
                not isinstance(self.error_message, str)
                or len(self.error_message) > 256
                or any(ord(character) < 0x20 or ord(character) > 0x7E for character in self.error_message)
            ):
                raise CorrelationViewError("correlation error message is invalid", code="invalid_response")
            if self.status not in {VIEW_UNAVAILABLE, VIEW_STALE, VIEW_ERROR, VIEW_BUDGET_EXCEEDED}:
                raise CorrelationViewError("successful correlation view has an error", code="invalid_response")
        last_continuation = self.pages[-1].next_continuation if self.pages else None
        if self.more_available and (
            not self.pages
            or last_continuation is None
            or self.status != VIEW_MORE_AVAILABLE
            or len(self.pages) >= MAX_CORRELATION_VIEW_PAGES
            or total >= MAX_CORRELATION_VIEW_ITEMS
        ):
            raise CorrelationViewError("correlation more-available state is inconsistent", code="invalid_response")
        if self.status == VIEW_MORE_AVAILABLE and not self.more_available:
            raise CorrelationViewError("correlation continuation is not exposed", code="invalid_response")
        if self.status in {VIEW_READY, VIEW_EMPTY} and last_continuation is not None:
            raise CorrelationViewError("correlation page omitted its continuation state", code="invalid_response")
        if self.status == VIEW_EMPTY and self.rows:
            raise CorrelationViewError("empty correlation state contains rows", code="invalid_response")
        if self.status == VIEW_READY and not self.rows:
            raise CorrelationViewError("ready correlation state contains no rows", code="invalid_response")

    @property
    def selection(self):
        return self.target.result.selection

    @property
    def selected_evidence_id(self) -> str:
        return self.target.item.evidence_id

    @property
    def derived_snapshot(self) -> Optional[str]:
        return self.pages[0].derived_snapshot if self.pages else None


@dataclass(frozen=True)
class CorrelationNavigationTarget:
    """A graph endpoint mapped in the current selected program, not an evidence DTO."""

    view: CorrelationView
    row: CorrelationViewRow
    endpoint_position: str
    endpoint: AnalystCorrelationEndpoint
    mapping: StaticAddressMapping

    def __post_init__(self) -> None:
        if not isinstance(self.view, CorrelationView) or self.row not in self.view.rows:
            raise CorrelationViewError("correlation navigation target is detached from its view", code="selection_changed")
        if not isinstance(self.endpoint_position, str) or self.endpoint_position not in {"from", "to"}:
            raise CorrelationViewError("correlation endpoint position is invalid", code="invalid_response")
        if self.view.status not in {VIEW_READY, VIEW_EMPTY, VIEW_MORE_AVAILABLE}:
            raise NavigationError("stale or incomplete correlation views cannot navigate", code="selection_changed")
        expected = self.row.correlation.from_endpoint if self.endpoint_position == "from" else self.row.correlation.to_endpoint
        if self.endpoint != expected:
            raise CorrelationViewError("correlation endpoint is not the selected directed endpoint", code="selection_changed")
        _validate_endpoint(self.endpoint)
        selection = self.view.selection
        if (
            self.endpoint.module_id != selection.module_id
            or self.endpoint.module_sha256 != selection.binary_sha256
            or self.endpoint.rva is None
        ):
            raise NavigationError("correlation endpoint is unresolved or belongs to another module", code="not_navigable")
        endpoint_rva = _canonical_rva(self.endpoint.rva)
        if not isinstance(self.mapping, StaticAddressMapping):
            raise NavigationError("correlation endpoint has no local static mapping", code="address_unmapped")
        if self.mapping.program != self.view.target.result.program or self.mapping.rva != endpoint_rva:
            raise NavigationError("correlation endpoint mapping lost its program/RVA binding", code="identity_mismatch")

    @property
    def exact_instruction(self) -> bool:
        return self.mapping.exact_instruction


def _validate_target(target: Any) -> EvidenceNavigationTarget:
    if not isinstance(target, EvidenceNavigationTarget):
        raise CorrelationViewError("correlation view requires a mapped navigation target", code="selection_invalid")
    result = target.result
    if target.source_page not in result.pages or target.item not in target.source_page.page.items:
        raise CorrelationViewError("selected evidence is detached from its complete navigation result", code="selection_changed")
    if result.selection.hub_id == "" or result.selection.binary_sha256 != result.program.sha256:
        raise CorrelationViewError("selected evidence lost Hub or program identity", code="identity_mismatch")
    if (
        target.item.module_id != result.selection.module_id
        or target.item.module_sha256 != result.selection.binary_sha256
        or target.mapping.program != result.program
        or target.mapping.rva != EvidencePointQuery(target.item.rva).rva
    ):
        raise CorrelationViewError("selected evidence target does not match its pinned context", code="identity_mismatch")
    return target


def _require_current_selection(target: EvidenceNavigationTarget, current_selection: Any) -> BinaryRunSelection:
    if not isinstance(current_selection, BinaryRunSelection) or current_selection != target.result.selection:
        raise NavigationError("the active Run selection differs from this pinned view", code="selection_changed")
    return current_selection


def validate_correlation_view_context(
    view: CorrelationView,
    current_selection: BinaryRunSelection,
    current_program_provider: Callable[[], Any],
) -> None:
    """Check the view's explicit active Run and current program without Hub I/O."""

    if not isinstance(view, CorrelationView):
        raise CorrelationViewError("context validation requires a correlation view", code="selection_invalid")
    _require_current_selection(view.target, current_selection)
    _revalidate_target(view.target, current_program_provider, current_selection)


def correlation_view_binding(view: CorrelationView) -> str:
    """Hash the exact immutable view and local program binding for action tokens."""

    if not isinstance(view, CorrelationView):
        raise CorrelationViewError("view binding requires a correlation view", code="selection_invalid")
    target = view.target
    selection = target.result.selection
    program = target.result.program
    def endpoint_value(endpoint: AnalystCorrelationEndpoint) -> dict[str, Any]:
        return {
            "kind": endpoint.kind,
            "id": endpoint.id,
            "module_id": endpoint.module_id,
            "module_sha256": endpoint.module_sha256,
            "rva": endpoint.rva,
        }

    def correlation_value(item: AnalystCorrelation) -> dict[str, Any]:
        # Bind complete directed/provenance/citation facts, not only the
        # server identity, so a reused ID cannot retarget a displayed action.
        return {
            "schema_version": item.schema_version,
            "correlation_id": item.correlation_id,
            "run_id": item.run_id,
            "relationship": item.relationship,
            "from": endpoint_value(item.from_endpoint),
            "to": endpoint_value(item.to_endpoint),
            "method": item.method,
            "source": {
                "kind": item.source.kind,
                "rule_id": item.source.rule_id,
                "rule_version": item.source.rule_version,
            },
            "evidence_ids": list(item.evidence_ids),
        }

    pages = []
    for page in view.pages:
        pages.append(
            {
                "snapshot": page.snapshot,
                "derived_snapshot": page.derived_snapshot,
                "evidence_ids_sha256": page.evidence_ids_sha256,
                "items": [correlation_value(item) for item in page.items],
                "continuation": page.next_continuation.token if page.next_continuation is not None else None,
            }
        )
    value = {
        "hub_id": selection.hub_id,
        "node_id": selection.node_id,
        "run_id": selection.run_id,
        "module_id": selection.module_id,
        "binary_sha256": selection.binary_sha256,
        "binary_source": selection.binary_source,
        "snapshot": selection.snapshot,
        "content_identity": selection.summary.content_identity,
        "selected_evidence_id": target.item.evidence_id,
        "program": {
            "instance_id": program.instance_id,
            "object_token": program.object_token,
            "sha256": program.sha256,
            "image_base_va": program.image_base_va,
            "address_space_name": program.address_space_name,
            "address_min_va": program.address_min_va,
            "address_max_va": program.address_max_va,
            "memory_ranges": [
                [region.start_va, region.end_va_exclusive] for region in program.memory_ranges
            ],
        },
        "mapping": [target.mapping.virtual_address, target.mapping.rva, target.mapping.exact_instruction],
        "page_size": view.page_size,
        "pages": pages,
        "rows": [
            {
                "correlation_id": row.correlation.correlation_id,
                "selected_evidence_id": row.selected_evidence_id,
                "direction": row.direction,
                "peer_endpoint": endpoint_value(row.peer_endpoint) if row.peer_endpoint is not None else None,
                "navigation_status": row.navigation_status,
            }
            for row in view.rows
        ],
        "status": view.status,
        "error_code": view.error_code,
        "error_message": view.error_message,
        "more_available": view.more_available,
    }
    canonical = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(canonical).hexdigest()


def resolve_view_action(
    action: Any,
    view: CorrelationView,
    current_selection: BinaryRunSelection,
    current_program_provider: Callable[[], Any],
) -> Any:
    """Resolve a host action only against the exact view that was displayed."""

    from .correlation_view_adapter import ViewAction

    if not isinstance(action, ViewAction) or not isinstance(view, CorrelationView):
        raise CorrelationViewError("action resolution requires a typed action and view", code="selection_invalid")
    if action.kind == "context_changed":
        raise NavigationError("host action reported a changed context", code="selection_changed")
    if (
        action.bound_view is not view
        or
        action.view_binding_sha256 != correlation_view_binding(view)
        or action.selected_evidence_id != view.selected_evidence_id
    ):
        raise NavigationError("host action belongs to another correlation view", code="selection_changed")
    validate_correlation_view_context(view, current_selection, current_program_provider)
    if action.kind == "select_endpoint":
        if (
            action.row_index is None
            or action.row_index >= len(view.rows)
            or view.rows[action.row_index].correlation.correlation_id != action.correlation_id
        ):
            raise NavigationError("host action correlation identity changed", code="selection_changed")
        return map_correlation_endpoint(
            view,
            view.rows[action.row_index],
            current_program_provider,
            current_selection=current_selection,
            endpoint_position=action.endpoint_position,
        )
    if action.kind == "load_more" and not view.more_available:
        raise NavigationError("host load-more action is no longer available", code="selection_changed")
    return action


def _revalidate_target(
    target: EvidenceNavigationTarget,
    current_program_provider: Callable[[], Any],
    current_selection: Any,
) -> None:
    _validate_target(target)
    _require_current_selection(target, current_selection)
    try:
        remapped = map_evidence_item(target.result, target.item, current_program_provider)
    except NavigationError:
        raise
    if remapped.mapping != target.mapping:
        raise NavigationError("selected program or evidence mapping changed", code="layout_changed")


def _validate_client_hub(client: Any, target: EvidenceNavigationTarget) -> None:
    if getattr(client, "expected_hub_id", None) != target.result.selection.hub_id:
        raise NavigationError("correlation client is not pinned to the selected Hub", code="hub_mismatch")


def _state_for_error(error: BaseException) -> Tuple[str, str, str]:
    code = getattr(error, "code", "client_error")
    if not isinstance(code, str) or re.fullmatch(r"[a-z0-9_]{1,64}", code) is None:
        code = "client_error"
    if isinstance(error, CorrelationUnavailable) or code == "correlation_unavailable":
        return VIEW_UNAVAILABLE, code, "Correlations are unavailable until the selected Run is finalized."
    if isinstance(error, SnapshotStale) or code in {"snapshot_stale", "selection_changed", "layout_changed"}:
        return VIEW_STALE, code, "The selected correlation snapshot or program is stale. Refresh or reselect explicitly."
    if isinstance(error, (NavigationBudgetExceeded,)) or code in {"resource_limit", "page_size_limit"}:
        return VIEW_BUDGET_EXCEEDED, code, "The explicit correlation-view budget was reached."
    if isinstance(error, NavigationError) and code in {"identity_mismatch", "hub_mismatch"}:
        return VIEW_STALE, code, "The selected Hub, Run, or program context changed."
    return VIEW_ERROR, code, "The correlation view could not be loaded; retained pages were not merged."


def _failed_view(
    target: EvidenceNavigationTarget,
    page_size: int,
    error: BaseException,
    pages: Tuple[CorrelationPage, ...] = (),
) -> CorrelationView:
    status, code, message = _state_for_error(error)
    rows = _rows_for_pages(target, pages)
    return CorrelationView(target, page_size, pages, rows, status, code, message, False)


def _success_view(target: EvidenceNavigationTarget, page_size: int, pages: Tuple[CorrelationPage, ...]) -> CorrelationView:
    rows = _rows_for_pages(target, pages)
    total = sum(len(page.items) for page in pages)
    has_more = bool(pages and pages[-1].next_continuation is not None)
    if has_more and len(pages) < MAX_CORRELATION_VIEW_PAGES and total < MAX_CORRELATION_VIEW_ITEMS:
        return CorrelationView(target, page_size, pages, rows, VIEW_MORE_AVAILABLE, None, None, True)
    if has_more:
        message = "The Hub has more correlations, but the visible page/item budget was reached."
        return CorrelationView(
            target,
            page_size,
            pages,
            rows,
            VIEW_BUDGET_EXCEEDED,
            "resource_limit",
            message,
            False,
        )
    return CorrelationView(target, page_size, pages, rows, VIEW_READY if rows else VIEW_EMPTY)


def _query_page(
    client: Any,
    target: EvidenceNavigationTarget,
    current_program_provider: Callable[[], Any],
    page_size: int,
    current_selection: Any,
    continuation: Any = None,
) -> CorrelationPage:
    _validate_client_hub(client, target)
    _revalidate_target(target, current_program_provider, current_selection)
    page = client.correlations_for_evidence(
        target.result.selection,
        (target.item.evidence_id,),
        page_size=page_size,
        continuation=continuation,
    )
    _revalidate_target(target, current_program_provider, current_selection)
    return _validate_page(page, target, page_size)


def _page_size(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_CORRELATION_VIEW_PAGE_SIZE:
        raise CorrelationViewError("correlation view page size must be between 1 and 64", code="resource_limit")
    return value


def query_correlation_view(
    client: Any,
    target: EvidenceNavigationTarget,
    current_program_provider: Callable[[], Any],
    *,
    current_selection: BinaryRunSelection,
    page_size: int = 32,
) -> CorrelationView:
    """Load only the initial correlation page for one explicitly selected item."""

    target = _validate_target(target)
    page_size = _page_size(page_size)
    try:
        page = _query_page(client, target, current_program_provider, page_size, current_selection)
    except (AnalystClientError, NavigationError) as error:
        return _failed_view(target, page_size, error)
    return _success_view(target, page_size, (page,))


def load_more_correlation_view(
    client: Any,
    view: CorrelationView,
    current_program_provider: Callable[[], Any],
    *,
    current_selection: BinaryRunSelection,
) -> CorrelationView:
    """Load exactly one explicitly requested continuation page."""

    if not isinstance(view, CorrelationView):
        raise CorrelationViewError("load more requires a correlation view", code="selection_invalid")
    if not view.more_available or not view.pages or view.pages[-1].next_continuation is None:
        raise CorrelationViewError("the view has no loadable continuation", code="no_more_results")
    total = sum(len(page.items) for page in view.pages)
    if len(view.pages) >= MAX_CORRELATION_VIEW_PAGES or total >= MAX_CORRELATION_VIEW_ITEMS:
        return _failed_view(
            view.target,
            view.page_size,
            NavigationBudgetExceeded("correlation view page/item budget reached", code="resource_limit"),
            view.pages,
        )
    try:
        page = _query_page(
            client,
            view.target,
            current_program_provider,
            view.page_size,
            current_selection,
            view.pages[-1].next_continuation,
        )
        previous_items = tuple(item for retained in view.pages for item in retained.items)
        if previous_items and page.items and page.items[0].correlation_id <= previous_items[-1].correlation_id:
            raise CorrelationViewError("continuation page overlaps or rewinds Hub order", code="invalid_response")
        if page.derived_snapshot != view.derived_snapshot:
            raise SnapshotStale("correlation derived snapshot changed", code="snapshot_stale")
        if total + len(page.items) > MAX_CORRELATION_VIEW_ITEMS:
            raise NavigationBudgetExceeded("correlation view item budget reached", code="resource_limit")
    except (AnalystClientError, NavigationError) as error:
        return _failed_view(view.target, view.page_size, error, view.pages)
    return _success_view(view.target, view.page_size, view.pages + (page,))


def refresh_correlation_view(
    client: Any,
    view: CorrelationView,
    current_program_provider: Callable[[], Any],
    *,
    current_selection: BinaryRunSelection,
) -> CorrelationView:
    """Retry the pinned target from page one; failures never merge old pages."""

    if not isinstance(view, CorrelationView):
        raise CorrelationViewError("refresh requires a correlation view", code="selection_invalid")
    return query_correlation_view(
        client,
        view.target,
        current_program_provider,
        current_selection=current_selection,
        page_size=view.page_size,
    )


def _row_available_positions(view: CorrelationView, row: CorrelationViewRow) -> Tuple[str, ...]:
    if row not in view.rows:
        raise CorrelationViewError("correlation row is detached from its view", code="selection_changed")
    if view.status not in {VIEW_READY, VIEW_EMPTY, VIEW_MORE_AVAILABLE}:
        return ()
    available = []
    for position, endpoint in (("from", row.correlation.from_endpoint), ("to", row.correlation.to_endpoint)):
        if _endpoint_status(endpoint, view.selection) == _NAV_SAME_MODULE:
            available.append(position)
    return tuple(available)


def map_correlation_endpoint(
    view: CorrelationView,
    row: CorrelationViewRow,
    current_program_provider: Callable[[], Any],
    *,
    current_selection: BinaryRunSelection,
    endpoint_position: str,
) -> CorrelationNavigationTarget:
    """Map exactly one actual from/to graph endpoint; no peer is inferred."""

    if not isinstance(view, CorrelationView) or not isinstance(row, CorrelationViewRow):
        raise CorrelationViewError("endpoint mapping requires a retained view row", code="selection_invalid")
    _require_current_selection(view.target, current_selection)
    if not isinstance(endpoint_position, str):
        raise CorrelationViewError("endpoint position must be a typed from/to choice", code="selection_invalid")
    if (
        endpoint_position not in {"from", "to"}
        or endpoint_position not in _row_available_positions(view, row)
    ):
        raise NavigationError("endpoint lacks independently verified same-module RVA facts", code="not_navigable")
    endpoint = row.correlation.from_endpoint if endpoint_position == "from" else row.correlation.to_endpoint
    if endpoint.rva is None:
        raise NavigationError("correlation endpoint has no canonical RVA", code="not_navigable")
    mapping = map_selected_rva(
        view.selection,
        view.target.result.program,
        _canonical_rva(endpoint.rva),
        current_program_provider,
    )
    return CorrelationNavigationTarget(view, row, endpoint_position, endpoint, mapping)


def map_correlation_peer(
    view: CorrelationView,
    row: CorrelationViewRow,
    current_program_provider: Callable[[], Any],
    *,
    current_selection: BinaryRunSelection,
) -> CorrelationNavigationTarget:
    """Map the unique opposite endpoint of a directed incoming/outgoing row."""

    if row.direction == "outgoing":
        position = "to"
    elif row.direction == "incoming":
        position = "from"
    else:
        raise NavigationError("citation-only support has no inferred peer; choose an explicit endpoint", code="not_navigable")
    return map_correlation_endpoint(
        view,
        row,
        current_program_provider,
        current_selection=current_selection,
        endpoint_position=position,
    )


def _fresh_edge_for_navigation(
    client: Any,
    target: CorrelationNavigationTarget,
    current_program_provider: Callable[[], Any],
    current_selection: Any,
) -> None:
    view = target.view
    _require_current_selection(view.target, current_selection)
    _validate_client_hub(client, view.target)
    _revalidate_target(view.target, current_program_provider, current_selection)
    expected = target.row.correlation
    selected_id = view.selected_evidence_id
    expected_snapshot = view.derived_snapshot
    if expected_snapshot is None:
        raise NavigationError("correlation view has no derived snapshot to revalidate", code="selection_changed")
    continuation = None
    deadline = time.monotonic() + MAX_CORRELATION_REVALIDATION_SECONDS
    fetched = 0
    total = 0
    found = False
    last_id: Optional[str] = None
    while fetched < MAX_CORRELATION_VIEW_PAGES and total < MAX_CORRELATION_VIEW_ITEMS:
        if time.monotonic() >= deadline:
            raise NavigationBudgetExceeded("correlation endpoint revalidation exceeded its deadline", code="resource_limit")
        page = _query_page(
            client,
            view.target,
            current_program_provider,
            view.page_size,
            current_selection,
            continuation,
        )
        if page.derived_snapshot != expected_snapshot:
            raise SnapshotStale("selected derived correlation snapshot changed", code="snapshot_stale")
        if page.items and last_id is not None and page.items[0].correlation_id <= last_id:
            raise NavigationError("fresh correlation paging changed its canonical order", code="invalid_response")
        total += len(page.items)
        fetched += 1
        if total > MAX_CORRELATION_VIEW_ITEMS:
            raise NavigationBudgetExceeded("correlation endpoint revalidation exceeded visible-item budget", code="resource_limit")
        for item in page.items:
            if item.correlation_id == expected.correlation_id:
                if item != expected:
                    raise SnapshotStale("selected correlation edge changed", code="snapshot_stale")
                actual_endpoint = item.from_endpoint if target.endpoint_position == "from" else item.to_endpoint
                if actual_endpoint != target.endpoint:
                    raise SnapshotStale("selected graph endpoint changed", code="snapshot_stale")
                found = True
                break
        if found:
            break
        if page.items:
            last_id = page.items[-1].correlation_id
        continuation = page.next_continuation
        if continuation is None:
            break
    if not found:
        if continuation is not None:
            raise NavigationBudgetExceeded("correlation endpoint was not found within revalidation limits", code="resource_limit")
        raise NavigationError("selected edge is absent from the fresh bounded correlation query", code="selection_changed")
    _revalidate_target(view.target, current_program_provider, current_selection)


def navigate_to_correlation_peer(
    client: Any,
    target: CorrelationNavigationTarget,
    current_program_provider: Callable[[], Any],
    view_callback: Callable[[Any], Any],
    *,
    current_selection: BinaryRunSelection,
) -> Any:
    """Freshly prove a selected graph endpoint, then use the shared exact nav guard."""

    if not isinstance(target, CorrelationNavigationTarget):
        raise CorrelationViewError("correlation navigation requires a result-bound endpoint target", code="selection_invalid")
    if not target.mapping.navigable:
        raise NavigationError("graph endpoint is not an exact instruction start", code="not_navigable")
    _require_current_selection(target.view.target, current_selection)
    _fresh_edge_for_navigation(client, target, current_program_provider, current_selection)
    return navigate_to_static_mapping(
        client,
        target.view.selection,
        target.view.target.result.program,
        target.mapping,
        current_program_provider,
        view_callback,
    )


def _escape(value: Any, max_bytes: int = 1024) -> str:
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
    text = "".join(output)
    if consumed < len(value):
        text = text[: max(0, max_bytes - 3)] + "..."
    return text


def _endpoint_text(endpoint: AnalystCorrelationEndpoint) -> str:
    facts = []
    if endpoint.module_id is not None:
        facts.append("module=" + _escape(endpoint.module_id, 256))
    if endpoint.module_sha256 is not None:
        facts.append("sha256=" + _escape(endpoint.module_sha256, 64))
    if endpoint.rva is not None:
        facts.append("rva=" + _escape(endpoint.rva, 18))
    suffix = " " + " ".join(facts) if facts else ""
    return "%s:%s%s" % (_escape(endpoint.kind, 32), _escape(endpoint.id), suffix)


def _row_text(index: int, row: CorrelationViewRow) -> str:
    edge = row.correlation
    return (
        "%03d %s %s [%s] from={%s} to={%s} citations={%s} rule=%s@%s navigation=%s"
        % (
            index,
            row.direction.upper(),
            _escape(edge.relationship, 128),
            _escape(edge.correlation_id),
            _endpoint_text(edge.from_endpoint),
            _endpoint_text(edge.to_endpoint),
            ",".join(_escape(value, 256) for value in edge.evidence_ids),
            _escape(edge.source.rule_id, 256),
            _escape(edge.source.rule_version, 64),
            _escape(row.navigation_status, 64),
        )
    )


def format_correlation_view(
    view: CorrelationView,
    *,
    max_bytes: int = MAX_CORRELATION_VIEW_TEXT_BYTES,
) -> str:
    """Render a bounded inert-ASCII summary; no captured payload or active links."""

    if not isinstance(view, CorrelationView):
        raise CorrelationViewError("formatting requires a correlation view", code="presentation_invalid")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 128 <= max_bytes <= MAX_CORRELATION_VIEW_TEXT_BYTES:
        raise CorrelationViewError("correlation view text bound is invalid", code="resource_limit")
    selection = view.selection
    summary = selection.summary
    outcome = summary.outcome if summary.outcome is not None else "none"
    if summary.live:
        publication = "live/unpublished"
    elif summary.committed:
        publication = "finalized/committed"
    elif summary.outcome is not None:
        publication = "terminal/unpublished"
    else:
        publication = "unpublished"
    lines = [
        "TraceWeaver correlations status=%s publication=%s outcome=%s complete=%s live=%s"
        % (view.status, publication, _escape(outcome, 128), str(summary.completed).lower(), str(summary.live).lower()),
        "hub=%s node=%s run=%s module=%s sha256=%s content_identity=%s snapshot=%s derived_snapshot=%s"
        % (
            _escape(selection.hub_id, 256),
            _escape(selection.node_id, 256),
            _escape(selection.run_id, 256),
            _escape(selection.module_id, 80),
            _escape(selection.binary_sha256, 64),
            _escape(summary.content_identity or "unpublished", 80),
            _escape(selection.snapshot, 64),
            _escape(view.derived_snapshot or "unavailable", 64),
        ),
        "selected_evidence=%s pages=%d rows=%d more_available=%s"
        % (
            _escape(view.selected_evidence_id, 256),
            len(view.pages),
            len(view.rows),
            str(view.more_available).lower(),
        ),
    ]
    if view.error_code is not None:
        lines.append("error=%s %s" % (_escape(view.error_code, 64), _escape(view.error_message or "", 256)))
    for index, row in enumerate(view.rows, 1):
        lines.append(_row_text(index, row))
    text = "\n".join(lines)
    encoded = text.encode("ascii", "strict")
    if len(encoded) <= max_bytes:
        return text
    marker = "\n... presentation truncated at %d bytes ..." % max_bytes
    prefix_size = max(0, max_bytes - len(marker))
    return encoded[:prefix_size].decode("ascii", "ignore") + marker


def available_correlation_endpoint_positions(view: CorrelationView, row: CorrelationViewRow) -> Tuple[str, ...]:
    """Return exact from/to slots whose canonical facts match the selected binary."""

    if not isinstance(view, CorrelationView) or not isinstance(row, CorrelationViewRow):
        raise CorrelationViewError("endpoint choices require a retained view row", code="selection_invalid")
    return _row_available_positions(view, row)
