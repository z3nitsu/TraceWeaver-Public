"""Exact-SHA static mapping and bounded evidence navigation orchestration.

The models in this module contain only immutable Python values. Ghidra objects
are confined to :mod:`ghidra_adapter` and explicit view callbacks.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, Tuple

from .discovery import BinaryRunSelection
from .client import MAX_PAGE_ITEMS
from .errors import NavigationBudgetExceeded, NavigationError
from .errors import AnalystClientError
from .models import (
    AnalystEvidenceItem,
    Continuation,
    EvidencePage,
    EvidenceFilters,
    EvidencePointQuery,
    EvidenceRangeQuery,
    EvidenceRvaQuery,
    MAX_U64,
    normalize_evidence_filters,
)
from .program_adapter import canonical_sha256

MAX_ADDRESS_END_EXCLUSIVE = MAX_U64 + 1
MAX_MEMORY_BLOCKS = 4096
MAX_FUNCTION_RANGES = 16
MAX_FUNCTION_WIDTH = 1 << 20
MAX_NAVIGATION_PAGES = 16
MAX_NAVIGATION_RESULTS = 1024
MAX_NAVIGATION_SECONDS = 32.0
DEFAULT_NAVIGATION_PAGE_SIZE = 64


def _unsigned(value: Any, field: str, *, allow_end: bool = False) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise NavigationError("%s is not an unsigned address" % field, code="invalid_range")
    number = value
    maximum = MAX_ADDRESS_END_EXCLUSIVE if allow_end else MAX_U64
    if number < 0 or number > maximum:
        raise NavigationError("%s is outside the supported address width" % field, code="invalid_range")
    return number


@dataclass(frozen=True, order=True)
class StaticAddressRange:
    """One half-open static VA range, optionally mapped to an RVA range."""

    start_va: int
    end_va_exclusive: int
    start_rva: Optional[int] = None
    end_rva_exclusive: Optional[int] = None

    def __post_init__(self) -> None:
        start = _unsigned(self.start_va, "range start")
        end = _unsigned(self.end_va_exclusive, "range end", allow_end=True)
        if end <= start:
            raise NavigationError("static address range is empty or reversed", code="invalid_range")
        object.__setattr__(self, "start_va", start)
        object.__setattr__(self, "end_va_exclusive", end)
        if (self.start_rva is None) != (self.end_rva_exclusive is None):
            raise NavigationError("mapped range must provide both RVA bounds", code="invalid_range")
        if self.start_rva is not None:
            rva_start = _unsigned(self.start_rva, "RVA range start")
            rva_end = _unsigned(self.end_rva_exclusive, "RVA range end")
            if rva_end <= rva_start or rva_end - rva_start != end - start:
                raise NavigationError("VA and RVA range widths disagree", code="invalid_range")
            object.__setattr__(self, "start_rva", rva_start)
            object.__setattr__(self, "end_rva_exclusive", rva_end)

    @property
    def width(self) -> int:
        return self.end_va_exclusive - self.start_va


@dataclass(frozen=True)
class ProgramLayout:
    """Exact current-program identity and supported default-space geometry."""

    instance_id: int
    object_token: int
    sha256: str
    image_base_va: int
    address_space_name: str
    address_min_va: int
    address_max_va: int
    memory_ranges: Tuple[StaticAddressRange, ...]

    def __post_init__(self) -> None:
        if isinstance(self.instance_id, bool) or not isinstance(self.instance_id, int):
            raise NavigationError("Ghidra program instance identity is invalid", code="identity_invalid")
        if isinstance(self.object_token, bool) or not isinstance(self.object_token, int) or self.object_token <= 0:
            raise NavigationError("current-program object identity is invalid", code="identity_invalid")
        if canonical_sha256(self.sha256) != self.sha256:
            raise NavigationError("program SHA-256 metadata is not canonical", code="identity_invalid")
        image_base = _unsigned(self.image_base_va, "image base")
        minimum = _unsigned(self.address_min_va, "address-space minimum")
        maximum = _unsigned(self.address_max_va, "address-space maximum")
        if maximum < minimum or not minimum <= image_base <= maximum:
            raise NavigationError("program image base is outside the default address space", code="unsupported_address_space")
        if (
            not isinstance(self.address_space_name, str)
            or not self.address_space_name
            or len(self.address_space_name) > 128
            or any(ord(character) < 0x20 or ord(character) > 0x7E for character in self.address_space_name)
        ):
            raise NavigationError("default address-space metadata is unsupported", code="unsupported_address_space")
        if not isinstance(self.memory_ranges, tuple) or len(self.memory_ranges) > MAX_MEMORY_BLOCKS:
            raise NavigationError("program memory layout exceeds its bound", code="resource_limit")
        previous_end = minimum
        for index, region in enumerate(self.memory_ranges):
            if not isinstance(region, StaticAddressRange) or region.start_rva is not None:
                raise NavigationError("program memory layout contains an invalid range", code="unsupported_address_space")
            if region.start_va < minimum or region.end_va_exclusive - 1 > maximum:
                raise NavigationError("program memory range exceeds the default address space", code="unsupported_address_space")
            if index and region.start_va < previous_end:
                raise NavigationError("program memory ranges overlap or are unsorted", code="unsupported_address_space")
            previous_end = region.end_va_exclusive
        object.__setattr__(self, "image_base_va", image_base)
        object.__setattr__(self, "address_min_va", minimum)
        object.__setattr__(self, "address_max_va", maximum)

    def contains_va(self, address: int) -> bool:
        return any(region.start_va <= address < region.end_va_exclusive for region in self.memory_ranges)


@dataclass(frozen=True)
class StaticAddressMapping:
    """One exact static address and its checked image-base-relative RVA."""

    program: ProgramLayout
    virtual_address: int
    rva: int
    exact_instruction: bool
    containing_function_entry_va: Optional[int]
    # Presentation metadata is inert, bounded and excluded from mapping equality.
    containing_function_name: Optional[str] = field(default=None, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.program, ProgramLayout):
            raise NavigationError("static address program binding is invalid", code="identity_invalid")
        address = _unsigned(self.virtual_address, "static virtual address")
        rva = _unsigned(self.rva, "static RVA")
        if address < self.program.image_base_va or address - self.program.image_base_va != rva:
            raise NavigationError("static VA/RVA mapping is inconsistent", code="identity_mismatch")
        if not self.program.contains_va(address):
            raise NavigationError("static address is outside program memory", code="address_unmapped")
        if not isinstance(self.exact_instruction, bool):
            raise NavigationError("instruction fact is invalid", code="identity_invalid")
        if self.containing_function_entry_va is not None:
            entry = _unsigned(self.containing_function_entry_va, "function entry address")
            if not self.program.contains_va(entry):
                raise NavigationError("containing function entry is outside program memory", code="function_invalid")
            object.__setattr__(self, "containing_function_entry_va", entry)
        if self.containing_function_name is not None and (
            not isinstance(self.containing_function_name, str) or len(self.containing_function_name) > 512
        ):
            raise NavigationError("function presentation metadata is invalid", code="function_invalid")
        object.__setattr__(self, "virtual_address", address)
        object.__setattr__(self, "rva", rva)

    @property
    def navigable(self) -> bool:
        return self.exact_instruction


@dataclass(frozen=True)
class FunctionBody:
    """A defined function represented by its entry and actual body ranges."""

    entry_va: int
    entry_rva: int
    ranges: Tuple[StaticAddressRange, ...]

    def __post_init__(self) -> None:
        entry = _unsigned(self.entry_va, "function entry")
        rva = _unsigned(self.entry_rva, "function entry RVA")
        if not isinstance(self.ranges, tuple) or not 1 <= len(self.ranges) <= MAX_FUNCTION_RANGES:
            raise NavigationError("function body range count is outside its bound", code="resource_limit")
        previous_end: Optional[int] = None
        width = 0
        for region in self.ranges:
            if (
                not isinstance(region, StaticAddressRange)
                or region.start_rva is None
                or region.end_rva_exclusive is None
                or region.end_va_exclusive > MAX_U64
            ):
                raise NavigationError("function body range cannot be queried safely", code="invalid_range")
            if previous_end is not None and region.start_va < previous_end:
                raise NavigationError("function body ranges overlap or are unsorted", code="invalid_range")
            previous_end = region.end_va_exclusive
            width += region.width
        if width > MAX_FUNCTION_WIDTH:
            raise NavigationError("function body exceeds its aggregate width limit", code="resource_limit")
        if not any(region.start_va <= entry < region.end_va_exclusive for region in self.ranges):
            raise NavigationError("function body does not contain its entry point", code="function_invalid")
        object.__setattr__(self, "entry_va", entry)
        object.__setattr__(self, "entry_rva", rva)

    def __iter__(self):
        return iter(self.ranges)


@dataclass(frozen=True)
class NavigationEvidencePage:
    """One existing evidence page tied to the exact query that produced it."""

    query: EvidenceRvaQuery
    page: EvidencePage

    def __post_init__(self) -> None:
        if not isinstance(self.query, (EvidencePointQuery, EvidenceRangeQuery)) or not isinstance(self.page, EvidencePage):
            raise NavigationError("navigation evidence page is invalid", code="invalid_response")
        if not isinstance(self.page.items, tuple) or len(self.page.items) > MAX_PAGE_ITEMS:
            raise NavigationError("evidence page items must be an immutable bounded tuple", code="resource_limit")
        if any(not isinstance(item, AnalystEvidenceItem) for item in self.page.items):
            raise NavigationError("evidence page contains an invalid item", code="invalid_response")


@dataclass(frozen=True)
class EvidenceNavigationResult:
    """Complete query result with static, Run, Hub and evidence-page provenance.

    An empty filtered result describes only observations matching the retained
    criteria; it is not a claim that the whole RVA/function scope is empty.
    """

    kind: str
    selection: BinaryRunSelection
    program: ProgramLayout
    mapping: StaticAddressMapping
    ranges: Tuple[StaticAddressRange, ...]
    pages: Tuple[NavigationEvidencePage, ...]
    complete: bool = True
    evidence_filters: Optional[EvidenceFilters] = None

    def __post_init__(self) -> None:
        filters = normalize_evidence_filters(self.evidence_filters)
        if filters != self.evidence_filters:
            object.__setattr__(self, "evidence_filters", filters)
        if self.kind not in {"address", "function"}:
            raise NavigationError("navigation query kind is invalid", code="invalid_response")
        if not isinstance(self.selection, BinaryRunSelection) or not isinstance(self.program, ProgramLayout):
            raise NavigationError("navigation result identity is invalid", code="identity_invalid")
        if self.program.sha256 != self.selection.binary_sha256:
            raise NavigationError("program SHA-256 disagrees with selected Run", code="identity_mismatch")
        if not isinstance(self.mapping, StaticAddressMapping) or self.mapping.program != self.program:
            raise NavigationError("navigation result mapping is not bound to its program", code="identity_mismatch")
        if not isinstance(self.complete, bool) or not self.complete:
            raise NavigationError("incomplete navigation results are not exposed", code="incomplete_query")
        if not isinstance(self.ranges, tuple) or not isinstance(self.pages, tuple):
            raise NavigationError("navigation result collections must be immutable", code="invalid_response")
        if len(self.pages) > MAX_NAVIGATION_PAGES:
            raise NavigationError("navigation result exceeds its page limit", code="resource_limit")
        if self.kind == "address" and self.ranges:
            raise NavigationError("point navigation result unexpectedly has body ranges", code="invalid_response")
        if self.kind == "function" and not self.ranges:
            raise NavigationError("function navigation result has no body ranges", code="invalid_response")
        if not self.pages:
            raise NavigationError("navigation result has no evidence page", code="incomplete_query")
        if self.kind == "function":
            if len(self.ranges) > MAX_FUNCTION_RANGES or any(
                not isinstance(region, StaticAddressRange) or region.start_rva is None or region.end_rva_exclusive is None
                for region in self.ranges
            ):
                raise NavigationError("function result ranges are invalid", code="resource_limit")
            body_width = sum(region.width for region in self.ranges)
            if body_width > MAX_FUNCTION_WIDTH:
                raise NavigationError("function result exceeds its aggregate width limit", code="resource_limit")
            image_base = self.mapping.virtual_address - self.mapping.rva
            if not any(region.start_va <= self.mapping.virtual_address < region.end_va_exclusive for region in self.ranges):
                raise NavigationError("function result mapping is not its body entry", code="function_invalid")
            if any(
                region.start_va - region.start_rva != image_base
                or region.end_va_exclusive - region.end_rva_exclusive != image_base
                for region in self.ranges
            ):
                raise NavigationError("function VA/RVA ranges disagree with its image base", code="identity_mismatch")
        total_items = 0
        for item in self.pages:
            if not isinstance(item, NavigationEvidencePage):
                raise NavigationError("navigation result contains an invalid page", code="invalid_response")
            if item.page.snapshot != self.selection.snapshot or item.page.summary != self.selection.summary:
                raise NavigationError("evidence page lost selected Run provenance", code="selection_changed")
            if item.page.evidence_filters != filters:
                raise NavigationError("evidence page lost its filter identity", code="identity_mismatch")
            total_items += len(item.page.items)
            for evidence in item.page.items:
                if evidence.module_id != self.selection.module_id or evidence.module_sha256 != self.selection.binary_sha256:
                    raise NavigationError("evidence item module does not match selected Run", code="identity_mismatch")
                rva = _evidence_item_rva(evidence)
                if isinstance(item.query, EvidencePointQuery):
                    covered = item.query.rva == rva
                else:
                    covered = item.query.start_rva <= rva < item.query.end_rva_exclusive
                if not covered:
                    raise NavigationError("evidence item RVA is outside its originating query", code="identity_mismatch")
        if total_items > MAX_NAVIGATION_RESULTS:
            raise NavigationError("navigation result exceeds its evidence limit", code="resource_limit")
        if self.kind == "address":
            if any(
                not isinstance(retained.query, EvidencePointQuery)
                or retained.query.rva != self.mapping.rva
                for retained in self.pages
            ):
                raise NavigationError("point evidence page does not match its mapped RVA", code="identity_mismatch")
        else:
            expected_queries = tuple(
                EvidenceRangeQuery(region.start_rva, region.end_rva_exclusive)
                for region in self.ranges
                if region.start_rva is not None and region.end_rva_exclusive is not None
            )
            if len(expected_queries) != len(self.ranges):
                raise NavigationError("function range has no mapped RVA bounds", code="identity_mismatch")
            page_index = 0
            for query in expected_queries:
                if page_index >= len(self.pages) or self.pages[page_index].query != query:
                    raise NavigationError("function evidence pages omit a body range", code="incomplete_query")
                while page_index < len(self.pages) and self.pages[page_index].query == query:
                    continuation = self.pages[page_index].page.next_continuation
                    if continuation is not None and (
                        continuation.rva_query != query or continuation.evidence_filters != filters
                    ):
                        raise NavigationError("function continuation changed its range", code="identity_mismatch")
                    page_index += 1
                if self.pages[page_index - 1].page.next_continuation is not None:
                    raise NavigationError("function evidence range pagination is incomplete", code="incomplete_query")
            if page_index != len(self.pages):
                raise NavigationError("function evidence result contains an unexpected range", code="identity_mismatch")

    @property
    def items(self) -> Tuple[AnalystEvidenceItem, ...]:
        return tuple(evidence for retained in self.pages for evidence in retained.page.items)


@dataclass(frozen=True)
class EvidenceNavigationTarget:
    """A selected evidence location mapped without detaching its query context."""

    result: EvidenceNavigationResult
    source_page: NavigationEvidencePage
    item: AnalystEvidenceItem
    mapping: StaticAddressMapping

    def __post_init__(self) -> None:
        if not isinstance(self.result, EvidenceNavigationResult):
            raise NavigationError("evidence navigation target lost its result context", code="selection_invalid")
        if not isinstance(self.source_page, NavigationEvidencePage) or not isinstance(self.item, AnalystEvidenceItem):
            raise NavigationError("evidence navigation target is invalid", code="selection_invalid")
        if self.source_page not in self.result.pages or self.item not in self.source_page.page.items:
            raise NavigationError("evidence item is not part of this selected query result", code="selection_changed")
        if (
            self.item.module_id != self.result.selection.module_id
            or self.item.module_sha256 != self.result.selection.binary_sha256
        ):
            raise NavigationError("evidence item module does not match selected Run", code="identity_mismatch")
        if self.mapping.program != self.result.program or self.mapping.rva != _evidence_item_rva(self.item):
            raise NavigationError("evidence mapping disagrees with its selected location", code="identity_mismatch")


def _evidence_item_rva(item: AnalystEvidenceItem) -> int:
    return EvidencePointQuery(item.rva).rva


class _WorkBudget:
    def __init__(self, *, max_pages: int, max_items: int, deadline_seconds: float) -> None:
        if isinstance(max_pages, bool) or not isinstance(max_pages, int) or not 1 <= max_pages <= MAX_NAVIGATION_PAGES:
            raise NavigationBudgetExceeded("navigation page budget is invalid", code="resource_limit")
        if isinstance(max_items, bool) or not isinstance(max_items, int) or not 1 <= max_items <= MAX_NAVIGATION_RESULTS:
            raise NavigationBudgetExceeded("navigation evidence budget is invalid", code="resource_limit")
        if (
            isinstance(deadline_seconds, bool)
            or not isinstance(deadline_seconds, (int, float))
            or not math.isfinite(float(deadline_seconds))
            or not 0 < deadline_seconds <= MAX_NAVIGATION_SECONDS
        ):
            raise NavigationBudgetExceeded("navigation deadline is invalid", code="resource_limit")
        self.max_pages = max_pages
        self.max_items = max_items
        self.deadline_seconds = float(deadline_seconds)
        self.deadline = time.monotonic() + self.deadline_seconds
        self.pages = 0
        self.items = 0

    def check(self) -> None:
        if time.monotonic() >= self.deadline:
            raise NavigationBudgetExceeded("navigation work deadline exceeded", code="resource_limit")

    def retain(self, page: EvidencePage) -> None:
        self.check()
        self.pages += 1
        self.items += len(page.items)
        if self.pages > self.max_pages or self.items > self.max_items:
            raise NavigationBudgetExceeded("navigation page or evidence budget exceeded", code="resource_limit")


def _validate_pinned_hub(client: Any, selection: BinaryRunSelection) -> None:
    if not isinstance(selection, BinaryRunSelection):
        raise NavigationError("navigation requires an explicit BinaryRunSelection", code="selection_invalid")
    if getattr(client, "expected_hub_id", None) != selection.hub_id:
        raise NavigationError("selected Run belongs to another Hub", code="hub_mismatch")


def _program(adapter_provider: Callable[[], Any], expected: Optional[ProgramLayout] = None) -> tuple[Any, Any, ProgramLayout]:
    if not callable(adapter_provider):
        raise NavigationError("a current-program provider is required", code="program_unavailable")
    try:
        host_program = adapter_provider()
    except Exception as error:
        raise NavigationError("current program could not be obtained", code="program_unavailable") from error
    if host_program is None:
        raise NavigationError("current program is unavailable", code="program_unavailable")
    from .ghidra_adapter import GhidraProgramAdapter

    adapter = GhidraProgramAdapter(host_program)
    layout = adapter.capture_layout()
    if expected is not None and layout != expected:
        raise NavigationError("current program identity or layout changed", code="layout_changed")
    return host_program, adapter, layout


def _validate_program_sha(layout: ProgramLayout, selection: BinaryRunSelection) -> None:
    if layout.sha256 != selection.binary_sha256:
        raise NavigationError("current program SHA-256 does not match selected Run", code="identity_mismatch")


def _collect_query(
    client: Any,
    selection: BinaryRunSelection,
    queries: Tuple[EvidenceRvaQuery, ...],
    *,
    page_size: int,
    budget: _WorkBudget,
    evidence_filters: Optional[EvidenceFilters],
) -> Tuple[NavigationEvidencePage, ...]:
    if not isinstance(page_size, int) or isinstance(page_size, bool) or not 1 <= page_size <= MAX_PAGE_ITEMS:
        raise NavigationBudgetExceeded("navigation page size is invalid", code="resource_limit")
    retained = []
    for query in queries:
        continuation = None
        while True:
            budget.check()
            if budget.pages >= budget.max_pages:
                raise NavigationBudgetExceeded("navigation page limit reached before the next request", code="resource_limit")
            try:
                filter_kwargs = {} if evidence_filters is None else {"evidence_filters": evidence_filters}
                if isinstance(query, EvidencePointQuery):
                    page = client.evidence_at_rva(
                        selection,
                        query.rva,
                        page_size=page_size,
                        continuation=continuation,
                        **filter_kwargs,
                    )
                else:
                    page = client.evidence_in_rva_range(
                        selection,
                        query.start_rva,
                        query.end_rva_exclusive,
                        page_size=page_size,
                        continuation=continuation,
                        **filter_kwargs,
                    )
            except AnalystClientError as error:
                raise NavigationError("bounded evidence query could not be completed", code=error.code) from error
            if not isinstance(page, EvidencePage):
                raise NavigationError("analyst client returned an invalid evidence page", code="invalid_response")
            if page.snapshot != selection.snapshot:
                raise NavigationError("selected evidence snapshot changed", code="snapshot_stale")
            if page.summary != selection.summary:
                raise NavigationError("selected Run summary changed", code="selection_changed")
            retained_page = NavigationEvidencePage(query=query, page=page)
            for evidence in page.items:
                if evidence.module_id != selection.module_id or evidence.module_sha256 != selection.binary_sha256:
                    raise NavigationError("evidence item module does not match selected Run", code="identity_mismatch")
                rva = _evidence_item_rva(evidence)
                if isinstance(query, EvidencePointQuery):
                    covered = query.rva == rva
                else:
                    covered = query.start_rva <= rva < query.end_rva_exclusive
                if not covered:
                    raise NavigationError("evidence item RVA is outside its originating query", code="identity_mismatch")
            next_page = page.next_continuation
            if next_page is not None:
                expected_content_identity = selection.summary.content_identity if selection.committed else None
                if (
                    not isinstance(next_page, Continuation)
                    or next_page.operation != "evidence_by_rva"
                    or next_page.module_sha256 != selection.binary_sha256
                    or next_page.module_id != selection.module_id
                    or next_page.node_id != selection.node_id
                    or next_page.run_id != selection.run_id
                    or next_page.page_size != page_size
                    or next_page.snapshot != selection.snapshot
                    or next_page.expected_snapshot != selection.snapshot
                    or next_page.expected_content_identity != expected_content_identity
                    or next_page.rva_query != query
                    or next_page.evidence_filters != evidence_filters
                ):
                    raise NavigationError("evidence continuation lost its selected query binding", code="invalid_cursor")
            budget.retain(page)
            retained.append(retained_page)
            continuation = next_page
            if continuation is None:
                break
            if budget.pages >= budget.max_pages:
                raise NavigationBudgetExceeded("navigation pagination is incomplete at its page limit", code="resource_limit")
    return tuple(retained)


def _revalidate_program(
    provider: Callable[[], Any], expected: ProgramLayout, budget: _WorkBudget
) -> None:
    budget.check()
    _host, _adapter, _layout = _program(provider, expected)
    budget.check()


def _queries_for_ranges(ranges: Tuple[StaticAddressRange, ...]) -> Tuple[EvidenceRangeQuery, ...]:
    queries = []
    for region in ranges:
        if region.start_rva is None or region.end_rva_exclusive is None:
            raise NavigationError("function body range has no RVA mapping", code="invalid_range")
        queries.append(EvidenceRangeQuery(region.start_rva, region.end_rva_exclusive))
    return tuple(queries)


def query_address(
    client: Any,
    selection: BinaryRunSelection,
    current_program_provider: Callable[[], Any],
    address: Any,
    *,
    page_size: int = DEFAULT_NAVIGATION_PAGE_SIZE,
    max_pages: int = MAX_NAVIGATION_PAGES,
    max_items: int = MAX_NAVIGATION_RESULTS,
    deadline_seconds: float = MAX_NAVIGATION_SECONDS,
    evidence_filters: Optional[EvidenceFilters] = None,
) -> EvidenceNavigationResult:
    """Map one exact current-program address and query its exact RVA."""

    evidence_filters = normalize_evidence_filters(evidence_filters)
    budget = _WorkBudget(max_pages=max_pages, max_items=max_items, deadline_seconds=deadline_seconds)
    _validate_pinned_hub(client, selection)
    _host, adapter, layout = _program(current_program_provider)
    _validate_program_sha(layout, selection)
    mapping = adapter.map_address(address)
    if mapping.program != layout:
        raise NavigationError("static address mapping changed during capture", code="layout_changed")
    pages = _collect_query(
        client,
        selection,
        (EvidencePointQuery(mapping.rva),),
        page_size=page_size,
        budget=budget,
        evidence_filters=evidence_filters,
    )
    _revalidate_program(current_program_provider, layout, budget)
    return EvidenceNavigationResult(
        kind="address",
        selection=selection,
        program=layout,
        mapping=mapping,
        ranges=(),
        pages=pages,
        evidence_filters=evidence_filters,
    )


def query_function(
    client: Any,
    selection: BinaryRunSelection,
    current_program_provider: Callable[[], Any],
    function: Any,
    *,
    page_size: int = DEFAULT_NAVIGATION_PAGE_SIZE,
    max_pages: int = MAX_NAVIGATION_PAGES,
    max_items: int = MAX_NAVIGATION_RESULTS,
    deadline_seconds: float = MAX_NAVIGATION_SECONDS,
    evidence_filters: Optional[EvidenceFilters] = None,
) -> EvidenceNavigationResult:
    """Query each bounded constituent range in one current function body."""

    evidence_filters = normalize_evidence_filters(evidence_filters)
    budget = _WorkBudget(max_pages=max_pages, max_items=max_items, deadline_seconds=deadline_seconds)
    _validate_pinned_hub(client, selection)
    _host, adapter, layout = _program(current_program_provider)
    _validate_program_sha(layout, selection)
    function_body = adapter.function_body(function)
    mapping = adapter.map_address(function_body.entry_va)
    if mapping.program != layout:
        raise NavigationError("function mapping changed during capture", code="layout_changed")
    pages = _collect_query(
        client,
        selection,
        _queries_for_ranges(function_body.ranges),
        page_size=page_size,
        budget=budget,
        evidence_filters=evidence_filters,
    )
    _revalidate_program(current_program_provider, layout, budget)
    _host, fresh_adapter, fresh_layout = _program(current_program_provider, layout)
    if fresh_adapter.function_body_at(function_body.entry_va) != function_body:
        raise NavigationError("function entry or body changed during evidence query", code="layout_changed")
    if fresh_layout != layout:
        raise NavigationError("current program layout changed during evidence query", code="layout_changed")
    return EvidenceNavigationResult(
        kind="function",
        selection=selection,
        program=layout,
        mapping=mapping,
        ranges=function_body.ranges,
        pages=pages,
        evidence_filters=evidence_filters,
    )


def query_function_at_entry(
    client: Any,
    selection: BinaryRunSelection,
    current_program_provider: Callable[[], Any],
    entry_va: Any,
    *,
    page_size: int = DEFAULT_NAVIGATION_PAGE_SIZE,
    max_pages: int = MAX_NAVIGATION_PAGES,
    max_items: int = MAX_NAVIGATION_RESULTS,
    deadline_seconds: float = MAX_NAVIGATION_SECONDS,
    evidence_filters: Optional[EvidenceFilters] = None,
) -> EvidenceNavigationResult:
    """Requery the exact current function at a previously selected entry VA.

    This is the value-only refresh counterpart to :func:`query_function`; it
    never retains a Ghidra Function object between host-scheduled updates.
    """

    evidence_filters = normalize_evidence_filters(evidence_filters)
    budget = _WorkBudget(max_pages=max_pages, max_items=max_items, deadline_seconds=deadline_seconds)
    _validate_pinned_hub(client, selection)
    _host, adapter, layout = _program(current_program_provider)
    _validate_program_sha(layout, selection)
    entry = _unsigned(entry_va, "function entry")
    function_body = adapter.function_body_at(entry)
    mapping = adapter.map_address(adapter.address_for_offset(entry))
    if mapping.program != layout or function_body.entry_va != entry:
        raise NavigationError("selected function entry changed during refresh", code="layout_changed")
    pages = _collect_query(
        client,
        selection,
        _queries_for_ranges(function_body.ranges),
        page_size=page_size,
        budget=budget,
        evidence_filters=evidence_filters,
    )
    _revalidate_program(current_program_provider, layout, budget)
    _fresh_host, fresh_adapter, fresh_layout = _program(current_program_provider, layout)
    if fresh_adapter.function_body_at(entry) != function_body or fresh_layout != layout:
        raise NavigationError("selected function body changed during refresh", code="layout_changed")
    return EvidenceNavigationResult(
        kind="function",
        selection=selection,
        program=layout,
        mapping=mapping,
        ranges=function_body.ranges,
        pages=pages,
        evidence_filters=evidence_filters,
    )


def map_evidence_item(
    result: EvidenceNavigationResult,
    item: AnalystEvidenceItem,
    current_program_provider: Callable[[], Any],
) -> EvidenceNavigationTarget:
    """Map an exact evidence RVA to the current static address, retaining its page."""

    if not isinstance(result, EvidenceNavigationResult) or not isinstance(item, AnalystEvidenceItem):
        raise NavigationError("evidence mapping requires a navigation result and item", code="selection_invalid")
    if item.module_id != result.selection.module_id or item.module_sha256 != result.selection.binary_sha256:
        raise NavigationError("evidence item module does not match selected Run", code="identity_mismatch")
    matches = [retained for retained in result.pages if item in retained.page.items]
    if len(matches) != 1:
        raise NavigationError("evidence item is absent or ambiguous in the selected result", code="selection_changed")
    source_page = matches[0]
    rva = _evidence_item_rva(item)
    query = source_page.query
    if isinstance(query, EvidencePointQuery):
        covered = query.rva == rva
    else:
        covered = query.start_rva <= rva < query.end_rva_exclusive
    if not covered:
        raise NavigationError("evidence RVA is outside its originating query", code="identity_mismatch")
    _host, adapter, layout = _program(current_program_provider, result.program)
    _validate_program_sha(layout, result.selection)
    mapping = adapter.map_rva(rva)
    return EvidenceNavigationTarget(
        result=result,
        source_page=source_page,
        item=item,
        mapping=mapping,
    )


def map_selected_rva(
    selection: BinaryRunSelection,
    expected_program: ProgramLayout,
    rva: Any,
    current_program_provider: Callable[[], Any],
) -> StaticAddressMapping:
    """Map an independently verified same-module RVA without inventing evidence."""

    if not isinstance(selection, BinaryRunSelection) or not isinstance(expected_program, ProgramLayout):
        raise NavigationError("selected RVA mapping requires pinned Run and program context", code="selection_invalid")
    if expected_program.sha256 != selection.binary_sha256:
        raise NavigationError("expected program does not match selected Run SHA-256", code="identity_mismatch")
    _host, adapter, layout = _program(current_program_provider, expected_program)
    _validate_program_sha(layout, selection)
    mapping = adapter.map_rva(rva)
    if mapping.program != layout:
        raise NavigationError("static RVA mapping changed during capture", code="layout_changed")
    return mapping


def _navigate(
    client: Any,
    selection: BinaryRunSelection,
    expected_program: ProgramLayout,
    mapping: StaticAddressMapping,
    current_program_provider: Callable[[], Any],
    view_callback: Callable[[Any], Any],
    *,
    target_item: Optional[AnalystEvidenceItem] = None,
    function_entry_va: Optional[int] = None,
    function_ranges: Tuple[StaticAddressRange, ...] = (),
    page_size: int = DEFAULT_NAVIGATION_PAGE_SIZE,
    max_pages: int = MAX_NAVIGATION_PAGES,
    max_items: int = MAX_NAVIGATION_RESULTS,
    deadline_seconds: float = MAX_NAVIGATION_SECONDS,
    evidence_filters: Optional[EvidenceFilters] = None,
) -> Any:
    budget = _WorkBudget(max_pages=max_pages, max_items=max_items, deadline_seconds=deadline_seconds)
    if not callable(view_callback):
        raise NavigationError("an explicit view callback is required", code="navigation_invalid")
    if not mapping.navigable:
        raise NavigationError("exact address is not an instruction start", code="not_navigable")
    _host, adapter, layout = _program(current_program_provider, expected_program)
    _validate_program_sha(layout, selection)
    remapped = adapter.map_address(mapping.virtual_address)
    if remapped != mapping:
        raise NavigationError("cached static address facts changed", code="layout_changed")
    if function_ranges:
        if function_entry_va is None:
            raise NavigationError("function result lost its entry-point binding", code="function_invalid")
        current_function = adapter.function_body_at(function_entry_va)
        if current_function.ranges != function_ranges:
            raise NavigationError("function body changed before navigation", code="layout_changed")
    _validate_pinned_hub(client, selection)
    query = EvidencePointQuery(mapping.rva)
    pages = _collect_query(
        client,
        selection,
        (query,),
        page_size=page_size,
        budget=budget,
        evidence_filters=evidence_filters,
    )
    if target_item is not None and not any(target_item in retained.page.items for retained in pages):
        raise NavigationError("selected evidence location is no longer present at its RVA", code="selection_changed")
    _host, current_adapter, current_layout = _program(current_program_provider, expected_program)
    _validate_program_sha(current_layout, selection)
    current_mapping = current_adapter.map_address(mapping.virtual_address)
    if current_mapping != mapping:
        raise NavigationError("static address facts changed before navigation", code="layout_changed")
    if function_ranges:
        if function_entry_va is None or current_adapter.function_body_at(function_entry_va).ranges != function_ranges:
            raise NavigationError("function body changed before navigation", code="layout_changed")
    budget.check()
    address_object = current_adapter.address_for_offset(mapping.virtual_address)
    outcome = view_callback(address_object)
    if outcome is False:
        raise NavigationError("view callback declined the exact address", code="navigation_failed")
    return outcome


def navigate_to_address(
    client: Any,
    result: EvidenceNavigationResult,
    current_program_provider: Callable[[], Any],
    view_callback: Callable[[Any], Any],
    *,
    page_size: int = DEFAULT_NAVIGATION_PAGE_SIZE,
    max_pages: int = MAX_NAVIGATION_PAGES,
    max_items: int = MAX_NAVIGATION_RESULTS,
    deadline_seconds: float = MAX_NAVIGATION_SECONDS,
) -> Any:
    """Revalidate a point result and invoke the caller's view-only callback."""

    if not isinstance(result, EvidenceNavigationResult) or result.kind != "address":
        raise NavigationError("address navigation requires an address query result", code="selection_invalid")
    return _navigate(
        client,
        result.selection,
        result.program,
        result.mapping,
        current_program_provider,
        view_callback,
        page_size=page_size,
        max_pages=max_pages,
        max_items=max_items,
        deadline_seconds=deadline_seconds,
        evidence_filters=result.evidence_filters,
    )


def navigate_to_evidence_item(
    client: Any,
    target: EvidenceNavigationTarget,
    current_program_provider: Callable[[], Any],
    view_callback: Callable[[Any], Any],
    *,
    page_size: int = DEFAULT_NAVIGATION_PAGE_SIZE,
    max_pages: int = MAX_NAVIGATION_PAGES,
    max_items: int = MAX_NAVIGATION_RESULTS,
    deadline_seconds: float = MAX_NAVIGATION_SECONDS,
) -> Any:
    """Revalidate and navigate to the exact static address of a chosen item."""

    if not isinstance(target, EvidenceNavigationTarget):
        raise NavigationError("evidence navigation requires its result-bound target", code="selection_invalid")
    function_ranges = target.result.ranges if target.result.kind == "function" else ()
    return _navigate(
        client,
        target.result.selection,
        target.result.program,
        target.mapping,
        current_program_provider,
        view_callback,
        target_item=target.item,
        function_entry_va=target.result.mapping.virtual_address if target.result.kind == "function" else None,
        function_ranges=function_ranges,
        page_size=page_size,
        max_pages=max_pages,
        max_items=max_items,
        deadline_seconds=deadline_seconds,
        evidence_filters=target.result.evidence_filters,
    )


def navigate_to_static_mapping(
    client: Any,
    selection: BinaryRunSelection,
    expected_program: ProgramLayout,
    mapping: StaticAddressMapping,
    current_program_provider: Callable[[], Any],
    view_callback: Callable[[Any], Any],
    *,
    page_size: int = DEFAULT_NAVIGATION_PAGE_SIZE,
    max_pages: int = MAX_NAVIGATION_PAGES,
    max_items: int = MAX_NAVIGATION_RESULTS,
    deadline_seconds: float = MAX_NAVIGATION_SECONDS,
) -> Any:
    """Navigate an exact graph endpoint mapping after selection/program revalidation.

    The mapping may originate from a typed correlation endpoint rather than an
    evidence item. Existing point-query revalidation guards the pinned Hub/Run;
    an empty point result does not manufacture or require an evidence record.
    """

    if not isinstance(mapping, StaticAddressMapping) or mapping.program != expected_program:
        raise NavigationError("static mapping is not bound to the expected program", code="identity_mismatch")
    return _navigate(
        client,
        selection,
        expected_program,
        mapping,
        current_program_provider,
        view_callback,
        page_size=page_size,
        max_pages=max_pages,
        max_items=max_items,
        deadline_seconds=deadline_seconds,
    )
