"""Host-scheduled, bounded selected-Run state checks and explicit refreshes.

This module owns no threads or timers. Hosts reserve a check on their own
schedule, execute :func:`prepare_live_update` on a worker, then apply its
immutable proposal under their own context/view coordination guard.
"""

from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass, replace
from typing import Any, Callable, Optional, Tuple

from .discovery import BinaryRunSelection
from .errors import (
    AnalystClientError,
    AnalystTimeout,
    BinarySelectionError,
    LiveRunUpdateError,
    NavigationError,
    SnapshotStale,
)
from .ghidra_adapter import GhidraProgramAdapter
from .models import (
    AnalystPage,
    AnalystRunState,
    AnalystRunSummary,
    RUN_FINALIZED_COMMITTED,
    RUN_LIVE,
    RUN_TERMINAL_UNPUBLISHED,
)
from .navigation import (
    DEFAULT_NAVIGATION_PAGE_SIZE,
    MAX_NAVIGATION_PAGES,
    MAX_NAVIGATION_RESULTS,
    MAX_NAVIGATION_SECONDS,
    EvidenceNavigationResult,
    ProgramLayout,
    query_address,
    query_function_at_entry,
)

DEFAULT_LIVE_UPDATE_INTERVAL_SECONDS = 5.0
MIN_LIVE_UPDATE_INTERVAL_SECONDS = 5.0
MAX_LIVE_UPDATE_BACKOFF_SECONDS = 60.0
MAX_RUN_RENEWAL_PAGES = 4
MAX_RUN_RENEWAL_ITEMS = 256
RUN_RENEWAL_PAGE_SIZE = 64
MAX_LIVE_UPDATE_SECONDS = 32.0
MAX_LIVE_UPDATE_ERROR_BYTES = 128

LIVE_BASELINE_REQUIRED = "baseline_required"
LIVE_TRACKING = "tracking"
LIVE_UNCHANGED = "unchanged"
LIVE_UPDATE_AVAILABLE = "update_available"
LIVE_STALE = "stale"
LIVE_UNAVAILABLE = "unavailable"
LIVE_ERROR = "error"
LIVE_FINALIZED = "finalized"
LIVE_CANCELLED = "cancelled"
_LIVE_STATUSES = frozenset(
    {
        LIVE_BASELINE_REQUIRED,
        LIVE_TRACKING,
        LIVE_UNCHANGED,
        LIVE_UPDATE_AVAILABLE,
        LIVE_STALE,
        LIVE_UNAVAILABLE,
        LIVE_ERROR,
        LIVE_FINALIZED,
        LIVE_CANCELLED,
    }
)
TRANSITION_BASELINE_REQUIRED = "baseline_required"
TRANSITION_BASELINE_ESTABLISHED = "baseline_established"
TRANSITION_UNCHANGED = "unchanged"
TRANSITION_SNAPSHOT_ADVANCED = "snapshot_advanced"
TRANSITION_SUMMARY_ADVANCED = "summary_advanced"
TRANSITION_RUN_BECAME_TERMINAL = "run_became_terminal"
TRANSITION_RUN_FINALIZED = "run_finalized"
TRANSITION_SELECTION_INVALIDATED = "selection_invalidated"
TRANSITION_UNAVAILABLE = "unavailable"
TRANSITION_ERROR = "error"
TRANSITION_CANCELLED = "cancelled"
_TRANSITIONS = frozenset(
    {
        TRANSITION_BASELINE_REQUIRED,
        TRANSITION_BASELINE_ESTABLISHED,
        TRANSITION_UNCHANGED,
        TRANSITION_SNAPSHOT_ADVANCED,
        TRANSITION_SUMMARY_ADVANCED,
        TRANSITION_RUN_BECAME_TERMINAL,
        TRANSITION_RUN_FINALIZED,
        TRANSITION_SELECTION_INVALIDATED,
        TRANSITION_UNAVAILABLE,
        TRANSITION_ERROR,
        TRANSITION_CANCELLED,
    }
)


def _safe_error_text(value: Any, maximum: int = MAX_LIVE_UPDATE_ERROR_BYTES) -> str:
    if not isinstance(value, str):
        return "live update failed"
    output = []
    size = 0
    for character in value:
        codepoint = ord(character)
        if 0x20 <= codepoint <= 0x7E:
            escaped = character
        elif codepoint <= 0xFF:
            escaped = "\\x%02x" % codepoint
        elif codepoint <= 0xFFFF:
            escaped = "\\u%04x" % codepoint
        else:
            escaped = "\\U%08x" % codepoint
        if size + len(escaped) > maximum - 3:
            output.append("...")
            break
        output.append(escaped)
        size += len(escaped)
    return "".join(output)


def _same_run_state(left: Optional[AnalystRunState], right: AnalystRunState) -> bool:
    return (
        left is not None
        and left.snapshot == right.snapshot
        and left.summary._comparison_projection() == right.summary._comparison_projection()
    )


def _validate_state_identity(state: AnalystRunState, selection: BinaryRunSelection) -> None:
    if not isinstance(state, AnalystRunState):
        raise LiveRunUpdateError("Hub returned an invalid Run state", code="invalid_response")
    summary = state.summary
    if (
        summary.node_id != selection.node_id
        or summary.run_id != selection.run_id
        or summary.module_sha256 is not None
        or summary.module_label is not None
    ):
        raise LiveRunUpdateError("Run state changed the selected identity", code="selection_changed")


def _same_selection_identity(left: BinaryRunSelection, right: BinaryRunSelection) -> bool:
    return (
        left.hub_id == right.hub_id
        and left.node_id == right.node_id
        and left.run_id == right.run_id
        and left.binary_sha256 == right.binary_sha256
        and left.binary_source == right.binary_source
    )


def _summary_matches_module_run(state: AnalystRunState, candidate: AnalystRunSummary) -> bool:
    return state.summary._comparison_projection() == candidate._comparison_projection()


def _validate_publication_continuity(
    previous: AnalystRunSummary,
    current: AnalystRunSummary,
) -> None:
    """A committed selection may not silently become unpublished or retargeted."""

    if previous.committed and (
        not current.committed or previous.content_identity != current.content_identity
    ):
        raise LiveRunUpdateError(
            "the selected Run no longer matches its finalized content identity",
            code="content_conflict",
        )


def _check_deadline(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise LiveRunUpdateError("coherent live refresh exceeded its aggregate deadline", code="resource_limit")
    return remaining


def _renew_selected_run(
    client: Any,
    selection: BinaryRunSelection,
    deadline: float,
) -> Tuple[BinaryRunSelection, AnalystRunState]:
    """Bracket a bounded exact Run lookup with its existing summary operation."""

    if getattr(client, "expected_hub_id", None) != selection.hub_id:
        raise LiveRunUpdateError("client Hub differs from the selected Run", code="hub_mismatch")
    _check_deadline(deadline)
    before = client.get_run_state(selection.run_id, node_id=selection.node_id)
    _validate_state_identity(before, selection)
    _validate_publication_continuity(selection.summary, before.summary)

    continuation = None
    first_snapshot: Optional[str] = None
    selected: Optional[AnalystRunSummary] = None
    pages = 0
    total = 0
    seen_tokens = set()
    while pages < MAX_RUN_RENEWAL_PAGES and total < MAX_RUN_RENEWAL_ITEMS:
        _check_deadline(deadline)
        page = client.module_runs(
            selection.binary_sha256,
            page_size=RUN_RENEWAL_PAGE_SIZE,
            continuation=continuation,
        )
        if not isinstance(page, AnalystPage):
            raise LiveRunUpdateError("module-Run query returned an invalid page", code="invalid_response")
        if first_snapshot is None:
            first_snapshot = page.snapshot
        elif page.snapshot != first_snapshot:
            raise SnapshotStale("module-Run snapshot changed during selected Run renewal", code="snapshot_stale")
        if not isinstance(page.items, tuple) or len(page.items) > RUN_RENEWAL_PAGE_SIZE:
            raise LiveRunUpdateError("module-Run page exceeded the renewal bound", code="resource_limit")
        pages += 1
        total += len(page.items)
        if total > MAX_RUN_RENEWAL_ITEMS:
            raise LiveRunUpdateError("selected Run renewal exceeded its candidate bound", code="resource_limit")
        for item in page.items:
            if not isinstance(item, AnalystRunSummary):
                raise LiveRunUpdateError("module-Run page contains an invalid summary", code="invalid_response")
            if item.node_id == selection.node_id and item.run_id == selection.run_id:
                if selected is not None:
                    raise LiveRunUpdateError("selected Run is duplicated in module-Run results", code="invalid_response")
                if item.module_sha256 != selection.binary_sha256:
                    raise LiveRunUpdateError("selected Run module SHA changed", code="identity_mismatch")
                selected = item
        continuation = page.next_continuation
        if continuation is None:
            break
        if (
            continuation.operation != "module_runs"
            or continuation.module_sha256 != selection.binary_sha256
            or continuation.page_size != RUN_RENEWAL_PAGE_SIZE
            or continuation.snapshot != first_snapshot
            or not isinstance(continuation.token, str)
            or continuation.token in seen_tokens
        ):
            raise LiveRunUpdateError("module-Run cursor repeated during renewal", code="invalid_cursor")
        seen_tokens.add(continuation.token)
    else:
        if continuation is not None:
            raise LiveRunUpdateError("selected Run was not found within the candidate bound", code="resource_limit")

    if continuation is not None:
        raise LiveRunUpdateError("selected Run was not found within the candidate bound", code="resource_limit")
    if selected is None or first_snapshot is None:
        raise BinarySelectionError("the selected Run is no longer present for this exact SHA", code="selection_changed")
    _validate_publication_continuity(selection.summary, selected)

    _check_deadline(deadline)
    after = client.get_run_state(selection.run_id, node_id=selection.node_id)
    _check_deadline(deadline)
    _validate_state_identity(after, selection)
    _validate_publication_continuity(selection.summary, after.summary)
    if before.snapshot != after.snapshot or before.summary._comparison_projection() != after.summary._comparison_projection():
        raise SnapshotStale("Run state changed while its selected identity was renewed", code="snapshot_stale")
    if not _summary_matches_module_run(after, selected):
        raise SnapshotStale("module-Run and Run-summary views disagree", code="snapshot_stale")

    renewed = BinaryRunSelection(
        binary_sha256=selection.binary_sha256,
        hub_id=selection.hub_id,
        node_id=selection.node_id,
        run_id=selection.run_id,
        snapshot=first_snapshot,
        summary=after.summary,
        binary_source=selection.binary_source,
    )
    return renewed, after


@dataclass(frozen=True)
class LiveRunView:
    """One immutable last-coherent evidence result plus bounded update state."""

    selection: BinaryRunSelection
    result: EvidenceNavigationResult
    run_state: Optional[AnalystRunState]
    pending_run_state: Optional[AnalystRunState]
    status: str
    selected_evidence_id: Optional[str]
    generation: int
    next_check_at: float
    failure_count: int
    error_code: Optional[str] = None
    error_message: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.selection, BinaryRunSelection) or not isinstance(self.result, EvidenceNavigationResult):
            raise LiveRunUpdateError("live view requires a selected complete navigation result", code="selection_invalid")
        if self.result.selection != self.selection or self.result.program.sha256 != self.selection.binary_sha256:
            raise LiveRunUpdateError("live view selection and evidence result disagree", code="identity_mismatch")
        if self.run_state is not None:
            _validate_state_identity(self.run_state, self.selection)
        if self.pending_run_state is not None:
            _validate_state_identity(self.pending_run_state, self.selection)
        if not isinstance(self.status, str) or self.status not in _LIVE_STATUSES:
            raise LiveRunUpdateError("live view status is unsupported", code="invalid_response")
        if self.selected_evidence_id is not None:
            if not isinstance(self.selected_evidence_id, str) or len(self.selected_evidence_id) > 256:
                raise LiveRunUpdateError("selected evidence ID is invalid", code="invalid_response")
            if self.selected_evidence_id not in {item.evidence_id for item in self.result.items}:
                raise LiveRunUpdateError("selected evidence ID is absent from the retained result", code="selection_changed")
        if (
            isinstance(self.generation, bool)
            or not isinstance(self.generation, int)
            or self.generation < 0
            or isinstance(self.failure_count, bool)
            or not isinstance(self.failure_count, int)
            or not 0 <= self.failure_count <= 16
            or isinstance(self.next_check_at, bool)
            or not isinstance(self.next_check_at, (int, float))
            or not math.isfinite(float(self.next_check_at))
        ):
            raise LiveRunUpdateError("live view scheduler state is invalid", code="invalid_response")
        if self.error_code is None:
            if self.error_message is not None or self.status in {LIVE_STALE, LIVE_UNAVAILABLE, LIVE_ERROR}:
                raise LiveRunUpdateError("live view failure state omitted its diagnostic", code="invalid_response")
        elif (
            not isinstance(self.error_code, str)
            or len(self.error_code) > 64
            or any(character not in "abcdefghijklmnopqrstuvwxyz0123456789_" for character in self.error_code)
            or not isinstance(self.error_message, str)
            or len(self.error_message) > MAX_LIVE_UPDATE_ERROR_BYTES
            or any(ord(character) < 0x20 or ord(character) > 0x7E for character in self.error_message)
            or self.status not in {LIVE_STALE, LIVE_UNAVAILABLE, LIVE_ERROR}
        ):
            raise LiveRunUpdateError("live view diagnostic is malformed", code="invalid_response")

    @property
    def transition(self) -> str:
        """One bounded current transition hint; no event history is retained."""

        if self.status == LIVE_CANCELLED:
            return TRANSITION_CANCELLED
        if self.status == LIVE_UNAVAILABLE:
            return TRANSITION_UNAVAILABLE
        if self.status == LIVE_ERROR:
            return TRANSITION_ERROR
        if self.status == LIVE_STALE:
            return TRANSITION_SELECTION_INVALIDATED
        if self.run_state is None:
            return TRANSITION_BASELINE_REQUIRED
        if self.run_state.lifecycle == RUN_FINALIZED_COMMITTED and self.pending_run_state is None:
            return TRANSITION_RUN_FINALIZED
        pending = self.pending_run_state
        if pending is None:
            if self.status == LIVE_TRACKING:
                return TRANSITION_BASELINE_ESTABLISHED
            return TRANSITION_UNCHANGED
        if pending.lifecycle == RUN_FINALIZED_COMMITTED and self.run_state.lifecycle != RUN_FINALIZED_COMMITTED:
            return TRANSITION_RUN_FINALIZED
        if pending.lifecycle == "terminal_unpublished" and self.run_state.lifecycle != "terminal_unpublished":
            return TRANSITION_RUN_BECAME_TERMINAL
        if pending.snapshot != self.run_state.snapshot:
            return TRANSITION_SNAPSHOT_ADVANCED
        return TRANSITION_SUMMARY_ADVANCED


@dataclass(frozen=True)
class LiveCheckTicket:
    """One generation-bound worker request reserved by the host scheduler."""

    generation: int
    kind: str
    selection: BinaryRunSelection
    result: EvidenceNavigationResult
    run_state: Optional[AnalystRunState]
    selected_evidence_id: Optional[str]

    def __post_init__(self) -> None:
        if isinstance(self.generation, bool) or not isinstance(self.generation, int) or self.generation <= 0:
            raise LiveRunUpdateError("live update ticket generation is invalid", code="invalid_response")
        if not isinstance(self.kind, str) or self.kind not in {"baseline", "check", "refresh"}:
            raise LiveRunUpdateError("live update ticket kind is invalid", code="invalid_response")
        if not isinstance(self.selection, BinaryRunSelection) or not isinstance(self.result, EvidenceNavigationResult):
            raise LiveRunUpdateError("live update ticket lost its immutable context", code="selection_invalid")
        if self.selection != self.result.selection:
            raise LiveRunUpdateError("live update ticket selection changed", code="selection_changed")
        if self.run_state is not None:
            _validate_state_identity(self.run_state, self.selection)
        if self.selected_evidence_id is not None and self.selected_evidence_id not in {
            item.evidence_id for item in self.result.items
        }:
            raise LiveRunUpdateError("live update ticket selected evidence is detached", code="selection_changed")


@dataclass(frozen=True)
class LiveUpdateProposal:
    """Worker output awaiting explicit host-guarded application."""

    ticket: LiveCheckTicket
    status: str
    observed_run_state: Optional[AnalystRunState]
    refreshed_result: Optional[EvidenceNavigationResult] = None
    error_code: Optional[str] = None
    error_message: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.ticket, LiveCheckTicket):
            raise LiveRunUpdateError("live update proposal lost its request ticket", code="invalid_response")
        if not isinstance(self.status, str) or self.status not in {LIVE_TRACKING, LIVE_UNCHANGED, LIVE_UPDATE_AVAILABLE, LIVE_STALE, LIVE_UNAVAILABLE, LIVE_ERROR, LIVE_FINALIZED}:
            raise LiveRunUpdateError("live update proposal status is invalid", code="invalid_response")
        if self.refreshed_result is not None and (
            not isinstance(self.refreshed_result, EvidenceNavigationResult)
            or not _same_selection_identity(self.refreshed_result.selection, self.ticket.selection)
            or self.refreshed_result.kind != self.ticket.result.kind
            or self.refreshed_result.program != self.ticket.result.program
        ):
            raise LiveRunUpdateError("refreshed result changed Run, kind, or Program", code="identity_mismatch")
        if self.observed_run_state is not None:
            _validate_state_identity(self.observed_run_state, self.ticket.selection)
        if self.refreshed_result is not None:
            result = self.refreshed_result
            if (
                self.observed_run_state is None
                or result.selection.summary._comparison_projection()
                != self.observed_run_state.summary._comparison_projection()
            ):
                raise LiveRunUpdateError("refreshed result is not bound to its coherent Run state", code="selection_changed")
            if result.kind == "address" and (
                result.mapping.rva != self.ticket.result.mapping.rva
                or result.mapping.virtual_address != self.ticket.result.mapping.virtual_address
            ):
                raise LiveRunUpdateError("refreshed address result changed the selected point scope", code="layout_changed")
            if result.kind == "function" and (
                result.mapping.virtual_address != self.ticket.result.mapping.virtual_address
                or result.ranges != self.ticket.result.ranges
            ):
                raise LiveRunUpdateError("refreshed function result changed the selected function scope", code="layout_changed")
        failed = self.status in {LIVE_STALE, LIVE_UNAVAILABLE, LIVE_ERROR}
        if failed != (self.error_code is not None and self.error_message is not None):
            raise LiveRunUpdateError("live update proposal has inconsistent diagnostics", code="invalid_response")
        if failed and (
            not isinstance(self.error_code, str)
            or not self.error_code
            or len(self.error_code) > 64
            or any(character not in "abcdefghijklmnopqrstuvwxyz0123456789_" for character in self.error_code)
            or not isinstance(self.error_message, str)
            or _safe_error_text(self.error_message) != self.error_message
        ):
            raise LiveRunUpdateError("live update proposal diagnostic is malformed", code="invalid_response")


class LiveRunTracker:
    """No-thread state machine driven by explicit host scheduler ticks."""

    def __init__(
        self,
        selection: BinaryRunSelection,
        result: EvidenceNavigationResult,
        *,
        selected_evidence_id: Optional[str] = None,
        interval_seconds: float = DEFAULT_LIVE_UPDATE_INTERVAL_SECONDS,
        now: Optional[float] = None,
    ) -> None:
        if not isinstance(selection, BinaryRunSelection) or not isinstance(result, EvidenceNavigationResult):
            raise LiveRunUpdateError("live tracking requires a selected navigation result", code="selection_invalid")
        if result.selection != selection:
            raise LiveRunUpdateError("live tracking selection is not the result selection", code="selection_changed")
        if (
            isinstance(interval_seconds, bool)
            or not isinstance(interval_seconds, (int, float))
            or not math.isfinite(float(interval_seconds))
            or not MIN_LIVE_UPDATE_INTERVAL_SECONDS <= float(interval_seconds) <= MAX_LIVE_UPDATE_BACKOFF_SECONDS
        ):
            raise LiveRunUpdateError("live tracking interval must be between 5 and 60 seconds", code="resource_limit")
        initial_time = time.monotonic() if now is None else _monotonic_time(now)
        retained_id = selected_evidence_id
        if retained_id is not None and retained_id not in {item.evidence_id for item in result.items}:
            raise LiveRunUpdateError("selected evidence ID is not in the initial result", code="selection_changed")
        self._lock = threading.RLock()
        self._interval = float(interval_seconds)
        self._generation = 0
        self._inflight: Optional[LiveCheckTicket] = None
        self._cancelled = False
        self._view = LiveRunView(
            selection=selection,
            result=result,
            run_state=None,
            pending_run_state=None,
            status=LIVE_BASELINE_REQUIRED,
            selected_evidence_id=retained_id,
            generation=0,
            next_check_at=initial_time,
            failure_count=0,
        )

    @property
    def view(self) -> LiveRunView:
        with self._lock:
            return self._view

    @property
    def in_flight(self) -> bool:
        with self._lock:
            return self._inflight is not None

    def request_check(self, now: Optional[float] = None) -> Optional[LiveCheckTicket]:
        """Reserve one due host tick; callers schedule this at >=5s intervals."""

        current_time = time.monotonic() if now is None else _monotonic_time(now)
        with self._lock:
            if self._cancelled or self._inflight is not None or current_time < self._view.next_check_at:
                return None
            if self._view.run_state is None and (
                self._view.selection.committed
                or (
                    not self._view.selection.live
                    and self._view.selection.outcome is None
                )
            ):
                return None
            run_state = self._view.pending_run_state or self._view.run_state
            if run_state is not None and run_state.lifecycle == RUN_FINALIZED_COMMITTED:
                return None
            kind = "baseline" if self._view.run_state is None else "check"
            return self._reserve(kind)

    def request_refresh(self, now: Optional[float] = None) -> Optional[LiveCheckTicket]:
        """Reserve one explicit coherent evidence refresh, even before next poll."""

        current_time = time.monotonic() if now is None else _monotonic_time(now)
        del current_time  # Explicit refresh is user-triggered, not scheduler-gated.
        with self._lock:
            if self._cancelled or self._inflight is not None:
                return None
            return self._reserve("baseline" if self._view.run_state is None else "refresh")

    def _reserve(self, kind: str) -> LiveCheckTicket:
        self._generation += 1
        ticket = LiveCheckTicket(
            generation=self._generation,
            kind=kind,
            selection=self._view.selection,
            result=self._view.result,
            # Routine hint checks always compare against the last coherent
            # evidence baseline, not against a pending unrefreshed hint.
            run_state=self._view.run_state,
            selected_evidence_id=self._view.selected_evidence_id,
        )
        self._inflight = ticket
        return ticket

    def cancel(self, now: Optional[float] = None) -> LiveRunView:
        """Permanently invalidate responses and stop tracking this host context.

        Hosts must call this synchronously on every context switch, including
        A-to-B-to-A switches, before another result can be published.
        """

        current_time = time.monotonic() if now is None else _monotonic_time(now)
        with self._lock:
            self._generation += 1
            self._inflight = None
            self._cancelled = True
            self._view = replace(
                self._view,
                status=LIVE_CANCELLED,
                generation=self._generation,
                next_check_at=current_time,
                error_code=None,
                error_message=None,
            )
            return self._view

    def abandon(self, ticket: LiveCheckTicket, *, now: Optional[float] = None) -> LiveRunView:
        """Close a worker request that cannot produce a proposal, with backoff."""

        current_time = time.monotonic() if now is None else _monotonic_time(now)
        with self._lock:
            self._require_current_ticket(ticket)
            return self._record_failure("worker_abandoned", "The scheduled Run check did not complete.", current_time)

    def apply(
        self,
        proposal: LiveUpdateProposal,
        current_selection_provider: Callable[[], BinaryRunSelection],
        current_result_provider: Callable[[], EvidenceNavigationResult],
        current_program_provider: Callable[[], Any],
        *,
        host_guard: Callable[[], Any],
        publish_view: Callable[[LiveRunView], Any],
        now: Optional[float] = None,
    ) -> LiveRunView:
        """Apply only a current proposal while the host serializes context changes."""

        current_time = time.monotonic() if now is None else _monotonic_time(now)
        if not isinstance(proposal, LiveUpdateProposal) or not callable(host_guard) or not callable(publish_view):
            raise LiveRunUpdateError(
                "live result application requires a proposal, host guard and publish callback",
                code="host_coordination_required",
            )
        try:
            guard = host_guard()
            enter = getattr(guard, "__enter__", None)
            exit_method = getattr(guard, "__exit__", None)
            if not callable(enter) or not callable(exit_method):
                raise LiveRunUpdateError("host guard did not return a context manager", code="host_coordination_required")
            with guard:
                with self._lock:
                    self._require_current_ticket(proposal.ticket)
                    previous_view = self._view
                    if not callable(current_selection_provider):
                        raise LiveRunUpdateError("active Run selection provider is required", code="host_coordination_required")
                    if not callable(current_result_provider):
                        raise LiveRunUpdateError("active evidence result provider is required", code="host_coordination_required")
                    try:
                        current_selection = current_selection_provider()
                        current_result = current_result_provider()
                    except Exception as error:
                        raise LiveRunUpdateError("active Run or evidence scope could not be revalidated", code="selection_changed") from error
                    if not isinstance(current_selection, BinaryRunSelection) or current_selection != proposal.ticket.selection:
                        raise LiveRunUpdateError("active Run selection changed before result application", code="selection_changed")
                    if current_result is not proposal.ticket.result:
                        raise LiveRunUpdateError("active address/function view changed before result application", code="selection_changed")
                    _validate_program(current_program_provider, proposal.ticket.result.program)
                    if proposal.refreshed_result is not None:
                        _validate_program(current_program_provider, proposal.refreshed_result.program)
                    if proposal.status in {LIVE_STALE, LIVE_UNAVAILABLE, LIVE_ERROR}:
                        next_view = self._record_failure(
                            proposal.error_code or "update_failed",
                            proposal.error_message or "Run update failed.",
                            current_time,
                        )
                        try:
                            publish_view(next_view)
                        except Exception as error:
                            self._view = previous_view
                            self._release_ticket_if_current(proposal.ticket)
                            raise LiveRunUpdateError("host view publication failed", code="host_coordination_failed") from error
                        return next_view
                    if proposal.status in {LIVE_TRACKING, LIVE_FINALIZED} and proposal.refreshed_result is not None:
                        result = proposal.refreshed_result
                        selection = result.selection
                        selected_id = proposal.ticket.selected_evidence_id
                        if selected_id not in {item.evidence_id for item in result.items}:
                            selected_id = None
                        state = proposal.observed_run_state
                        status = LIVE_FINALIZED if state is not None and state.lifecycle == RUN_FINALIZED_COMMITTED else LIVE_TRACKING
                        self._view = LiveRunView(
                            selection=selection,
                            result=result,
                            run_state=state,
                            pending_run_state=None,
                            status=status,
                            selected_evidence_id=selected_id,
                            generation=proposal.ticket.generation,
                            next_check_at=current_time + self._interval,
                            failure_count=0,
                        )
                    else:
                        state = proposal.observed_run_state
                        if state is None:
                            raise LiveRunUpdateError("Run check proposal omitted its observation", code="invalid_response")
                        prior = proposal.ticket.run_state
                        updated = not _same_run_state(prior, state)
                        finalized = state.lifecycle == RUN_FINALIZED_COMMITTED
                        pending = state if updated else None
                        status = LIVE_FINALIZED if finalized and updated else (
                            LIVE_UPDATE_AVAILABLE if updated else LIVE_UNCHANGED
                        )
                        self._view = replace(
                            self._view,
                            # Keep the state which brackets the currently
                            # retained evidence until explicit refresh commits
                            # a new coherent result.
                            run_state=prior,
                            pending_run_state=pending,
                            status=status,
                            generation=proposal.ticket.generation,
                            next_check_at=current_time + self._interval,
                            failure_count=0,
                            error_code=None,
                            error_message=None,
                        )
                    next_view = self._view
                    try:
                        # The host replaces its transient visible view while
                        # its context guard is still held; no UI or network API
                        # is invoked by this controller itself.
                        publish_view(next_view)
                    except Exception as error:
                        self._view = previous_view
                        self._release_ticket_if_current(proposal.ticket)
                        raise LiveRunUpdateError("host view publication failed", code="host_coordination_failed") from error
                    self._inflight = None
                    return self._view
        except LiveRunUpdateError:
            self._release_ticket_if_current(proposal.ticket)
            raise
        except AnalystClientError as error:
            self._release_ticket_if_current(proposal.ticket)
            code = getattr(error, "code", "host_context_changed")
            if not isinstance(code, str) or not code or any(
                character not in "abcdefghijklmnopqrstuvwxyz0123456789_" for character in code
            ):
                code = "host_context_changed"
            raise LiveRunUpdateError("host context changed before live view publication", code=code[:64]) from error
        except Exception as error:
            self._release_ticket_if_current(proposal.ticket)
            raise LiveRunUpdateError("host-guarded Run view replacement failed", code="host_coordination_failed") from error

    def _release_ticket_if_current(self, ticket: LiveCheckTicket) -> None:
        """Avoid a stuck flight without letting stale work disturb a newer request."""

        with self._lock:
            if self._inflight is ticket and ticket.generation == self._generation:
                self._inflight = None
                self._generation += 1

    def _require_current_ticket(self, ticket: LiveCheckTicket) -> None:
        if (
            self._cancelled
            or not isinstance(ticket, LiveCheckTicket)
            or self._inflight is not ticket
            or ticket.generation != self._generation
        ):
            raise LiveRunUpdateError("live update response is stale or cancelled", code="request_stale")

    def _record_failure(self, code: str, message: str, now: float) -> LiveRunView:
        failure_count = min(self._view.failure_count + 1, 16)
        backoff = min(MAX_LIVE_UPDATE_BACKOFF_SECONDS, self._interval * (2 ** min(failure_count, 4)))
        safe_code = code if isinstance(code, str) and code and all(
            character in "abcdefghijklmnopqrstuvwxyz0123456789_" for character in code
        ) else "update_failed"
        self._inflight = None
        self._view = replace(
            self._view,
            status=_failure_status(code),
            generation=self._generation,
            next_check_at=now + backoff,
            failure_count=failure_count,
            error_code=safe_code[:64],
            error_message=_safe_error_text(message),
        )
        return self._view


def _monotonic_time(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        raise LiveRunUpdateError("scheduler time must be a finite monotonic value", code="invalid_request")
    return float(value)


def _validate_program(provider: Callable[[], Any], expected: ProgramLayout) -> None:
    if not callable(provider):
        raise LiveRunUpdateError("current Program provider is required", code="program_unavailable")
    try:
        layout = GhidraProgramAdapter(provider()).capture_layout()
    except Exception as error:
        if isinstance(error, NavigationError):
            raise
        raise LiveRunUpdateError("current Program could not be revalidated", code="program_unavailable") from error
    if layout != expected:
        raise NavigationError("current Program changed before live result application", code="layout_changed")


def _failure_status(code: str) -> str:
    if code in {"snapshot_stale", "selection_changed", "layout_changed", "identity_mismatch", "hub_mismatch", "request_stale"}:
        return LIVE_STALE
    if code in {
        "service_unavailable",
        "timeout",
        "client_timeout",
        "socket_missing",
        "socket_refused",
        "client_io",
        "transport_error",
    }:
        return LIVE_UNAVAILABLE
    return LIVE_ERROR


def _prepare_scope_refresh(
    client: Any,
    ticket: LiveCheckTicket,
    selection: BinaryRunSelection,
    provider: Callable[[], Any],
    deadline: float,
) -> EvidenceNavigationResult:
    remaining = _check_deadline(deadline)
    _validate_program(provider, ticket.result.program)
    if ticket.result.kind == "address":
        host = provider()
        adapter = GhidraProgramAdapter(host)
        layout = adapter.capture_layout()
        if layout != ticket.result.program:
            raise NavigationError("current Program layout changed before point refresh", code="layout_changed")
        address = adapter.address_for_offset(ticket.result.mapping.virtual_address)
        result = query_address(
            client,
            selection,
            provider,
            address,
            page_size=DEFAULT_NAVIGATION_PAGE_SIZE,
            max_pages=MAX_NAVIGATION_PAGES,
            max_items=MAX_NAVIGATION_RESULTS,
            deadline_seconds=min(MAX_NAVIGATION_SECONDS, remaining),
            evidence_filters=ticket.result.evidence_filters,
        )
        if result.mapping.rva != ticket.result.mapping.rva or result.mapping.virtual_address != ticket.result.mapping.virtual_address:
            raise NavigationError("point refresh changed its selected address scope", code="layout_changed")
    elif ticket.result.kind == "function":
        result = query_function_at_entry(
            client,
            selection,
            provider,
            ticket.result.mapping.virtual_address,
            page_size=DEFAULT_NAVIGATION_PAGE_SIZE,
            max_pages=MAX_NAVIGATION_PAGES,
            max_items=MAX_NAVIGATION_RESULTS,
            deadline_seconds=min(MAX_NAVIGATION_SECONDS, remaining),
            evidence_filters=ticket.result.evidence_filters,
        )
        if result.ranges != ticket.result.ranges:
            raise NavigationError("function body changed; select the function again", code="layout_changed")
    else:
        raise NavigationError("live refresh scope is unsupported", code="invalid_response")
    if result.selection != selection or result.program != ticket.result.program or not result.complete:
        raise NavigationError("refreshed result lost its selected context", code="identity_mismatch")
    return result


def prepare_live_update(
    client: Any,
    ticket: LiveCheckTicket,
    current_selection: BinaryRunSelection,
    current_program_provider: Callable[[], Any],
) -> LiveUpdateProposal:
    """Perform bounded worker-side check/refresh work without applying UI state."""

    if not isinstance(ticket, LiveCheckTicket):
        raise LiveRunUpdateError("live update preparation requires a reserved ticket", code="selection_invalid")
    try:
        overall_deadline = time.monotonic() + MAX_LIVE_UPDATE_SECONDS
        if current_selection != ticket.selection:
            raise BinarySelectionError("active Run selection changed before update check", code="selection_changed")
        if getattr(client, "expected_hub_id", None) != ticket.selection.hub_id:
            raise BinarySelectionError("client Hub changed before update check", code="hub_mismatch")
        _validate_program(current_program_provider, ticket.result.program)
        if ticket.kind == "check":
            # Routine ticks use only the cheap existing Run-summary query.
            # A changed hint remains pending until explicit refresh is asked.
            observed = client.get_run_state(ticket.selection.run_id, node_id=ticket.selection.node_id)
            _check_deadline(overall_deadline)
            _validate_state_identity(observed, ticket.selection)
            _validate_publication_continuity(ticket.selection.summary, observed.summary)
            status = LIVE_FINALIZED if observed.lifecycle == RUN_FINALIZED_COMMITTED else (
                LIVE_UNCHANGED if _same_run_state(ticket.run_state, observed) else LIVE_UPDATE_AVAILABLE
            )
            return LiveUpdateProposal(ticket, status, observed)

        renewed_selection, observed = _renew_selected_run(client, ticket.selection, overall_deadline)
        if ticket.kind in {"baseline", "refresh"}:
            refreshed = _prepare_scope_refresh(
                client,
                ticket,
                renewed_selection,
                current_program_provider,
                overall_deadline,
            )
            _check_deadline(overall_deadline)
            final_state = client.get_run_state(ticket.selection.run_id, node_id=ticket.selection.node_id)
            _check_deadline(overall_deadline)
            _validate_state_identity(final_state, ticket.selection)
            _validate_publication_continuity(ticket.selection.summary, final_state.summary)
            if not _same_run_state(observed, final_state):
                raise SnapshotStale("Run changed while its evidence view was refreshed", code="snapshot_stale")
            status = LIVE_FINALIZED if final_state.lifecycle == RUN_FINALIZED_COMMITTED else LIVE_TRACKING
            return LiveUpdateProposal(ticket, status, final_state, refreshed)
        raise LiveRunUpdateError("unknown live update request kind", code="invalid_response")
    except AnalystTimeout as error:
        return _proposal_failure(ticket, LIVE_UNAVAILABLE, getattr(error, "code", "timeout"), "The protected Hub did not answer within its bounded deadline.")
    except (SnapshotStale, BinarySelectionError, NavigationError, LiveRunUpdateError) as error:
        code = getattr(error, "code", "update_failed")
        status = _failure_status(code)
        return _proposal_failure(ticket, status, code, str(error))
    except AnalystClientError as error:
        code = getattr(error, "code", "client_error")
        return _proposal_failure(ticket, _failure_status(code), code, str(error))
    except Exception:
        return _proposal_failure(ticket, LIVE_ERROR, "update_failed", "The bounded Run update could not be prepared.")


def _proposal_failure(ticket: LiveCheckTicket, status: str, code: Any, message: Any) -> LiveUpdateProposal:
    safe_code = code if isinstance(code, str) and code and all(
        character in "abcdefghijklmnopqrstuvwxyz0123456789_" for character in code
    ) else "update_failed"
    return LiveUpdateProposal(ticket, status, None, None, safe_code[:64], _safe_error_text(message))


__all__ = [
    "DEFAULT_LIVE_UPDATE_INTERVAL_SECONDS",
    "MAX_LIVE_UPDATE_BACKOFF_SECONDS",
    "MAX_RUN_RENEWAL_ITEMS",
    "MAX_RUN_RENEWAL_PAGES",
    "RUN_RENEWAL_PAGE_SIZE",
    "LIVE_BASELINE_REQUIRED",
    "LIVE_TRACKING",
    "LIVE_UNCHANGED",
    "LIVE_UPDATE_AVAILABLE",
    "LIVE_STALE",
    "LIVE_UNAVAILABLE",
    "LIVE_ERROR",
    "LIVE_FINALIZED",
    "LIVE_CANCELLED",
    "LiveRunView",
    "LiveCheckTicket",
    "LiveUpdateProposal",
    "LiveRunTracker",
    "prepare_live_update",
]
