"""Exact-SHA, bounded module/Run discovery for analyst-selected binaries."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional, Tuple

from .errors import (
    AnalystClientError,
    BinaryDiscoveryError,
    BinarySelectionError,
    SnapshotStale,
)
from .client import DEFAULT_PAGE_ITEMS, MAX_PAGE_ITEMS
from .models import (
    AnalystModule,
    AnalystRunSummary,
    AnalystPage,
    Continuation,
    validate_source_state,
)
from .program_adapter import canonical_sha256

MAX_DISCOVERY_PAGE_ITEMS = MAX_PAGE_ITEMS
MAX_DISCOVERY_ID_BYTES = 256
MAX_PRESENTATION_BYTES = 1024


@dataclass(frozen=True)
class BinaryIdentity:
    """One exact binary identity without retaining a local path."""

    sha256: str
    source: str

    def __post_init__(self) -> None:
        canonical = canonical_sha256(self.sha256, field="binary SHA-256")
        if canonical != self.sha256:
            object.__setattr__(self, "sha256", canonical)
        if not isinstance(self.source, str) or self.source not in {
            "program_metadata",
            "selected_file",
            "program_metadata+selected_file",
        }:
            raise BinaryDiscoveryError("binary identity source is invalid", code="identity_invalid")

    @property
    def module_id(self) -> str:
        return "sha256:" + self.sha256


@dataclass(frozen=True)
class BinaryCandidatePage:
    """One bounded point-in-time page; no implicit continuation fetch occurs."""

    binary: BinaryIdentity
    hub_id: str
    snapshot: str
    modules: Tuple[AnalystModule, ...]
    runs: Tuple[AnalystRunSummary, ...]
    page_size: int
    request_continuation: Optional[Continuation]
    next_continuation: Optional[Continuation]
    source_state: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.binary, BinaryIdentity):
            raise BinaryDiscoveryError("discovery binary identity is invalid", code="identity_invalid")
        if not isinstance(self.hub_id, str) or not self.hub_id or len(self.hub_id) > MAX_DISCOVERY_ID_BYTES:
            raise BinaryDiscoveryError("discovery Hub identity is missing", code="hub_mismatch")
        if self.hub_id in {".", ".."} or any(
            not (character.isascii() and (character.isalnum() or character in "-_.")) for character in self.hub_id
        ):
            raise BinaryDiscoveryError("discovery Hub identity is invalid", code="hub_mismatch")
        try:
            canonical_sha256(self.snapshot, field="discovery snapshot")
        except BinaryDiscoveryError:
            raise
        if not isinstance(self.modules, tuple) or not isinstance(self.runs, tuple):
            raise BinaryDiscoveryError("discovery page collections must be immutable tuples", code="selection_invalid")
        if not isinstance(self.page_size, int) or isinstance(self.page_size, bool) or not 1 <= self.page_size <= MAX_DISCOVERY_PAGE_ITEMS:
            raise BinaryDiscoveryError("discovery page size is out of bounds", code="page_size_limit")
        try:
            source_state = validate_source_state(self.source_state)
        except AnalystClientError as error:
            raise BinaryDiscoveryError("discovery source-state criterion is invalid", code="invalid_filter") from error
        if source_state != self.source_state:
            object.__setattr__(self, "source_state", source_state)
        if len(self.modules) > self.page_size or len(self.runs) > self.page_size:
            raise BinaryDiscoveryError("discovery page exceeds its bound", code="resource_limit")
        if any(not isinstance(module, AnalystModule) for module in self.modules) or any(
            not isinstance(run, AnalystRunSummary) for run in self.runs
        ):
            raise BinaryDiscoveryError("discovery page contains an invalid item", code="selection_invalid")
        if any(module.sha256 != self.binary.sha256 for module in self.modules):
            raise BinaryDiscoveryError("discovery module identity disagrees with binary", code="identity_mismatch")
        module_hashes = {module.sha256 for module in self.modules}
        if len(module_hashes) != len(self.modules):
            raise BinaryDiscoveryError("discovery page duplicated a canonical module identity", code="identity_mismatch")
        if any(run.module_sha256 != self.binary.sha256 for run in self.runs):
            raise BinaryDiscoveryError("discovery Run identity disagrees with binary", code="identity_mismatch")
        if source_state == "active" and any(not run.live or run.committed for run in self.runs):
            raise BinaryDiscoveryError("discovery page contains a Run outside its active criterion", code="invalid_response")
        if source_state == "finalized" and any(not run.committed for run in self.runs):
            raise BinaryDiscoveryError("discovery page contains a Run outside its finalized criterion", code="invalid_response")
        identities = {(run.node_id, run.run_id) for run in self.runs}
        if len(identities) != len(self.runs):
            raise BinaryDiscoveryError("discovery page contains a duplicate Run", code="selection_invalid")
        for continuation in (self.request_continuation, self.next_continuation):
            if continuation is not None and (
                not isinstance(continuation, Continuation)
                or continuation.operation != "module_runs"
                or continuation.module_sha256 != self.binary.sha256
                or continuation.page_size != self.page_size
                or continuation.snapshot != self.snapshot
                or continuation.source_state != source_state
                or not isinstance(continuation.token, str)
                or not continuation.token
                or len(continuation.token) > 4096
            ):
                raise BinaryDiscoveryError("discovery continuation is not bound to this page", code="invalid_cursor")


@dataclass(frozen=True)
class BinaryRunSelection:
    """An explicit, revalidated Run choice bound to binary, Hub and snapshot."""

    binary_sha256: str
    hub_id: str
    node_id: str
    run_id: str
    snapshot: str
    summary: AnalystRunSummary
    binary_source: str

    def __post_init__(self) -> None:
        if canonical_sha256(self.binary_sha256, field="selected binary SHA-256") != self.binary_sha256:
            raise BinarySelectionError("selected binary identity is not canonical", code="identity_invalid")
        if not isinstance(self.summary, AnalystRunSummary):
            raise BinarySelectionError("selected Run summary is invalid", code="selection_changed")
        if self.binary_source not in {
            "program_metadata",
            "selected_file",
            "program_metadata+selected_file",
        }:
            raise BinarySelectionError("selected binary source is invalid", code="identity_invalid")
        if not isinstance(self.hub_id, str) or not self.hub_id:
            raise BinarySelectionError("selected Hub identity is missing", code="hub_mismatch")
        canonical_sha256(self.snapshot, field="selected snapshot")
        _safe_identifier(self.hub_id, "Hub ID")
        _safe_identifier(self.node_id, "Node ID")
        _safe_identifier(self.run_id, "Run ID")
        if self.summary.node_id != self.node_id or self.summary.run_id != self.run_id:
            raise BinarySelectionError("selected Run summary identity changed", code="selection_changed")
        if self.summary.module_sha256 is not None or self.summary.module_label is not None:
            raise BinarySelectionError("selected Run summary unexpectedly contains module context", code="selection_changed")

    @property
    def outcome(self) -> Optional[str]:
        return self.summary.outcome

    @property
    def live(self) -> bool:
        return self.summary.live

    @property
    def committed(self) -> bool:
        return self.summary.committed

    @property
    def completed(self) -> bool:
        return self.summary.completed

    @property
    def module_id(self) -> str:
        return "sha256:" + self.binary_sha256


def _safe_identifier(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value or len(value) > MAX_DISCOVERY_ID_BYTES:
        raise BinarySelectionError("selected %s is invalid" % field, code="selection_invalid")
    if value in {".", ".."} or any(
        not (character.isascii() and (character.isalnum() or character in "-_.")) for character in value
    ):
        raise BinarySelectionError("selected %s is invalid" % field, code="selection_invalid")
    return value


def _presentation_escape(value: Any) -> str:
    """Render hostile metadata as bounded inert ASCII text."""

    if not isinstance(value, str):
        return "<invalid>"
    output = []
    output_length = 0
    for character in value:
        codepoint = ord(character)
        if 0x20 <= codepoint <= 0x7E and character not in '<>&"\\\'':
            escaped = character
        elif codepoint <= 0xFF:
            escaped = "\\x%02x" % codepoint
        elif codepoint <= 0xFFFF:
            escaped = "\\u%04x" % codepoint
        else:
            escaped = "\\U%08x" % codepoint
        if output_length + len(escaped) > MAX_PRESENTATION_BYTES:
            break
        output.append(escaped)
        output_length += len(escaped)
    return "".join(output)


def format_candidate(summary: AnalystRunSummary, *, max_bytes: int = MAX_PRESENTATION_BYTES) -> str:
    """Return bounded, inert presentation text without changing candidate facts."""

    if not isinstance(summary, AnalystRunSummary):
        raise BinaryDiscoveryError("candidate summary is invalid", code="presentation_invalid")
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or not 128 <= max_bytes <= MAX_PRESENTATION_BYTES:
        raise BinaryDiscoveryError("candidate presentation bound is invalid", code="presentation_limit")
    if summary.live:
        state = "LIVE/UNCOMMITTED"
    elif summary.committed:
        state = "FINALIZED/COMMITTED " + ("COMPLETE" if summary.completed else "INCOMPLETE")
    elif summary.outcome is not None:
        state = "TERMINAL/UNCOMMITTED"
    else:
        state = "NOTSTARTED"
    text = (
        "%s node=%s run=%s outcome=%s evidence=%s"
        % (
            state,
            _presentation_escape(summary.node_id),
            _presentation_escape(summary.run_id),
            _presentation_escape(summary.outcome if summary.outcome is not None else "none"),
            "present" if summary.accepted_evidence else "absent",
        )
    )
    encoded = text.encode("ascii", "strict")
    if len(encoded) <= max_bytes:
        return text
    return encoded[: max_bytes - 3].decode("ascii", "ignore") + "..."


def discover_module(
    client: Any,
    binary: BinaryIdentity,
    *,
    page_size: int = DEFAULT_PAGE_ITEMS,
    continuation: Optional[Continuation] = None,
    source_state: Optional[str] = None,
) -> BinaryCandidatePage:
    """Return one exact-SHA module/Run page, never selecting or fetching all Runs."""

    if not isinstance(binary, BinaryIdentity):
        raise BinaryDiscoveryError("binary identity is required", code="identity_missing")
    if not isinstance(page_size, int) or isinstance(page_size, bool) or not 1 <= page_size <= MAX_DISCOVERY_PAGE_ITEMS:
        raise BinaryDiscoveryError("discovery page size is out of bounds", code="page_size_limit")
    try:
        source_state = validate_source_state(source_state)
    except AnalystClientError as error:
        raise BinaryDiscoveryError("discovery source-state criterion is invalid", code="invalid_filter") from error
    if continuation is not None and (
        not isinstance(continuation, Continuation) or continuation.source_state != source_state
    ):
        raise BinaryDiscoveryError("discovery continuation lost its source-state criterion", code="invalid_cursor")
    hub_id = getattr(client, "expected_hub_id", None)
    if not isinstance(hub_id, str) or not hub_id:
        raise BinaryDiscoveryError("client Hub identity is unavailable", code="hub_mismatch")
    modules_result = client.find_modules_by_sha(binary.sha256, page_size=page_size)
    modules = tuple(modules_result.modules)
    if not modules and continuation is None:
        return BinaryCandidatePage(
            binary=binary,
            hub_id=hub_id,
            snapshot=modules_result.snapshot,
            modules=modules,
            runs=(),
            page_size=page_size,
            request_continuation=None,
            next_continuation=None,
            source_state=source_state,
        )
    try:
        runs_page = _module_runs_for_criterion(
            client,
            binary.sha256,
            page_size=page_size,
            continuation=continuation,
            source_state=source_state,
        )
    except SnapshotStale as error:
        raise BinarySelectionError("discovery continuation is stale", code="snapshot_stale") from error
    if runs_page.source_state != source_state:
        raise BinarySelectionError("discovery page lost its source-state criterion", code="invalid_cursor")
    if continuation is not None and runs_page.snapshot != continuation.snapshot:
        raise BinarySelectionError("discovery continuation snapshot changed", code="snapshot_stale")
    modules_after_result = client.find_modules_by_sha(binary.sha256, page_size=page_size)
    modules_after = tuple(modules_after_result.modules)
    if modules_after_result.snapshot != modules_result.snapshot or modules_after != modules:
        raise BinarySelectionError("binary module identity changed during discovery", code="snapshot_stale")
    return BinaryCandidatePage(
        binary=binary,
        hub_id=hub_id,
        snapshot=runs_page.snapshot,
        modules=modules_after,
        runs=tuple(runs_page.items),
        page_size=page_size,
        request_continuation=continuation,
        next_continuation=runs_page.next_continuation,
        source_state=source_state,
    )


def _module_runs_for_criterion(
    client: Any,
    sha256: str,
    *,
    page_size: int,
    continuation: Optional[Continuation],
    source_state: Optional[str],
) -> AnalystPage:
    kwargs = {"page_size": page_size, "continuation": continuation}
    if source_state is not None:
        kwargs["source_state"] = source_state
    return client.module_runs(sha256, **kwargs)


def select_run(
    client: Any,
    page: BinaryCandidatePage,
    node_id: str,
    run_id: str,
) -> BinaryRunSelection:
    """Select only an explicit candidate and revalidate it before returning."""

    if not isinstance(page, BinaryCandidatePage):
        raise BinarySelectionError("a bounded discovery page is required", code="selection_invalid")
    node_id = _safe_identifier(node_id, "Node ID")
    run_id = _safe_identifier(run_id, "Run ID")
    if getattr(client, "expected_hub_id", None) != page.hub_id:
        raise BinarySelectionError("selection Hub identity changed", code="hub_mismatch")
    matching = [candidate for candidate in page.runs if candidate.node_id == node_id and candidate.run_id == run_id]
    if len(matching) != 1:
        raise BinarySelectionError("requested Run is not in the current page", code="run_not_in_page")
    candidate = matching[0]
    try:
        fresh_page = _module_runs_for_criterion(
            client,
            page.binary.sha256,
            page_size=page.page_size,
            continuation=page.request_continuation,
            source_state=page.source_state,
        )
    except SnapshotStale as error:
        raise BinarySelectionError("selection snapshot is stale", code="snapshot_stale") from error
    if fresh_page.source_state != page.source_state:
        raise BinarySelectionError("selection revalidation lost its source-state criterion", code="invalid_cursor")
    if fresh_page.snapshot != page.snapshot:
        raise BinarySelectionError("selection snapshot changed", code="snapshot_stale")
    fresh_matches = [item for item in fresh_page.items if item.node_id == node_id and item.run_id == run_id]
    if len(fresh_matches) != 1 or fresh_matches[0]._comparison_projection() != candidate._comparison_projection():
        raise BinarySelectionError("selected Run changed since discovery", code="selection_changed")
    if fresh_matches[0].module_sha256 != page.binary.sha256:
        raise BinarySelectionError("selected Run has the wrong binary identity", code="identity_mismatch")
    try:
        summary = client.get_run_summary(run_id, node_id=node_id)
    except AnalystClientError as error:
        raise BinarySelectionError("selected Run summary could not be revalidated", code="selection_changed") from error
    if summary.module_sha256 is not None or summary.module_label is not None:
        raise BinarySelectionError("selected Run summary unexpectedly contains module context", code="selection_changed")
    if summary._comparison_projection() != candidate._comparison_projection():
        raise BinarySelectionError("selected Run summary changed since discovery", code="selection_changed")
    try:
        final_page = _module_runs_for_criterion(
            client,
            page.binary.sha256,
            page_size=page.page_size,
            continuation=page.request_continuation,
            source_state=page.source_state,
        )
    except SnapshotStale as error:
        raise BinarySelectionError("selection snapshot changed after summary", code="snapshot_stale") from error
    if final_page.source_state != page.source_state:
        raise BinarySelectionError("selection final revalidation lost its source-state criterion", code="invalid_cursor")
    if final_page.snapshot != page.snapshot:
        raise BinarySelectionError("selection snapshot changed after summary", code="snapshot_stale")
    final_matches = [item for item in final_page.items if item.node_id == node_id and item.run_id == run_id]
    if len(final_matches) != 1 or final_matches[0]._comparison_projection() != candidate._comparison_projection():
        raise BinarySelectionError("selected Run changed after summary", code="selection_changed")
    return BinaryRunSelection(
        binary_sha256=page.binary.sha256,
        hub_id=page.hub_id,
        node_id=node_id,
        run_id=run_id,
        snapshot=page.snapshot,
        summary=summary,
        binary_source=page.binary.source,
    )
