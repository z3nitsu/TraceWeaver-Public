"""Minimal, import-independent Ghidra script display/choice adapter.

The adapter only presents a view and returns an indexed action. It performs no
Hub I/O, scheduling, transaction work, or navigation callback.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .discovery import BinaryRunSelection
from .errors import CorrelationViewError, NavigationError
from .correlation_views import (
    MAX_CORRELATION_VIEW_PAGES,
    MAX_CORRELATION_VIEW_ITEMS,
    CorrelationView,
    _escape,
    available_correlation_endpoint_positions,
    correlation_view_binding,
    format_correlation_view,
    map_correlation_endpoint,
    validate_correlation_view_context,
)

_HOST_ACTIONS = ("Select exact-instruction endpoint", "Load more", "Refresh", "Close")
MAX_HOST_BASE_TEXT_BYTES = 40 * 1024
_VIEW_ID_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:+-")


@dataclass(frozen=True)
class ViewAction:
    """A locally indexed UI choice, separate from untrusted display strings."""

    kind: str
    row_index: Optional[int] = None
    endpoint_position: Optional[str] = None
    view_binding_sha256: Optional[str] = None
    selected_evidence_id: Optional[str] = None
    correlation_id: Optional[str] = None
    bound_view: Optional[CorrelationView] = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.kind, str) or self.kind not in {
            "select_endpoint",
            "load_more",
            "refresh",
            "close",
            "context_changed",
        }:
            raise CorrelationViewError("host view action is invalid", code="host_view_error")
        if self.kind == "context_changed":
            if any(
                value is not None
                for value in (
                    self.row_index,
                    self.endpoint_position,
                    self.view_binding_sha256,
                    self.selected_evidence_id,
                    self.correlation_id,
                    self.bound_view,
                )
            ):
                raise CorrelationViewError("changed-context action has an unexpected binding", code="host_view_error")
            return
        if (
            not isinstance(self.view_binding_sha256, str)
            or len(self.view_binding_sha256) != 64
            or any(character not in "0123456789abcdef" for character in self.view_binding_sha256)
            or not isinstance(self.selected_evidence_id, str)
            or not 1 <= len(self.selected_evidence_id) <= 256
            or any(character not in _VIEW_ID_CHARS for character in self.selected_evidence_id)
            or not isinstance(self.bound_view, CorrelationView)
            or self.bound_view.selected_evidence_id != self.selected_evidence_id
        ):
            raise CorrelationViewError("host action lacks its exact view binding", code="host_view_error")
        if self.kind == "select_endpoint":
            if (
                isinstance(self.row_index, bool)
                or not isinstance(self.row_index, int)
                or self.row_index < 0
                or not isinstance(self.endpoint_position, str)
                or self.endpoint_position not in {"from", "to"}
                or not isinstance(self.correlation_id, str)
                or not 1 <= len(self.correlation_id) <= 1024
                or any(character not in _VIEW_ID_CHARS for character in self.correlation_id)
            ):
                raise CorrelationViewError("host endpoint selection is invalid", code="host_view_error")
        elif any(
            value is not None for value in (self.row_index, self.endpoint_position, self.correlation_id)
        ):
            raise CorrelationViewError("host action contains unrelated row identity", code="host_view_error")


class GhidraCorrelationViewAdapter:
    """Use only documented GhidraScript ``println`` and ``askChoice`` methods."""

    def __init__(self, script: Any) -> None:
        if script is None or not callable(getattr(script, "println", None)) or not callable(
            getattr(script, "askChoice", None)
        ):
            raise CorrelationViewError("Ghidra script display/choice methods are unavailable", code="host_view_error")
        self._script = script

    def present(
        self,
        view: CorrelationView,
        current_selection: BinaryRunSelection,
        current_program_provider: Any,
    ) -> ViewAction:
        """Print bounded plain text and return an action; never query or navigate."""

        if not isinstance(view, CorrelationView):
            raise CorrelationViewError("host display requires a correlation view", code="host_view_error")
        if not isinstance(current_selection, BinaryRunSelection) or current_selection != view.selection:
            self._print("TraceWeaver correlation view is stale: active Run selection changed.")
            return ViewAction("context_changed")
        try:
            validate_correlation_view_context(view, current_selection, current_program_provider)
        except NavigationError:
            self._print("TraceWeaver correlation view is stale: current program or selection changed.")
            return ViewAction("context_changed")
        self._print(format_correlation_view(view, max_bytes=MAX_HOST_BASE_TEXT_BYTES))

        if view.status not in {"ready", "empty", "more_available"}:
            return self._bound_action("close", view)

        choices = []
        endpoint_rows = [
            row_index
            for row_index, row in enumerate(view.rows)
            if available_correlation_endpoint_positions(view, row)
        ]
        if endpoint_rows:
            choices.append(_HOST_ACTIONS[0])
        if view.more_available and len(view.pages) < 4 and sum(len(page.items) for page in view.pages) < 256:
            choices.append(_HOST_ACTIONS[1])
        choices.append(_HOST_ACTIONS[2])
        choices.append(_HOST_ACTIONS[3])
        selected = self._ask_choice("TraceWeaver correlations", "Choose a view action", choices, _HOST_ACTIONS[3])
        if selected == _HOST_ACTIONS[1]:
            return self._bound_action("load_more", view)
        if selected == _HOST_ACTIONS[2]:
            return self._bound_action("refresh", view)
        if selected != _HOST_ACTIONS[0] or not endpoint_rows:
            return self._bound_action("close", view)

        # First choose a locally indexed row, then inspect only its actual
        # from/to endpoints. This keeps every visible row selectable without
        # eagerly mapping an entire multi-page view in the host.
        row_tokens = ["ROW_%03d" % row_index for row_index in endpoint_rows]
        chosen_row_token = self._ask_choice(
            "TraceWeaver correlations",
            "Choose a printed relationship row number",
            row_tokens,
            row_tokens[0],
        )
        if chosen_row_token not in row_tokens:
            return self._bound_action("close", view)
        row_index = int(chosen_row_token[-3:])
        row = view.rows[row_index]
        endpoint_choices = []
        for endpoint_position in available_correlation_endpoint_positions(view, row):
            try:
                target = map_correlation_endpoint(
                    view,
                    row,
                    current_program_provider,
                    current_selection=current_selection,
                    endpoint_position=endpoint_position,
                )
            except NavigationError as error:
                if error.code in {"layout_changed", "identity_mismatch", "selection_changed", "program_unavailable"}:
                    self._print("TraceWeaver correlation view is stale: current program changed.")
                    return ViewAction("context_changed")
                self._print("row %03d %s: non-navigable (%s)" % (row_index, endpoint_position, _escape(error.code, 64)))
                continue
            if target.exact_instruction:
                endpoint_choices.append(endpoint_position)
                line = "row %03d %s exact-instruction VA=0x%x RVA=0x%x function=%s" % (
                    row_index,
                    endpoint_position,
                    target.mapping.virtual_address,
                    target.mapping.rva,
                    _escape(target.mapping.containing_function_name or "unknown", 96),
                )
            else:
                line = "row %03d %s: mapped address has no exact instruction start" % (row_index, endpoint_position)
            self._print(line)
        if not endpoint_choices:
            return self._bound_action("close", view)
        endpoint_tokens = ["FROM_ENDPOINT" if position == "from" else "TO_ENDPOINT" for position in endpoint_choices]
        chosen_endpoint_token = self._ask_choice(
            "TraceWeaver correlations",
            "Choose an exact-instruction from/to endpoint",
            endpoint_tokens,
            endpoint_tokens[0],
        )
        if chosen_endpoint_token not in endpoint_tokens:
            return self._bound_action("close", view)
        endpoint_position = endpoint_choices[endpoint_tokens.index(chosen_endpoint_token)]
        return self._bound_action(
            "select_endpoint",
            view,
            row_index=row_index,
            endpoint_position=endpoint_position,
            correlation_id=view.rows[row_index].correlation.correlation_id,
        )

    @staticmethod
    def _bound_action(
        kind: str,
        view: CorrelationView,
        *,
        row_index: Optional[int] = None,
        endpoint_position: Optional[str] = None,
        correlation_id: Optional[str] = None,
    ) -> ViewAction:
        return ViewAction(
            kind,
            row_index,
            endpoint_position,
            correlation_view_binding(view),
            view.selected_evidence_id,
            correlation_id,
            view,
        )

    def _print(self, text: str) -> None:
        try:
            self._script.println(text)
        except Exception as error:
            raise CorrelationViewError("Ghidra script could not print the correlation view", code="host_view_error") from error

    def _ask_choice(self, title: str, message: str, choices: list[str], default: str) -> Any:
        try:
            try:
                from java.util import ArrayList  # type: ignore[import-not-found]

                host_choices = ArrayList()
                for choice in choices:
                    host_choices.add(choice)
            except ImportError:
                # Portable fakes can consume Python lists; the Ghidra host path
                # supplies the exact java.util.List expected by GhidraScript.
                host_choices = choices
            return self._script.askChoice(title, message, host_choices, default)
        except Exception as error:
            raise CorrelationViewError("Ghidra script could not display a correlation choice", code="host_view_error") from error
