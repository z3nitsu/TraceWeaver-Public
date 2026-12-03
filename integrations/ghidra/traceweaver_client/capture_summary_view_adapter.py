"""Minimal native GhidraScript println adapter for capture summaries."""

from __future__ import annotations

from typing import Any

from .discovery import BinaryRunSelection
from .errors import CaptureSummaryError, NavigationError
from .capture_summary_views import (
    CaptureSummaryView,
    format_capture_summary_view,
    validate_capture_summary_view_context,
)


class GhidraCaptureSummaryViewAdapter:
    """Print one bounded summary; this adapter has no query or mutation API."""

    def __init__(self, script: Any) -> None:
        if script is None or not callable(getattr(script, "println", None)):
            raise CaptureSummaryError("Ghidra script println is unavailable", code="host_view_error")
        self._script = script

    def present(
        self,
        view: CaptureSummaryView,
        current_selection: BinaryRunSelection,
        current_program_provider: Any,
    ) -> str:
        """Print a current immutable view, or a generic stale-context message."""

        if not isinstance(view, CaptureSummaryView):
            raise CaptureSummaryError("host display requires a typed capture-summary view", code="host_view_error")
        if not isinstance(current_selection, BinaryRunSelection) or current_selection != view.selection:
            self._print("TraceWeaver capture summary is stale: active Run selection changed.")
            return "context_changed"
        try:
            validate_capture_summary_view_context(view, current_selection, current_program_provider)
        except NavigationError:
            self._print("TraceWeaver capture summary is stale: current Program or selection changed.")
            return "context_changed"
        self._print(format_capture_summary_view(view, max_bytes=48 * 1024))
        return "presented"

    def _print(self, value: str) -> None:
        try:
            self._script.println(value)
        except Exception as error:
            raise CaptureSummaryError("Ghidra script could not print the capture summary", code="host_view_error") from error
