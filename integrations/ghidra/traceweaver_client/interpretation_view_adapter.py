"""Minimal GhidraScript display/choice adapters for Finding and Hypothesis views.

The adapters only call ``println`` and ``askChoice``. Querying, pagination,
navigation, and all Program writes remain outside this host surface.
"""

from __future__ import annotations

from typing import Any

from .discovery import BinaryRunSelection
from .errors import NavigationError
from .interpretation_views import (
    MAX_INTERPRETATION_VIEW_ITEMS,
    MAX_INTERPRETATION_VIEW_PAGES,
    VIEW_LIMIT_REACHED,
    FindingView,
    FindingViewAction,
    HypothesisView,
    HypothesisViewAction,
    InterpretationViewError,
    _escape,
    format_finding_view,
    format_hypothesis_view,
    interpretation_view_binding,
    validate_interpretation_view_context,
)

MAX_HOST_INTERPRETATION_TEXT_BYTES = 40 * 1024
MAX_HOST_CITATION_DETAIL_BYTES = 64 * 1024
_HOST_ACTIONS = ("Inspect citation", "Load more", "Refresh", "Close")


class _BaseGhidraInterpretationViewAdapter:
    _title = ""
    _view_type = object
    _action_type = object
    _formatter = staticmethod(lambda _view, **_kwargs: "")

    def __init__(self, script: Any) -> None:
        if script is None or not callable(getattr(script, "println", None)) or not callable(
            getattr(script, "askChoice", None)
        ):
            raise InterpretationViewError("Ghidra script display/choice methods are unavailable", code="host_view_error")
        self._script = script

    def present(
        self,
        view: Any,
        current_selection: BinaryRunSelection,
        current_program_provider: Any,
    ) -> Any:
        """Print a bounded inert summary and return one view-bound local action."""

        if not isinstance(view, self._view_type):
            raise InterpretationViewError("host display requires the matching interpretation view", code="host_view_error")
        binding = interpretation_view_binding(view)
        if not isinstance(current_selection, BinaryRunSelection) or current_selection != view.selection:
            self._print("TraceWeaver %s view is stale: active Run selection changed." % self._title.lower())
            return self._action("context_changed", view, binding)
        try:
            validate_interpretation_view_context(view, current_selection, current_program_provider)
        except NavigationError:
            self._print("TraceWeaver %s view is stale: current Program or selection changed." % self._title.lower())
            return self._action("context_changed", view, binding)
        presentation = self._formatter(view, max_bytes=MAX_HOST_INTERPRETATION_TEXT_BYTES)
        self._print(presentation)
        if view.status not in {"ready", "empty", "more_available", VIEW_LIMIT_REACHED}:
            return self._action("close", view, binding)

        choices = []
        rendered_lines = presentation.splitlines()
        kind = "hypothesis" if isinstance(view, HypothesisView) else "finding"
        citation_rows = []
        for index, item in enumerate(view.items):
            identity = item.hypothesis_id if isinstance(view, HypothesisView) else item.finding_id
            prefix = "%03d %s id=%s " % (index + 1, kind, _escape(identity, 256))
            if item.evidence_references and any(line.startswith(prefix) for line in rendered_lines):
                citation_rows.append(index)
        if citation_rows:
            choices.append(_HOST_ACTIONS[0])
        total = len(view.items)
        if (
            view.more_available
            and len(view.pages) < MAX_INTERPRETATION_VIEW_PAGES
            and total < MAX_INTERPRETATION_VIEW_ITEMS
        ):
            choices.append(_HOST_ACTIONS[1])
        choices.extend((_HOST_ACTIONS[2], _HOST_ACTIONS[3]))
        selected = self._ask_choice("TraceWeaver %s" % self._title, "Choose a view action", choices, _HOST_ACTIONS[3])
        if selected == _HOST_ACTIONS[0] and citation_rows:
            row_tokens = ["ROW_%03d" % index for index in citation_rows]
            selected_row = self._ask_choice(
                "TraceWeaver %s" % self._title,
                "Choose a printed interpretation row",
                row_tokens,
                row_tokens[0],
            )
            if selected_row not in row_tokens:
                return self._action("close", view, binding)
            row_index = int(selected_row[4:])
            item = view.items[row_index]
            reference_tokens = ["REFERENCE_%03d" % index for index in range(len(item.evidence_references))]
            selected_reference = self._ask_choice(
                "TraceWeaver %s" % self._title,
                "Choose an exact evidence citation",
                reference_tokens,
                reference_tokens[0],
            )
            if selected_reference not in reference_tokens:
                return self._action("close", view, binding)
            ref_index = int(selected_reference[10:])
            reference = item.evidence_references[ref_index]
            budget = [0]

            def print_citation_detail(line: str) -> bool:
                amount = len(line.encode("ascii")) + 1
                if budget[0] + amount > MAX_HOST_CITATION_DETAIL_BYTES:
                    marker = "citation detail truncated at the host display bound"
                    if budget[0] + len(marker) + 1 <= MAX_HOST_CITATION_DETAIL_BYTES:
                        self._print(marker)
                    return False
                self._print(line)
                budget[0] += amount
                return True

            if not print_citation_detail(
                "row %03d citation %03d evidence_id=%s kind=%s resolution=%s evidence_projection_items=%d verified_mapping_facts=%d"
                % (
                    row_index + 1,
                    ref_index + 1,
                    _escape(reference.evidence_id, 256),
                    _escape(reference.kind, 32),
                    _escape(reference.resolution, 32),
                    len(reference.evidence_items),
                    len(reference.verified_mappings),
                )
            ):
                return self._action("close", view, binding)
            for evidence in reference.evidence_items:
                if not print_citation_detail(
                    "citation projection evidence_id=%s module=%s sha256=%s rva=%s record_kind=%s relation=%s"
                    % (
                        _escape(evidence.evidence_id, 256),
                        _escape(evidence.module_id or "unresolved", 80),
                        _escape(evidence.module_sha256 or "unresolved", 64),
                        _escape(evidence.rva or "unresolved", 18),
                        _escape(evidence.record_kind, 64),
                        _escape(evidence.relation, 128),
                    )
                ):
                    break
            for mapping in reference.verified_mappings:
                if not print_citation_detail(
                    "verified_mapping mapping_evidence_id=%s source_evidence_id=%s module=%s sha256=%s rva=%s frame=%s function=%s mapper=%s@%s basis=%s source_content=%s"
                    % (
                        _escape(mapping.mapping_evidence_id, 256),
                        _escape(mapping.evidence_id, 256),
                        _escape(mapping.module_id, 80),
                        _escape(mapping.module_sha256, 64),
                        _escape(mapping.rva, 18),
                        _escape("unknown" if mapping.frame_position is None else str(mapping.frame_position), 32),
                        _escape(mapping.function_id or "unknown", 256),
                        _escape(mapping.mapper_backend, 128),
                        _escape(mapping.mapper_version, 128),
                        _escape(mapping.verification_basis, 256),
                        _escape(mapping.source_content_identity, 80),
                    )
                ):
                    break
            try:
                validate_interpretation_view_context(view, current_selection, current_program_provider)
            except NavigationError:
                self._print("TraceWeaver %s view is stale: current Program or selection changed." % self._title.lower())
                return self._action("context_changed", view, binding)
            record_id = item.hypothesis_id if isinstance(view, HypothesisView) else item.finding_id
            return self._action(
                "select_citation",
                view,
                binding,
                record_id=record_id,
                evidence_id=reference.evidence_id,
                reference_kind=reference.kind,
            )
        if selected == _HOST_ACTIONS[1] and _HOST_ACTIONS[1] in choices:
            return self._action("load_more", view, binding)
        if selected == _HOST_ACTIONS[2]:
            return self._action("refresh", view, binding)
        return self._action("close", view, binding)

    def _action(self, kind: str, view: Any, binding: str, **citation: Any) -> Any:
        return self._action_type(kind=kind, view_binding_sha256=binding, bound_view=view, **citation)

    def _print(self, value: str) -> None:
        try:
            self._script.println(value)
        except Exception as error:
            raise InterpretationViewError("Ghidra script could not print the interpretation view", code="host_view_error") from error

    def _ask_choice(self, title: str, message: str, choices: list[str], default: str) -> str:
        try:
            try:
                from java.util import ArrayList  # type: ignore[import-not-found]

                host_choices = ArrayList()
                for choice in choices:
                    host_choices.add(choice)
            except ImportError:
                # Portable fakes consume Python lists; GhidraScript receives a
                # java.util.List through PyGhidra/JPype on the host path.
                host_choices = choices
            selected = self._script.askChoice(title, message, host_choices, default)
        except Exception as error:
            raise InterpretationViewError("Ghidra script could not display an interpretation choice", code="host_view_error") from error
        return str(selected) if selected is not None and str(selected) in choices else default


class GhidraFindingViewAdapter(_BaseGhidraInterpretationViewAdapter):
    """Render and locally paginate only a typed Finding view."""

    _title = "Findings"
    _view_type = FindingView
    _action_type = FindingViewAction
    _formatter = staticmethod(format_finding_view)


class GhidraHypothesisViewAdapter(_BaseGhidraInterpretationViewAdapter):
    """Render and locally paginate only a typed Hypothesis view."""

    _title = "Hypotheses"
    _view_type = HypothesisView
    _action_type = HypothesisViewAction
    _formatter = staticmethod(format_hypothesis_view)
