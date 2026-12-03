"""Read-only, bounded presentation of immutable accepted capture-plan facts."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .discovery import BinaryRunSelection
from .errors import AnalystClientError, CaptureSummaryError, NavigationError
from .ghidra_adapter import GhidraProgramAdapter
from .models import AnalystCaptureSummary, CaptureSummaryResult
from .navigation import ProgramLayout

MAX_CAPTURE_SUMMARY_TEXT_BYTES = 48 * 1024
_DISPLAY_TRUNCATION = "[presentation truncated at the local display bound]"


@dataclass(frozen=True)
class CaptureSummaryView:
    """One immutable capture-summary result pinned to a verified Program."""

    selection: BinaryRunSelection
    program: ProgramLayout
    result: CaptureSummaryResult

    def __post_init__(self) -> None:
        if not isinstance(self.selection, BinaryRunSelection) or not isinstance(self.program, ProgramLayout):
            raise CaptureSummaryError("capture-summary view lacks its selected Program context", code="selection_invalid")
        capture = self.result.capture_summary if isinstance(self.result, CaptureSummaryResult) else None
        if (
            not isinstance(self.result, CaptureSummaryResult)
            or self.result.selection != self.selection
            or self.result.snapshot != self.selection.snapshot
            or self.result.summary != self.selection.summary
            or not isinstance(capture, AnalystCaptureSummary)
            or capture.schema_version != 1
            or capture.node_id != self.selection.node_id
            or capture.run_id != self.selection.run_id
            or capture.module_sha256 != self.selection.binary_sha256
            or capture.module_id != self.selection.module_id
            or capture.snapshot != self.selection.snapshot
            or capture.content_identity != self.selection.summary.content_identity
            or self.program.sha256 != self.selection.binary_sha256
        ):
            raise CaptureSummaryError("capture-summary view changed its pinned selection", code="selection_changed")


def _program_layout(
    current_program_provider: Callable[[], Any],
    selection: BinaryRunSelection,
) -> ProgramLayout:
    if not callable(current_program_provider):
        raise CaptureSummaryError("current Program provider is unavailable", code="program_unavailable")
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
    view: CaptureSummaryView,
    current_selection: BinaryRunSelection,
    current_program_provider: Callable[[], Any],
) -> None:
    if not isinstance(current_selection, BinaryRunSelection) or current_selection != view.selection:
        raise NavigationError("the active Run selection differs from this capture summary", code="selection_changed")
    if _program_layout(current_program_provider, view.selection) != view.program:
        raise NavigationError("the selected Program or its layout changed", code="layout_changed")


def validate_capture_summary_view_context(
    view: Any,
    current_selection: BinaryRunSelection,
    current_program_provider: Callable[[], Any],
) -> None:
    """Recheck the exact selected Run and current Program without Hub I/O."""

    if not isinstance(view, CaptureSummaryView):
        raise CaptureSummaryError("context validation requires a typed capture-summary view", code="selection_invalid")
    _validate_context(view, current_selection, current_program_provider)


def query_capture_summary_view(
    client: Any,
    selection: BinaryRunSelection,
    current_program_provider: Callable[[], Any],
    *,
    current_selection: BinaryRunSelection,
) -> CaptureSummaryView:
    """Query once, then retain results only if selection and Program still match."""

    if not isinstance(selection, BinaryRunSelection) or selection != current_selection:
        raise CaptureSummaryError("the active Run selection differs from the requested summary", code="selection_changed")
    if getattr(client, "expected_hub_id", None) != selection.hub_id:
        raise CaptureSummaryError("capture-summary client is not pinned to the selected Hub", code="hub_mismatch")
    program = _program_layout(current_program_provider, selection)
    query = getattr(client, "get_run_capture_summary", None)
    if not callable(query):
        raise CaptureSummaryError("protected capture-summary query is unavailable", code="client_unavailable")
    try:
        result = query(selection)
    except AnalystClientError:
        raise
    except Exception as error:
        raise CaptureSummaryError("protected capture-summary query failed", code="query_failed") from error
    if not isinstance(result, CaptureSummaryResult):
        raise CaptureSummaryError("protected capture-summary query returned an invalid model", code="invalid_response")
    view = CaptureSummaryView(selection=selection, program=program, result=result)
    _validate_context(view, current_selection, current_program_provider)
    return view


def _escape(value: Any, limit: int = 512) -> str:
    text = str(value)
    escaped = []
    for character in text:
        codepoint = ord(character)
        if character == "\\":
            escaped.append("\\\\")
        elif 0x20 <= codepoint <= 0x7E:
            escaped.append(character)
        elif codepoint <= 0xFF:
            escaped.append("\\x%02x" % codepoint)
        elif codepoint <= 0xFFFF:
            escaped.append("\\u%04x" % codepoint)
        else:
            escaped.append("\\U%08x" % codepoint)
        if sum(map(len, escaped)) >= limit:
            break
    result = "".join(escaped)
    if len(result) >= limit:
        result = result[: max(0, limit - 3)] + "..."
    return result


def format_capture_summary_view(
    view: CaptureSummaryView,
    *,
    max_bytes: int = MAX_CAPTURE_SUMMARY_TEXT_BYTES,
) -> str:
    """Format facts as inert ASCII text within the requested byte ceiling."""

    if not isinstance(view, CaptureSummaryView):
        raise CaptureSummaryError("formatting requires a typed capture-summary view", code="selection_invalid")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 256 <= max_bytes <= 64 * 1024:
        raise CaptureSummaryError("capture-summary text bound is invalid", code="resource_limit")
    plan = view.result.capture_summary
    run = view.result.summary
    lines = [
        "TraceWeaver accepted capture-plan summary",
        "Hub=%s Node=%s Run=%s" % (
            _escape(view.selection.hub_id, 256),
            _escape(plan.node_id, 256),
            _escape(plan.run_id, 256),
        ),
        "Module SHA-256=%s module_id=%s" % (_escape(plan.module_sha256, 64), _escape(plan.module_id, 80)),
        "Snapshot=%s content_identity=%s" % (
            _escape(plan.snapshot, 64),
            _escape(plan.content_identity or "unpublished", 80),
        ),
        "Run outcome=%s committed=%s complete=%s live=%s" % (
            _escape(run.outcome or "not_reported", 32),
            str(run.committed).lower(),
            str(run.completed).lower(),
            str(run.live).lower(),
        ),
        "Plan source=%s available=%s unavailable_reason=%s plan_sha256=%s assignment_fingerprint=%s" % (
            _escape(plan.plan_source, 32),
            str(plan.plan_available).lower(),
            _escape(plan.plan_unavailable_reason or "none", 64),
            _escape(plan.plan_sha256 or "unavailable", 64),
            _escape(plan.assignment_fingerprint, 64),
        ),
        "Requested capabilities: %s" % (
            ", ".join(_escape(name, 256) for name in plan.requested_capabilities) or "none recorded"
        ),
        "Historical declaration snapshot available=%s" % str(plan.declaration_snapshot_available).lower(),
    ]
    for label, declarations in (
        ("Declared capture capabilities", plan.declared_capture_capabilities),
        ("Declared environment capabilities", plan.declared_environment_capabilities),
    ):
        lines.append(label + ":")
        if declarations:
            lines.extend("  %s status=%s" % (_escape(item.name, 768), _escape(item.status, 32)) for item in declarations)
        else:
            lines.append("  none recorded")
    lines.append("Accepted feature truth:")
    if plan.features:
        for feature in plan.features:
            if feature.declaration is None:
                declaration = "not_declared" if plan.declaration_snapshot_available else "snapshot_unavailable"
            else:
                declaration = feature.declaration
            lines.append(
                "  %s requested=%s declaration=%s sensor_supported=%s available=%s enabled=%s reason=%s"
                % (
                    _escape(feature.name, 384),
                    str(feature.requested).lower(),
                    _escape(declaration, 32),
                    str(feature.sensor_supported).lower(),
                    str(feature.available).lower(),
                    str(feature.enabled).lower(),
                    _escape(feature.reason or "none", 64),
                )
            )
    else:
        lines.append("  accepted feature truth unavailable")
    if plan.plan_available:
        requested = plan.requested_limits
        effective = plan.effective_limits
        if requested is None or effective is None:
            raise CaptureSummaryError("capture summary omitted its validated limits", code="invalid_response")
        lines.append(
            "Limits profile=%s reduced=%s requested[string=%d memory=%d stack=%d timeout=%d] effective[string=%d memory=%d stack=%d timeout=%d]"
            % (
                _escape(plan.budget_profile or "unknown", 64),
                str(bool(plan.limits_reduced)).lower(),
                requested.string_bytes,
                requested.memory_bytes,
                requested.stack_frames,
                requested.timeout_seconds,
                effective.string_bytes,
                effective.memory_bytes,
                effective.stack_frames,
                effective.timeout_seconds,
            )
        )
        lines.append(
            "Adapter=%s@%s collector=%s collector_sha256=%s runtime=%s"
            % (
                _escape(plan.adapter_kind or "unknown", 32),
                _escape(plan.adapter_version or "unknown", 128),
                _escape(plan.collector_version or "unknown", 128),
                _escape(plan.collector_sha256 or "unknown", 64),
                _escape(plan.runtime_version or "not_recorded", 128),
            )
        )
        lines.append(
            "Node platform=%s architecture=%s target platform=%s architecture=%s mode=%s target_sha256=%s"
            % (
                _escape(plan.node_platform or "unknown", 32),
                _escape(plan.node_architecture or "unknown", 128),
                _escape(plan.target_platform or "not_recorded", 32),
                _escape(plan.target_architecture or "not_recorded", 128),
                _escape(plan.target_mode or "unknown", 32),
                _escape(plan.target_sha256 or "not_recorded", 64),
            )
        )
        lines.append(
            "Activation configurable=%s runtime hook readiness established=%s execution ready=%s"
            % (
                str(bool(plan.sensor_activation_configurable)).lower(),
                str(bool(plan.runtime_hook_readiness_established)).lower(),
                str(bool(plan.execution_ready)).lower(),
            )
        )
        lines.append("Planning layers:")
        lines.extend(
            "  %s available=%s reason=%s"
            % (_escape(layer.layer, 32), str(layer.available).lower(), _escape(layer.reason or "none", 64))
            for layer in plan.layers
        )
        lines.append("Plan reasons: %s" % (", ".join(_escape(reason, 64) for reason in plan.reasons) or "none recorded"))

    output = []
    used = 0
    for line in lines:
        encoded = (line + "\n").encode("ascii")
        if used + len(encoded) > max_bytes:
            marker = (_DISPLAY_TRUNCATION + "\n").encode("ascii")
            if used + len(marker) <= max_bytes:
                output.append(marker.decode("ascii"))
            break
        output.append(encoded.decode("ascii"))
        used += len(encoded)
    return "".join(output).rstrip("\n")
