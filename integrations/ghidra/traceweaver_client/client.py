"""Read-only client for TraceWeaver's protected local analyst socket."""

from __future__ import annotations

import json
import hashlib
import math
import os
import socket
import stat
import struct
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, Mapping, Optional, Sequence, Tuple

from .errors import (
    AnalystClientError,
    AnalystProtocolError,
    AnalystRejected,
    AnalystTimeout,
    CorrelationUnavailable,
    ConfigurationError,
    InterpretationUnavailable,
    InvalidContinuation,
    PathSecurityError,
    SnapshotStale,
    UnsupportedPlatformError,
    VerifiedMappingUnavailable,
)
from .models import (
    AnalystBudgets,
    AnalystCorrelation,
    AnalystCorrelationEndpoint,
    AnalystCorrelationSource,
    AnalystDerivationSource,
    AnalystEvidenceReference,
    CorrelationPage,
    AnalystEvidenceItem,
    AnalystEvidenceSource,
    AnalystHandshake,
    AnalystModule,
    AnalystPage,
    AnalystRunSummary,
    AnalystRunState,
    AnalystVerifiedMapping,
    AnalystCapabilityDeclaration,
    AnalystCaptureSummary,
    CaptureFeatureTruth,
    CaptureLayerTruth,
    CapturePlanLimits,
    CaptureSummaryResult,
    Continuation,
    EvidencePage,
    EvidencePointQuery,
    EvidenceRangeQuery,
    EvidenceRvaQuery,
    EvidenceFilters,
    EVIDENCE_RECORD_KINDS,
    normalize_evidence_filters,
    validate_source_state,
    ModuleSearchResult,
    FindingItem,
    FindingPage,
    HypothesisItem,
    HypothesisPage,
    VerifiedMappingsPage,
)

ANALYST_PROTOCOL_VERSION = 1
ANALYST_QUERY_PROTOCOL_VERSION = 2
ANALYST_ROLE = "analyst"
ANALYST_HANDSHAKE_OPERATION = "handshake"
ANALYST_MODULE_RUNS_OPERATION = "module_runs"
ANALYST_RUN_SUMMARY_OPERATION = "run_summary"
ANALYST_FIND_MODULES_OPERATION = "find_modules_by_sha"
ANALYST_GET_RUN_SUMMARY_OPERATION = "get_run_summary"
ANALYST_GET_RUN_CAPTURE_SUMMARY_OPERATION = "get_run_capture_summary"
ANALYST_EVIDENCE_BY_RVA_OPERATION = "evidence_by_rva"
ANALYST_CORRELATIONS_FOR_EVIDENCE_OPERATION = "correlations_for_evidence"
ANALYST_VERIFIED_MAPPINGS_OPERATION = "verified_mappings"
ANALYST_FINDINGS_FOR_RUN_OPERATION = "findings_for_run"
ANALYST_HYPOTHESES_FOR_RUN_OPERATION = "hypotheses_for_run"

MAX_REQUEST_FRAME = 64 * 1024
MAX_RESPONSE_FRAME = 1024 * 1024
MAX_METADATA = 4 * 1024
MAX_DIAGNOSTIC = 4 * 1024
MAX_FILTER = 4 * 1024
MAX_CONTINUATION = 4 * 1024
DEFAULT_PAGE_ITEMS = 64
MAX_PAGE_ITEMS = 256
MAX_HUB_ID = 256
MAX_RUN_ID = 256
MAX_LABEL = 256
MAX_PRODUCT_VERSION = 128
MAX_CONFIG_BYTES = 256 * 1024
MAX_CONFIG_READ_BYTES = MAX_CONFIG_BYTES
MAX_SOCKET_PATH_BYTES = 100
MAX_TIMEOUT_SECONDS = 8.0

_KNOWN_ERROR_CODES = {
    "unsupported_version",
    "role_denied",
    "operation_denied",
    "metadata_limit",
    "invalid_response",
    "page_size_limit",
    "filter_limit",
    "continuation_limit",
    "continuation_unsupported",
    "invalid_request",
    "invalid_sha256",
    "unknown_module",
    "unknown_run",
    "snapshot_stale",
    "invalid_cursor",
    "resource_limit",
    "service_unavailable",
    "correlation_unavailable",
    "verified_mapping_unavailable",
    "interpretation_unavailable",
    "unknown_evidence",
    "identity_mismatch",
    "invalid_range",
}

MAX_U64 = (1 << 64) - 1
MAX_EVIDENCE_ID = 256
MAX_EVIDENCE_TEXT = 256
MAX_EVIDENCE_ITEMS = MAX_PAGE_ITEMS
MAX_INTERPRETATION_ITEMS = 4096
MAX_INTERPRETATION_CITATIONS = 64
MAX_INTERPRETATION_TOTAL_CITATIONS = 256
MAX_INTERPRETATION_ID_BYTES = 256
MAX_INTERPRETATION_TEXT_BYTES = 4096
MAX_INTERPRETATION_ITEM_BYTES = 32 * 1024
MAX_CORRELATION_QUERY_IDS = 64
MAX_CORRELATION_EVIDENCE_ID_BYTES = 256
MAX_CORRELATION_ENTITY_ID_BYTES = 1024
MAX_CORRELATION_QUERY_BYTES = 1024
MAX_CORRELATION_CITATIONS = 2
MAX_CORRELATION_TEXT_BYTES = 256
MAX_CAPTURE_SUMMARY_BYTES = 64 * 1024
MAX_CAPTURE_SUMMARY_FEATURES = 32
MAX_CAPTURE_SUMMARY_LAYERS = 8
MAX_CAPTURE_SUMMARY_NAME_BYTES = 64
MAX_CAPTURE_DECLARATIONS = 64
MAX_CAPTURE_DECLARATION_NAME_BYTES = 128
MAX_CAPTURE_PLAN_STRING_BYTES = 1024 * 1024
MAX_CAPTURE_PLAN_MEMORY_BYTES = 16 * 1024 * 1024
MAX_CAPTURE_PLAN_STACK_FRAMES = 256
MAX_CAPTURE_PLAN_TIMEOUT_SECONDS = 24 * 60 * 60

_CAPTURE_PLAN_REASONS = (
    "adapter_unavailable",
    "unsupported_platform",
    "unsupported_architecture",
    "node_target_mismatch",
    "unsupported_target_mode",
    "interpreter_unavailable",
    "runtime_dependency_unavailable",
    "runtime_unavailable",
    "adapter_asset_untrusted",
    "collector_asset_untrusted",
    "target_facts_missing",
    "target_identity_mismatch",
    "target_feature_missing",
    "missing_capability_declaration",
    "unknown_feature",
    "sensor_activation_unavailable",
    "runtime_hook_readiness_unproven",
    "requested_feature_unavailable",
    "limit_reduced",
)
_CAPTURE_PLAN_LAYERS = (
    "node",
    "adapter",
    "interpreter",
    "runtime",
    "adapter_asset",
    "collector_asset",
    "target",
    "sensor",
)
_CAPTURE_BUDGET_LIMITS = {
    "bounded_observation_v1": (4096, 1024, 16, 600),
}
GRAPH_NODE_KINDS = {
    "evidence",
    "module",
    "instruction",
    "function",
    "session",
    "process",
    "thread",
    "stack_frame",
    "memory_region",
    "api_call",
    "buffer",
    "string",
    "file",
    "registry_operation",
    "network_operation",
    "finding",
    "hypothesis",
}
EVIDENCE_RELATIONS = {
    "observation_location",
    "function_boundary",
    "runtime_boundary",
    "resolver_boundary",
    "resolved_target",
}


def _reject_duplicate_keys(pairs: Sequence[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError("non-finite JSON value")


def _decode_json(payload: bytes) -> Dict[str, Any]:
    try:
        value = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError) as error:
        raise AnalystProtocolError("malformed analyst JSON", code="invalid_response") from error
    if not isinstance(value, dict):
        raise AnalystProtocolError("analyst JSON message must be an object", code="invalid_response")
    return value


def _encode_json(value: Mapping[str, Any], limit: int) -> bytes:
    try:
        payload = json.dumps(
            value,
            ensure_ascii=True,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise AnalystProtocolError("analyst request is not JSON-safe", code="invalid_request") from error
    if not payload or len(payload) > limit:
        raise AnalystProtocolError("analyst frame exceeds its bounded limit", code="resource_limit")
    return payload


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _bounded_text(value: Any, limit: int, field: str, *, nonempty: bool = True) -> str:
    if not isinstance(value, str) or (nonempty and not value):
        raise AnalystProtocolError("invalid analyst %s" % field, code="invalid_response")
    try:
        encoded_length = len(value.encode("utf-8", "strict"))
    except UnicodeEncodeError as error:
        raise AnalystProtocolError("invalid analyst %s" % field, code="invalid_response") from error
    if encoded_length > limit:
        raise AnalystProtocolError("invalid analyst %s" % field, code="invalid_response")
    return value


def _safe_identifier(value: Any, limit: int, field: str) -> str:
    value = _bounded_text(value, limit, field)
    if value in (".", "..") or any(
        not (character.isascii() and (character.isalnum() or character in "-_."))
        for character in value
    ):
        raise AnalystProtocolError("invalid analyst %s" % field, code="invalid_response")
    return value


def _canonical_sha256(value: Any, field: str = "SHA-256") -> str:
    value = _bounded_text(value, 64, field)
    if len(value) != 64 or any(character not in "0123456789abcdefABCDEF" for character in value):
        raise AnalystProtocolError("invalid analyst %s" % field, code="invalid_sha256")
    return value.lower()


def _display_label(value: Any) -> str:
    label = _bounded_text(value, MAX_LABEL, "module label")
    if label != label.strip() or not label or any(
        not (character.isascii() and (character.isalnum() or character in ".-_ "))
        for character in label
    ):
        raise AnalystProtocolError("query response module label is unsafe", code="invalid_response")
    return label


def _snapshot(value: Any) -> str:
    return _canonical_sha256(value, "snapshot")


def _content_identity(value: Any) -> str:
    """Accept the historical raw digest and current ``sha256:`` identity form."""

    value = _bounded_text(value, 71, "content identity")
    if value.startswith("sha256:"):
        return "sha256:" + _canonical_sha256(value[7:], "content identity digest")
    return _canonical_sha256(value, "content identity")


def _capture_object(
    value: Any,
    field: str,
    *,
    required: set[str],
    optional: frozenset[str] = frozenset(),
) -> Mapping[str, Any]:
    if not isinstance(value, dict) or not required.issubset(value) or set(value) - required - optional:
        raise AnalystProtocolError("capture summary %s has an unsupported shape" % field, code="invalid_response")
    return value


def _capture_name(value: Any, limit: int, field: str) -> str:
    name = _bounded_text(value, limit, field)
    if not name.strip():
        raise AnalystProtocolError("capture summary %s is empty" % field, code="invalid_response")
    return name


def _capture_enum(value: Any, allowed: Sequence[str], field: str) -> str:
    item = _bounded_text(value, 64, field)
    if item not in allowed:
        raise AnalystProtocolError("capture summary %s is unsupported" % field, code="invalid_response")
    return item


def _capture_digest(value: Any, field: str, *, canonical: bool = False) -> str:
    digest = _bounded_text(value, 64, field)
    if len(digest) != 64 or any(character not in "0123456789abcdefABCDEF" for character in digest):
        raise AnalystProtocolError("capture summary %s is not a SHA-256 digest" % field, code="invalid_response")
    if canonical and digest != digest.lower():
        raise AnalystProtocolError("capture summary %s is not canonical" % field, code="invalid_response")
    return digest


def _hex_address(value: Any, field: str) -> str:
    """Parse the canonical HexAddress wire string without accepting paths/text."""

    value = _bounded_text(value, 18, field)
    if not value.startswith("0x") or len(value) <= 2 or len(value) > 18:
        raise AnalystProtocolError("query response %s is not hexadecimal" % field, code="invalid_response")
    digits = value[2:]
    if any(character not in "0123456789abcdefABCDEF" for character in digits):
        raise AnalystProtocolError("query response %s is not hexadecimal" % field, code="invalid_response")
    try:
        numeric = int(digits, 16)
    except ValueError as error:
        raise AnalystProtocolError("query response %s is not hexadecimal" % field, code="invalid_response") from error
    if numeric > MAX_U64:
        raise AnalystProtocolError("query response %s exceeds u64" % field, code="invalid_response")
    return "0x%x" % numeric


def _correlation_input_id(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise AnalystClientError("correlation evidence ID must be non-empty text", code="invalid_request")
    if len(value) > MAX_CORRELATION_EVIDENCE_ID_BYTES:
        raise AnalystClientError("correlation evidence ID exceeds its bound", code="resource_limit")
    try:
        encoded = value.encode("ascii", "strict")
    except UnicodeEncodeError as error:
        raise AnalystClientError("correlation evidence ID is not visible ASCII", code="invalid_request") from error
    if len(encoded) > MAX_CORRELATION_EVIDENCE_ID_BYTES:
        raise AnalystClientError("correlation evidence ID exceeds its bound", code="resource_limit")
    if any(not 0x21 <= ord(character) <= 0x7E for character in value):
        raise AnalystClientError("correlation evidence ID is not visible ASCII", code="invalid_request")
    return value


def _correlation_response_id(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise AnalystProtocolError("correlation evidence ID is malformed", code="invalid_response")
    try:
        encoded = value.encode("ascii", "strict")
    except UnicodeEncodeError as error:
        raise AnalystProtocolError("correlation evidence ID is not visible ASCII", code="invalid_response") from error
    if len(encoded) > MAX_CORRELATION_EVIDENCE_ID_BYTES or any(not 0x21 <= octet <= 0x7E for octet in encoded):
        raise AnalystProtocolError("correlation evidence ID exceeds its bound", code="invalid_response")
    return value


def _interpretation_response_id(value: Any) -> str:
    """Validate an opaque stored Finding/Hypothesis identity without rewriting it."""

    if not isinstance(value, str) or not value.strip():
        raise AnalystProtocolError("interpretation identity is malformed", code="invalid_response")
    try:
        encoded = value.encode("utf-8", "strict")
    except UnicodeEncodeError as error:
        raise AnalystProtocolError("interpretation identity is not valid UTF-8 text", code="invalid_response") from error
    if len(encoded) > MAX_INTERPRETATION_ID_BYTES:
        raise AnalystProtocolError("interpretation identity exceeds its byte bound", code="resource_limit")
    return value


def _correlation_id_set(value: Any) -> Tuple[str, ...]:
    if isinstance(value, (str, bytes, bytearray)):
        raise AnalystClientError("correlation evidence IDs must be a bounded sequence", code="invalid_request")
    try:
        iterator = iter(value)
    except TypeError as error:
        raise AnalystClientError("correlation evidence IDs must be iterable", code="invalid_request") from error
    items = []
    total_bytes = 0
    for index, item in enumerate(iterator):
        if index >= MAX_CORRELATION_QUERY_IDS:
            raise AnalystClientError("correlation evidence ID count exceeds its bound", code="resource_limit")
        safe_id = _correlation_input_id(item)
        total_bytes += len(safe_id.encode("ascii"))
        if total_bytes > MAX_CORRELATION_QUERY_BYTES:
            raise AnalystClientError("correlation evidence ID bytes exceed their bound", code="resource_limit")
        items.append(safe_id)
    if not items:
        raise AnalystClientError("correlation query requires at least one evidence ID", code="invalid_request")
    return tuple(sorted(set(items)))


def _correlation_ids_sha256(evidence_ids: Tuple[str, ...]) -> str:
    encoded = json.dumps(evidence_ids, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def _safe_correlation_identifier(value: Any, field: str, *, limit: int = MAX_CORRELATION_TEXT_BYTES) -> str:
    value = _bounded_text(value, limit, field)
    if any(
        not (character.isascii() and (character.isalnum() or character in "-_.:+"))
        for character in value
    ):
        raise AnalystProtocolError("query response %s is unsafe" % field, code="invalid_response")
    if value in {".", ".."}:
        raise AnalystProtocolError("query response %s is unsafe" % field, code="invalid_response")
    return value


_SENSITIVE_CORRELATION_FIELDS = {
    "confidence",
    "score",
    "raw",
    "raw_payload",
    "captured_value",
    "path",
    "file_path",
    "absolute_path",
    "script",
}


def _reject_sensitive_correlation_fields(value: Any) -> None:
    pending = [(value, 0)]
    visited = 0
    while pending:
        current, depth = pending.pop()
        visited += 1
        if visited > 4096 or depth > 32:
            raise AnalystProtocolError("correlation optional data exceeds its structural bound", code="resource_limit")
        if isinstance(current, dict):
            if any(key in _SENSITIVE_CORRELATION_FIELDS for key in current if isinstance(key, str)):
                raise AnalystProtocolError("correlation response included a prohibited field", code="invalid_response")
            if len(pending) + len(current) > 4096:
                raise AnalystProtocolError("correlation optional data exceeds its structural bound", code="resource_limit")
            pending.extend((child, depth + 1) for child in current.values())
        elif isinstance(current, list):
            if len(pending) + len(current) > 4096:
                raise AnalystProtocolError("correlation optional data exceeds its structural bound", code="resource_limit")
            pending.extend((child, depth + 1) for child in current)


def _metadata_value_bytes(value: Any) -> int:
    if isinstance(value, str):
        return len(value.encode("utf-8"))
    if isinstance(value, dict):
        return sum(_metadata_value_bytes(item) for item in value.values())
    if isinstance(value, list):
        return sum(_metadata_value_bytes(item) for item in value)
    return 0


def _validate_private_directory(path: Path) -> None:
    try:
        metadata = path.lstat()
    except OSError as error:
        raise PathSecurityError("cannot inspect protected analyst directory", code="unsafe_path") from error
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise PathSecurityError("analyst directory is not a real directory", code="unsafe_path")
    if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
        raise PathSecurityError("analyst directory is not owner-private", code="unsafe_path")


def _validate_socket_path(path: Path) -> None:
    if not path.is_absolute() or len(os.fsencode(path)) > MAX_SOCKET_PATH_BYTES:
        raise PathSecurityError("analyst socket path is not bounded and absolute", code="unsafe_path")
    analyst_directory = path.parent
    control_directory = analyst_directory.parent
    if path.name != "analyst.sock" or analyst_directory.name != "analyst":
        raise PathSecurityError("analyst socket is not at the protected analyst endpoint", code="unsafe_path")
    _validate_private_directory(control_directory)
    _validate_private_directory(analyst_directory)
    try:
        metadata = path.lstat()
    except FileNotFoundError as error:
        raise PathSecurityError("analyst socket does not exist", code="socket_missing") from error
    except OSError as error:
        raise PathSecurityError("cannot inspect analyst socket", code="unsafe_path") from error
    if not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
        raise PathSecurityError("analyst socket is not owner-private", code="unsafe_path")


def _validate_config_file(path: Path) -> None:
    if not path.is_absolute() or len(os.fsencode(path)) > 4096:
        raise ConfigurationError("Hub config path is not bounded and absolute", code="config_error")
    try:
        metadata = path.lstat()
    except OSError as error:
        raise ConfigurationError("cannot inspect Hub config", code="config_error") from error
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise PathSecurityError("Hub config must be a real regular file", code="unsafe_path")
    if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
        raise PathSecurityError("Hub config is not owner-private", code="unsafe_path")


def _default_config_path() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    home = os.environ.get("HOME")
    if xdg:
        root = Path(xdg)
        if not root.is_absolute():
            raise ConfigurationError("XDG_CONFIG_HOME must be absolute", code="config_error")
        return root / "traceweaver" / "hub.json"
    if not home:
        raise ConfigurationError("HOME is required for default Hub config", code="config_error")
    root = Path(home)
    if not root.is_absolute():
        raise ConfigurationError("HOME must be absolute", code="config_error")
    return root / ".config" / "traceweaver" / "hub.json"


def _load_expected_hub_id(config_path: Path) -> str:
    _validate_config_file(config_path)
    try:
        before = os.lstat(config_path)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(config_path, flags)
    except OSError as error:
        raise ConfigurationError("cannot open Hub config safely", code="config_error") from error
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_dev != before.st_dev
            or opened.st_ino != before.st_ino
        ):
            raise PathSecurityError("Hub config changed during open", code="unsafe_path")
        payload = bytearray()
        while len(payload) <= MAX_CONFIG_READ_BYTES:
            chunk = os.read(descriptor, min(64 * 1024, MAX_CONFIG_READ_BYTES + 1 - len(payload)))
            if not chunk:
                break
            payload.extend(chunk)
        if len(payload) > MAX_CONFIG_BYTES:
            raise ConfigurationError("Hub config exceeds its bounded limit", code="resource_limit")
    except OSError as error:
        raise ConfigurationError("cannot read Hub config", code="config_error") from error
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass
    data = _decode_json(payload)
    if not _is_int(data.get("schema_version")) or data.get("schema_version") != 1:
        raise ConfigurationError("unsupported Hub config schema", code="config_error")
    hub_id = _bounded_text(data.get("hub_id"), MAX_HUB_ID, "Hub ID")
    if (
        not hub_id.startswith("hub-")
        or len(hub_id) != 36
        or any(character not in "0123456789abcdef" for character in hub_id[4:])
        or any(character.isspace() or ord(character) < 0x20 for character in hub_id)
    ):
        raise ConfigurationError("Hub config contains an invalid Hub ID", code="config_error")
    return hub_id


def _socket_from_config(config_path: Path) -> Path:
    stem = config_path.stem
    if not stem or len(stem) > 80 or any(
        not (character.isascii() and (character.isalnum() or character in "-_") )
        for character in stem
    ):
        raise ConfigurationError("Hub config filename has an invalid stem", code="config_error")
    state_directory = config_path.parent / (stem + "-pki")
    control_directory = config_path.parent / ("." + state_directory.name + "-operator")
    return control_directory / "analyst" / "analyst.sock"


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise AnalystTimeout("analyst exchange deadline expired", code="timeout")
    return remaining


def _raise_wire_error(code: Any, message: str = "analyst request rejected") -> None:
    if not isinstance(code, str) or code not in _KNOWN_ERROR_CODES:
        raise AnalystProtocolError("Hub returned an unknown analyst error", code="invalid_response")
    if code == "snapshot_stale":
        raise SnapshotStale(code, message)
    if code == "correlation_unavailable":
        raise CorrelationUnavailable(code, message)
    if code == "verified_mapping_unavailable":
        raise VerifiedMappingUnavailable(code, message)
    if code == "interpretation_unavailable":
        raise InterpretationUnavailable(code, message)
    if code in {"invalid_cursor", "continuation_limit", "continuation_unsupported"}:
        raise InvalidContinuation(code, message)
    raise AnalystRejected(code, message)


class TraceWeaverAnalystClient:
    """Bounded read-only client for one local managed Hub analyst endpoint."""

    def __init__(
        self,
        socket_path: Optional[os.PathLike[str] | str] = None,
        expected_hub_id: Optional[str] = None,
        *,
        config_path: Optional[os.PathLike[str] | str] = None,
        timeout: float = MAX_TIMEOUT_SECONDS,
    ) -> None:
        if os.name != "posix":
            raise UnsupportedPlatformError("protected analyst transport requires a Unix platform", code="unsupported_platform")
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(float(timeout))
            or timeout <= 0
            or timeout > MAX_TIMEOUT_SECONDS
        ):
            raise ConfigurationError("analyst timeout exceeds the eight-second bound", code="resource_limit")
        if not hasattr(socket, "SO_PEERCRED") or not isinstance(getattr(socket, "SO_PEERCRED"), int):
            raise UnsupportedPlatformError("SO_PEERCRED is required for analyst authentication", code="unsupported_platform")
        if socket_path is not None and config_path is not None:
            raise ConfigurationError("choose socket_path or config_path, not both", code="config_error")
        self._timeout = float(timeout)
        if socket_path is not None:
            self._socket_path = Path(socket_path)
            if expected_hub_id is None:
                raise ConfigurationError("expected_hub_id is required with socket_path", code="config_error")
            self._expected_hub_id = _bounded_text(expected_hub_id, MAX_HUB_ID, "Hub ID")
        else:
            config = Path(config_path) if config_path is not None else _default_config_path()
            if not config.is_absolute():
                config = config.absolute()
            self._socket_path = _socket_from_config(config)
            configured_hub_id = _load_expected_hub_id(config)
            if expected_hub_id is not None and expected_hub_id != configured_hub_id:
                raise ConfigurationError("expected Hub ID conflicts with config", code="config_error")
            self._expected_hub_id = configured_hub_id
        if not self._expected_hub_id or any(
            character.isspace() or ord(character) < 0x20 for character in self._expected_hub_id
        ):
            raise ConfigurationError("expected Hub ID is invalid", code="config_error")
        self._inflight = threading.BoundedSemaphore(2)

    @property
    def socket_path(self) -> Path:
        return self._socket_path

    @property
    def expected_hub_id(self) -> str:
        return self._expected_hub_id

    def handshake(self) -> AnalystHandshake:
        with self._operation_slot():
            return self._handshake_unlocked()

    def _handshake_unlocked(self) -> AnalystHandshake:
        request = {
            "version": ANALYST_PROTOCOL_VERSION,
            "role": ANALYST_ROLE,
            "operation": ANALYST_HANDSHAKE_OPERATION,
            "client_name": "traceweaver-python-client",
        }
        response = self._exchange_unlocked(request, ANALYST_HANDSHAKE_OPERATION, MAX_REQUEST_FRAME)
        return self._parse_handshake(response)

    def find_modules_by_sha(self, sha256: str, *, page_size: int = DEFAULT_PAGE_ITEMS) -> ModuleSearchResult:
        digest = _canonical_sha256(sha256)
        self._validate_page_size(page_size)
        response = self._perform_query(
            ANALYST_FIND_MODULES_OPERATION, module_sha256=digest, page_size=page_size
        )
        modules = tuple(self._parse_module(value) for value in self._list(response, "modules"))
        if response.get("module_sha256") != digest:
            raise AnalystProtocolError("Hub returned the wrong module filter", code="invalid_response")
        if len(modules) > page_size or any(module.sha256 != digest for module in modules):
            raise AnalystProtocolError("Hub returned a module outside the requested SHA", code="invalid_response")
        return ModuleSearchResult(modules=modules, snapshot=_snapshot(response.get("snapshot")))

    def module_runs(
        self,
        sha256: str,
        *,
        page_size: int = DEFAULT_PAGE_ITEMS,
        continuation: Optional[Continuation] = None,
        source_state: Optional[str] = None,
    ) -> AnalystPage:
        digest = _canonical_sha256(sha256)
        self._validate_page_size(page_size)
        source_state = validate_source_state(source_state)
        if continuation is not None:
            if not isinstance(continuation, Continuation):
                raise InvalidContinuation("invalid_cursor", "invalid continuation object")
            if (
                continuation.operation != ANALYST_MODULE_RUNS_OPERATION
                or continuation.module_sha256 != digest
                or continuation.page_size != page_size
                or continuation.source_state != source_state
            ):
                raise InvalidContinuation("invalid_cursor", "continuation does not match this query")
            token = continuation.token
            if not token or len(token) > MAX_CONTINUATION:
                raise InvalidContinuation("continuation_limit", "continuation exceeds its bounded limit")
        else:
            token = None
        response = self._perform_query(
            ANALYST_MODULE_RUNS_OPERATION,
            module_sha256=digest,
            page_size=page_size,
            cursor=token,
            source_state=source_state,
        )
        snapshot = _snapshot(response.get("snapshot"))
        if continuation is not None and snapshot != continuation.snapshot:
            raise SnapshotStale("snapshot_stale", "Hub changed the continuation snapshot")
        if response.get("module_sha256") != digest:
            raise AnalystProtocolError("Hub returned the wrong module filter", code="invalid_response")
        items = tuple(self._parse_summary(value) for value in self._list(response, "items"))
        if len(items) > page_size or any(item.module_sha256 != digest for item in items):
            raise AnalystProtocolError("Hub returned a summary outside the requested SHA", code="invalid_response")
        if source_state == "active" and any(not item.live or item.committed for item in items):
            raise AnalystProtocolError("Hub returned a Run outside the active source filter", code="invalid_response")
        if source_state == "finalized" and any(not item.committed for item in items):
            raise AnalystProtocolError("Hub returned a Run outside the finalized source filter", code="invalid_response")
        identities = {(item.node_id, item.run_id) for item in items}
        if len(identities) != len(items):
            raise AnalystProtocolError("Hub returned a duplicate Run summary", code="invalid_response")
        next_value = response.get("next_cursor")
        next_continuation = None
        if next_value is not None:
            next_value = _bounded_text(next_value, MAX_CONTINUATION, "continuation")
            next_continuation = Continuation(
                token=next_value,
                operation=ANALYST_MODULE_RUNS_OPERATION,
                module_sha256=digest,
                page_size=page_size,
                snapshot=snapshot,
                source_state=source_state,
            )
        return AnalystPage(
            items=items,
            snapshot=snapshot,
            next_continuation=next_continuation,
            source_state=source_state,
        )

    def iter_module_runs(
        self,
        sha256: str,
        *,
        page_size: int = DEFAULT_PAGE_ITEMS,
        max_pages: int = 256,
        source_state: Optional[str] = None,
    ) -> Iterator[AnalystRunSummary]:
        if not _is_int(max_pages) or max_pages <= 0 or max_pages > MAX_PAGE_ITEMS:
            raise AnalystClientError("iterator page bound is invalid", code="resource_limit")
        source_state = validate_source_state(source_state)
        continuation: Optional[Continuation] = None
        pages = 0
        seen_tokens = set()
        while True:
            page = self.module_runs(
                sha256,
                page_size=page_size,
                continuation=continuation,
                source_state=source_state,
            )
            for item in page.items:
                yield item
            pages += 1
            continuation = page.next_continuation
            if continuation is None:
                return
            if continuation.token in seen_tokens:
                raise InvalidContinuation("invalid_cursor", "Hub repeated a continuation token")
            seen_tokens.add(continuation.token)
            if pages >= max_pages:
                raise AnalystClientError("analyst pagination page bound exceeded", code="resource_limit")

    def get_run_state(self, run_id: str, *, node_id: Optional[str] = None) -> AnalystRunState:
        """Return the existing Run-only summary and its operation snapshot hint."""

        safe_run_id = _safe_identifier(run_id, MAX_RUN_ID, "run ID")
        safe_node_id = None if node_id is None else _safe_identifier(node_id, MAX_HUB_ID, "node ID")
        response = self._perform_query(
            ANALYST_GET_RUN_SUMMARY_OPERATION,
            run_id=safe_run_id,
            node_id=safe_node_id,
        )
        summary = response.get("summary")
        if not isinstance(summary, dict):
            raise AnalystProtocolError("Hub omitted the requested Run summary", code="invalid_response")
        parsed = self._parse_summary(summary, run_only=True)
        if parsed.run_id != safe_run_id or (safe_node_id is not None and parsed.node_id != safe_node_id):
            raise AnalystProtocolError("Hub returned the wrong Run summary", code="invalid_response")
        try:
            snapshot = _snapshot(response.get("snapshot"))
        except AnalystClientError as error:
            raise AnalystProtocolError("Hub returned an invalid Run-state snapshot", code="invalid_response") from error
        return AnalystRunState(snapshot=snapshot, summary=parsed)

    def get_run_summary(self, run_id: str, *, node_id: Optional[str] = None) -> AnalystRunSummary:
        """Compatibility wrapper returning only the typed summary projection."""

        return self.get_run_state(run_id, node_id=node_id).summary

    def get_run_capture_summary(self, selection: Any) -> CaptureSummaryResult:
        """Read the accepted capture-plan facts for one exact selected module/Run."""

        from .discovery import BinaryRunSelection

        if not isinstance(selection, BinaryRunSelection):
            raise AnalystClientError(
                "capture-summary queries require a BinaryRunSelection", code="identity_mismatch"
            )
        if self.expected_hub_id != selection.hub_id:
            raise AnalystClientError("selected Run belongs to another Hub", code="identity_mismatch")
        expected_content_identity = selection.summary.content_identity
        if selection.committed:
            if (
                not isinstance(expected_content_identity, str)
                or not expected_content_identity.startswith("sha256:")
                or _content_identity(expected_content_identity) != expected_content_identity
            ):
                raise AnalystClientError(
                    "committed capture-summary selection lacks a canonical content identity",
                    code="identity_mismatch",
                )
        elif expected_content_identity is not None:
            raise AnalystClientError(
                "uncommitted capture-summary selection has a content identity",
                code="identity_mismatch",
            )

        response = self._perform_query(
            ANALYST_GET_RUN_CAPTURE_SUMMARY_OPERATION,
            module_sha256=selection.binary_sha256,
            module_id=selection.module_id,
            node_id=selection.node_id,
            run_id=selection.run_id,
            expected_snapshot=selection.snapshot,
            expected_content_identity=expected_content_identity,
        )
        if response.get("module_sha256") != selection.binary_sha256:
            raise AnalystProtocolError("capture-summary response module identity changed", code="invalid_response")
        snapshot = _snapshot(response.get("snapshot"))
        if snapshot != selection.snapshot:
            raise SnapshotStale("snapshot_stale", "Hub changed the selected capture-plan snapshot")
        summary_value = response.get("summary")
        if not isinstance(summary_value, dict):
            raise AnalystProtocolError("capture-summary response omitted its Run summary", code="invalid_response")
        summary = self._parse_summary(summary_value, run_only=True)
        if summary._comparison_projection() != selection.summary._comparison_projection():
            raise AnalystProtocolError("capture-summary response Run context changed", code="invalid_response")
        capture_summary = self._parse_capture_summary(
            response.get("capture_summary"),
            selection=selection,
            summary=summary,
            snapshot=snapshot,
        )
        return CaptureSummaryResult(
            selection=selection,
            summary=summary,
            capture_summary=capture_summary,
            snapshot=snapshot,
        )

    def evidence_by_rva(
        self,
        selection: Any,
        rva_query: EvidenceRvaQuery,
        *,
        page_size: int = DEFAULT_PAGE_ITEMS,
        continuation: Optional[Continuation] = None,
        evidence_filters: Optional[EvidenceFilters] = None,
    ) -> EvidencePage:
        """Query only validated evidence for one immutable selected Run context."""

        from .discovery import BinaryRunSelection

        if not isinstance(selection, BinaryRunSelection):
            raise AnalystClientError("evidence queries require a BinaryRunSelection", code="identity_mismatch")
        if self.expected_hub_id != selection.hub_id:
            raise AnalystClientError("selected Run belongs to another Hub", code="identity_mismatch")
        if not isinstance(rva_query, (EvidencePointQuery, EvidenceRangeQuery)):
            raise AnalystClientError("evidence RVA query is invalid", code="invalid_range")
        evidence_filters = normalize_evidence_filters(evidence_filters)
        self._validate_page_size(page_size)
        if selection.committed and not selection.summary.content_identity:
            raise AnalystClientError(
                "committed selected Run has no content identity", code="identity_mismatch"
            )
        if selection.committed and not selection.summary.content_identity.startswith("sha256:"):
            raise AnalystClientError(
                "committed evidence selection has a non-canonical content identity",
                code="identity_mismatch",
            )
        if not selection.committed and selection.summary.content_identity is not None:
            raise AnalystClientError(
                "uncommitted selected Run has a content identity", code="identity_mismatch"
            )
        expected_content_identity = selection.summary.content_identity if selection.committed else None
        if continuation is not None:
            self._validate_evidence_continuation(
                continuation,
                selection=selection,
                rva_query=rva_query,
                page_size=page_size,
                expected_content_identity=expected_content_identity,
                evidence_filters=evidence_filters,
            )
            token = continuation.token
        else:
            token = None
        query_fields = dict(
            node_id=selection.node_id,
            run_id=selection.run_id,
            module_id=selection.module_id,
            module_sha256=selection.binary_sha256,
            expected_snapshot=selection.snapshot,
            expected_content_identity=expected_content_identity,
            rva_query=rva_query.to_wire(),
            page_size=page_size,
            cursor=token,
        )
        if evidence_filters is not None:
            query_fields["evidence_filters"] = evidence_filters.to_wire()
        response = self._perform_query(ANALYST_EVIDENCE_BY_RVA_OPERATION, **query_fields)
        return self._parse_evidence_page(
            response,
            selection=selection,
            rva_query=rva_query,
            page_size=page_size,
            request_continuation=continuation,
            evidence_filters=evidence_filters,
        )

    def evidence_at_rva(
        self,
        selection: Any,
        rva: Any,
        *,
        page_size: int = DEFAULT_PAGE_ITEMS,
        continuation: Optional[Continuation] = None,
        evidence_filters: Optional[EvidenceFilters] = None,
    ) -> EvidencePage:
        return self.evidence_by_rva(
            selection,
            EvidencePointQuery(rva),
            page_size=page_size,
            continuation=continuation,
            evidence_filters=evidence_filters,
        )

    def evidence_in_rva_range(
        self,
        selection: Any,
        start_rva: Any,
        end_rva_exclusive: Any,
        *,
        page_size: int = DEFAULT_PAGE_ITEMS,
        continuation: Optional[Continuation] = None,
        evidence_filters: Optional[EvidenceFilters] = None,
    ) -> EvidencePage:
        return self.evidence_by_rva(
            selection,
            EvidenceRangeQuery(start_rva, end_rva_exclusive),
            page_size=page_size,
            continuation=continuation,
            evidence_filters=evidence_filters,
        )

    # Explicit query names make the selected-context API discoverable without
    # introducing a second transport or a caller-supplied module/Run shape.
    query_evidence = evidence_by_rva
    query_evidence_point = evidence_at_rva
    query_evidence_range = evidence_in_rva_range

    def correlations_for_evidence(
        self,
        selection: Any,
        evidence_ids: Any,
        *,
        page_size: int = DEFAULT_PAGE_ITEMS,
        continuation: Optional[Continuation] = None,
    ) -> CorrelationPage:
        """Query one bounded page of finalized deterministic correlations."""

        from .discovery import BinaryRunSelection

        if not isinstance(selection, BinaryRunSelection):
            raise AnalystClientError("correlation queries require a BinaryRunSelection", code="identity_mismatch")
        if self.expected_hub_id != selection.hub_id:
            raise AnalystClientError("selected Run belongs to another Hub", code="identity_mismatch")
        self._validate_page_size(page_size)
        canonical_ids = _correlation_id_set(evidence_ids)
        evidence_ids_sha256 = _correlation_ids_sha256(canonical_ids)
        if selection.committed and not selection.summary.content_identity:
            raise AnalystClientError("committed selected Run has no content identity", code="identity_mismatch")
        if selection.committed and not selection.summary.content_identity.startswith("sha256:"):
            raise AnalystClientError(
                "committed correlation selection has a non-canonical content identity",
                code="identity_mismatch",
            )
        if not selection.committed and selection.summary.content_identity is not None:
            raise AnalystClientError("uncommitted selected Run has a content identity", code="identity_mismatch")
        expected_content_identity = selection.summary.content_identity if selection.committed else None
        token = None
        if continuation is not None:
            self._validate_correlation_continuation(
                continuation,
                selection=selection,
                page_size=page_size,
                evidence_ids_sha256=evidence_ids_sha256,
                expected_content_identity=expected_content_identity,
            )
            token = continuation.token
        response = self._perform_query(
            ANALYST_CORRELATIONS_FOR_EVIDENCE_OPERATION,
            node_id=selection.node_id,
            run_id=selection.run_id,
            module_id=selection.module_id,
            module_sha256=selection.binary_sha256,
            expected_snapshot=selection.snapshot,
            expected_content_identity=expected_content_identity,
            evidence_ids=list(canonical_ids),
            page_size=page_size,
            cursor=token,
        )
        self._parse_query_response(response, ANALYST_CORRELATIONS_FOR_EVIDENCE_OPERATION)
        return self._parse_correlation_page(
            response,
            selection=selection,
            evidence_ids=canonical_ids,
            evidence_ids_sha256=evidence_ids_sha256,
            page_size=page_size,
            request_continuation=continuation,
        )

    def verified_mappings(
        self,
        selection: Any,
        *,
        page_size: int = DEFAULT_PAGE_ITEMS,
        continuation: Optional[Continuation] = None,
    ) -> VerifiedMappingsPage:
        """Read exact-SHA mappings for one explicitly selected finalized Run."""

        from .discovery import BinaryRunSelection

        if not isinstance(selection, BinaryRunSelection):
            raise AnalystClientError(
                "verified-mapping queries require a BinaryRunSelection", code="identity_mismatch"
            )
        if self.expected_hub_id != selection.hub_id:
            raise AnalystClientError("selected Run belongs to another Hub", code="identity_mismatch")
        if not selection.committed or not selection.completed or selection.live:
            raise VerifiedMappingUnavailable(
                "verified_mapping_unavailable",
                "verified mappings require a finalized committed Run",
            )
        self._validate_page_size(page_size)
        content_identity = selection.summary.content_identity
        if not isinstance(content_identity, str) or not content_identity.startswith("sha256:"):
            raise AnalystClientError("committed mapping selection has no canonical content identity", code="identity_mismatch")
        if content_identity != "sha256:" + _canonical_sha256(content_identity[7:], "content identity digest"):
            raise AnalystClientError("committed mapping selection has a non-canonical content identity", code="identity_mismatch")
        if continuation is not None:
            self._validate_mapping_continuation(
                continuation, selection=selection, page_size=page_size
            )
            token = continuation.token
        else:
            token = None
        response = self._perform_query(
            ANALYST_VERIFIED_MAPPINGS_OPERATION,
            node_id=selection.node_id,
            run_id=selection.run_id,
            module_id=selection.module_id,
            module_sha256=selection.binary_sha256,
            expected_snapshot=selection.snapshot,
            expected_content_identity=content_identity,
            page_size=page_size,
            cursor=token,
        )
        return self._parse_verified_mappings_page(
            response,
            selection=selection,
            page_size=page_size,
            request_continuation=continuation,
        )

    def findings_for_run(
        self,
        selection: Any,
        *,
        page_size: int = DEFAULT_PAGE_ITEMS,
        continuation: Optional[Continuation] = None,
    ) -> FindingPage:
        """Read one bounded page of stored Findings for a finalized Run."""

        return self._interpretations_for_run(
            selection,
            ANALYST_FINDINGS_FOR_RUN_OPERATION,
            page_size=page_size,
            continuation=continuation,
        )

    def hypotheses_for_run(
        self,
        selection: Any,
        *,
        page_size: int = DEFAULT_PAGE_ITEMS,
        continuation: Optional[Continuation] = None,
    ) -> HypothesisPage:
        """Read one bounded page of stored provisional Hypotheses."""

        return self._interpretations_for_run(
            selection,
            ANALYST_HYPOTHESES_FOR_RUN_OPERATION,
            page_size=page_size,
            continuation=continuation,
        )

    def _interpretations_for_run(
        self,
        selection: Any,
        operation: str,
        *,
        page_size: int,
        continuation: Optional[Continuation],
    ) -> Any:
        from .discovery import BinaryRunSelection

        if operation not in {
            ANALYST_FINDINGS_FOR_RUN_OPERATION,
            ANALYST_HYPOTHESES_FOR_RUN_OPERATION,
        }:
            raise AnalystClientError("unsupported interpretation query", code="operation_denied")
        if not isinstance(selection, BinaryRunSelection):
            raise AnalystClientError(
                "interpretation queries require a BinaryRunSelection", code="identity_mismatch"
            )
        if self.expected_hub_id != selection.hub_id:
            raise AnalystClientError("selected Run belongs to another Hub", code="identity_mismatch")
        # Publication and capture completeness are separate. The authorized
        # interpretation contract includes finalized partial Runs; completed
        # is the bundle-completeness flag, not proof of finalization.
        if not selection.committed or selection.live:
            raise InterpretationUnavailable(
                "interpretation_unavailable",
                "interpretation queries require a finalized committed Run",
            )
        self._validate_page_size(page_size)
        content_identity = selection.summary.content_identity
        if not isinstance(content_identity, str) or not content_identity.startswith("sha256:"):
            raise AnalystClientError(
                "committed interpretation selection has no canonical content identity",
                code="identity_mismatch",
            )
        if content_identity != "sha256:" + _canonical_sha256(content_identity[7:], "content identity digest"):
            raise AnalystClientError(
                "committed interpretation selection has a non-canonical content identity",
                code="identity_mismatch",
            )
        if continuation is not None:
            self._validate_interpretation_continuation(
                continuation,
                selection=selection,
                operation=operation,
                page_size=page_size,
            )
            token = continuation.token
        else:
            token = None
        response = self._perform_query(
            operation,
            node_id=selection.node_id,
            run_id=selection.run_id,
            module_id=selection.module_id,
            module_sha256=selection.binary_sha256,
            expected_snapshot=selection.snapshot,
            expected_content_identity=content_identity,
            page_size=page_size,
            cursor=token,
        )
        parser = self._parse_finding_page if operation == ANALYST_FINDINGS_FOR_RUN_OPERATION else self._parse_hypothesis_page
        return parser(
            response,
            selection=selection,
            page_size=page_size,
            request_continuation=continuation,
        )

    @staticmethod
    def _validate_interpretation_continuation(
        continuation: Continuation,
        *,
        selection: Any,
        operation: str,
        page_size: int,
    ) -> None:
        if not isinstance(continuation, Continuation):
            raise InvalidContinuation("invalid_cursor", "invalid interpretation continuation object")
        if (
            continuation.operation != operation
            or continuation.module_sha256 != selection.binary_sha256
            or continuation.module_id != selection.module_id
            or continuation.node_id != selection.node_id
            or continuation.run_id != selection.run_id
            or continuation.snapshot != selection.snapshot
            or continuation.expected_snapshot != selection.snapshot
            or continuation.expected_content_identity != selection.summary.content_identity
            or continuation.page_size != page_size
            or continuation.expected_derived_snapshot is None
            or continuation.expected_mapping_snapshot is not None
            or continuation.evidence_ids_sha256 is not None
            or continuation.rva_query is not None
        ):
            raise InvalidContinuation(
                "invalid_cursor", "interpretation continuation does not match its selection"
            )
        if not continuation.token or len(continuation.token) > MAX_CONTINUATION:
            raise InvalidContinuation("continuation_limit", "interpretation continuation exceeds its bound")

    @staticmethod
    def _validate_mapping_continuation(
        continuation: Continuation, *, selection: Any, page_size: int
    ) -> None:
        if not isinstance(continuation, Continuation):
            raise InvalidContinuation("invalid_cursor", "invalid mapping continuation object")
        if (
            continuation.operation != ANALYST_VERIFIED_MAPPINGS_OPERATION
            or continuation.module_sha256 != selection.binary_sha256
            or continuation.module_id != selection.module_id
            or continuation.node_id != selection.node_id
            or continuation.run_id != selection.run_id
            or continuation.snapshot != selection.snapshot
            or continuation.expected_snapshot != selection.snapshot
            or continuation.expected_content_identity != selection.summary.content_identity
            or continuation.page_size != page_size
            or continuation.expected_mapping_snapshot is None
            or continuation.rva_query is not None
            or continuation.evidence_ids_sha256 is not None
            or continuation.expected_derived_snapshot is not None
        ):
            raise InvalidContinuation("invalid_cursor", "mapping continuation does not match its selection")
        if not continuation.token or len(continuation.token) > MAX_CONTINUATION:
            raise InvalidContinuation("continuation_limit", "mapping continuation exceeds its bound")

    def _parse_verified_mappings_page(
        self,
        response: Mapping[str, Any],
        *,
        selection: Any,
        page_size: int,
        request_continuation: Optional[Continuation],
    ) -> VerifiedMappingsPage:
        if response.get("module_sha256") != selection.binary_sha256:
            raise AnalystProtocolError("mapping response module identity changed", code="invalid_response")
        if response.get("module_id") != selection.module_id:
            raise AnalystProtocolError("mapping response module ID changed", code="invalid_response")
        snapshot = _snapshot(response.get("snapshot"))
        if snapshot != selection.snapshot:
            raise SnapshotStale("snapshot_stale", "Hub changed the selected Run mapping snapshot")
        if request_continuation is not None and snapshot != request_continuation.snapshot:
            raise SnapshotStale("snapshot_stale", "Hub changed the mapping continuation snapshot")
        summary_value = response.get("summary")
        if not isinstance(summary_value, dict):
            raise AnalystProtocolError("mapping response omitted its Run summary", code="invalid_response")
        summary = self._parse_summary(summary_value, run_only=True)
        if summary._comparison_projection() != selection.summary._comparison_projection():
            raise AnalystProtocolError("mapping response Run context changed", code="invalid_response")
        mapping_snapshot = _snapshot(response.get("mapping_snapshot"))
        if response.get("mapping_snapshot") != mapping_snapshot:
            raise AnalystProtocolError("mapping snapshot is not canonical", code="invalid_response")
        if request_continuation is not None and mapping_snapshot != request_continuation.expected_mapping_snapshot:
            raise SnapshotStale("snapshot_stale", "Hub changed the verified-mapping inventory")
        values = response.get("verified_mapping_items")
        if not isinstance(values, list):
            raise AnalystProtocolError("mapping response omitted verified_mapping_items", code="invalid_response")
        if len(values) > page_size or len(values) > MAX_PAGE_ITEMS:
            raise AnalystProtocolError("mapping response exceeds its page bound", code="resource_limit")
        items = tuple(self._parse_verified_mapping(value, selection) for value in values)
        for previous, current in zip(items, items[1:]):
            if current.mapping_id <= previous.mapping_id:
                raise AnalystProtocolError("mapping page is duplicated or out of order", code="invalid_response")
        next_value = response.get("next_cursor")
        next_continuation = None
        if next_value is not None:
            next_value = _bounded_text(next_value, MAX_CONTINUATION, "continuation")
            next_continuation = Continuation(
                token=next_value,
                operation=ANALYST_VERIFIED_MAPPINGS_OPERATION,
                module_sha256=selection.binary_sha256,
                page_size=page_size,
                snapshot=snapshot,
                module_id=selection.module_id,
                node_id=selection.node_id,
                run_id=selection.run_id,
                expected_snapshot=selection.snapshot,
                expected_content_identity=selection.summary.content_identity,
                expected_mapping_snapshot=mapping_snapshot,
            )
        return VerifiedMappingsPage(
            items=items,
            snapshot=snapshot,
            mapping_snapshot=mapping_snapshot,
            summary=summary,
            next_continuation=next_continuation,
        )

    @staticmethod
    def _parse_verified_mapping(value: Any, selection: Any) -> AnalystVerifiedMapping:
        required = {
            "schema_version",
            "mapping_id",
            "run_id",
            "evidence_id",
            "mapping_evidence_id",
            "module_id",
            "module_sha256",
            "rva",
            "frame_position",
            "function_id",
            "mapper_backend",
            "mapper_version",
            "verification_basis",
            "source_content_identity",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise AnalystProtocolError("verified mapping item has an unsafe or incomplete shape", code="invalid_response")
        if not _is_int(value["schema_version"]) or value["schema_version"] != 1:
            raise AnalystProtocolError("verified mapping schema version is unsupported", code="invalid_response")
        mapping_id = _safe_correlation_identifier(value["mapping_id"], "mapping ID", limit=512)
        run_id = _safe_identifier(value["run_id"], MAX_RUN_ID, "mapping Run ID")
        if run_id != selection.run_id:
            raise AnalystProtocolError("mapping belongs to another Run", code="invalid_response")
        evidence_id = _correlation_response_id(value["evidence_id"])
        mapping_evidence_id = _correlation_response_id(value["mapping_evidence_id"])
        if mapping_evidence_id == evidence_id:
            raise AnalystProtocolError("mapping provenance must be distinct from runtime evidence", code="invalid_response")
        module_sha256 = _canonical_sha256(value["module_sha256"], "mapping module SHA-256")
        if value["module_sha256"] != module_sha256:
            raise AnalystProtocolError("mapping module SHA-256 is not canonical", code="invalid_response")
        module_id = _bounded_text(value["module_id"], 71, "mapping module ID")
        if (
            module_sha256 != selection.binary_sha256
            or module_id != selection.module_id
            or value["verification_basis"] != "exact_sha256"
        ):
            raise AnalystProtocolError("mapping exact module identity changed", code="invalid_response")
        rva = _hex_address(value["rva"], "mapping RVA")
        frame_position = value["frame_position"]
        if frame_position is not None and (not _is_int(frame_position) or not 0 <= frame_position <= 0xFFFFFFFF):
            raise AnalystProtocolError("mapping frame position is invalid", code="invalid_response")
        function_id = _safe_correlation_identifier(value["function_id"], "function ID", limit=512)
        backend = _bounded_text(value["mapper_backend"], 128, "mapper backend")
        version = _bounded_text(value["mapper_version"], 128, "mapper version")
        for field, text in (("mapper backend", backend), ("mapper version", version)):
            if any(
                not (character.isascii() and (character.isalnum() or character in " :_.-+"))
                for character in text
            ):
                raise AnalystProtocolError("mapping %s is unsafe" % field, code="invalid_response")
        source_identity = _bounded_text(value["source_content_identity"], 71, "mapping source identity")
        if not source_identity.startswith("sha256:") or source_identity != "sha256:" + _canonical_sha256(
            source_identity[7:], "mapping source identity digest"
        ):
            raise AnalystProtocolError("mapping source identity is not canonical", code="invalid_response")
        return AnalystVerifiedMapping(
            schema_version=1,
            mapping_id=mapping_id,
            run_id=run_id,
            evidence_id=evidence_id,
            mapping_evidence_id=mapping_evidence_id,
            module_id=module_id,
            module_sha256=module_sha256,
            rva=rva,
            frame_position=frame_position,
            function_id=function_id,
            mapper_backend=backend,
            mapper_version=version,
            verification_basis="exact_sha256",
            source_content_identity=source_identity,
        )

    def _parse_finding_page(
        self,
        response: Mapping[str, Any],
        *,
        selection: Any,
        page_size: int,
        request_continuation: Optional[Continuation],
    ) -> FindingPage:
        items, snapshot, derived_snapshot, summary, next_continuation = self._parse_interpretation_page(
            response,
            selection=selection,
            operation=ANALYST_FINDINGS_FOR_RUN_OPERATION,
            page_size=page_size,
            request_continuation=request_continuation,
        )
        if any(not isinstance(item, FindingItem) for item in items):
            raise AnalystProtocolError("Finding response contains a wrong item type", code="invalid_response")
        return FindingPage(
            selection=selection,
            items=items,
            snapshot=snapshot,
            derived_snapshot=derived_snapshot,
            summary=summary,
            next_continuation=next_continuation,
        )

    def _parse_hypothesis_page(
        self,
        response: Mapping[str, Any],
        *,
        selection: Any,
        page_size: int,
        request_continuation: Optional[Continuation],
    ) -> HypothesisPage:
        items, snapshot, derived_snapshot, summary, next_continuation = self._parse_interpretation_page(
            response,
            selection=selection,
            operation=ANALYST_HYPOTHESES_FOR_RUN_OPERATION,
            page_size=page_size,
            request_continuation=request_continuation,
        )
        if any(not isinstance(item, HypothesisItem) for item in items):
            raise AnalystProtocolError("Hypothesis response contains a wrong item type", code="invalid_response")
        return HypothesisPage(
            selection=selection,
            items=items,
            snapshot=snapshot,
            derived_snapshot=derived_snapshot,
            summary=summary,
            next_continuation=next_continuation,
        )

    def _parse_interpretation_page(
        self,
        response: Mapping[str, Any],
        *,
        selection: Any,
        operation: str,
        page_size: int,
        request_continuation: Optional[Continuation],
    ) -> tuple[Any, str, str, AnalystRunSummary, Optional[Continuation]]:
        if response.get("module_sha256") != selection.binary_sha256:
            raise AnalystProtocolError("interpretation response module identity changed", code="invalid_response")
        if response.get("module_id") != selection.module_id:
            raise AnalystProtocolError("interpretation response module ID changed", code="invalid_response")
        snapshot = _snapshot(response.get("snapshot"))
        if snapshot != selection.snapshot:
            raise SnapshotStale("snapshot_stale", "Hub changed the selected interpretation snapshot")
        if request_continuation is not None and snapshot != request_continuation.snapshot:
            raise SnapshotStale("snapshot_stale", "Hub changed the interpretation continuation snapshot")
        raw_derived_snapshot = response.get("derived_snapshot")
        derived_snapshot = _snapshot(raw_derived_snapshot)
        if raw_derived_snapshot != derived_snapshot:
            raise AnalystProtocolError("derived snapshot is not canonical", code="invalid_response")
        if request_continuation is not None and (
            derived_snapshot != request_continuation.expected_derived_snapshot
        ):
            raise SnapshotStale("snapshot_stale", "Hub changed the finalized interpretation inventory")
        summary_value = response.get("summary")
        if not isinstance(summary_value, dict):
            raise AnalystProtocolError("interpretation response omitted its Run summary", code="invalid_response")
        summary = self._parse_summary(summary_value, run_only=True)
        if summary._comparison_projection() != selection.summary._comparison_projection():
            raise AnalystProtocolError("interpretation response Run context changed", code="invalid_response")
        if not summary.committed or summary.live:
            raise AnalystProtocolError("interpretation response is not finalized", code="invalid_response")
        if summary.content_identity != selection.summary.content_identity:
            raise AnalystProtocolError("interpretation canonical source identity changed", code="identity_mismatch")
        field = "finding_items" if operation == ANALYST_FINDINGS_FOR_RUN_OPERATION else "hypothesis_items"
        values = response.get(field)
        if not isinstance(values, list):
            raise AnalystProtocolError("interpretation response omitted %s" % field, code="invalid_response")
        if len(values) > page_size or len(values) > MAX_PAGE_ITEMS:
            raise AnalystProtocolError("interpretation response exceeds its page bound", code="resource_limit")
        parsed = tuple(
            self._parse_interpretation_item(
                value,
                selection=selection,
                finding=operation == ANALYST_FINDINGS_FOR_RUN_OPERATION,
            )
            for value in values
        )
        if len(parsed) > MAX_INTERPRETATION_ITEMS:
            raise AnalystProtocolError("interpretation response exceeds its inventory bound", code="resource_limit")
        for previous, current in zip(parsed, parsed[1:]):
            previous_id = previous.finding_id if isinstance(previous, FindingItem) else previous.hypothesis_id
            current_id = current.finding_id if isinstance(current, FindingItem) else current.hypothesis_id
            if current_id <= previous_id:
                raise AnalystProtocolError("interpretation page is duplicated or out of order", code="invalid_response")
        next_value = response.get("next_cursor")
        next_continuation = None
        if next_value is not None:
            next_value = _bounded_text(next_value, MAX_CONTINUATION, "continuation")
            next_continuation = Continuation(
                token=next_value,
                operation=operation,
                module_sha256=selection.binary_sha256,
                page_size=page_size,
                snapshot=snapshot,
                module_id=selection.module_id,
                node_id=selection.node_id,
                run_id=selection.run_id,
                expected_snapshot=selection.snapshot,
                expected_content_identity=selection.summary.content_identity,
                expected_derived_snapshot=derived_snapshot,
            )
        return parsed, snapshot, derived_snapshot, summary, next_continuation

    def _parse_interpretation_item(
        self, value: Any, *, selection: Any, finding: bool
    ) -> Any:
        required = {
            "schema_version",
            "finding_id" if finding else "hypothesis_id",
            "run_id",
            "claim",
            "created_at",
            "source",
            "evidence_ids",
            "evidence_references",
            "reference_completeness",
            "source_content_identity",
        }
        if finding:
            required.add("severity")
        if not isinstance(value, dict) or set(value) != required:
            raise AnalystProtocolError("interpretation item has an unsafe or incomplete shape", code="invalid_response")
        try:
            item_bytes = len(
                json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
            )
        except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as error:
            raise AnalystProtocolError("interpretation item is not bounded JSON", code="invalid_response") from error
        if item_bytes > MAX_INTERPRETATION_ITEM_BYTES:
            raise AnalystProtocolError("interpretation item exceeds its byte bound", code="resource_limit")
        if not _is_int(value["schema_version"]) or value["schema_version"] != 1:
            raise AnalystProtocolError("interpretation schema version is unsupported", code="invalid_response")
        identifier = _interpretation_response_id(value["finding_id" if finding else "hypothesis_id"])
        run_id = _safe_identifier(value["run_id"], MAX_RUN_ID, "interpretation Run ID")
        if run_id != selection.run_id:
            raise AnalystProtocolError("interpretation belongs to another Run", code="invalid_response")
        claim = _bounded_text(value["claim"], MAX_INTERPRETATION_TEXT_BYTES, "interpretation claim")
        created_at = _bounded_text(value["created_at"], MAX_EVIDENCE_TEXT, "interpretation created_at")
        source = self._parse_derivation_source(value["source"])
        evidence_values = value["evidence_ids"]
        reference_values = value["evidence_references"]
        if not isinstance(evidence_values, list) or not isinstance(reference_values, list):
            raise AnalystProtocolError("interpretation citations are malformed", code="invalid_response")
        # Full bundle integrity requires supporting evidence even though the
        # local record-schema check alone does not enforce that minimum.
        if not 1 <= len(evidence_values) <= MAX_INTERPRETATION_CITATIONS or len(reference_values) != len(evidence_values):
            raise AnalystProtocolError("interpretation citation count is invalid", code="resource_limit")
        evidence_ids = tuple(_correlation_response_id(item) for item in evidence_values)
        if len(set(evidence_ids)) != len(evidence_ids):
            raise AnalystProtocolError("interpretation citation IDs are duplicated", code="invalid_response")
        references = tuple(
            self._parse_evidence_reference(reference, selection=selection)
            for reference in reference_values
        )
        if tuple(reference.evidence_id for reference in references) != evidence_ids:
            raise AnalystProtocolError("interpretation citations and references disagree", code="invalid_response")
        if value["reference_completeness"] != "complete":
            raise AnalystProtocolError("interpretation citation completeness is unsupported", code="invalid_response")
        raw_source_identity = value["source_content_identity"]
        source_identity = _content_identity(raw_source_identity)
        if raw_source_identity != source_identity:
            raise AnalystProtocolError("interpretation source identity is not canonical", code="invalid_response")
        if not source_identity.startswith("sha256:"):
            raise AnalystProtocolError("interpretation source identity is not canonical", code="invalid_response")
        if finding:
            severity = value["severity"]
            if not isinstance(severity, str) or severity not in {
                "unspecified",
                "informational",
                "low",
                "medium",
                "high",
                "critical",
            }:
                raise AnalystProtocolError("Finding severity is unsupported", code="invalid_response")
            return FindingItem(
                schema_version=1,
                finding_id=identifier,
                run_id=run_id,
                claim=claim,
                severity=severity,
                created_at=created_at,
                source=source,
                evidence_ids=evidence_ids,
                evidence_references=references,
                reference_completeness="complete",
                source_content_identity=source_identity,
            )
        return HypothesisItem(
            schema_version=1,
            hypothesis_id=identifier,
            run_id=run_id,
            claim=claim,
            created_at=created_at,
            source=source,
            evidence_ids=evidence_ids,
            evidence_references=references,
            reference_completeness="complete",
            source_content_identity=source_identity,
        )

    @staticmethod
    def _parse_derivation_source(value: Any) -> AnalystDerivationSource:
        if not isinstance(value, dict) or not isinstance(value.get("kind"), str):
            raise AnalystProtocolError("interpretation source is malformed", code="invalid_response")
        kind = value["kind"]
        fields = {
            "analyst": {"kind", "identifier"},
            "deterministic_rule": {"kind", "rule_id", "rule_version"},
            "heuristic": {"kind", "heuristic_id", "heuristic_version"},
            "ai": {"kind", "provider", "model"},
        }.get(kind)
        if fields is None or set(value) != fields:
            raise AnalystProtocolError("interpretation source has an unknown closed type", code="invalid_response")
        strings = {
            field: _bounded_text(value[field], MAX_EVIDENCE_TEXT, "derivation source %s" % field)
            for field in fields
            if field != "kind"
        }
        return AnalystDerivationSource(kind=kind, **strings)

    def _parse_evidence_reference(self, value: Any, *, selection: Any) -> AnalystEvidenceReference:
        required = {"evidence_id", "kind", "resolution", "evidence_items", "verified_mappings"}
        if not isinstance(value, dict) or set(value) != required:
            raise AnalystProtocolError("evidence reference has an unsafe or incomplete shape", code="invalid_response")
        evidence_id = _correlation_response_id(value["evidence_id"])
        kind = value["kind"]
        resolution = value["resolution"]
        if not isinstance(kind, str) or kind not in {"runtime_evidence", "mapping_evidence"}:
            raise AnalystProtocolError("evidence reference kind is unsupported", code="invalid_response")
        if not isinstance(resolution, str) or resolution not in {"projected", "validated_only"}:
            raise AnalystProtocolError("evidence reference resolution is unsupported", code="invalid_response")
        evidence_values = value["evidence_items"]
        mapping_values = value["verified_mappings"]
        if not isinstance(evidence_values, list) or not isinstance(mapping_values, list):
            raise AnalystProtocolError("evidence reference projections are malformed", code="invalid_response")
        if len(evidence_values) > 256 or len(mapping_values) > 256:
            raise AnalystProtocolError("evidence reference projection exceeds its bound", code="resource_limit")
        evidence_items = tuple(self._parse_evidence_item(item) for item in evidence_values)
        if any(item.evidence_id != evidence_id for item in evidence_items):
            raise AnalystProtocolError("runtime evidence summary cites another ID", code="identity_mismatch")
        verified_mappings = tuple(
            self._parse_verified_mapping(item, selection) for item in mapping_values
        )
        if any(item.mapping_evidence_id != evidence_id for item in verified_mappings):
            raise AnalystProtocolError("mapping summary cites another ID", code="identity_mismatch")
        if kind == "runtime_evidence" and verified_mappings:
            raise AnalystProtocolError("runtime evidence included mapping summaries", code="invalid_response")
        if kind == "mapping_evidence" and evidence_items:
            raise AnalystProtocolError("mapping evidence included runtime summaries", code="invalid_response")
        if resolution == "projected" and not (evidence_items or verified_mappings):
            raise AnalystProtocolError("projected reference omitted its metadata", code="invalid_response")
        if resolution == "validated_only" and (evidence_items or verified_mappings):
            raise AnalystProtocolError("validated-only reference included metadata", code="invalid_response")
        return AnalystEvidenceReference(
            evidence_id=evidence_id,
            kind=kind,
            resolution=resolution,
            evidence_items=evidence_items,
            verified_mappings=verified_mappings,
        )

    @staticmethod
    def _validate_correlation_continuation(
        continuation: Continuation,
        *,
        selection: Any,
        page_size: int,
        evidence_ids_sha256: str,
        expected_content_identity: Optional[str],
    ) -> None:
        if not isinstance(continuation, Continuation):
            raise InvalidContinuation("invalid_cursor", "invalid correlation continuation object")
        if (
            continuation.operation != ANALYST_CORRELATIONS_FOR_EVIDENCE_OPERATION
            or continuation.module_sha256 != selection.binary_sha256
            or continuation.module_id != selection.module_id
            or continuation.node_id != selection.node_id
            or continuation.run_id != selection.run_id
            or continuation.snapshot != selection.snapshot
            or continuation.expected_snapshot != selection.snapshot
            or continuation.expected_content_identity != expected_content_identity
            or continuation.page_size != page_size
            or continuation.evidence_ids_sha256 != evidence_ids_sha256
            or continuation.expected_derived_snapshot is None
            or continuation.rva_query is not None
        ):
            raise InvalidContinuation("invalid_cursor", "correlation continuation does not match its selection/query")
        if not continuation.token or len(continuation.token) > MAX_CONTINUATION:
            raise InvalidContinuation("continuation_limit", "correlation continuation exceeds its bound")

    def _parse_correlation_page(
        self,
        response: Mapping[str, Any],
        *,
        selection: Any,
        evidence_ids: Tuple[str, ...],
        evidence_ids_sha256: str,
        page_size: int,
        request_continuation: Optional[Continuation],
    ) -> CorrelationPage:
        if response.get("module_sha256") != selection.binary_sha256:
            raise AnalystProtocolError("correlation response module identity changed", code="invalid_response")
        if response.get("module_id") != selection.module_id:
            raise AnalystProtocolError("correlation response module ID changed", code="invalid_response")
        snapshot = _snapshot(response.get("snapshot"))
        if snapshot != selection.snapshot:
            raise SnapshotStale("snapshot_stale", "Hub changed the selected Run correlation snapshot")
        if request_continuation is not None and snapshot != request_continuation.snapshot:
            raise SnapshotStale("snapshot_stale", "Hub changed the correlation continuation snapshot")
        summary_value = response.get("summary")
        if not isinstance(summary_value, dict):
            raise AnalystProtocolError("correlation response omitted its Run summary", code="invalid_response")
        summary = self._parse_summary(summary_value, run_only=True)
        if summary._comparison_projection() != selection.summary._comparison_projection():
            raise AnalystProtocolError("correlation response Run context changed", code="invalid_response")

        raw_derived_snapshot = response.get("derived_snapshot")
        derived_snapshot = _snapshot(raw_derived_snapshot)
        if raw_derived_snapshot != derived_snapshot:
            raise AnalystProtocolError("correlation derived snapshot is not canonical", code="invalid_response")
        if request_continuation is not None and derived_snapshot != request_continuation.expected_derived_snapshot:
            raise SnapshotStale("snapshot_stale", "Hub changed the derived correlation snapshot")

        values = response.get("correlation_items")
        if not isinstance(values, list):
            raise AnalystProtocolError("correlation response omitted correlation_items", code="invalid_response")
        if len(values) > page_size or len(values) > MAX_PAGE_ITEMS:
            raise AnalystProtocolError("correlation response exceeds its page bound", code="resource_limit")
        requested_ids = frozenset(evidence_ids)
        items = tuple(self._parse_correlation_item(value, selection, requested_ids) for value in values)
        for previous, current in zip(items, items[1:]):
            if current.correlation_id <= previous.correlation_id:
                raise AnalystProtocolError("correlation page is duplicated or out of order", code="invalid_response")

        next_value = response.get("next_cursor")
        next_continuation = None
        if next_value is not None:
            next_value = _bounded_text(next_value, MAX_CONTINUATION, "continuation")
            next_continuation = Continuation(
                token=next_value,
                operation=ANALYST_CORRELATIONS_FOR_EVIDENCE_OPERATION,
                module_sha256=selection.binary_sha256,
                page_size=page_size,
                snapshot=snapshot,
                module_id=selection.module_id,
                node_id=selection.node_id,
                run_id=selection.run_id,
                expected_snapshot=selection.snapshot,
                expected_content_identity=selection.summary.content_identity if selection.committed else None,
                evidence_ids_sha256=evidence_ids_sha256,
                expected_derived_snapshot=derived_snapshot,
            )
        return CorrelationPage(
            items=items,
            snapshot=snapshot,
            derived_snapshot=derived_snapshot,
            summary=summary,
            evidence_ids_sha256=evidence_ids_sha256,
            next_continuation=next_continuation,
        )

    def _parse_correlation_item(
        self,
        value: Any,
        selection: Any,
        requested_ids: frozenset[str],
    ) -> AnalystCorrelation:
        if not isinstance(value, dict):
            raise AnalystProtocolError("correlation item is malformed", code="invalid_response")
        _reject_sensitive_correlation_fields(value)
        required = {
            "schema_version",
            "correlation_id",
            "run_id",
            "relationship",
            "from",
            "to",
            "method",
            "source",
            "evidence_ids",
        }
        if not required.issubset(value):
            raise AnalystProtocolError("correlation item omitted required fields", code="invalid_response")
        schema_version = value["schema_version"]
        if not _is_int(schema_version) or schema_version != 1:
            raise AnalystProtocolError("correlation schema version is unsupported", code="invalid_response")
        correlation_id = _safe_correlation_identifier(
            value["correlation_id"], "correlation ID", limit=MAX_CORRELATION_ENTITY_ID_BYTES
        )
        run_id = _safe_identifier(value["run_id"], MAX_RUN_ID, "correlation Run ID")
        if run_id != selection.run_id:
            raise AnalystProtocolError("correlation belongs to another Run", code="invalid_response")
        relationship = _bounded_text(value["relationship"], 128, "relationship")
        if not relationship[0].islower() or any(
            not (character.isascii() and (character.islower() or character.isdigit() or character == "_"))
            for character in relationship
        ):
            raise AnalystProtocolError("correlation relationship is unsafe", code="invalid_response")
        if value["method"] != "deterministic":
            raise AnalystProtocolError("correlation method is not deterministic", code="invalid_response")
        source_value = value["source"]
        if not isinstance(source_value, dict) or not {"kind", "rule_id", "rule_version"}.issubset(source_value):
            raise AnalystProtocolError("correlation derivation source is malformed", code="invalid_response")
        if source_value["kind"] != "deterministic_rule":
            raise AnalystProtocolError("correlation derivation source is not a deterministic rule", code="invalid_response")
        source = AnalystCorrelationSource(
            kind="deterministic_rule",
            rule_id=_safe_correlation_identifier(source_value["rule_id"], "correlation rule ID"),
            rule_version=_safe_correlation_identifier(source_value["rule_version"], "correlation rule version", limit=64),
        )
        evidence_values = value["evidence_ids"]
        if not isinstance(evidence_values, list) or not evidence_values or len(evidence_values) > MAX_CORRELATION_CITATIONS:
            raise AnalystProtocolError("correlation evidence citations are invalid", code="invalid_response")
        citations = tuple(_correlation_response_id(item) for item in evidence_values)
        citation_bytes = sum(len(item.encode("ascii")) for item in citations)
        if citation_bytes > MAX_CORRELATION_QUERY_BYTES or len(set(citations)) != len(citations):
            raise AnalystProtocolError("correlation evidence citations exceed their bound", code="invalid_response")
        if not requested_ids.intersection(citations):
            raise AnalystProtocolError("correlation does not cite a requested evidence ID", code="invalid_response")
        return AnalystCorrelation(
            schema_version=schema_version,
            correlation_id=correlation_id,
            run_id=run_id,
            relationship=relationship,
            from_endpoint=self._parse_correlation_endpoint(value["from"]),
            to_endpoint=self._parse_correlation_endpoint(value["to"]),
            method="deterministic",
            source=source,
            evidence_ids=citations,
        )

    @staticmethod
    def _parse_correlation_endpoint(value: Any) -> AnalystCorrelationEndpoint:
        if not isinstance(value, dict) or not {"kind", "id"}.issubset(value):
            raise AnalystProtocolError("correlation endpoint is malformed", code="invalid_response")
        kind = _safe_correlation_identifier(value["kind"], "graph endpoint kind", limit=64)
        if kind not in GRAPH_NODE_KINDS:
            raise AnalystProtocolError("correlation endpoint kind is unsupported", code="invalid_response")
        endpoint_id = _safe_correlation_identifier(
            value["id"], "graph endpoint ID", limit=MAX_CORRELATION_ENTITY_ID_BYTES
        )
        module_id = value.get("module_id")
        if module_id is not None:
            module_id = _bounded_text(module_id, 71, "endpoint module ID")
            if not module_id.startswith("sha256:"):
                raise AnalystProtocolError("correlation endpoint module ID is not canonical", code="invalid_response")
            module_digest = _canonical_sha256(module_id[7:], "endpoint module ID digest")
            if module_id != "sha256:" + module_digest:
                raise AnalystProtocolError("correlation endpoint module ID is not canonical", code="invalid_response")
        module_sha256 = value.get("module_sha256")
        if module_sha256 is not None:
            module_sha256 = _canonical_sha256(module_sha256, "endpoint module SHA-256")
            if value["module_sha256"] != module_sha256:
                raise AnalystProtocolError("correlation endpoint module SHA is not canonical", code="invalid_response")
        if module_id is not None and module_sha256 is not None and module_id != "sha256:" + module_sha256:
            raise AnalystProtocolError("correlation endpoint module facts disagree", code="invalid_response")
        raw_rva = value.get("rva")
        rva = None
        if raw_rva is not None:
            rva = _hex_address(raw_rva, "endpoint RVA")
            if raw_rva != rva or (module_id is None and module_sha256 is None):
                raise AnalystProtocolError("correlation endpoint RVA has no canonical module binding", code="invalid_response")
        if kind == "module" and module_id is not None and endpoint_id != module_id:
            raise AnalystProtocolError("module endpoint identity disagrees with its module ID", code="invalid_response")
        if kind == "module" and endpoint_id.startswith("sha256:"):
            endpoint_digest = _canonical_sha256(endpoint_id[7:], "module endpoint digest")
            if endpoint_id != "sha256:" + endpoint_digest:
                raise AnalystProtocolError("module endpoint identity is not canonical", code="invalid_response")
            if module_sha256 is not None and module_sha256 != endpoint_digest:
                raise AnalystProtocolError("module endpoint facts disagree", code="invalid_response")
        return AnalystCorrelationEndpoint(
            kind=kind,
            id=endpoint_id,
            module_id=module_id,
            module_sha256=module_sha256,
            rva=rva,
        )

    @staticmethod
    def _validate_evidence_continuation(
        continuation: Continuation,
        *,
        selection: Any,
        rva_query: EvidenceRvaQuery,
        page_size: int,
        expected_content_identity: Optional[str],
        evidence_filters: Optional[EvidenceFilters],
    ) -> None:
        if not isinstance(continuation, Continuation):
            raise InvalidContinuation("invalid_cursor", "invalid evidence continuation object")
        if (
            continuation.operation != ANALYST_EVIDENCE_BY_RVA_OPERATION
            or continuation.module_sha256 != selection.binary_sha256
            or continuation.module_id != selection.module_id
            or continuation.node_id != selection.node_id
            or continuation.run_id != selection.run_id
            or continuation.expected_snapshot != selection.snapshot
            or continuation.expected_content_identity != expected_content_identity
            or continuation.page_size != page_size
            or continuation.rva_query != rva_query
            or continuation.evidence_filters != evidence_filters
        ):
            raise InvalidContinuation("invalid_cursor", "evidence continuation does not match its selection")
        if not continuation.token or len(continuation.token) > MAX_CONTINUATION:
            raise InvalidContinuation("continuation_limit", "evidence continuation exceeds its bound")

    def _parse_evidence_page(
        self,
        response: Mapping[str, Any],
        *,
        selection: Any,
        rva_query: EvidenceRvaQuery,
        page_size: int,
        request_continuation: Optional[Continuation],
        evidence_filters: Optional[EvidenceFilters],
    ) -> EvidencePage:
        summary_value = response.get("summary")
        if not isinstance(summary_value, dict):
            raise AnalystProtocolError("evidence response omitted its Run summary", code="invalid_response")
        summary = self._parse_summary(summary_value, run_only=True)
        if summary._comparison_projection() != selection.summary._comparison_projection():
            raise AnalystProtocolError("evidence response Run context changed", code="invalid_response")
        if response.get("module_sha256") != selection.binary_sha256:
            raise AnalystProtocolError("evidence response module identity changed", code="invalid_response")
        if response.get("module_id") != selection.module_id:
            raise AnalystProtocolError("evidence response module ID changed", code="invalid_response")
        snapshot = _snapshot(response.get("snapshot"))
        if snapshot != selection.snapshot:
            raise SnapshotStale("snapshot_stale", "Hub changed the selected Run snapshot")
        if request_continuation is not None and snapshot != request_continuation.snapshot:
            raise SnapshotStale("snapshot_stale", "Hub changed the evidence continuation snapshot")
        values = response.get("evidence_items")
        if not isinstance(values, list):
            raise AnalystProtocolError("evidence response omitted evidence_items", code="invalid_response")
        if len(values) > page_size or len(values) > MAX_EVIDENCE_ITEMS:
            raise AnalystProtocolError("evidence response exceeds its page bound", code="resource_limit")
        items = tuple(self._parse_evidence_item(value, selection, rva_query) for value in values)
        if evidence_filters is not None and any(
            (evidence_filters.record_kind is not None and item.record_kind != evidence_filters.record_kind)
            or (evidence_filters.process_id is not None and item.process_id != evidence_filters.process_id)
            or (evidence_filters.thread_id is not None and item.thread_id != evidence_filters.thread_id)
            for item in items
        ):
            raise AnalystProtocolError("Hub returned evidence outside the requested filters", code="invalid_response")
        for previous, current in zip(items, items[1:]):
            if current.append_index < previous.append_index:
                raise AnalystProtocolError("evidence response is not in append order", code="invalid_response")
            if current.append_index == previous.append_index and not (
                previous.relation == "resolver_boundary" and current.relation == "resolved_target"
            ):
                raise AnalystProtocolError("evidence response has an invalid same-record relation order", code="invalid_response")
            if current.append_index == previous.append_index and (
                current.sequence,
                current.observed_at,
                current.event_id,
                current.evidence_id,
                current.record_kind,
                current.source,
                current.process_id,
                current.thread_id,
            ) != (
                previous.sequence,
                previous.observed_at,
                previous.event_id,
                previous.evidence_id,
                previous.record_kind,
                previous.source,
                previous.process_id,
                previous.thread_id,
            ):
                raise AnalystProtocolError("same-record evidence projections disagree", code="invalid_response")
        next_value = response.get("next_cursor")
        next_continuation = None
        if next_value is not None:
            next_value = _bounded_text(next_value, MAX_CONTINUATION, "continuation")
            next_continuation = Continuation(
                token=next_value,
                operation=ANALYST_EVIDENCE_BY_RVA_OPERATION,
                module_sha256=selection.binary_sha256,
                page_size=page_size,
                snapshot=snapshot,
                module_id=selection.module_id,
                node_id=selection.node_id,
                run_id=selection.run_id,
                expected_snapshot=selection.snapshot,
                expected_content_identity=selection.summary.content_identity if selection.committed else None,
                rva_query=rva_query,
                evidence_filters=evidence_filters,
            )
        return EvidencePage(
            items=items,
            snapshot=snapshot,
            summary=summary,
            next_continuation=next_continuation,
            evidence_filters=evidence_filters,
        )

    def _parse_evidence_item(
        self,
        value: Any,
        selection: Any = None,
        rva_query: Optional[EvidenceRvaQuery] = None,
    ) -> AnalystEvidenceItem:
        if not isinstance(value, dict):
            raise AnalystProtocolError("evidence item is malformed", code="invalid_response")
        required = {
            "append_index",
            "sequence",
            "observed_at",
            "event_id",
            "evidence_id",
            "record_kind",
            "relation",
            "source",
            "module_id",
            "module_sha256",
            "runtime_address",
            "rva",
        }
        if not required.issubset(value) or set(value) - required - {"process_id", "thread_id"}:
            raise AnalystProtocolError("evidence item omitted required fields", code="invalid_response")
        numeric = {}
        for name in ("append_index", "sequence"):
            raw = value[name]
            upper_bound = 100_000 if name == "append_index" else MAX_U64
            if not _is_int(raw) or raw == 0 and name == "sequence" or raw < 0 or raw > upper_bound:
                raise AnalystProtocolError("evidence item %s is invalid" % name, code="invalid_response")
            numeric[name] = raw
        for name in ("process_id", "thread_id"):
            raw = value.get(name)
            if raw is not None and (not _is_int(raw) or raw < 0 or raw > MAX_U64):
                raise AnalystProtocolError("evidence item %s is invalid" % name, code="invalid_response")
        observed_at = _bounded_text(value["observed_at"], MAX_EVIDENCE_TEXT, "observed_at")
        event_id = _bounded_text(value["event_id"], MAX_EVIDENCE_ID, "event ID")
        evidence_id = _bounded_text(value["evidence_id"], MAX_EVIDENCE_ID, "evidence ID")
        record_kind = _bounded_text(value["record_kind"], MAX_EVIDENCE_TEXT, "record kind")
        relation = _bounded_text(value["relation"], MAX_EVIDENCE_TEXT, "evidence relation")
        if record_kind not in EVIDENCE_RECORD_KINDS or relation not in EVIDENCE_RELATIONS:
            raise AnalystProtocolError("evidence item has an unknown closed type", code="invalid_response")
        source_value = value["source"]
        if not isinstance(source_value, dict) or set(source_value) != {"backend", "agent_version", "protocol_version"}:
            raise AnalystProtocolError("evidence item source is malformed", code="invalid_response")
        backend = _bounded_text(source_value["backend"], MAX_EVIDENCE_TEXT, "source backend")
        agent_version = _bounded_text(source_value["agent_version"], MAX_EVIDENCE_TEXT, "source agent version")
        protocol_version = source_value["protocol_version"]
        if not _is_int(protocol_version) or protocol_version not in {1, 2}:
            raise AnalystProtocolError("evidence item source protocol is invalid", code="invalid_response")
        module_sha256 = _canonical_sha256(value["module_sha256"], "evidence module SHA-256")
        module_id = _bounded_text(value["module_id"], 71, "evidence module ID")
        if module_id != "sha256:" + module_sha256:
            raise AnalystProtocolError("evidence item module identity is inconsistent", code="identity_mismatch")
        if selection is not None and (
            module_sha256 != selection.binary_sha256 or module_id != selection.module_id
        ):
            raise AnalystProtocolError("evidence item module identity changed", code="identity_mismatch")
        runtime_address = _hex_address(value["runtime_address"], "runtime address")
        rva = _hex_address(value["rva"], "RVA")
        rva_value = int(rva[2:], 16)
        if isinstance(rva_query, EvidencePointQuery):
            valid_query = rva_value == rva_query.rva
        elif isinstance(rva_query, EvidenceRangeQuery):
            valid_query = rva_query.start_rva <= rva_value < rva_query.end_rva_exclusive
        else:
            valid_query = True
        if not valid_query:
            raise AnalystProtocolError("evidence item lies outside its RVA query", code="invalid_response")
        relation_by_kind = {
            "observation": {"observation_location"},
            "memory_observation": {"function_boundary"},
            "call_enter": {"function_boundary"},
            "call_return": {"function_boundary"},
            "dynamic_resolution_observation": {"resolver_boundary", "resolved_target"},
            "permission_transition_observation": {"runtime_boundary"},
            "file_activity_observation": {"runtime_boundary"},
            "registry_write_observation": {"runtime_boundary"},
            "network_activity_observation": {"runtime_boundary"},
            "process_activity_observation": {"runtime_boundary"},
        }
        if relation not in relation_by_kind[record_kind]:
            raise AnalystProtocolError("evidence relation has the wrong record kind", code="invalid_response")
        return AnalystEvidenceItem(
            append_index=numeric["append_index"],
            sequence=numeric["sequence"],
            observed_at=observed_at,
            event_id=event_id,
            evidence_id=evidence_id,
            record_kind=record_kind,
            relation=relation,
            module_id=module_id,
            module_sha256=module_sha256,
            runtime_address=runtime_address,
            rva=rva,
            source=AnalystEvidenceSource(backend, agent_version, protocol_version),
            process_id=value.get("process_id"),
            thread_id=value.get("thread_id"),
        )

    @staticmethod
    def _validate_page_size(page_size: int) -> None:
        if not isinstance(page_size, int) or isinstance(page_size, bool) or not 1 <= page_size <= MAX_PAGE_ITEMS:
            raise AnalystClientError("page size is outside the bounded range", code="page_size_limit")

    def _query(self, operation: str, **fields: Any) -> Dict[str, Any]:
        with self._operation_slot():
            return self._query_unlocked(operation, **fields)

    def _perform_query(self, operation: str, **fields: Any) -> Dict[str, Any]:
        with self._operation_slot():
            self._handshake_unlocked()
            return self._query_unlocked(operation, **fields)

    def _query_unlocked(self, operation: str, **fields: Any) -> Dict[str, Any]:
        request: Dict[str, Any] = {
            "version": ANALYST_QUERY_PROTOCOL_VERSION,
            "role": ANALYST_ROLE,
            "operation": operation,
            "client_name": "traceweaver-python-client",
        }
        request.update({key: value for key, value in fields.items() if value is not None})
        metadata = sum(_metadata_value_bytes(value) for value in request.values())
        if metadata > MAX_METADATA:
            raise AnalystClientError("query metadata exceeds its bounded limit", code="metadata_limit")
        return self._parse_query_response(
            self._exchange_unlocked(request, operation, MAX_REQUEST_FRAME), operation
        )

    @contextmanager
    def _operation_slot(self) -> Iterator[None]:
        if not self._inflight.acquire(timeout=self._timeout):
            raise AnalystTimeout("analyst client connection limit is busy", code="timeout")
        try:
            yield
        finally:
            self._inflight.release()

    def _exchange_unlocked(
        self, request: Mapping[str, Any], operation: str, request_limit: int
    ) -> Dict[str, Any]:
        if not self._socket_path.is_absolute():
            raise PathSecurityError("analyst socket path must be absolute", code="unsafe_path")
        _validate_socket_path(self._socket_path)
        payload = _encode_json(request, request_limit)
        deadline = time.monotonic() + self._timeout
        stream: Optional[socket.socket] = None
        try:
            stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            stream.settimeout(_remaining(deadline))
            stream.connect(str(self._socket_path))
            self._check_peer(stream)
            self._send_frame(stream, payload, deadline)
            response_payload = self._read_frame(stream, MAX_RESPONSE_FRAME, deadline)
            response = _decode_json(response_payload)
            stream.settimeout(_remaining(deadline))
            trailing = stream.recv(1)
            if trailing:
                raise AnalystProtocolError("analyst connection contained trailing data", code="invalid_response")
            return response
        except AnalystClientError:
            raise
        except socket.timeout as error:
            raise AnalystTimeout("analyst exchange timed out", code="timeout") from error
        except ConnectionRefusedError as error:
            raise AnalystClientError("analyst socket refused the connection", code="socket_refused") from error
        except FileNotFoundError as error:
            raise AnalystClientError("analyst socket disappeared", code="socket_missing") from error
        except OSError as error:
            raise AnalystClientError("analyst Unix connection failed", code="transport_error") from error
        finally:
            if stream is not None:
                stream.close()

    @staticmethod
    def _check_peer(stream: socket.socket) -> None:
        if not hasattr(socket, "SO_PEERCRED") or not isinstance(getattr(socket, "SO_PEERCRED"), int):
            raise UnsupportedPlatformError("SO_PEERCRED is required for analyst authentication", code="unsupported_platform")
        try:
            raw = stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _, uid, _ = struct.unpack("3i", raw)
        except (OSError, struct.error) as error:
            raise PathSecurityError("cannot verify analyst peer UID", code="peer_error") from error
        if uid != os.geteuid():
            raise PathSecurityError("analyst peer UID is not the effective UID", code="peer_denied")

    @staticmethod
    def _send_frame(stream: socket.socket, payload: bytes, deadline: float) -> None:
        frame = struct.pack("!I", len(payload)) + payload
        offset = 0
        while offset < len(frame):
            stream.settimeout(_remaining(deadline))
            try:
                written = stream.send(frame[offset:])
            except socket.timeout as error:
                raise AnalystTimeout("analyst request timed out", code="timeout") from error
            if written <= 0:
                raise AnalystProtocolError("analyst connection closed while sending", code="transport_error")
            offset += written

    @staticmethod
    def _read_frame(stream: socket.socket, limit: int, deadline: float) -> bytes:
        header = TraceWeaverAnalystClient._read_exact(stream, 4, deadline)
        length = struct.unpack("!I", header)[0]
        if length == 0 or length > limit:
            raise AnalystProtocolError("analyst response frame exceeds its bound", code="resource_limit")
        return TraceWeaverAnalystClient._read_exact(stream, length, deadline)

    @staticmethod
    def _read_exact(stream: socket.socket, length: int, deadline: float) -> bytes:
        result = bytearray()
        while len(result) < length:
            stream.settimeout(_remaining(deadline))
            try:
                chunk = stream.recv(length - len(result))
            except socket.timeout as error:
                raise AnalystTimeout("analyst response timed out", code="timeout") from error
            if not chunk:
                raise AnalystProtocolError("analyst connection closed mid-frame", code="transport_error")
            result.extend(chunk)
        return bytes(result)

    def _parse_handshake(self, response: Mapping[str, Any]) -> AnalystHandshake:
        allowed = {"version", "role", "operation", "hub_id", "product_version", "accepted", "error", "budgets"}
        if set(response) != allowed:
            raise AnalystProtocolError("v1 handshake response schema changed", code="invalid_response")
        if (
            not _is_int(response.get("version"))
            or response.get("version") != ANALYST_PROTOCOL_VERSION
            or response.get("role") != ANALYST_ROLE
        ):
            raise AnalystProtocolError("v1 handshake identity mismatch", code="unsupported_version")
        if response.get("operation") != ANALYST_HANDSHAKE_OPERATION:
            raise AnalystProtocolError("v1 handshake operation mismatch", code="invalid_response")
        if response.get("accepted") is not True:
            _raise_wire_error(response.get("error"), "Hub rejected the analyst handshake")
        if response.get("error") is not None:
            raise AnalystProtocolError("accepted handshake included an error", code="invalid_response")
        hub_id = _bounded_text(response.get("hub_id"), MAX_HUB_ID, "Hub ID")
        if hub_id != self._expected_hub_id:
            raise AnalystProtocolError("Hub identity does not match the configured Hub", code="invalid_response")
        product_version = _bounded_text(response.get("product_version"), MAX_PRODUCT_VERSION, "product version")
        budgets = self._parse_budgets(response.get("budgets"))
        return AnalystHandshake(
            version=ANALYST_PROTOCOL_VERSION,
            role=ANALYST_ROLE,
            hub_id=hub_id,
            product_version=product_version,
            budgets=budgets,
        )

    @staticmethod
    def _parse_budgets(value: Any) -> AnalystBudgets:
        if not isinstance(value, dict):
            raise AnalystProtocolError("handshake omitted budgets", code="invalid_response")
        required = {
            "max_request_frame_bytes",
            "max_response_frame_bytes",
            "max_metadata_bytes",
            "max_diagnostic_bytes",
            "max_filter_bytes",
            "max_continuation_bytes",
            "default_page_items",
            "max_page_items",
            "max_connections",
            "max_requests_per_connection",
            "deadline_seconds",
            "continuation",
        }
        if set(value) != required:
            raise AnalystProtocolError("handshake budgets changed", code="invalid_response")
        expected = {
            "max_request_frame_bytes": MAX_REQUEST_FRAME,
            "max_response_frame_bytes": MAX_RESPONSE_FRAME,
            "max_metadata_bytes": MAX_METADATA,
            "max_diagnostic_bytes": MAX_DIAGNOSTIC,
            "max_filter_bytes": MAX_FILTER,
            "max_continuation_bytes": MAX_CONTINUATION,
            "default_page_items": DEFAULT_PAGE_ITEMS,
            "max_page_items": MAX_PAGE_ITEMS,
            "max_connections": 16,
            "max_requests_per_connection": 1,
            "deadline_seconds": 8,
        }
        if any(not _is_int(value.get(key)) or value.get(key) != expected_value for key, expected_value in expected.items()):
            raise AnalystProtocolError("handshake advertised unsupported budgets", code="invalid_response")
        if value.get("continuation") != "unsupported":
            raise AnalystProtocolError("v1 handshake changed continuation semantics", code="invalid_response")
        return AnalystBudgets(**{key: value[key] for key in required})

    def _parse_query_response(self, response: Mapping[str, Any], operation: str) -> Mapping[str, Any]:
        required = {"version", "role", "operation", "hub_id", "accepted"}
        if not required.issubset(response):
            raise AnalystProtocolError("query response omitted required identity", code="invalid_response")
        if (
            not _is_int(response.get("version"))
            or response.get("version") != ANALYST_QUERY_PROTOCOL_VERSION
            or response.get("role") != ANALYST_ROLE
        ):
            raise AnalystProtocolError("query response identity mismatch", code="invalid_response")
        if response.get("operation") != operation or response.get("hub_id") != self._expected_hub_id:
            raise AnalystProtocolError("query response identity mismatch", code="invalid_response")
        if not isinstance(response.get("accepted"), bool):
            raise AnalystProtocolError("query response accepted flag is invalid", code="invalid_response")
        if not response["accepted"]:
            _raise_wire_error(response.get("error"), "Hub rejected the analyst query")
        if response.get("error") is not None:
            raise AnalystProtocolError("accepted query response included an error", code="invalid_response")
        if response.get("module_sha256") is not None:
            _canonical_sha256(response["module_sha256"])
        _snapshot(response.get("snapshot"))
        if operation in {ANALYST_GET_RUN_SUMMARY_OPERATION, ANALYST_RUN_SUMMARY_OPERATION} and response.get(
            "module_sha256"
        ) is not None:
            raise AnalystProtocolError("Run-only response included a module filter", code="invalid_response")
        required_payload = {
            ANALYST_FIND_MODULES_OPERATION: "modules",
            ANALYST_MODULE_RUNS_OPERATION: "items",
            ANALYST_GET_RUN_SUMMARY_OPERATION: "summary",
            ANALYST_GET_RUN_CAPTURE_SUMMARY_OPERATION: "capture_summary",
            ANALYST_RUN_SUMMARY_OPERATION: "summary",
            ANALYST_EVIDENCE_BY_RVA_OPERATION: "evidence_items",
            ANALYST_CORRELATIONS_FOR_EVIDENCE_OPERATION: "correlation_items",
            ANALYST_VERIFIED_MAPPINGS_OPERATION: "verified_mapping_items",
            ANALYST_FINDINGS_FOR_RUN_OPERATION: "finding_items",
            ANALYST_HYPOTHESES_FOR_RUN_OPERATION: "hypothesis_items",
        }.get(operation)
        if required_payload is not None and required_payload not in response:
            raise AnalystProtocolError("query response omitted its operation payload", code="invalid_response")
        for name in (
            "modules",
            "items",
            "evidence_items",
            "verified_mapping_items",
            "finding_items",
            "hypothesis_items",
        ):
            if name in response and not isinstance(response[name], list):
                raise AnalystProtocolError("query response %s is not a list" % name, code="invalid_response")
        return response

    def _parse_module(self, value: Any) -> AnalystModule:
        if not isinstance(value, dict) or "sha256" not in value or "label" not in value:
            raise AnalystProtocolError("query response module is malformed", code="invalid_response")
        label = _display_label(value["label"])
        return AnalystModule(sha256=_canonical_sha256(value["sha256"]), label=label)

    @staticmethod
    def _list(response: Mapping[str, Any], name: str) -> list[Any]:
        value = response.get(name, [])
        if not isinstance(value, list) or len(value) > MAX_PAGE_ITEMS:
            raise AnalystProtocolError("query response %s exceeds its bound" % name, code="resource_limit")
        return value

    def _parse_summary(self, value: Any, *, run_only: bool = False) -> AnalystRunSummary:
        if not isinstance(value, dict):
            raise AnalystProtocolError("query response summary is malformed", code="invalid_response")
        required = {
            "node_id",
            "run_id",
            "created_at_unix",
            "accepted_evidence",
            "completed",
            "committed",
            "live",
            "observed_module_count",
        }
        if not required.issubset(value):
            raise AnalystProtocolError("query response summary omitted required fields", code="invalid_response")
        node_id = _safe_identifier(value["node_id"], MAX_HUB_ID, "node ID")
        run_id = _safe_identifier(value["run_id"], MAX_RUN_ID, "run ID")
        if not _is_int(value["created_at_unix"]) or not _is_int(value["observed_module_count"]):
            raise AnalystProtocolError("query response summary numeric field is invalid", code="invalid_response")
        if value["created_at_unix"] < 0 or value["created_at_unix"] > (1 << 63) - 1:
            raise AnalystProtocolError("query response timestamp is out of bounds", code="invalid_response")
        if value["observed_module_count"] < 0 or value["observed_module_count"] > 16 * 1024:
            raise AnalystProtocolError("query response summary count is out of bounds", code="resource_limit")
        booleans = ("accepted_evidence", "completed", "committed", "live")
        if any(not isinstance(value[name], bool) for name in booleans):
            raise AnalystProtocolError("query response summary boolean field is invalid", code="invalid_response")
        module_sha = value.get("module_sha256")
        if module_sha is not None:
            module_sha = _canonical_sha256(module_sha)
        module_label = value.get("module_label")
        if module_label is not None:
            module_label = _display_label(module_label)
        if run_only and (module_sha is not None or module_label is not None):
            raise AnalystProtocolError("Run-only summary included module projection", code="invalid_response")
        if not run_only and ((module_sha is None) != (module_label is None)):
            raise AnalystProtocolError("module summary omitted a matched identity", code="invalid_response")
        outcome = value.get("outcome")
        if outcome is not None and (
            not isinstance(outcome, str)
            or outcome not in {"succeeded", "failed", "cancelled", "interrupted"}
        ):
            raise AnalystProtocolError("query response outcome is invalid", code="invalid_response")
        final_sequence = value.get("final_sequence")
        if final_sequence is not None and (
            not _is_int(final_sequence) or final_sequence < 0 or final_sequence > (1 << 64) - 1
        ):
            raise AnalystProtocolError("query response final sequence is invalid", code="invalid_response")
        content_identity = value.get("content_identity")
        if content_identity is not None:
            content_identity = _content_identity(content_identity)
        if value["live"] and (value["completed"] or value["committed"] or outcome is not None):
            raise AnalystProtocolError("query response summary has contradictory live state", code="invalid_response")
        if value["completed"] and not value["committed"]:
            raise AnalystProtocolError("query response completed state is not committed", code="invalid_response")
        if value["completed"] and outcome != "succeeded":
            raise AnalystProtocolError("query response completed outcome is not succeeded", code="invalid_response")
        if value["committed"] and outcome is None:
            raise AnalystProtocolError("query response committed summary omitted outcome", code="invalid_response")
        if value["committed"] and content_identity is None:
            raise AnalystProtocolError("query response committed summary omitted content identity", code="invalid_response")
        if not value["committed"] and content_identity is not None:
            raise AnalystProtocolError("query response uncommitted summary included content identity", code="invalid_response")
        return AnalystRunSummary(
            node_id=node_id,
            run_id=run_id,
            module_sha256=module_sha,
            module_label=module_label,
            created_at_unix=value["created_at_unix"],
            outcome=outcome,
            accepted_evidence=value["accepted_evidence"],
            completed=value["completed"],
            committed=value["committed"],
            live=value["live"],
            final_sequence=final_sequence,
            content_identity=content_identity,
            observed_module_count=value["observed_module_count"],
        )

    def _parse_capture_summary(
        self,
        value: Any,
        *,
        selection: Any,
        summary: AnalystRunSummary,
        snapshot: str,
    ) -> AnalystCaptureSummary:
        try:
            encoded = json.dumps(
                value,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            ).encode("utf-8", "strict")
        except (TypeError, ValueError, UnicodeError, RecursionError) as error:
            raise AnalystProtocolError("capture summary is not bounded JSON", code="invalid_response") from error
        if len(encoded) > MAX_CAPTURE_SUMMARY_BYTES:
            raise AnalystProtocolError("capture summary exceeds its byte bound", code="resource_limit")
        required = {
            "schema_version",
            "node_id",
            "run_id",
            "module_sha256",
            "module_id",
            "snapshot",
            "content_identity",
            "assignment_fingerprint",
            "plan_source",
            "plan_available",
            "plan_unavailable_reason",
            "plan_sha256",
            "requested_capabilities",
            "declaration_snapshot_available",
            "declared_capture_capabilities",
            "declared_environment_capabilities",
            "features",
            "requested_limits",
            "effective_limits",
            "budget_profile",
            "limits_reduced",
            "adapter_kind",
            "adapter_version",
            "collector_version",
            "collector_sha256",
            "runtime_version",
            "node_platform",
            "node_architecture",
            "target_platform",
            "target_architecture",
            "target_sha256",
            "target_mode",
            "layers",
            "reasons",
            "sensor_activation_configurable",
            "runtime_hook_readiness_established",
            "execution_ready",
        }
        raw = _capture_object(value, "object", required=required)
        if not _is_int(raw["schema_version"]) or raw["schema_version"] != 1:
            raise AnalystProtocolError("capture summary schema version is unsupported", code="invalid_response")

        node_id = _safe_identifier(raw["node_id"], MAX_HUB_ID, "capture summary Node ID")
        run_id = _safe_identifier(raw["run_id"], MAX_RUN_ID, "capture summary Run ID")
        module_sha256 = _capture_digest(raw["module_sha256"], "module SHA-256", canonical=True)
        module_id = _bounded_text(raw["module_id"], 71, "module identity")
        response_snapshot = _snapshot(raw["snapshot"])
        assignment_fingerprint = _capture_digest(
            raw["assignment_fingerprint"], "assignment fingerprint", canonical=True
        )
        content_identity = raw["content_identity"]
        if content_identity is not None:
            if not isinstance(content_identity, str) or not content_identity.startswith("sha256:"):
                raise AnalystProtocolError("capture summary content identity is not canonical", code="invalid_response")
            content_identity = _content_identity(content_identity)
            if content_identity != raw["content_identity"]:
                raise AnalystProtocolError("capture summary content identity is not canonical", code="invalid_response")
        if (
            node_id != selection.node_id
            or run_id != selection.run_id
            or module_sha256 != selection.binary_sha256
            or module_id != selection.module_id
            or response_snapshot != snapshot
            or summary.node_id != selection.node_id
            or summary.run_id != selection.run_id
            or summary.content_identity != selection.summary.content_identity
            or content_identity != summary.content_identity
        ):
            raise AnalystProtocolError("capture summary changed its selected Hub/Run/module context", code="identity_mismatch")

        plan_source = _capture_enum(
            raw["plan_source"], ("accepted_run_plan", "legacy_unavailable"), "plan source"
        )
        plan_available = raw["plan_available"]
        declaration_snapshot_available = raw["declaration_snapshot_available"]
        if not isinstance(plan_available, bool) or not isinstance(declaration_snapshot_available, bool):
            raise AnalystProtocolError("capture summary availability flags are invalid", code="invalid_response")

        def parse_declarations(name: str) -> Tuple[AnalystCapabilityDeclaration, ...]:
            values = raw[name]
            if not isinstance(values, list) or len(values) > MAX_CAPTURE_DECLARATIONS:
                raise AnalystProtocolError("capture summary %s exceeds its bound" % name, code="resource_limit")
            declarations = []
            names = set()
            for item in values:
                item = _capture_object(
                    item,
                    "declaration",
                    required={"name", "status"},
                )
                cap_name = _capture_name(item["name"], MAX_CAPTURE_DECLARATION_NAME_BYTES, "declaration name")
                status = _capture_enum(
                    item["status"], ("available", "unavailable", "unsupported"), "declaration status"
                )
                if cap_name in names:
                    raise AnalystProtocolError("capture summary repeats a declaration", code="invalid_response")
                names.add(cap_name)
                declarations.append(AnalystCapabilityDeclaration(cap_name, status))
            return tuple(declarations)

        declared_capture = parse_declarations("declared_capture_capabilities")
        declared_environment = parse_declarations("declared_environment_capabilities")
        requested_values = raw["requested_capabilities"]
        requested_count_limit = MAX_CAPTURE_SUMMARY_FEATURES if plan_available else MAX_CAPTURE_DECLARATIONS
        requested_name_limit = MAX_CAPTURE_SUMMARY_NAME_BYTES if plan_available else MAX_CAPTURE_DECLARATION_NAME_BYTES
        if not isinstance(requested_values, list) or len(requested_values) > requested_count_limit:
            raise AnalystProtocolError("capture summary requested capabilities exceed their bound", code="resource_limit")
        requested_capabilities = tuple(
            _capture_name(item, requested_name_limit, "requested capability")
            for item in requested_values
        )
        if tuple(sorted(set(requested_capabilities))) != requested_capabilities:
            raise AnalystProtocolError("capture summary requested capabilities are not canonical", code="invalid_response")

        feature_values = raw["features"]
        if not isinstance(feature_values, list) or len(feature_values) > MAX_CAPTURE_SUMMARY_FEATURES:
            raise AnalystProtocolError("capture summary features exceed their bound", code="resource_limit")
        features = []
        for item in feature_values:
            item = _capture_object(
                item,
                "feature",
                required={"name", "requested", "declaration", "sensor_supported", "available", "enabled", "reason"},
            )
            name = _capture_name(item["name"], MAX_CAPTURE_SUMMARY_NAME_BYTES, "feature name")
            booleans = ("requested", "sensor_supported", "available", "enabled")
            if any(not isinstance(item[field], bool) for field in booleans):
                raise AnalystProtocolError("capture summary feature flags are invalid", code="invalid_response")
            declaration = item["declaration"]
            if declaration is not None:
                declaration = _capture_enum(
                    declaration, ("available", "unavailable", "unsupported"), "feature declaration"
                )
            reason = item["reason"]
            if reason is not None:
                reason = _capture_enum(reason, _CAPTURE_PLAN_REASONS, "feature reason")
            if (
                (not item["sensor_supported"] and item["available"])
                or item["enabled"] != (item["requested"] and item["available"])
                or (not item["available"] and reason is None)
                or (item["available"] and reason is not None)
                or (declaration in {"unavailable", "unsupported"} and item["available"])
                or (declaration is None and declaration_snapshot_available and item["available"])
            ):
                raise AnalystProtocolError("capture summary feature truth is contradictory", code="invalid_response")
            features.append(
                CaptureFeatureTruth(
                    name=name,
                    requested=item["requested"],
                    declaration=declaration,
                    sensor_supported=item["sensor_supported"],
                    available=item["available"],
                    enabled=item["enabled"],
                    reason=reason,
                )
            )
        feature_names = tuple(feature.name for feature in features)
        if tuple(sorted(set(feature_names))) != feature_names:
            raise AnalystProtocolError("capture summary features are not in canonical order", code="invalid_response")

        declarations_by_name = {item.name: item.status for item in declared_capture}
        if not declaration_snapshot_available:
            if declared_capture or declared_environment or any(feature.declaration is not None for feature in features):
                raise AnalystProtocolError("capture summary invented unavailable historical declarations", code="invalid_response")
        elif any(feature.declaration != declarations_by_name.get(feature.name) for feature in features):
            raise AnalystProtocolError("capture summary feature declaration changed its historical snapshot", code="invalid_response")

        def parse_limits(name: str) -> Optional[CapturePlanLimits]:
            value = raw[name]
            if value is None:
                return None
            limits = _capture_object(
                value,
                name,
                required={"string_bytes", "memory_bytes", "stack_frames", "timeout_seconds"},
            )
            values = tuple(limits[field] for field in ("string_bytes", "memory_bytes", "stack_frames", "timeout_seconds"))
            if any(not _is_int(item) or item <= 0 for item in values):
                raise AnalystProtocolError("capture summary %s contains an invalid limit" % name, code="invalid_response")
            return CapturePlanLimits(*values)

        requested_limits = parse_limits("requested_limits")
        effective_limits = parse_limits("effective_limits")
        budget_profile = raw["budget_profile"]
        if budget_profile is not None:
            budget_profile = _capture_enum(budget_profile, tuple(_CAPTURE_BUDGET_LIMITS), "budget profile")
        limits_reduced = raw["limits_reduced"]
        if limits_reduced is not None and not isinstance(limits_reduced, bool):
            raise AnalystProtocolError("capture summary reduced-limit flag is invalid", code="invalid_response")

        def optional_text(name: str, limit: int = MAX_CAPTURE_SUMMARY_NAME_BYTES) -> Optional[str]:
            value = raw[name]
            if value is None:
                return None
            return _bounded_text(value, limit, name)

        adapter_kind = raw["adapter_kind"]
        if adapter_kind is not None:
            adapter_kind = _capture_enum(adapter_kind, ("frida", "local", "other"), "adapter kind")
        node_platform = raw["node_platform"]
        if node_platform is not None:
            node_platform = _capture_enum(node_platform, ("windows", "linux", "macos", "android", "ios", "other"), "Node platform")
        target_platform = raw["target_platform"]
        if target_platform is not None:
            target_platform = _capture_enum(target_platform, ("windows", "linux", "macos", "android", "ios", "other"), "target platform")
        target_mode = raw["target_mode"]
        if target_mode is not None:
            target_mode = _capture_enum(target_mode, ("spawn", "attach"), "target mode")
        node_architecture = optional_text("node_architecture")
        target_architecture = optional_text("target_architecture")
        collector_sha256 = raw["collector_sha256"]
        if collector_sha256 is not None:
            collector_sha256 = _capture_digest(collector_sha256, "collector SHA-256")
        target_sha256 = raw["target_sha256"]
        if target_sha256 is not None:
            target_sha256 = _capture_digest(target_sha256, "target SHA-256")
        plan_sha256 = raw["plan_sha256"]
        if plan_sha256 is not None:
            plan_sha256 = _capture_digest(plan_sha256, "accepted plan SHA-256", canonical=True)

        layer_values = raw["layers"]
        if not isinstance(layer_values, list) or len(layer_values) > MAX_CAPTURE_SUMMARY_LAYERS:
            raise AnalystProtocolError("capture summary layers exceed their bound", code="resource_limit")
        layers = []
        for item in layer_values:
            item = _capture_object(
                item,
                "layer",
                required={"layer", "available"},
                optional=frozenset({"reason"}),
            )
            layer = _capture_enum(item["layer"], _CAPTURE_PLAN_LAYERS, "layer name")
            if not isinstance(item["available"], bool):
                raise AnalystProtocolError("capture summary layer availability is invalid", code="invalid_response")
            reason = item.get("reason")
            if reason is not None:
                reason = _capture_enum(reason, _CAPTURE_PLAN_REASONS, "layer reason")
            if item["available"] == (reason is not None):
                raise AnalystProtocolError("capture summary layer truth is contradictory", code="invalid_response")
            layers.append(CaptureLayerTruth(layer, item["available"], reason))
        if tuple(layer.layer for layer in layers) != _CAPTURE_PLAN_LAYERS:
            if plan_available or layers:
                raise AnalystProtocolError("capture summary layers are incomplete or out of order", code="invalid_response")

        reason_values = raw["reasons"]
        if not isinstance(reason_values, list) or len(reason_values) > MAX_CAPTURE_SUMMARY_LAYERS:
            raise AnalystProtocolError("capture summary reasons exceed their bound", code="resource_limit")
        reasons = tuple(_capture_enum(item, _CAPTURE_PLAN_REASONS, "plan reason") for item in reason_values)
        reason_rank = {reason: index for index, reason in enumerate(_CAPTURE_PLAN_REASONS)}
        if tuple(sorted(set(reasons), key=reason_rank.__getitem__)) != reasons:
            raise AnalystProtocolError("capture summary reasons are not canonical", code="invalid_response")

        optional_booleans = (
            "sensor_activation_configurable",
            "runtime_hook_readiness_established",
            "execution_ready",
        )
        for field in optional_booleans:
            if raw[field] is not None and not isinstance(raw[field], bool):
                raise AnalystProtocolError("capture summary %s is invalid" % field, code="invalid_response")

        unavailable_reason = raw["plan_unavailable_reason"]
        if unavailable_reason is not None:
            unavailable_reason = _capture_enum(
                unavailable_reason,
                ("accepted_plan_missing", "capture_truth_missing"),
                "plan unavailable reason",
            )
        truth_fields = (
            requested_limits,
            effective_limits,
            budget_profile,
            limits_reduced,
            adapter_kind,
            optional_text("adapter_version"),
            optional_text("collector_version"),
            collector_sha256,
            optional_text("runtime_version"),
            node_platform,
            node_architecture,
            target_platform,
            target_architecture,
            target_sha256,
            target_mode,
            raw["sensor_activation_configurable"],
            raw["runtime_hook_readiness_established"],
            raw["execution_ready"],
        )
        if plan_available:
            if (
                plan_source != "accepted_run_plan"
                or unavailable_reason is not None
                or plan_sha256 is None
                or not declaration_snapshot_available
                or requested_limits is None
                or effective_limits is None
                or budget_profile is None
                or limits_reduced is None
                or adapter_kind is None
                or raw["adapter_version"] is None
                or raw["collector_version"] is None
                or collector_sha256 is None
                or node_platform is None
                or node_architecture is None
                or target_mode is None
                or len(layers) != MAX_CAPTURE_SUMMARY_LAYERS
                or raw["sensor_activation_configurable"] is None
                or raw["runtime_hook_readiness_established"] is None
                or raw["execution_ready"] is None
                or not features
                or tuple(feature.name for feature in features if feature.requested) != requested_capabilities
            ):
                raise AnalystProtocolError("available capture summary omitted accepted plan truth", code="invalid_response")
            if (target_platform is None) != (target_architecture is None) or (target_platform is None) != (target_sha256 is None):
                raise AnalystProtocolError("capture summary target identity metadata is inconsistent", code="invalid_response")
            adapter_version = optional_text("adapter_version")
            collector_version = optional_text("collector_version")
            runtime_version = optional_text("runtime_version")
            profile_limits = _CAPTURE_BUDGET_LIMITS[budget_profile]
            requested_values = (
                requested_limits.string_bytes,
                requested_limits.memory_bytes,
                requested_limits.stack_frames,
                requested_limits.timeout_seconds,
            )
            effective_values = (
                effective_limits.string_bytes,
                effective_limits.memory_bytes,
                effective_limits.stack_frames,
                effective_limits.timeout_seconds,
            )
            hard_limits = (
                MAX_CAPTURE_PLAN_STRING_BYTES,
                MAX_CAPTURE_PLAN_MEMORY_BYTES,
                MAX_CAPTURE_PLAN_STACK_FRAMES,
                MAX_CAPTURE_PLAN_TIMEOUT_SECONDS,
            )
            reduced = requested_values != effective_values
            if (
                any(requested > hard for requested, hard in zip(requested_values, hard_limits))
                or any(requested < profile for requested, profile in zip(requested_values[:3], profile_limits[:3]))
                or effective_values != tuple(min(requested, profile) for requested, profile in zip(requested_values, profile_limits))
                or limits_reduced != reduced
                or ("limit_reduced" in reasons) != reduced
                or (any(feature.available for feature in features) and any(not layer.available for layer in layers))
                or (
                    raw["execution_ready"]
                    and (
                        not raw["runtime_hook_readiness_established"]
                        or not raw["sensor_activation_configurable"]
                        or target_mode != "spawn"
                        or any(not layer.available for layer in layers)
                        or any(feature.requested and (not feature.available or not feature.enabled) for feature in features)
                        or bool(reasons)
                    )
                )
            ):
                raise AnalystProtocolError("capture summary disagrees with bounded M8 plan semantics", code="invalid_response")
        else:
            if (
                plan_source != "legacy_unavailable"
                or unavailable_reason not in {"accepted_plan_missing", "capture_truth_missing"}
                or plan_sha256 is not None
                or declaration_snapshot_available
                or declared_capture
                or declared_environment
                or features
                or any(item is not None for item in truth_fields)
                or layers
                or reasons
            ):
                raise AnalystProtocolError("unavailable capture summary contains reconstructed plan truth", code="invalid_response")

        return AnalystCaptureSummary(
            schema_version=1,
            node_id=node_id,
            run_id=run_id,
            module_sha256=module_sha256,
            module_id=module_id,
            snapshot=response_snapshot,
            content_identity=content_identity,
            assignment_fingerprint=assignment_fingerprint,
            plan_source=plan_source,
            plan_available=plan_available,
            plan_unavailable_reason=unavailable_reason,
            plan_sha256=plan_sha256,
            requested_capabilities=requested_capabilities,
            declaration_snapshot_available=declaration_snapshot_available,
            declared_capture_capabilities=declared_capture,
            declared_environment_capabilities=declared_environment,
            features=tuple(features),
            requested_limits=requested_limits,
            effective_limits=effective_limits,
            budget_profile=budget_profile,
            limits_reduced=limits_reduced,
            adapter_kind=adapter_kind,
            adapter_version=optional_text("adapter_version"),
            collector_version=optional_text("collector_version"),
            collector_sha256=collector_sha256,
            runtime_version=optional_text("runtime_version"),
            node_platform=node_platform,
            node_architecture=node_architecture,
            target_platform=target_platform,
            target_architecture=target_architecture,
            target_sha256=target_sha256,
            target_mode=target_mode,
            layers=tuple(layers),
            reasons=reasons,
            sensor_activation_configurable=raw["sensor_activation_configurable"],
            runtime_hook_readiness_established=raw["runtime_hook_readiness_established"],
            execution_ready=raw["execution_ready"],
        )
