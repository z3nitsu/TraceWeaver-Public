"""Stable, bounded analyst-client exceptions."""


class AnalystClientError(Exception):
    """Base class for local analyst transport and validation failures."""

    def __init__(self, message: str, *, code: str = "client_error") -> None:
        super().__init__(message)
        self.code = code


class ConfigurationError(AnalystClientError):
    """The endpoint/configuration is absent, malformed, or inconsistent."""


class PathSecurityError(ConfigurationError):
    """A socket/configuration path is not owner-private and regular."""


class UnsupportedPlatformError(AnalystClientError):
    """The protected local Unix transport is unavailable on this platform."""


class AnalystTimeout(AnalystClientError):
    """The total exchange deadline expired."""


class AnalystProtocolError(AnalystClientError):
    """Framing, JSON, schema, identity, or model validation failed."""


class AnalystRejected(AnalystProtocolError):
    """The Hub returned a bounded typed analyst error."""

    def __init__(self, code: str, message: str = "analyst request rejected") -> None:
        super().__init__(message, code=code)


class SnapshotStale(AnalystRejected):
    """The Hub rejected a continuation tied to an old snapshot."""


class InvalidContinuation(AnalystRejected):
    """The continuation is not valid for this query/page shape."""


class CorrelationUnavailable(AnalystRejected):
    """The selected Run has no finalized deterministic correlation view."""


class VerifiedMappingUnavailable(AnalystRejected):
    """The selected Run has no supported finalized mapping projection."""


class InterpretationUnavailable(AnalystRejected):
    """The selected Run has no finalized supported interpretation projection."""


class CaptureSummaryError(AnalystClientError):
    """A capture-summary presentation or selected-context guard failed."""


class CorrelationViewError(AnalystClientError):
    """A bounded correlation presentation or endpoint-binding invariant failed."""


class LiveRunUpdateError(AnalystClientError):
    """A selected Run update or coherent transient refresh could not be applied."""


class BinaryDiscoveryError(AnalystClientError):
    """A bounded binary identity/discovery/selection invariant failed."""


class BinaryIdentityError(BinaryDiscoveryError):
    """The program/file identity is missing, malformed, or inconsistent."""


class BinarySelectionError(BinaryDiscoveryError):
    """An explicit Run selection is absent, stale, or no longer equivalent."""


class EvidenceQueryError(AnalystClientError):
    """A bounded evidence/RVA query cannot be formed or trusted."""


class InvalidRva(EvidenceQueryError):
    """An RVA point/range is malformed, empty, or outside its bound."""


class InvalidEvidenceFilters(EvidenceQueryError):
    """An evidence filter contains an unsupported or malformed value."""


class NavigationError(EvidenceQueryError):
    """A static mapping or explicit navigation precondition failed."""


class NavigationBudgetExceeded(NavigationError):
    """A bounded navigation workflow could not finish within its work limits."""


class AnnotationError(EvidenceQueryError):
    """An owned annotation operation could not be prepared or applied safely."""


class AnnotationConflict(AnnotationError):
    """Existing local content is not proven to be an unchanged owned annotation."""


class AnnotationBudgetExceeded(AnnotationError):
    """A bounded annotation refresh or ledger scan exceeded its work limits."""
