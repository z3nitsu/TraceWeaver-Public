"""Ghidra-independent adapters for explicit binary identity sources.

This module deliberately does not import Ghidra.  A hosted script can pass its
``currentProgram`` object, while portable callers can use an explicit original
binary file.  No path is inferred from a program name or project metadata.
"""

from __future__ import annotations

from typing import Any, Optional, Protocol

from .errors import AnalystClientError, BinaryIdentityError
from .hashing import sha256_file

MAX_BINARY_SHA256_BYTES = 64


class ProgramAdapter(Protocol):
    """Minimal duck-typed surface supplied by an optional host integration."""

    def getExecutableSHA256(self) -> Any:  # noqa: N802 - host API spelling
        ...


def canonical_sha256(value: Any, *, field: str = "SHA-256") -> str:
    """Validate and canonicalize one exact hexadecimal SHA-256 string."""

    if not isinstance(value, str):
        raise BinaryIdentityError("%s metadata is not text" % field, code="identity_invalid")
    if len(value) > 256 or any(ord(character) > 0x7F for character in value):
        raise BinaryIdentityError("%s metadata is not an exact SHA-256" % field, code="identity_invalid")
    candidate = value.strip().lower()
    if len(candidate) != MAX_BINARY_SHA256_BYTES or any(
        character not in "0123456789abcdef" for character in candidate
    ):
        raise BinaryIdentityError("%s metadata is not an exact SHA-256" % field, code="identity_invalid")
    return candidate


def identity_from_program(
    program: Optional[ProgramAdapter],
    *,
    expected_sha256: Optional[str] = None,
) -> "BinaryIdentity":
    """Read only the host's explicit executable SHA-256 metadata."""

    from .discovery import BinaryIdentity

    if program is None:
        raise BinaryIdentityError("program executable identity is unavailable", code="identity_missing")
    getter = getattr(program, "getExecutableSHA256", None)
    if not callable(getter):
        raise BinaryIdentityError("program executable identity is unavailable", code="identity_missing")
    try:
        value = getter()
    except Exception as error:  # host APIs may expose Java/runtime failures
        raise BinaryIdentityError("program executable identity could not be read", code="identity_missing") from error
    if value is None or (isinstance(value, str) and not value.strip()):
        raise BinaryIdentityError("program executable identity is unavailable", code="identity_missing")
    digest = canonical_sha256(value, field="program executable SHA-256")
    if expected_sha256 is not None and digest != canonical_sha256(expected_sha256, field="expected SHA-256"):
        raise BinaryIdentityError("program identity disagrees with expected SHA-256", code="identity_mismatch")
    return BinaryIdentity(sha256=digest, source="program_metadata")


def identity_from_selected_file(
    path: Any,
    *,
    expected_sha256: Optional[str] = None,
) -> "BinaryIdentity":
    """Hash one analyst-selected regular file; never infer or disclose its path."""

    from .discovery import BinaryIdentity

    try:
        digest = sha256_file(path)
    except (AnalystClientError, TypeError, ValueError, OSError) as error:
        raise BinaryIdentityError("selected file identity could not be established", code="file_identity") from error
    if expected_sha256 is not None:
        expected = canonical_sha256(expected_sha256, field="expected SHA-256")
        if digest != expected:
            raise BinaryIdentityError("selected file disagrees with expected SHA-256", code="identity_mismatch")
    return BinaryIdentity(sha256=digest, source="selected_file")


def identity_from_program_or_file(
    program: Optional[ProgramAdapter],
    *,
    selected_path: Any = None,
    expected_sha256: Optional[str] = None,
) -> "BinaryIdentity":
    """Resolve identity from metadata or explicit file, failing on disagreement."""

    from .discovery import BinaryIdentity

    metadata_identity: Optional[BinaryIdentity] = None
    if program is not None:
        try:
            metadata_identity = identity_from_program(program)
        except BinaryIdentityError as error:
            if error.code != "identity_missing":
                raise
    file_identity: Optional[BinaryIdentity] = None
    if selected_path is not None:
        file_identity = identity_from_selected_file(selected_path)
    if metadata_identity is None and file_identity is None:
        raise BinaryIdentityError(
            "program SHA-256 metadata is missing; an explicit original file is required",
            code="identity_missing",
        )
    if metadata_identity is not None and file_identity is not None and metadata_identity.sha256 != file_identity.sha256:
        raise BinaryIdentityError("program and selected-file identities disagree", code="identity_mismatch")
    resolved = metadata_identity or file_identity
    assert resolved is not None
    if expected_sha256 is not None:
        expected = canonical_sha256(expected_sha256, field="expected SHA-256")
        if resolved.sha256 != expected:
            raise BinaryIdentityError("binary identity disagrees with expected SHA-256", code="identity_mismatch")
    if metadata_identity is not None and file_identity is not None:
        return BinaryIdentity(sha256=resolved.sha256, source="program_metadata+selected_file")
    return resolved
