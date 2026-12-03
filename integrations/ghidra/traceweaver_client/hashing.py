"""Bounded local SHA-256 helpers."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

from .errors import AnalystClientError, PathSecurityError

MAX_HASH_CHUNK_BYTES = 64 * 1024


def sha256_file(path: os.PathLike[str] | str, *, chunk_size: int = MAX_HASH_CHUNK_BYTES) -> str:
    """Return the lowercase SHA-256 of one explicit regular local file.

    The path is never sent to a Hub.  Symlinks and directories are rejected;
    on Unix the file is opened with ``O_NOFOLLOW`` to reduce replacement races.
    """

    if (
        isinstance(chunk_size, bool)
        or not isinstance(chunk_size, int)
        or chunk_size <= 0
        or chunk_size > MAX_HASH_CHUNK_BYTES
    ):
        raise AnalystClientError("hash chunk size is outside the bounded limit", code="resource_limit")
    candidate = Path(path)
    try:
        metadata = os.lstat(candidate)
    except OSError as error:
        raise PathSecurityError("cannot inspect hash input", code="path_error") from error
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise PathSecurityError("hash input must be a regular non-symlink file", code="unsafe_path")

    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        descriptor = os.open(candidate, flags)
    except OSError as error:
        raise PathSecurityError("cannot open hash input safely", code="path_error") from error
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_dev != metadata.st_dev
            or opened.st_ino != metadata.st_ino
        ):
            raise PathSecurityError("hash input changed during open", code="unsafe_path")
        digest = hashlib.sha256()
        with os.fdopen(descriptor, "rb", closefd=True) as stream:
            descriptor = -1
            while True:
                chunk = stream.read(chunk_size)
                if not chunk:
                    break
                digest.update(chunk)
            final = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(final.st_mode)
                or final.st_dev != opened.st_dev
                or final.st_ino != opened.st_ino
                or final.st_size != opened.st_size
            ):
                raise PathSecurityError("hash input changed during read", code="unsafe_path")
        return digest.hexdigest()
    except AnalystClientError:
        raise
    except OSError as error:
        raise AnalystClientError("cannot hash input", code="hash_error") from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)
