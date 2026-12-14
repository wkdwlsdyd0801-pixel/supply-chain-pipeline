"""Content digests: the one identity every later stage agrees on.

SBOM, signature, provenance and the admission gate all refer to an artifact
by its SHA-256 digest, never by its name or tag. Names and tags are mutable
(anyone who can push can move ``app:1.0``); a digest is not. This module is
the single place digests are computed and parsed so the stages cannot drift.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

# Read in 1 MiB chunks: constant memory even for multi-GB image tarballs.
_CHUNK = 1 << 20

# "sha256:" + 64 lowercase hex. Uppercase is rejected on purpose: two
# spellings of one digest would let a policy allow-list be bypassed by case.
_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")


def file_digest(path: str | Path) -> str:
    """Return ``sha256:<hex>`` of a file's bytes."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(_CHUNK), b""):
            h.update(block)
    return "sha256:" + h.hexdigest()


def bytes_digest(data: bytes) -> str:
    """Return ``sha256:<hex>`` of an in-memory blob (e.g. a canonical JSON)."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def parse_digest(value: str) -> str:
    """Validate a digest string and return its hex part.

    Raises ValueError for anything that is not exactly ``sha256:<64 hex>``.
    Every digest that arrives from outside (CLI flags, SBOM files, provenance
    subjects) goes through here before it is compared with anything.
    """
    # fullmatch, not match: "$" would also accept a trailing "\n".
    if not isinstance(value, str) or not _DIGEST_RE.fullmatch(value):
        raise ValueError(f"not a canonical sha256 digest: {value!r}")
    return value.split(":", 1)[1]


def digests_equal(a: str, b: str) -> bool:
    """Compare two digests after validating both.

    hmac.compare_digest is not needed (digests are public), but validation is:
    comparing an unvalidated string could accept e.g. ``sha256:ABC...``.
    """
    return parse_digest(a) == parse_digest(b)
