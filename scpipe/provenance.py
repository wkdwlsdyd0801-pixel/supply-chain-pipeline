"""in-toto v1 statements: SLSA v1 build provenance and SBOM attestations.

A signature only says *who* signed; the statement says *what about*. Each
statement binds evidence to an artifact digest (its ``subject``):

* SLSA provenance: "builder B built digest D from repo R at commit C".
  The gate checks B is a builder we trust and R/ref are the ones we expect,
  which is what stops "build it on my laptop and sign it" and "build it from
  a fork / an unreviewed branch".
* SBOM attestation (predicateType CycloneDX, same as ``cosign attest
  --type cyclonedx``): "digest D contains these components". Binding the SBOM
  to the digest stops an attacker from pairing a clean SBOM with a different
  image.

Statements are canonical JSON and contain no wall-clock time unless
SOURCE_DATE_EPOCH is set, so a rebuild with the same inputs yields the same
bytes (and the same digest) - reproducible provenance, not just a log.
"""
from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .digest import parse_digest
from .sbom import canonical_json, validate_sbom

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
SLSA_PREDICATE = "https://slsa.dev/provenance/v1"
CYCLONEDX_PREDICATE = "https://cyclonedx.org/bom"
# Our own build type URI: it names the recipe whose parameters we record.
BUILD_TYPE = "https://github.com/scpipe/buildtypes/container@v1"

_COMMIT_RE = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")  # SHA-1 or SHA-256 git
_REF_RE = re.compile(r"refs/(heads|tags)/[A-Za-z0-9._/-]+")


class StatementError(ValueError):
    """Input that would make a statement ambiguous or unverifiable."""


def _subject(name: str, digest: str) -> dict:
    # parse_digest validates and strips "sha256:"; in-toto uses {"sha256": hex}.
    return {"name": name, "digest": {"sha256": parse_digest(digest)}}


def _rfc3339(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def slsa_provenance(subject_name: str, artifact_digest: str, *, builder_id: str,
                    repository: str, ref: str, commit: str, workflow: str,
                    invocation_id: str | None = None,
                    materials: dict[str, str] | None = None,
                    source_date_epoch: int | None = None) -> dict:
    """Build an unsigned SLSA v1 provenance statement."""
    if not _COMMIT_RE.fullmatch(commit):
        # A branch name here would make the provenance point at a moving target.
        raise StatementError(f"commit must be a full lowercase git hash: {commit!r}")
    if not _REF_RE.fullmatch(ref):
        raise StatementError(f"ref must look like refs/heads/... or refs/tags/...: {ref!r}")
    if not builder_id or not repository.startswith("https://"):
        raise StatementError("builder_id and an https:// repository are required")
    deps = [{"uri": f"git+{repository}@{ref}", "digest": {"gitCommit": commit}}]
    # Extra inputs (e.g. the SBOM, a base image) are recorded by digest too.
    for uri, dig in sorted((materials or {}).items()):
        deps.append({"uri": uri, "digest": {"sha256": parse_digest(dig)}})
    metadata = {}
    if invocation_id:
        metadata["invocationId"] = invocation_id
    if source_date_epoch is not None:
        metadata["startedOn"] = metadata["finishedOn"] = _rfc3339(source_date_epoch)
    run = {"builder": {"id": builder_id}}
    if metadata:
        run["metadata"] = metadata
    return {
        "_type": STATEMENT_TYPE,
        "subject": [_subject(subject_name, artifact_digest)],
        "predicateType": SLSA_PREDICATE,
        "predicate": {
            "buildDefinition": {
                "buildType": BUILD_TYPE,
                "externalParameters": {"repository": repository, "ref": ref,
                                       "workflow": workflow},
                "resolvedDependencies": deps,
            },
            "runDetails": run,
        },
    }


def sbom_statement(subject_name: str, artifact_digest: str, sbom: dict) -> dict:
    problems = validate_sbom(sbom)
    if problems:  # never attest to an SBOM the gate would reject anyway
        raise StatementError("invalid SBOM: " + "; ".join(problems))
    return {"_type": STATEMENT_TYPE,
            "subject": [_subject(subject_name, artifact_digest)],
            "predicateType": CYCLONEDX_PREDICATE,
            "predicate": sbom}


def statement_bytes(stmt: dict) -> bytes:
    return canonical_json(stmt)


def parse_statement(payload: bytes) -> dict:
    """Decode a verified DSSE payload into a statement and check its frame."""
    try:
        stmt = json.loads(payload)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise StatementError(f"payload is not JSON: {e}") from None
    if not isinstance(stmt, dict) or stmt.get("_type") != STATEMENT_TYPE:
        raise StatementError("not an in-toto v1 statement")
    if not isinstance(stmt.get("subject"), list) or not stmt["subject"]:
        raise StatementError("statement has no subject")
    if not isinstance(stmt.get("predicate"), dict):
        raise StatementError("statement has no predicate object")
    return stmt


def subject_matches(stmt: dict, artifact_digest: str) -> bool:
    """True if any subject's sha256 equals the artifact digest.

    Only sha256 counts: a subject that lists just ``md5`` or ``sha1`` must not
    match, or a collision in a weak hash would transfer the attestation.
    """
    want = parse_digest(artifact_digest)
    for s in stmt.get("subject", []):
        got = s.get("digest", {}).get("sha256") if isinstance(s, dict) else None
        try:
            if got is not None and parse_digest("sha256:" + str(got)) == want:
                return True
        except ValueError:
            continue  # malformed subject digest: never a match
    return False


@dataclass
class ProvenancePolicy:
    """What the gate requires of a SLSA statement (all checks must pass)."""
    trusted_builders: set[str]
    repository: str | None = None
    allowed_refs: list[str] = field(default_factory=lambda: ["refs/heads/main", "refs/tags/v*"])
    build_types: set[str] = field(default_factory=lambda: {BUILD_TYPE})


def check_provenance(stmt: dict, artifact_digest: str, policy: ProvenancePolicy) -> list[str]:
    """Return every policy violation (empty list = provenance accepted).

    All problems are collected rather than stopping at the first, so the
    gate's deny message explains the whole story in one run.
    """
    errs = []
    if stmt.get("_type") != STATEMENT_TYPE:
        errs.append("not an in-toto v1 statement")
    if stmt.get("predicateType") != SLSA_PREDICATE:
        errs.append(f"predicateType {stmt.get('predicateType')!r} is not SLSA v1")
    if not subject_matches(stmt, artifact_digest):
        errs.append("no subject matches the artifact digest")
    pred = stmt.get("predicate") if isinstance(stmt.get("predicate"), dict) else {}
    bdef = pred.get("buildDefinition") or {}
    run = pred.get("runDetails") or {}
    builder = (run.get("builder") or {}).get("id")
    # Exact match only: prefix matching would trust ".../builder@main-evil".
    if builder not in policy.trusted_builders:
        errs.append(f"builder {builder!r} is not trusted")
    if bdef.get("buildType") not in policy.build_types:
        errs.append(f"buildType {bdef.get('buildType')!r} not allowed")
    ext = bdef.get("externalParameters") or {}
    if policy.repository is not None and ext.get("repository") != policy.repository:
        errs.append(f"source repository {ext.get('repository')!r} != {policy.repository!r}")
    ref = ext.get("ref")
    if not isinstance(ref, str) or not any(fnmatch.fnmatchcase(ref, p) for p in policy.allowed_refs):
        errs.append(f"source ref {ref!r} not in {policy.allowed_refs}")
    deps = bdef.get("resolvedDependencies") or []
    if not any(isinstance(d, dict) and _COMMIT_RE.fullmatch(str((d.get("digest") or {}).get("gitCommit", "")))
               for d in deps):
        errs.append("no source commit recorded in resolvedDependencies")
    return errs


def check_sbom_statement(stmt: dict, artifact_digest: str) -> list[str]:
    errs = []
    if stmt.get("predicateType") != CYCLONEDX_PREDICATE:
        errs.append(f"predicateType {stmt.get('predicateType')!r} is not CycloneDX")
    if not subject_matches(stmt, artifact_digest):
        errs.append("no subject matches the artifact digest")
    pred = stmt.get("predicate")
    errs += [f"sbom: {p}" for p in validate_sbom(pred if isinstance(pred, dict) else {})]
    return errs
