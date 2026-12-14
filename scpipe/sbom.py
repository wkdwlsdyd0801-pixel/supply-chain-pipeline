"""CycloneDX 1.5 SBOM generator for a pinned Python project.

The SBOM answers "what exactly went into this artifact?" so the gate can later
refuse a release that contains a banned or look-alike package. Two properties
matter more than completeness:

* Fail closed on ambiguity. Only exact ``name==version`` pins are accepted; an
  unpinned line (``requests>=2``) means the SBOM would describe *a* build, not
  *this* build, so it is an error rather than a guess.
* Deterministic output. The same inputs must give byte-identical JSON (and so
  the same digest) on any machine, any OS, any input order. Otherwise a signed
  SBOM cannot be re-generated and compared, and every rebuild looks "changed".
  No wall-clock time, random UUID or environment lookup leaks in by default.
"""
from __future__ import annotations

import json
import os
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path, PurePath
from urllib.parse import quote

from . import __version__
from .digest import bytes_digest, file_digest, parse_digest

SPEC_VERSION = "1.5"

# PEP 508 project name. Anything else on the left of "==" is rejected.
_NAME_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
# A pin: name, optional [extras], "==", version, optional ; marker.
# "===" (arbitrary equality) and wildcards ("==1.*") are NOT exact pins.
_PIN_RE = re.compile(
    r"(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*"
    r"(?P<version>[A-Za-z0-9][A-Za-z0-9.+!_-]*)\s*(?:;.*)?"
)
_HASH_RE = re.compile(r"--hash[=\s]+sha256:([0-9a-fA-F]{64})")
# SPDX license expression operators -> use the "expression" form.
_SPDX_EXPR_RE = re.compile(r"\s(?:AND|OR|WITH)\s")
_SPDX_ID_RE = re.compile(r"[A-Za-z0-9.+-]+")
# Stable namespace so serialNumber = f(content) instead of uuid4().
_SERIAL_NS = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/scpipe/sbom")


class SBOMError(ValueError):
    """Raised for inputs that would make the SBOM incomplete or ambiguous."""


@dataclass(frozen=True)
class Package:
    name: str  # PEP 503-normalised
    version: str
    hashes: tuple[str, ...] = field(default_factory=tuple)  # sorted sha256 hex

    @property
    def purl(self) -> str:
        return purl_pypi(self.name, self.version)


def normalize_name(name: str) -> str:
    """PEP 503: case and runs of ``-_.`` do not distinguish packages.

    Without this, ``PyYAML`` and ``pyyaml`` would be two SBOM entries and a
    deny-list for one would miss the other.
    """
    if not _NAME_RE.fullmatch(name):
        raise SBOMError(f"invalid package name: {name!r}")
    return re.sub(r"[-_.]+", "-", name).lower()


def purl_pypi(name: str, version: str) -> str:
    """Package URL for PyPI (purl spec: lowercase name, ``_`` -> ``-``).

    The version is percent-encoded so a local version like ``1.0+cpu`` cannot
    smuggle purl syntax (``+``, ``#``, ``?``) into the identifier.
    """
    return f"pkg:pypi/{normalize_name(name)}@{quote(version, safe='.-_~!')}"


def _logical_lines(text: str):
    """Join backslash continuations and drop comments (pip's own rules)."""
    buf = ""
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0] if not raw.lstrip().startswith("#") else ""
        if line.rstrip().endswith("\\"):
            buf += line.rstrip()[:-1] + " "
            continue
        buf += line
        if buf.strip():
            yield buf.strip()
        buf = ""
    if buf.strip():
        yield buf.strip()


def parse_requirements(path: str | Path, _seen: frozenset = frozenset()) -> list[Package]:
    """Parse a pinned requirements file (``-r`` includes followed).

    Rejected on purpose: unpinned specifiers, URLs / VCS / local paths and
    editable installs, ``--index-url`` and friends. Each of those means the
    installed bytes are decided at install time, not recorded here.
    """
    path = Path(path).resolve()
    if path in _seen:  # a -r cycle would otherwise recurse forever
        raise SBOMError(f"requirements include cycle at {path.name}")
    out: list[Package] = []
    for line in _logical_lines(path.read_text(encoding="utf-8")):
        if line.startswith(("-r ", "--requirement ", "-r", "--requirement=")):
            inc = re.sub(r"^(-r|--requirement)[=\s]*", "", line).strip()
            out += parse_requirements(path.parent / inc, _seen | {path})
            continue
        if line.startswith("-"):
            # -e, -i, --extra-index-url, -f ...: source of bytes not pinned.
            raise SBOMError(f"unsupported option in {path.name}: {line.split()[0]}")
        spec, _, opts = line.partition(" --")
        m = _PIN_RE.fullmatch(spec.strip())
        if not m or "*" in m["version"]:
            raise SBOMError(f"not an exact '==' pin in {path.name}: {spec.strip()!r}")
        hashes = tuple(sorted({h.lower() for h in _HASH_RE.findall("--" + opts)}))
        out.append(Package(normalize_name(m["name"]), m["version"], hashes))
    return out


def merge_packages(pkgs: list[Package]) -> list[Package]:
    """De-duplicate by name; two different versions of one name is an error.

    pip would silently pick one; an SBOM that lists both would be lying
    about at least one of them.
    """
    by_name: dict[str, Package] = {}
    for p in pkgs:
        old = by_name.get(p.name)
        if old and old.version != p.version:
            raise SBOMError(f"conflicting pins for {p.name}: {old.version} vs {p.version}")
        hashes = tuple(sorted(set(p.hashes) | set(old.hashes if old else ())))
        by_name[p.name] = Package(p.name, p.version, hashes)
    return [by_name[k] for k in sorted(by_name)]


def _license_entry(value: str) -> dict:
    # CycloneDX distinguishes SPDX ids, SPDX expressions and free-text names;
    # only the first two are machine-checkable by a policy.
    if _SPDX_EXPR_RE.search(value):
        return {"expression": value}
    if _SPDX_ID_RE.fullmatch(value):
        return {"license": {"id": value}}
    return {"license": {"name": value}}


def _rel_posix(path: Path, root: Path) -> str:
    # POSIX separators so Windows and Linux builds yield the same name/digest.
    try:
        rel = path.resolve().relative_to(root.resolve())
    except ValueError:
        rel = PurePath(path.name)
    return PurePath(rel).as_posix()


def build_sbom(
    name: str,
    version: str,
    packages: list[Package],
    files: list[str | Path] = (),
    licenses: dict[str, str] | None = None,
    root: str | Path = ".",
    source_date_epoch: int | None = None,
) -> dict:
    """Assemble the CycloneDX document as a plain dict (no I/O except hashing files)."""
    licenses = {normalize_name(k): v for k, v in (licenses or {}).items()}
    root_ref = f"pkg:generic/{quote(name, safe='.-_~')}@{quote(version, safe='.-_~+')}"
    components: list[dict] = []
    for p in merge_packages(list(packages)):
        c = {"type": "library", "bom-ref": p.purl, "name": p.name,
             "version": p.version, "purl": p.purl}
        if p.hashes:
            c["hashes"] = [{"alg": "SHA-256", "content": h} for h in p.hashes]
        if p.name in licenses:
            c["licenses"] = [_license_entry(licenses[p.name])]
        components.append(c)
    for f in files:
        rel = _rel_posix(Path(f), Path(root))
        hexd = parse_digest(file_digest(f))
        components.append({"type": "file", "bom-ref": f"file:{rel}", "name": rel,
                           "hashes": [{"alg": "SHA-256", "content": hexd}]})
    components.sort(key=lambda c: c["bom-ref"])  # order-independent output

    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "version": 1,
        "metadata": {
            "component": {"type": "application", "bom-ref": root_ref,
                          "name": name, "version": version},
            "tools": {"components": [{"type": "application", "name": "scpipe",
                                      "version": __version__}]},
        },
        "components": components,
        "dependencies": [
            {"ref": root_ref, "dependsOn": [c["bom-ref"] for c in components]},
        ],
    }
    # Timestamp only when the build pins one (reproducible-builds.org
    # SOURCE_DATE_EPOCH convention); never "now", which breaks determinism.
    if source_date_epoch is not None:
        import datetime as _dt
        ts = _dt.datetime.fromtimestamp(int(source_date_epoch), _dt.timezone.utc)
        doc["metadata"]["timestamp"] = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
    # serialNumber derived from the content: same SBOM -> same serial,
    # any change -> new serial. Spec only requires a valid urn:uuid.
    doc["serialNumber"] = "urn:uuid:" + str(uuid.uuid5(_SERIAL_NS, canonical_json(doc).decode()))
    return doc


def canonical_json(doc: dict) -> bytes:
    """Sorted keys, no whitespace, UTF-8: the exact bytes that get digested/signed."""
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sbom_digest(doc: dict) -> str:
    return bytes_digest(canonical_json(doc))


def validate_sbom(doc: dict) -> list[str]:
    """Structural checks the gate relies on. Returns a list of problems (empty = ok).

    Not a full JSON-schema validation: it checks exactly the fields a policy
    decision reads, so a malformed SBOM cannot make a check silently pass.
    """
    errs: list[str] = []
    if doc.get("bomFormat") != "CycloneDX" or doc.get("specVersion") != SPEC_VERSION:
        errs.append("not a CycloneDX 1.5 document")
    if not re.fullmatch(r"urn:uuid:[0-9a-f-]{36}", str(doc.get("serialNumber", ""))):
        errs.append("missing or invalid serialNumber")
    comps = doc.get("components")
    if not isinstance(comps, list):
        return errs + ["components must be a list"]
    refs: set[str] = set()
    for i, c in enumerate(comps):
        ref = c.get("bom-ref") if isinstance(c, dict) else None
        if not ref:
            errs.append(f"component {i}: missing bom-ref")
            continue
        if ref in refs:
            errs.append(f"duplicate bom-ref {ref}")  # would let one entry shadow another
        refs.add(ref)
        if c.get("type") == "library":
            try:
                if c.get("purl") != purl_pypi(c["name"], c["version"]):
                    errs.append(f"{ref}: purl does not match name/version")
            except (KeyError, SBOMError) as e:
                errs.append(f"{ref}: {e}")
        for h in c.get("hashes", []):
            if h.get("alg") != "SHA-256" or not re.fullmatch(r"[0-9a-f]{64}", str(h.get("content", ""))):
                errs.append(f"{ref}: bad hash entry")
    for dep in doc.get("dependencies", []):
        for r in dep.get("dependsOn", []):
            if r not in refs:
                errs.append(f"dependency on unknown ref {r}")
    return errs


def source_date_epoch_from_env() -> int | None:
    v = os.environ.get("SOURCE_DATE_EPOCH")
    if v is None:
        return None
    if not v.isdigit():
        raise SBOMError("SOURCE_DATE_EPOCH must be a non-negative integer")
    return int(v)
