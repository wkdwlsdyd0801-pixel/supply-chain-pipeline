"""Helpers for the CI `live` job, where the real tools run on a pushed image.

Two sub-commands, both pure file transforms so they are unit-tested offline:

``slsa-predicate``
    Write the SLSA v1 *predicate* (not the whole statement) that
    ``cosign attest --type slsaprovenance1`` wraps and signs keyless. It is
    built by the same ``scpipe.provenance.slsa_provenance`` the offline gate
    checks, so the Kyverno conditions in kyverno/clusterpolicy.yaml see the
    exact field layout the attack suite was evaluated on.

``sbom-diff``
    Compare syft's CycloneDX SBOM of the built image with scpipe's
    requirements-based SBOM. This measures scenario D7 (a dependency that is
    in the image but not in the declared SBOM) on a real image: every PyPI
    package syft finds that scpipe does not list is one the gate would
    never see.

Usage:
  python scripts/ci_live.py slsa-predicate --digest sha256:... --repository URL \
      --ref refs/heads/main --commit SHA --builder-id ID -o out/slsa.predicate.json
  python scripts/ci_live.py sbom-diff out/syft.cdx.json out/scpipe.sbom.json -o out/sbom_diff.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scpipe.provenance import slsa_provenance  # noqa: E402
from scpipe.sbom import normalize_name  # noqa: E402


def slsa_predicate(digest: str, repository: str, ref: str, commit: str, builder_id: str,
                   workflow: str = ".github/workflows/ci.yml") -> dict:
    stmt = slsa_provenance("demo-app", digest, builder_id=builder_id, repository=repository,
                           ref=ref, commit=commit, workflow=workflow)
    return stmt["predicate"]


def _pypi(doc: dict) -> dict[str, str]:
    """{normalised name: version} of every pkg:pypi component (nested too)."""
    out: dict[str, str] = {}
    stack = list(doc.get("components", []))
    while stack:
        c = stack.pop()
        stack.extend(c.get("components", []))  # syft nests some components
        purl = c.get("purl", "")
        if purl.startswith("pkg:pypi/") and c.get("name"):
            out[normalize_name(c["name"])] = c.get("version", "")
    return out


def sbom_diff(syft_doc: dict, scpipe_doc: dict) -> dict:
    syft, ours = _pypi(syft_doc), _pypi(scpipe_doc)
    files = [c for c in scpipe_doc.get("components", []) if c.get("type") == "file"]
    return {
        "syft_components": len(syft_doc.get("components", [])),
        "syft_pypi": len(syft),
        "scpipe_pypi": len(ours),
        "scpipe_files": len(files),
        # In the image, invisible to a gate that trusts the declared SBOM (D7).
        "only_in_image": sorted(f"{n}=={v}" for n, v in syft.items() if n not in ours),
        # Declared but not installed: the SBOM over-claims (stale requirements).
        "only_in_declared": sorted(f"{n}=={v}" for n, v in ours.items() if n not in syft),
        "version_mismatch": sorted(f"{n}: image {syft[n]} / declared {ours[n]}"
                                   for n in syft.keys() & ours.keys() if syft[n] != ours[n]),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("slsa-predicate")
    p.add_argument("--digest", required=True)
    p.add_argument("--repository", required=True)
    p.add_argument("--ref", required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--builder-id", required=True)
    p.add_argument("-o", "--output", required=True)
    d = sub.add_parser("sbom-diff")
    d.add_argument("syft")
    d.add_argument("scpipe")
    d.add_argument("-o", "--output", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "slsa-predicate":
        doc = slsa_predicate(a.digest, a.repository, a.ref, a.commit, a.builder_id)
    else:
        load = lambda f: json.loads(Path(f).read_text(encoding="utf-8"))  # noqa: E731
        doc = sbom_diff(load(a.syft), load(a.scpipe))
    Path(a.output).parent.mkdir(parents=True, exist_ok=True)
    Path(a.output).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
