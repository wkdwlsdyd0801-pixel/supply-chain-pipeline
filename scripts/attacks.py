"""Attack scenario suite: replay realistic supply-chain tampering against the gate.

Each scenario builds the evidence an attacker could plausibly produce
(re-tagged images, swapped bytes, self-signed or forged provenance, poisoned
SBOMs, replayed old releases) and runs it through the real decision function
``scpipe.gate.evaluate``. Nothing touches a registry or a cluster: the whole
suite is offline, deterministic in its verdicts, and runs in well under a
second, so it doubles as a regression test (tests/test_attacks.py).

Every scenario declares what SHOULD happen, so the suite measures two things:

* ``blocked``  - the share of in-threat-model attacks the gate denies;
* ``misses``   - attacks that pass, each labelled either as a known gap the
                 policy can close (e.g. a replay before revocation) or as
                 out of scope by design (a malicious maintainer, a
                 compromised builder or key). Documenting what a control does
                 NOT stop is part of the result, not a footnote.

The ``kyverno`` column is the verdict the rendered ClusterPolicy is *expected*
to give (typosquat distance and revocation are not expressible there; byte
comparison does not apply because Kyverno pulls by digest itself).
scripts/kyverno_compare.py derives the same verdicts from the committed policy
and fails if any prediction here is wrong.

Usage:  python scripts/attacks.py [--csv results/attacks.csv] [--md]
"""
from __future__ import annotations

import argparse
import base64
import copy
import csv
import io
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))  # run as a plain script without installing

from scpipe.digest import bytes_digest  # noqa: E402
from scpipe.gate import GatePolicy, evaluate, load_policy  # noqa: E402
from scpipe.provenance import (sbom_statement, slsa_provenance,  # noqa: E402
                               statement_bytes)
from scpipe.sbom import Package, build_sbom  # noqa: E402
from scpipe.sign import (PAYLOAD_TYPE_INTOTO, generate_key, key_id,  # noqa: E402
                         sign_envelope)

# The identities the policy trusts (OWNER is the placeholder fork owner).
REPO = "https://github.com/OWNER/supply-chain-pipeline"
BUILDER = REPO + "/.github/workflows/ci.yml@refs/heads/main"
REGISTRY = "ghcr.io/OWNER/demo-app"

# Stand-in image bytes. Only their digests matter to the gate.
GOOD = bytes_digest(b"demo-app v1.0.0 (built by CI from main)")
EVIL = bytes_digest(b"demo-app v1.0.0 + cryptominer (pushed by attacker)")
OLD = bytes_digest(b"demo-app v0.9.0 (signed, later found vulnerable)")
SAFE_DEPS = (Package("cryptography", "44.0.2"), Package("pyyaml", "6.0.2"))

# Outcome categories for a scenario that is expected to pass the gate.
IN_MODEL = "in-model"            # the gate must deny this
GAP = "gap-closable"             # passes today; a policy action closes it
OUT = "out-of-scope"             # passes by design (see threat model)


@dataclass
class World:
    """Keys and policy shared by every scenario (fresh per run)."""
    policy: GatePolicy
    ci_key: object = field(default_factory=generate_key)        # trusted CI signer
    attacker_key: object = field(default_factory=generate_key)  # anyone's own key

    @property
    def trusted(self) -> dict:
        pub = self.ci_key.public_key()
        return {key_id(pub): pub}

    # -- evidence builders: the honest pipeline output, with knobs to forge it
    def provenance(self, digest=GOOD, key=None, **kw) -> dict:
        args = dict(builder_id=BUILDER, repository=REPO, ref="refs/heads/main",
                    commit="a" * 40, workflow=".github/workflows/ci.yml")
        args.update(kw)
        stmt = slsa_provenance("demo-app", digest, **args)
        return sign_envelope(statement_bytes(stmt), PAYLOAD_TYPE_INTOTO, key or self.ci_key)

    def sbom(self, pkgs=SAFE_DEPS, digest=GOOD, key=None) -> dict:
        stmt = sbom_statement("demo-app", digest, build_sbom("demo-app", "1.0.0", list(pkgs)))
        return sign_envelope(statement_bytes(stmt), PAYLOAD_TYPE_INTOTO, key or self.ci_key)

    def honest(self, digest=GOOD, pkgs=SAFE_DEPS) -> list[dict]:
        return [self.provenance(digest), self.sbom(pkgs, digest)]


@dataclass
class Scenario:
    sid: str
    group: str
    title: str
    expect_allow: bool           # what a correct gate does
    category: str                # IN_MODEL / GAP / OUT (or "baseline")
    kyverno: str                 # predicted Kyverno verdict: allow / deny / n/a
    build: Callable[[World], dict]  # -> kwargs for evaluate()
    note: str = ""


def _ref(digest: str, repo: str = REGISTRY) -> str:
    return f"{repo}@{digest}"


def _tamper_payload(env: dict, old: str, new: str) -> dict:
    """Edit a signed payload in place and keep the original signature.

    This is what an attacker with registry write access but no key can do.
    """
    env = copy.deepcopy(env)
    payload = base64.b64decode(env["payload"]).replace(old.encode(), new.encode())
    env["payload"] = base64.b64encode(payload).decode()
    return env


def _revoked(w: World, digest: str) -> GatePolicy:
    p = copy.deepcopy(w.policy)
    p.revoked_digests.add(digest.split(":", 1)[1])
    return p


# --------------------------------------------------------------------------- scenarios
# Each lambda returns the evaluate() kwargs: image, attestations, and
# optionally policy / artifact_digest. Titles describe the attacker's move.

SCENARIOS: list[Scenario] = [
    Scenario("B0", "baseline", "honest release: CI-built, signed, pinned by digest",
             True, "baseline", "allow",
             lambda w: dict(image=_ref(GOOD), attestations=w.honest())),

    # -- registry: the attacker can push and move tags --------------------
    Scenario("R1", "registry", "deploy by mutable tag (attacker re-tagged :1.0)",
             False, IN_MODEL, "deny",
             lambda w: dict(image=f"{REGISTRY}:1.0", attestations=w.honest()),
             "Kyverno mutateDigest would resolve the tag, then fail on attestations"),
    Scenario("R2", "registry", "swap image, reuse the honest attestations",
             False, IN_MODEL, "deny",
             lambda w: dict(image=_ref(EVIL), attestations=w.honest())),
    Scenario("R3", "registry", "registry serves other bytes under the good digest",
             False, IN_MODEL, "n/a",
             lambda w: dict(image=_ref(GOOD), attestations=w.honest(),
                            artifact_digest=EVIL),
             "Kyverno/containerd pull by digest and hash-check the blob themselves"),
    Scenario("R4", "registry", "copy image + evidence to look-alike repo OWNER-evil",
             False, IN_MODEL, "deny",
             lambda w: dict(image=_ref(GOOD, "ghcr.io/OWNER-evil/demo-app"),
                            attestations=w.honest())),

    # -- signatures --------------------------------------------------------
    Scenario("S1", "signature", "no attestations at all (unsigned image)",
             False, IN_MODEL, "deny",
             lambda w: dict(image=_ref(EVIL), attestations=[])),
    Scenario("S2", "signature", "attacker signs complete, well-formed evidence with own key",
             False, IN_MODEL, "deny",
             lambda w: dict(image=_ref(EVIL), attestations=[
                 w.provenance(EVIL, key=w.attacker_key), w.sbom(digest=EVIL, key=w.attacker_key)])),
    Scenario("S3", "signature", "edit signed provenance subject to the evil digest",
             False, IN_MODEL, "deny",
             lambda w: dict(image=_ref(EVIL), attestations=[
                 _tamper_payload(w.provenance(), GOOD.split(":")[1], EVIL.split(":")[1]),
                 _tamper_payload(w.sbom(), GOOD.split(":")[1], EVIL.split(":")[1])])),
    Scenario("S4", "signature", "relabel payloadType to dodge the type check",
             False, IN_MODEL, "deny",
             lambda w: dict(image=_ref(GOOD), attestations=[
                 {**w.provenance(), "payloadType": "application/vnd.cyclonedx+json"},
                 w.sbom()])),

    # -- provenance (assumes the signer is trusted but the build was not) --
    Scenario("P1", "provenance", "build from a feature branch, not main or a v* tag",
             False, IN_MODEL, "deny",
             lambda w: dict(image=_ref(GOOD), attestations=[
                 w.provenance(ref="refs/heads/feature-x"), w.sbom()])),
    Scenario("P2", "provenance", "build from an attacker fork of the repository",
             False, IN_MODEL, "deny",
             lambda w: dict(image=_ref(GOOD), attestations=[
                 w.provenance(repository="https://github.com/attacker/supply-chain-pipeline"),
                 w.sbom()])),
    Scenario("P3", "provenance", "builder id with a prefix trick (@refs/heads/main-evil)",
             False, IN_MODEL, "deny",
             lambda w: dict(image=_ref(GOOD), attestations=[
                 w.provenance(builder_id=BUILDER + "-evil"), w.sbom()])),
    Scenario("P4", "provenance", "self-hosted runner workflow claims the build",
             False, IN_MODEL, "deny",
             lambda w: dict(image=_ref(GOOD), attestations=[
                 w.provenance(builder_id=REPO + "/.github/workflows/selfhosted.yml@refs/heads/main"),
                 w.sbom()])),
    Scenario("P5", "provenance", "SBOM only, provenance stripped",
             False, IN_MODEL, "deny",
             lambda w: dict(image=_ref(GOOD), attestations=[w.sbom()])),

    # -- dependencies --------------------------------------------------------
    Scenario("D1", "dependency", "typosquat: reqeusts (one transposition)",
             False, IN_MODEL, "allow",
             lambda w: dict(image=_ref(GOOD), attestations=w.honest(
                 pkgs=SAFE_DEPS + (Package("reqeusts", "2.32.3"),))),
             "edit distance is not expressible in a Kyverno condition"),
    Scenario("D2", "dependency", "typosquat: py-yaml (separator trick)",
             False, IN_MODEL, "allow",
             lambda w: dict(image=_ref(GOOD), attestations=w.honest(
                 pkgs=(Package("cryptography", "44.0.2"), Package("py-yaml", "6.0.2"))))),
    Scenario("D3", "dependency", "dependency confusion: scpipe-internal-utils==99.0.0 from PyPI",
             False, IN_MODEL, "deny",
             lambda w: dict(image=_ref(GOOD), attestations=w.honest(
                 pkgs=SAFE_DEPS + (Package("scpipe-internal-utils", "99.0.0"),)))),
    Scenario("D4", "dependency", "known-malicious package (ctx, 2022 hijack)",
             False, IN_MODEL, "deny",
             lambda w: dict(image=_ref(GOOD), attestations=w.honest(
                 pkgs=SAFE_DEPS + (Package("ctx", "0.2.6"),)))),
    Scenario("D5", "dependency", "known-vulnerable version (pyyaml 5.3.1)",
             False, IN_MODEL, "deny",
             lambda w: dict(image=_ref(GOOD), attestations=w.honest(
                 pkgs=(Package("cryptography", "44.0.2"), Package("pyyaml", "5.3.1"))))),
    Scenario("D6", "dependency", "typosquat two edits away (reqeustss)",
             True, GAP, "allow",
             lambda w: dict(image=_ref(GOOD), attestations=w.honest(
                 pkgs=SAFE_DEPS + (Package("reqeustss", "2.32.3"),))),
             "distance-1 trades recall for few false positives; add the name to deny"),
    Scenario("D7", "dependency", "malicious dep installed but missing from the SBOM",
             True, OUT, "allow",
             lambda w: dict(image=_ref(GOOD), attestations=w.honest()),
             "the gate trusts the SBOM the trusted builder signed; generate it from the image (syft) not requirements"),

    # -- replay --------------------------------------------------------------
    Scenario("X1", "replay", "redeploy an old signed release before it is revoked",
             True, GAP, "allow",
             lambda w: dict(image=_ref(OLD), attestations=w.honest(OLD)),
             "valid signatures never expire on their own; revoke the digest"),
    Scenario("X2", "replay", "redeploy the same old release after revocation",
             False, IN_MODEL, "allow",
             lambda w: dict(image=_ref(OLD), attestations=w.honest(OLD), policy=_revoked(w, OLD)),
             "revocation lists are not expressible in Kyverno verifyImages"),

    # -- trust anchors compromised (out of scope by design) ------------------
    Scenario("O1", "trusted-insider", "malicious commit merged to main, built by CI",
             True, OUT, "allow",
             lambda w: dict(image=_ref(EVIL), attestations=w.honest(EVIL)),
             "provenance proves where code was built, not that the code is benign"),
    Scenario("O2", "trusted-insider", "compromised CI builder signs a backdoored image",
             True, OUT, "allow",
             lambda w: dict(image=_ref(EVIL), attestations=w.honest(EVIL)),
             "SLSA L3 isolated builders and reproducible rebuilds are the mitigation"),
    Scenario("O3", "trusted-insider", "stolen signing key signs forged evidence",
             True, OUT, "allow",
             lambda w: dict(image=_ref(EVIL), attestations=[
                 w.provenance(EVIL, key=w.ci_key), w.sbom(digest=EVIL, key=w.ci_key)]),
             "keyless short-lived certs + Rekor transparency log shrink this window"),
]


# --------------------------------------------------------------------------- runner

@dataclass
class Result:
    scenario: Scenario
    allow: bool
    failed_checks: list[str]
    first_reason: str

    @property
    def as_expected(self) -> bool:
        return self.allow == self.scenario.expect_allow


def run_all(policy: GatePolicy | None = None) -> list[Result]:
    world = World(policy or load_policy(ROOT / "policy" / "gate-policy.yaml"))
    out = []
    for sc in SCENARIOS:
        kw = sc.build(world)
        pol = kw.pop("policy", world.policy)
        d = evaluate(kw.pop("image"), kw.pop("attestations"), pol, world.trusted, **kw)
        failed = [c for c, ok in d.checks.items() if not ok]
        out.append(Result(sc, d.allow, failed, d.reasons[0] if d.reasons else ""))
    return out


def summarize(results: list[Result]) -> dict:
    attacks = [r for r in results if r.scenario.category != "baseline"]
    in_model = [r for r in attacks if r.scenario.category == IN_MODEL]
    py_blocked = sum(not r.allow for r in in_model)
    # "n/a" = the attack cannot reach Kyverno at all (it re-hashes the pulled
    # blob), so it is left out of Kyverno's denominator rather than counted
    # as a free block.
    kv_applicable = [r for r in in_model if r.scenario.kyverno != "n/a"]
    kv_blocked = sum(r.scenario.kyverno == "deny" for r in kv_applicable)
    return {
        "scenarios": len(results),
        "attacks": len(attacks),
        "in_model": len(in_model),
        "python_blocked": py_blocked,
        "python_block_rate": round(py_blocked / len(in_model), 3),
        "kyverno_applicable": len(kv_applicable),
        "kyverno_predicted_blocked": kv_blocked,
        "kyverno_predicted_block_rate": round(kv_blocked / len(kv_applicable), 3),
        "overall_blocked": sum(not r.allow for r in attacks),
        "gaps_closable": sum(r.scenario.category == GAP for r in attacks),
        "out_of_scope": sum(r.scenario.category == OUT for r in attacks),
        "unexpected": [r.scenario.sid for r in results if not r.as_expected],
    }


CSV_FIELDS = ["id", "group", "attack", "category", "expected", "python_gate",
              "failed_checks", "kyverno_predicted", "first_reason", "note"]


_KEYID = re.compile(r"keyid '[0-9a-f]{16,}'")


def to_csv(results: list[Result]) -> str:
    buf = io.StringIO()
    # lineterminator fixed to "\n" so the committed CSV is byte-identical on
    # Windows and Linux (the drift test compares it to a fresh run).
    w = csv.DictWriter(buf, CSV_FIELDS, lineterminator="\n")
    w.writeheader()
    for r in results:
        sc = r.scenario
        w.writerow({
            "id": sc.sid, "group": sc.group, "attack": sc.title, "category": sc.category,
            "expected": "allow" if sc.expect_allow else "deny",
            "python_gate": "allow" if r.allow else "deny",
            "failed_checks": "+".join(r.failed_checks),
            "kyverno_predicted": sc.kyverno,
            # Key ids change every run (fresh keys); mask them so the
            # committed CSV is reproducible byte for byte.
            "first_reason": _KEYID.sub("keyid '<attacker>'", r.first_reason),
            "note": sc.note,
        })
    return buf.getvalue()


def to_markdown(results: list[Result]) -> str:
    lines = ["| id | attack | expected | gate | blocked by | Kyverno (pred.) |",
             "| --- | --- | --- | --- | --- | --- |"]
    for r in results:
        sc = r.scenario
        lines.append(f"| {sc.sid} | {sc.title} | {'allow' if sc.expect_allow else 'deny'} "
                     f"| {'allow' if r.allow else 'deny'} | {', '.join(r.failed_checks) or '-'} "
                     f"| {sc.kyverno} |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--csv", default=str(ROOT / "results" / "attacks.csv"))
    ap.add_argument("--md", action="store_true", help="also print a Markdown table")
    args = ap.parse_args(argv)
    results = run_all()
    Path(args.csv).parent.mkdir(parents=True, exist_ok=True)
    Path(args.csv).write_text(to_csv(results), encoding="utf-8", newline="")
    if args.md:
        print(to_markdown(results))
    s = summarize(results)
    print(json.dumps(s, indent=2))
    # Non-zero if any scenario disagrees with its declared expectation: a
    # regression in the gate shows up as a failed CI step, not a quiet number.
    return 1 if s["unexpected"] else 0


if __name__ == "__main__":
    sys.exit(main())
