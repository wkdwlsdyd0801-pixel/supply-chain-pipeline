"""Compare the Python gate with Kyverno, scenario by scenario.

``results/attacks.csv`` carries a hand-written *prediction* of what the
rendered Kyverno ClusterPolicy would do. This script replaces the guess with
a derivation from the committed policy file itself
(``kyverno/clusterpolicy.yaml``), so a wrong assumption about Kyverno shows
up as a disagreement instead of a confident number in the README.

For each attack scenario it models Kyverno's admission path:

1. ``restrict-image-repositories``: the Pod image must match one of the
   rule's wildcard alternatives (evaluated with the same ``*`` semantics).
2. ``verifyImages`` runs only if the image matches ``imageReferences``;
   anything else is SKIPPED, i.e. admitted. (Column ``verify_only`` shows
   the verdict with this rule alone - that is how the R4 hole was found.)
3. Tags are resolved to a digest (``mutateDigest``); the attacker's re-tag
   in R1 resolves to the attacker's image.
4. Signatures: the keyless Fulcio/Rekor identity check cannot run offline,
   so a statement counts if it verifies under the trusted CI key - the same
   stand-in the Python gate uses. Only statements about this digest count.
5. Attestation ``conditions`` are evaluated with JMESPath exactly as written
   in the policy (``Equals``; ``AnyIn`` with Kyverno ``*`` wildcards).

Step 5 is also exported as a real ``kyverno test`` suite
(``kyverno/cli-test/``): every predicate becomes a ConfigMap and every
condition a deny rule, with the expected pass/fail computed here. CI runs
the actual Kyverno CLI on it, so the JMESPath evaluation is checked against
Kyverno's own engine, not just against this model.

Usage:  python scripts/kyverno_compare.py [--csv ...] [--cli-dir ...]
"""
from __future__ import annotations

import argparse
import csv
import fnmatch
import io
import json
import sys
from dataclasses import dataclass
from pathlib import Path

import jmespath
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scpipe.gate import kyverno_yaml, load_policy, parse_image_ref  # noqa: E402
from scpipe.provenance import (StatementError, parse_statement,  # noqa: E402
                               subject_matches)
from scpipe.sbom import canonical_json  # noqa: E402
from scpipe.sign import (PAYLOAD_TYPE_INTOTO, VerificationError,  # noqa: E402
                         verify_envelope)
from scripts.attacks import EVIL, IN_MODEL, SCENARIOS, World, run_all  # noqa: E402

POLICY_FILE = ROOT / "kyverno" / "clusterpolicy.yaml"
LABEL = "scpipe.dev/predicate"


# --------------------------------------------------------------------------- conditions

def _expr(key: str) -> str:
    """'{{ a.b }}' -> 'a.b' (the JMESPath inside a Kyverno variable)."""
    k = key.strip()
    if not (k.startswith("{{") and k.endswith("}}")):
        raise ValueError(f"not a Kyverno variable: {key!r}")
    return k[2:-2].strip()


def _wild(value, pattern) -> bool:
    # Kyverno wildcards: "*" any run of characters (including "/"), "?" one
    # character. fnmatchcase has the same meaning for both and is
    # case-sensitive like Kyverno; neither side uses "[...]" classes.
    return fnmatch.fnmatchcase(str(value), str(pattern))


def condition_holds(cond: dict, predicate: dict) -> bool:
    got = jmespath.search(_expr(cond["key"]), predicate)
    op, want = cond["operator"], cond["value"]
    if op == "Equals":
        return got == want
    if op == "AnyIn":
        keys = got if isinstance(got, list) else [got]
        return any(_wild(k, v) for k in keys for v in want)
    # Fail closed: an operator this model does not know is never "true".
    raise ValueError(f"operator {op!r} not modelled")


def failed_conditions(att_rule: dict, predicate: dict) -> list[str]:
    out = []
    for block in att_rule.get("conditions", []):
        for cond in block.get("all", []):
            if not condition_holds(cond, predicate):
                out.append(cond.get("message") or _expr(cond["key"]))
    return out


# --------------------------------------------------------------------------- verdict

@dataclass
class KyvernoVerdict:
    verdict: str        # allow / deny / n/a
    verify_only: str    # verdict with the verifyImages rule alone
    reason: str
    statements: list[tuple[str, dict]]  # (predicateType, predicate) that reached conditions


def _rules(doc: dict) -> tuple[dict, dict | None]:
    rules = {r["name"]: r for r in doc["spec"]["rules"]}
    return rules["verify-signature-provenance-sbom"], rules.get("restrict-image-repositories")


def kyverno_verdict(image: str, attestations: list[dict], trusted: dict, doc: dict,
                    artifact_digest: str | None = None) -> KyvernoVerdict:
    verify_rule, restrict = _rules(doc)
    vi = verify_rule["verifyImages"][0]

    # 1. repository restriction (a validate pattern of "a | b | c" alternatives)
    restrict_reason = ""
    if restrict is not None:
        alts = [a.strip() for a in restrict["validate"]["pattern"]["spec"]["containers"][0]["image"].split("|")]
        if not any(_wild(image, a) for a in alts):
            restrict_reason = "restrict-image-repositories: " + restrict["validate"]["message"]

    def done(v: str, reason: str, stmts=()) -> KyvernoVerdict:
        verdict = "deny" if restrict_reason else v
        return KyvernoVerdict(verdict, v, restrict_reason or reason, list(stmts))

    # 2. verifyImages applies only to matching images; others are skipped.
    if not any(_wild(image, p) for p in vi["imageReferences"]):
        return done("allow", "verifyImages skipped: image matches no imageReferences")
    ref = parse_image_ref(image)
    # A registry serving other bytes under a digest never reaches policy:
    # the runtime re-hashes every pulled blob against the digest.
    if artifact_digest is not None and ref.digest is not None:
        return done("n/a", "content-addressed pull rejects mismatched bytes")
    # 3. mutateDigest: R1's re-tagged tag resolves to the attacker's image.
    digest = ref.digest or EVIL

    # 4. signatures / attestors (trusted CI key stands in for keyless identity)
    stmts: list[tuple[str, dict]] = []
    for env in attestations:
        try:
            stmt = parse_statement(verify_envelope(env, trusted, PAYLOAD_TYPE_INTOTO).payload)
        except (VerificationError, StatementError):
            continue
        if subject_matches(stmt, digest):
            stmts.append((stmt.get("predicateType", ""), stmt["predicate"]))
    if not stmts:
        return done("deny", "no signature from the keyless identity for this digest")

    # 5. every attestation type is required; every statement must satisfy it
    for att_rule in vi["attestations"]:
        mine = [p for t, p in stmts if t == att_rule["type"]]
        if not mine:
            return done("deny", f"no {att_rule['type']} attestation", stmts)
        for pred in mine:
            bad = failed_conditions(att_rule, pred)
            if bad:
                return done("deny", f"{att_rule['type']}: {bad[0]}", stmts)
    return done("allow", "", stmts)


# --------------------------------------------------------------------------- run

@dataclass
class Row:
    sid: str
    category: str
    expected: str
    python_gate: str
    predicted: str
    derived: KyvernoVerdict


def compare(doc: dict | None = None) -> list[Row]:
    doc = doc or yaml.safe_load(POLICY_FILE.read_text(encoding="utf-8"))
    py = {r.scenario.sid: r for r in run_all()}
    world = World(load_policy(ROOT / "policy" / "gate-policy.yaml"))
    rows = []
    for sc in SCENARIOS:
        kw = sc.build(world)
        kv = kyverno_verdict(kw["image"], kw["attestations"], world.trusted, doc,
                             kw.get("artifact_digest"))
        rows.append(Row(sc.sid, sc.category, "allow" if sc.expect_allow else "deny",
                        "allow" if py[sc.sid].allow else "deny", sc.kyverno, kv))
    return rows


def summarize(rows: list[Row]) -> dict:
    in_model = [r for r in rows if r.category == IN_MODEL]
    applicable = [r for r in in_model if r.derived.verdict != "n/a"]
    blocked = sum(r.derived.verdict == "deny" for r in applicable)
    vo_blocked = sum(r.derived.verify_only == "deny" for r in applicable)
    both = [r for r in rows if r.derived.verdict != "n/a"]
    return {
        "in_model": len(in_model),
        "kyverno_applicable": len(applicable),
        "kyverno_blocked": blocked,
        "kyverno_block_rate": round(blocked / len(applicable), 3),
        "verify_images_only_blocked": vo_blocked,
        "prediction_mismatches": [r.sid for r in rows if r.derived.verdict != r.predicted],
        "python_vs_kyverno_agree": sum(r.derived.verdict == r.python_gate for r in both),
        "python_vs_kyverno_compared": len(both),
        "python_only_denies": [r.sid for r in both
                               if r.python_gate == "deny" and r.derived.verdict == "allow"],
        "kyverno_only_denies": [r.sid for r in both
                                if r.python_gate == "allow" and r.derived.verdict == "deny"],
    }


FIELDS = ["id", "category", "expected", "python_gate", "kyverno_predicted",
          "kyverno_derived", "verify_images_only", "kyverno_reason"]


def to_csv(rows: list[Row]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, FIELDS, lineterminator="\n")  # byte-stable across OSes
    w.writeheader()
    for r in rows:
        w.writerow({"id": r.sid, "category": r.category, "expected": r.expected,
                    "python_gate": r.python_gate, "kyverno_predicted": r.predicted,
                    "kyverno_derived": r.derived.verdict,
                    "verify_images_only": r.derived.verify_only,
                    "kyverno_reason": r.derived.reason})
    return buf.getvalue()


# --------------------------------------------------------------------------- kyverno test export

def _negate(cond: dict, pred_expr: str) -> dict:
    """Turn a verifyImages condition into a validate.deny condition on a ConfigMap."""
    neg = {"Equals": "NotEquals", "AnyIn": "AnyNotIn"}[cond["operator"]]
    return {"key": "{{ " + pred_expr + "." + _expr(cond["key"]) + " }}",
            "operator": neg, "value": cond["value"]}


def cli_test_suite(rows: list[Row], doc: dict) -> dict[str, str]:
    """Files for `kyverno test kyverno/cli-test/` (name -> text).

    Each distinct predicate is stored once as a ConfigMap (data.predicate is a
    JSON string, read back with Kyverno's parse_json). One deny rule per
    attestation type re-states that type's conditions negated: any violated
    condition -> deny -> the test expects "fail". The repository rule is
    copied verbatim and tested on one Pod per scenario image.
    """
    verify_rule, restrict = _rules(doc)
    pred_expr = "parse_json(request.object.data.predicate)"
    short = {"https://slsa.dev/provenance/v1": "slsa", "https://cyclonedx.org/bom": "sbom"}
    rules, results, resources, seen = [], [], [], {}
    for att_rule in verify_rule["verifyImages"][0]["attestations"]:
        kind = short[att_rule["type"]]
        conds = [_negate(c, pred_expr) for b in att_rule.get("conditions", []) for c in b["all"]]
        rules.append({
            "name": f"{kind}-conditions",
            "match": {"any": [{"resources": {"kinds": ["ConfigMap"],
                                             "selector": {"matchLabels": {LABEL: kind}}}}]},
            "validate": {"message": f"{kind} attestation conditions",
                         "deny": {"conditions": {"any": conds}}},
        })
    if restrict is not None:
        rules.append(restrict)
    for r in rows:
        for ptype, pred in r.derived.statements:
            kind = short.get(ptype)
            if kind is None:
                continue
            text = canonical_json(pred).decode()
            if (kind, text) in seen:
                continue
            name = f"{r.sid.lower()}-{kind}"
            seen[(kind, text)] = name
            att_rule = next(a for a in verify_rule["verifyImages"][0]["attestations"]
                            if short[a["type"]] == kind)
            ok = not failed_conditions(att_rule, pred)
            resources.append({"apiVersion": "v1", "kind": "ConfigMap",
                              "metadata": {"name": name, "namespace": "default",
                                           "labels": {LABEL: kind}},
                              "data": {"predicate": text}})
            results.append({"policy": "scpipe-attestation-conditions", "rule": f"{kind}-conditions",
                            "resources": [name], "kind": "ConfigMap",
                            "result": "pass" if ok else "fail"})
    world_images = {}
    world = World(load_policy(ROOT / "policy" / "gate-policy.yaml"))
    for sc in SCENARIOS:
        world_images.setdefault(sc.build(world)["image"], sc.sid)
    if restrict is not None:
        alts = [a.strip() for a in restrict["validate"]["pattern"]["spec"]["containers"][0]["image"].split("|")]
        for image, sid in world_images.items():
            name = f"pod-{sid.lower()}"
            resources.append({"apiVersion": "v1", "kind": "Pod",
                              "metadata": {"name": name, "namespace": "default"},
                              "spec": {"containers": [{"name": "app", "image": image}]}})
            results.append({"policy": "scpipe-attestation-conditions",
                            "rule": "restrict-image-repositories", "resources": [name],
                            "kind": "Pod",
                            "result": "pass" if any(_wild(image, a) for a in alts) else "fail"})
    policy = {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy",
              "metadata": {"name": "scpipe-attestation-conditions", "annotations": {
                  "policies.kyverno.io/description":
                      "GENERATED by scripts/kyverno_compare.py from kyverno/clusterpolicy.yaml "
                      "for `kyverno test`. Not for a cluster."}},
              "spec": {"validationFailureAction": "Audit", "background": False, "rules": rules}}
    test = {"apiVersion": "cli.kyverno.io/v1alpha1", "kind": "Test",
            "metadata": {"name": "scpipe-attestation-conditions"},
            "policies": ["policy.yaml"], "resources": ["resources.yaml"], "results": results}
    header = "# GENERATED by scripts/kyverno_compare.py - do not edit by hand.\n"
    return {
        "policy.yaml": header + kyverno_yaml(policy),
        "resources.yaml": header + "---\n".join(kyverno_yaml(r) for r in resources),
        "kyverno-test.yaml": header + kyverno_yaml(test),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--csv", default=str(ROOT / "results" / "kyverno_compare.csv"))
    ap.add_argument("--cli-dir", default=str(ROOT / "kyverno" / "cli-test"))
    args = ap.parse_args(argv)
    doc = yaml.safe_load(POLICY_FILE.read_text(encoding="utf-8"))
    rows = compare(doc)
    Path(args.csv).parent.mkdir(parents=True, exist_ok=True)
    Path(args.csv).write_text(to_csv(rows), encoding="utf-8", newline="")
    out = Path(args.cli_dir)
    out.mkdir(parents=True, exist_ok=True)
    for name, text in cli_test_suite(rows, doc).items():
        (out / name).write_text(text, encoding="utf-8", newline="")
    s = summarize(rows)
    print(json.dumps(s, indent=2))
    # A disagreement with the committed prediction is a finding to look at,
    # so it fails the run (and CI) until attacks.py or the policy is fixed.
    return 1 if s["prediction_mismatches"] else 0


if __name__ == "__main__":
    sys.exit(main())
