"""Python gate vs Kyverno: derived verdicts, the R4 hole, and the CLI test suite."""
import jmespath
import pytest
import yaml
from jmespath import functions

from scripts.kyverno_compare import (POLICY_FILE, ROOT, _wild, cli_test_suite,
                                     compare, condition_holds, summarize, to_csv)


@pytest.fixture(scope="module")
def doc():
    return yaml.safe_load(POLICY_FILE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def rows(doc):
    return compare(doc)


def test_derived_verdicts_match_the_committed_predictions(rows):
    s = summarize(rows)
    assert s["prediction_mismatches"] == []
    assert (s["kyverno_blocked"], s["kyverno_applicable"]) == (15, 18)


def test_python_gate_is_never_weaker_than_kyverno(rows):
    # Kyverno may miss (typosquat, revocation) but must never be the only
    # one to deny: that would mean the Python gate lost a check.
    s = summarize(rows)
    assert s["kyverno_only_denies"] == []
    assert sorted(s["python_only_denies"]) == ["D1", "D2", "X2"]


def test_verify_images_alone_skips_lookalike_repository(rows):
    # The finding behind the restrict-image-repositories rule.
    r4 = next(r for r in rows if r.sid == "R4")
    assert r4.derived.verify_only == "allow" and r4.derived.verdict == "deny"


def test_wildcards_keep_the_slash_boundary():
    assert _wild("ghcr.io/OWNER/demo-app@sha256:ab", "ghcr.io/OWNER/*")
    assert not _wild("ghcr.io/OWNER-evil/demo-app@sha256:ab", "ghcr.io/OWNER/*")
    assert _wild("refs/tags/v1.2.0", "refs/tags/v*")
    assert not _wild("refs/heads/feature", "refs/tags/v*")


def test_unknown_operator_fails_closed():
    with pytest.raises(ValueError):
        condition_holds({"key": "{{ a }}", "operator": "GreaterThan", "value": 1}, {"a": 2})


def test_committed_results_match_a_fresh_run(rows, doc):
    assert (ROOT / "results" / "kyverno_compare.csv").read_text(encoding="utf-8") == to_csv(rows)
    for name, text in cli_test_suite(rows, doc).items():
        assert (ROOT / "kyverno" / "cli-test" / name).read_text(encoding="utf-8") == text, name


class _KyvernoFns(functions.Functions):
    # Kyverno's parse_json, so the exported deny conditions can be evaluated
    # here with the same JMESPath text the real CLI receives in CI.
    @functions.signature({"types": ["string"]})
    def _func_parse_json(self, s):
        import json
        return json.loads(s)


def _deny(cond, obj) -> bool:
    expr = cond["key"].strip()[2:-2].strip()
    got = jmespath.search(expr, {"request": {"object": obj}},
                          options=jmespath.Options(custom_functions=_KyvernoFns()))
    if cond["operator"] == "NotEquals":
        return got != cond["value"]
    assert cond["operator"] == "AnyNotIn"
    return not any(_wild(got, v) for v in cond["value"])


def test_exported_kyverno_suite_is_self_consistent(rows, doc):
    files = cli_test_suite(rows, doc)
    policy = yaml.safe_load(files["policy.yaml"])
    resources = {r["metadata"]["name"]: r for r in yaml.safe_load_all(files["resources.yaml"])}
    rules = {r["name"]: r for r in policy["spec"]["rules"]}
    results = yaml.safe_load(files["kyverno-test.yaml"])["results"]
    assert {x["result"] for x in results} == {"pass", "fail"}  # both outcomes exercised
    for res in results:
        obj = resources[res["resources"][0]]
        rule = rules[res["rule"]]
        if res["kind"] == "ConfigMap":
            denied = any(_deny(c, obj) for c in rule["validate"]["deny"]["conditions"]["any"])
        else:
            alts = [a.strip() for a in rule["validate"]["pattern"]["spec"]["containers"][0]["image"].split("|")]
            denied = not any(_wild(c["image"], a) for c in obj["spec"]["containers"] for a in alts)
        assert res["result"] == ("fail" if denied else "pass"), res
