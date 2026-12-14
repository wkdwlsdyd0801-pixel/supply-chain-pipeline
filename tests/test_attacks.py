"""The attack suite is a regression test: every scenario must keep its verdict."""
import pytest

from scripts.attacks import (GAP, IN_MODEL, OUT, ROOT, SCENARIOS, run_all,
                             summarize, to_csv)


@pytest.fixture(scope="module")
def results():
    return run_all()


def test_every_scenario_matches_its_expectation(results):
    wrong = [(r.scenario.sid, r.allow, r.first_reason) for r in results if not r.as_expected]
    assert wrong == []


def test_all_in_model_attacks_are_denied(results):
    s = summarize(results)
    assert s["in_model"] >= 15 and s["python_blocked"] == s["in_model"]


def test_honest_release_is_the_only_clean_allow(results):
    # A gate that denies everything would "block 100%"; the baseline proves
    # the suite also measures false positives.
    base = [r for r in results if r.scenario.category == "baseline"]
    assert len(base) == 1 and base[0].allow and base[0].failed_checks == []


def test_passing_attacks_are_all_labelled(results):
    # Anything that gets through must be a documented gap or out of scope.
    for r in results:
        if r.allow and r.scenario.category != "baseline":
            assert r.scenario.category in (GAP, OUT) and r.scenario.note


def test_ids_unique_and_categories_known():
    ids = [s.sid for s in SCENARIOS]
    assert len(ids) == len(set(ids))
    assert {s.category for s in SCENARIOS} <= {"baseline", IN_MODEL, GAP, OUT}
    assert {s.kyverno for s in SCENARIOS} <= {"allow", "deny", "n/a"}


def test_committed_results_match_a_fresh_run(results):
    # results/attacks.csv is quoted in the README; it must not go stale.
    committed = (ROOT / "results" / "attacks.csv").read_text(encoding="utf-8")
    assert committed == to_csv(results)
