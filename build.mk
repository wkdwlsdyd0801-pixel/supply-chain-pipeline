# build.mk - one-command reproduction (named build.mk, use `make -f build.mk`).
#   make -f build.mk test     # pytest
#   make -f build.mk repro    # tests + every README number, fails on drift
#   make -f build.mk kyverno  # optional: real Kyverno CLI on kyverno/cli-test
#   make -f build.mk clean
#
# Everything is deterministic except timings: keys are generated fresh but
# key ids are masked in results/attacks.csv, SBOMs carry no wall-clock time.

PYTHON ?= python3
OUT    := out

.PHONY: test repro attacks kyverno-compare bench kyverno clean

test:
	$(PYTHON) -m pytest -q

$(OUT):
	mkdir -p $@

# Recompute into out/ and diff against the committed results: a changed
# verdict or a stale fixture is a failure, not a silent update.
attacks: | $(OUT)
	$(PYTHON) scripts/attacks.py --csv $(OUT)/attacks.csv --md
	diff results/attacks.csv $(OUT)/attacks.csv

kyverno-compare: | $(OUT)
	$(PYTHON) scripts/kyverno_compare.py --csv $(OUT)/kyverno_compare.csv --cli-dir $(OUT)/cli-test
	diff results/kyverno_compare.csv $(OUT)/kyverno_compare.csv
	diff -r kyverno/cli-test $(OUT)/cli-test

# Timings depend on the machine, so they are written to out/ and not diffed.
bench: | $(OUT)
	$(PYTHON) scripts/bench.py --csv $(OUT)/bench.csv

repro: test attacks kyverno-compare bench

kyverno:
	kyverno test kyverno/cli-test/

clean:
	rm -rf $(OUT) .pytest_cache
