"""Benchmark smoke test: every metric is produced and the byte sizes are stable."""
from scripts.bench import SBOM_SIZES, run


def test_bench_quick_produces_every_metric():
    rows = run(quick=True)
    by = {(r["metric"], r["n"]): r["value"] for r in rows}
    for n in SBOM_SIZES:
        assert by[("sbom_build_p50", n)] > 0
    sizes = [by[("sbom_bytes", n)] for n in SBOM_SIZES]
    # Canonical JSON: sizes are deterministic and grow linearly with packages.
    assert sizes == sorted(sizes) and 8 < sizes[2] / sizes[1] < 11
    for m in ("dsse_sign_p50", "dsse_verify_p50", "gate_allow_p50", "gate_deny_p50",
              "cli_gate_process_p50"):
        assert any(r["metric"] == m and r["value"] > 0 for r in rows), m


def test_byte_sizes_are_deterministic():
    a = {(r["metric"], r["n"]): r["value"] for r in run(quick=True) if r["unit"] == "bytes"}
    b = {(r["metric"], r["n"]): r["value"] for r in run(quick=True) if r["unit"] == "bytes"}
    assert a == b
