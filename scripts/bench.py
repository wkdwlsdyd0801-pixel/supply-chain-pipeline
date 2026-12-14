"""Measure what the evidence costs: time and bytes for every pipeline stage.

Questions answered (README section 4.2):
  * How long does each stage take - SBOM generation, DSSE signing,
    verification, a full gate decision - and how does SBOM size scale?
  * How large is the evidence that travels with an image?
  * What is the end-to-end latency of `scpipe gate` as a fresh process
    (what a CI step or an admission hook would actually pay)?

Timings use perf_counter_ns and report the median (p50) and p95 over many
repetitions after a warm-up, because single runs on a shared CI runner are
noisy. Byte sizes are deterministic (canonical JSON, fixed digests) and are
checked by tests/test_bench.py; timings are a snapshot of one machine and
are written together with its Python version and platform.

Usage:  python scripts/bench.py [--csv results/bench.csv] [--quick]
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scpipe.gate import evaluate, load_policy  # noqa: E402
from scpipe.provenance import sbom_statement, statement_bytes  # noqa: E402
from scpipe.sbom import Package, build_sbom, canonical_json  # noqa: E402
from scpipe.sign import (PAYLOAD_TYPE_INTOTO,  # noqa: E402
                         public_key_pem, sign_envelope, verify_envelope)
from scripts.attacks import GOOD, REGISTRY, World  # noqa: E402

SBOM_SIZES = (10, 100, 1000)  # number of pinned packages in the SBOM


def _packages(n: int) -> list[Package]:
    # Synthetic but realistic: name + exact pin + one wheel hash each, like a
    # `pip-compile --generate-hashes` lock file.
    return [Package(f"pkg-{i:04d}", f"1.{i % 50}.{i % 7}", (f"{i:064x}",)) for i in range(n)]


def _time(fn, reps: int, warmup: int = 3) -> tuple[float, float]:
    """(p50, p95) in milliseconds."""
    for _ in range(warmup):
        fn()
    xs = []
    for _ in range(reps):
        t = time.perf_counter_ns()
        fn()
        xs.append((time.perf_counter_ns() - t) / 1e6)
    xs.sort()
    return statistics.median(xs), xs[min(len(xs) - 1, int(round(0.95 * (len(xs) - 1))))]


def run(quick: bool = False) -> list[dict]:
    reps = 5 if quick else 200
    rows: list[dict] = []

    def add(metric, n, value, unit, note=""):
        rows.append({"metric": metric, "n": n, "value": value, "unit": unit, "note": note})

    world = World(load_policy(ROOT / "policy" / "gate-policy.yaml"))
    key = world.ci_key

    # 1. SBOM generation scales with the number of components ----------------
    for n in SBOM_SIZES:
        pkgs = _packages(n)
        p50, p95 = _time(lambda: canonical_json(build_sbom("demo-app", "1.0.0", pkgs)),
                         max(3, reps // (10 if n >= 1000 else 1)))
        add("sbom_build_p50", n, round(p50, 3), "ms")
        add("sbom_build_p95", n, round(p95, 3), "ms")
        add("sbom_bytes", n, len(canonical_json(build_sbom("demo-app", "1.0.0", pkgs))), "bytes",
            "canonical JSON, 1 sha256 per package")

    # 2. signing and verification of one SBOM attestation (n=100) ------------
    sbom100 = build_sbom("demo-app", "1.0.0", _packages(100))
    payload = statement_bytes(sbom_statement("demo-app", GOOD, sbom100))
    env = sign_envelope(payload, PAYLOAD_TYPE_INTOTO, key)
    p50, p95 = _time(lambda: sign_envelope(payload, PAYLOAD_TYPE_INTOTO, key), reps)
    add("dsse_sign_p50", 100, round(p50, 3), "ms", "ECDSA P-256 over PAE")
    add("dsse_sign_p95", 100, round(p95, 3), "ms")
    p50, p95 = _time(lambda: verify_envelope(env, world.trusted, PAYLOAD_TYPE_INTOTO), reps)
    add("dsse_verify_p50", 100, round(p50, 3), "ms", "incl. strict base64 + canonical DER")
    add("dsse_verify_p95", 100, round(p95, 3), "ms")
    add("sbom_attestation_bytes", 100, len(json.dumps(env, sort_keys=True)), "bytes",
        "DSSE envelope, base64 payload")
    honest = world.honest()
    add("provenance_attestation_bytes", 1, len(json.dumps(honest[0], sort_keys=True)), "bytes",
        "SLSA v1 statement in DSSE")

    # 3. a full gate decision (in-process: what an admission webhook pays) ---
    image = f"{REGISTRY}@{GOOD}"
    p50, p95 = _time(lambda: evaluate(image, honest, world.policy, world.trusted), reps)
    add("gate_allow_p50", 2, round(p50, 3), "ms", "honest release, 2 attestations")
    add("gate_allow_p95", 2, round(p95, 3), "ms")
    forged = [world.provenance(key=world.attacker_key), world.sbom(key=world.attacker_key)]
    p50, p95 = _time(lambda: evaluate(image, forged, world.policy, world.trusted), reps)
    add("gate_deny_p50", 2, round(p50, 3), "ms", "attacker-signed evidence (S2)")
    big = [honest[0], env]  # env = the 100-package SBOM attestation from step 2
    p50, p95 = _time(lambda: evaluate(image, big, world.policy, world.trusted), reps)
    add("gate_allow_sbom100_p50", 100, round(p50, 3), "ms", "SBOM with 100 packages (typosquat scan)")

    # 4. the whole attack suite ---------------------------------------------
    from scripts.attacks import run_all
    p50, _ = _time(lambda: run_all(world.policy), max(3, reps // 20), warmup=1)
    add("attack_suite_p50", 26, round(p50, 1), "ms", "25 attacks + baseline, incl. key generation")

    # 5. `scpipe gate` as a fresh process (interpreter start + imports) ------
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "ci.pub").write_bytes(public_key_pem(key.public_key()))
        files = []
        for i, e in enumerate(honest):
            f = t / f"att{i}.json"
            f.write_text(json.dumps(e), encoding="utf-8")
            files += ["--attestation", str(f)]
        cmd = [sys.executable, "-m", "scpipe", "gate", "--policy", str(ROOT / "policy" / "gate-policy.yaml"),
               "--pub", str(t / "ci.pub"), "--image", image, *files]

        def once():
            r = subprocess.run(cmd, cwd=ROOT, capture_output=True)
            if r.returncode != 0:
                raise RuntimeError(r.stderr.decode())
        p50, p95 = _time(once, 3 if quick else 20, warmup=1)
        add("cli_gate_process_p50", 2, round(p50, 1), "ms", "python -m scpipe gate, cold process")
        add("cli_gate_process_p95", 2, round(p95, 1), "ms")

    env_note = f"{platform.python_implementation()} {platform.python_version()}, {platform.system()} {platform.machine()}, {os.cpu_count()} CPU"
    add("environment", 0, 0, "-", env_note)
    return rows


FIELDS = ["metric", "n", "value", "unit", "note"]


def to_csv(rows: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, FIELDS, lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--csv", default=str(ROOT / "results" / "bench.csv"))
    ap.add_argument("--quick", action="store_true", help="few repetitions (tests / smoke)")
    args = ap.parse_args(argv)
    rows = run(args.quick)
    Path(args.csv).parent.mkdir(parents=True, exist_ok=True)
    Path(args.csv).write_text(to_csv(rows), encoding="utf-8", newline="")
    for r in rows:
        print(f"{r['metric']:<30} n={r['n']:<5} {r['value']:>10} {r['unit']:<5} {r['note']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
