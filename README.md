# supply-chain-pipeline

A build pipeline that makes every release **verifiable before it runs**: an
SBOM, a signature and a SLSA provenance statement are produced for each
artifact, and an admission gate (Python policy engine + Kyverno in Kubernetes)
refuses anything whose evidence is missing, forged or does not match.

**Results in one line:** the gate denies 19 / 19 in-model attacks with no
false positive on an honest release, at 0.3 ms per in-process decision; the
same policy rendered for Kyverno blocks 15 / 18, and the 6 attacks that still
pass are named with their reason (section 5).

> Scope: every attack here is run offline against this repository's own gate
> and your own fork's registry. Nothing targets third-party systems.

## 1. Problem
Most real supply-chain incidents (SolarWinds, Codecov, `event-stream`,
`ua-parser-js`) did not break cryptography; they changed *what was built* or
*what was pulled* somewhere between source and production, and nothing
downstream checked. Questions this project answers with measurements:

1. Which tampering attacks does a sign + provenance + SBOM gate actually stop,
   and which does it miss by design? *(answered in 4.1)*
2. What does the evidence cost (pipeline time, bytes, admission latency)? *(answered in 4.2)*
3. How close does a small, auditable Python gate get to Kyverno's verdicts? *(answered in 4.3)*

## 2. Threat model
- **Attacker can**: push to the registry (re-tag or replace an image), publish
  a look-alike or newer-version package (dependency confusion / typosquat),
  replay an old signed but vulnerable release, run a build on an untrusted
  runner and forge its provenance.
- **Trusted**: the source repository's protected branch, the CI builder
  identity (GitHub OIDC), the verification keys / Fulcio root configured in the gate.
- **Out of scope**: a malicious maintainer committing to the protected branch,
  a compromised CI provider, kernel/runtime escapes after admission.

## 3. Design (details in [ARCHITECTURE.md](ARCHITECTURE.md))
```
source -> build -> digest -> SBOM (CycloneDX) -> sign (DSSE) -> SLSA provenance
                                                                     |
                          deploy request --> gate: verify all of it --> allow / deny
```
- Every stage keys on the artifact's `sha256` digest, never a tag (`scpipe/digest.py`).
- **SBOM** (`scpipe/sbom.py`): CycloneDX 1.5 from exact `==` pins only
  (ranges, URLs, `-e`, extra indexes are rejected), PyPI purls, SHA-256 of
  wheels and shipped files, SPDX licenses from an explicit map. Output is
  canonical JSON with no wall-clock time, so the same inputs give the same
  digest on any OS and in any input order (`SOURCE_DATE_EPOCH` optional).
- **Sign** (`scpipe/sign.py`): DSSE envelopes with ECDSA P-256 (cosign's
  attestation format). The payload type is inside the signed PAE, so an SBOM
  signature cannot be replayed as provenance; verification pins the curve,
  requires a trusted key id, strict base64 and canonical DER, and fails closed.
- **Provenance** (`scpipe/provenance.py`): in-toto v1 statements bound to the
  artifact digest: SLSA v1 provenance (builder, repo, ref, full commit hash)
  and a CycloneDX SBOM attestation. Policy checks: exact trusted builder id,
  expected repository, allowed refs (`main`, `v*` tags), sha256-only subjects.
- **Gate** (`scpipe/gate.py`): one decision from four checks, all required:
  *image* (pinned by digest, allowed repository with a `/` boundary, bytes
  match, digest not revoked), *signature* (trusted key), *provenance* (SLSA
  about this digest from the trusted builder/repo/ref), *sbom* (signed SBOM
  about this digest with no denied package/version, no one-edit look-alike of
  a protected name, internal packages at their pinned version). Missing
  evidence is a deny; every reason is reported. The policy is one YAML file
  (`policy/gate-policy.yaml`, unknown keys rejected) that is also rendered
  into a Kyverno `ClusterPolicy` (`kyverno/clusterpolicy.yaml`, a test fails
  if the two drift): a `verifyImages` rule plus a `restrict-image-repositories`
  rule. Typosquat distance and revocation are Python-only.
- Stages are separate CLI sub-commands: `python -m scpipe {digest,sbom,sign,provenance,verify,gate}`.
- CI (`ci/ci.yml`) runs the real tools on a pushed image: syft (SBOM diff vs
  scpipe, scenario D7), cosign keyless sign/attest, Kyverno `verifyImages`,
  slsa-github-generator + slsa-verifier; the offline jobs fail on any drift
  of the committed results.

## 4. Results
### 4.1 Attack scenarios (`python scripts/attacks.py`, full table in `results/attacks.csv`)
25 offline attacks plus one honest release go through the real `gate.evaluate`;
`tests/test_attacks.py` fails if any verdict changes.

| group | attacks | Python gate denies | Kyverno (predicted) |
| --- | --- | --- | --- |
| registry: re-tag, image swap, byte swap, look-alike repo | 4 | 4 | 3 (+1 n/a: pulls by digest) |
| signature: unsigned, own key, edited payload, relabelled type | 4 | 4 | 4 |
| provenance: branch, fork, builder prefix, self-hosted, stripped | 5 | 5 | 5 |
| dependency: 2 typosquats, confusion, malicious, vulnerable pin | 5 | 5 | 3 |
| replay after revocation | 1 | 1 | 0 |
| **in threat model** | **19** | **19 (100%)** | **15 / 18 (83%)** |
| passes, closable by policy (2-edit typosquat, replay before revocation) | 2 | 0 | 0 |
| passes, out of scope (SBOM omission, insider commit, builder or key compromise) | 4 | 0 | 0 |

The honest release is allowed (no false positive). The Kyverno column is
derived from the committed policy in 4.3, not assumed.

### 4.2 Cost of the evidence (`python scripts/bench.py`, `results/bench.csv`)
p50 over 200 runs after warm-up; CPython 3.13, Linux x86_64, 2 vCPU (cloud VM).

| stage | p50 | size |
| --- | --- | --- |
| SBOM, 10 / 100 / 1000 packages | 0.11 / 0.88 / 8.7 ms | 3.0 / 26 / 260 KB |
| DSSE sign / verify (100-package SBOM) | 0.12 / 0.31 ms | 35.7 KB envelope |
| SLSA provenance attestation | - | 1.3 KB |
| gate decision, honest release (in-process) | 0.30 ms (p95 0.46) | - |
| gate decision, 100-package SBOM | 1.29 ms | - |
| gate decision, attacker-signed (S2) | 0.03 ms | - |
| `python -m scpipe gate` as a new process | 101 ms (p95 130) | - |
| whole attack suite (26 runs, incl. keygen) | 20 ms | - |

SBOM size and time grow linearly (about 260 bytes and 9 us per package).
A forged attestation is rejected before any elliptic-curve work (unknown key
id), so denying is 10x cheaper than allowing. In-process the gate fits a
webhook budget easily; as a CLI step, interpreter start-up dominates.
Sigstore keyless signing and Kyverno `verifyImages` add network round-trips
(Fulcio, Rekor, registry); CI's `live` job records them in `cosign_timings.txt`.

### 4.3 Python gate vs Kyverno (`python scripts/kyverno_compare.py`)
The Kyverno verdict of every scenario is derived from `kyverno/clusterpolicy.yaml`
itself: image patterns, digest resolution, required attestation types and the
policy's JMESPath conditions (`results/kyverno_compare.csv`). The conditions are
also exported as a `kyverno test` suite (`kyverno/cli-test/`, 17 expectations)
that CI runs on the real Kyverno CLI.

- Kyverno blocks **15 / 18** applicable in-model attacks; the Python gate 19 / 19.
  They agree on 22 / 25 comparable scenarios; every difference is a Python-only
  deny (D1, D2 typosquats; X2 revocation). Kyverno never denies what Python allows.
- **Finding:** with the `verifyImages` rule alone, R4 (image + evidence copied
  to `ghcr.io/OWNER-evil/...`) is *admitted*: an image outside `imageReferences`
  is skipped, not denied (14 / 18). The rendered policy now adds
  `restrict-image-repositories`, which keeps the `/` boundary and closes it.
- Signature checks are modelled offline with the CI key; the keyless
  Fulcio/Rekor path runs only in the `live` CI job.

## 5. Limitations
- Kyverno comparison: the offline model (`kyverno_compare.py`) stands in for
  keyless verification; only the `live` job exercises Fulcio, Rekor and GHCR.
- Evidence proves *where and how* an image was built, not that its code is
  benign: a malicious commit on `main` or a compromised builder/key passes (O1-O3).
- The SBOM is trusted as signed; a dependency installed outside it passes (D7).
- Typosquat detection is edit distance 1 on a short protected list (misses D6).
- A signed old release passes until its digest is revoked (X1).
- The demo image's base is resolved to a digest in CI at build time; a fork
  should commit that digest so the Dockerfile alone is reproducible.
- Benchmarks are from one 2-vCPU cloud VM; rerun `bench.py` on your hardware.
- Keys in the offline suite are local test keys, not a real PKI; the keyless
  Sigstore path is only exercised by CI, not by the committed numbers.

## Reproduce
```bash
make -f build.mk repro            # tests (119) + attack suite + Kyverno comparison + benchmarks;
                                  # fails if any committed result in results/ drifts
docker build -t supply-chain-pipeline . && docker run --rm supply-chain-pipeline   # same, non-root
```
Seeds are irrelevant here: SBOMs carry no wall-clock time and key ids are masked
in the CSVs, so only the timing columns change between runs. CI (`ci/ci.yml`,
installed as `.github/workflows/ci.yml`) runs the same targets plus the live jobs.

## Run
```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
python scripts/attacks.py --md          # attack suite -> results/attacks.csv
python scripts/kyverno_compare.py       # -> results/kyverno_compare.csv, kyverno/cli-test/
python scripts/bench.py                 # -> results/bench.csv
kyverno test kyverno/cli-test/          # optional, needs the Kyverno CLI
python -m scpipe digest demo-app/app.py
python -m scpipe sbom --name demo-app --version 0.1.0 -r requirements.txt \
    -f demo-app/app.py -f demo-app/Dockerfile -o out/demo-app.sbom.json
python -m scpipe sign --gen-key out/test-signing.key        # local test key only
python -m scpipe provenance --artifact demo-app/app.py --key out/test-signing.key \
    --builder-id local-test --repository https://github.com/OWNER/supply-chain-pipeline \
    --ref refs/heads/main --commit $(git rev-parse HEAD) -o out/app.intoto.json
python -m scpipe verify out/app.intoto.json --pub out/test-signing.key.pub \
    --artifact demo-app/app.py --trusted-builder local-test
python -m scpipe gate --policy policy/gate-policy.yaml --pub out/test-signing.key.pub \
    --image ghcr.io/OWNER/demo-app@sha256:<digest> --attestation out/app.intoto.json --json
python -m scpipe gate --policy policy/gate-policy.yaml --emit-kyverno -o kyverno/clusterpolicy.yaml
```

## License
MIT - see [LICENSE](LICENSE).
