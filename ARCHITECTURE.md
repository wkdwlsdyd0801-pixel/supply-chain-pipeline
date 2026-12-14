# Architecture

## Data flow
```
            CI (trusted builder, GitHub OIDC)                         cluster / deploy step
 source ──► build ──► digest ──► SBOM ──► DSSE sign ──► SLSA stmt ─┐
 (main)     image     sha256     CycloneDX  ECDSA P-256  in-toto v1  │   attestations
                         │                                          ├──► gate.evaluate ──► allow / deny + reasons
                         └──────────── image@sha256:... ────────────┘       ▲
                                                 policy/gate-policy.yaml ───┤
                                                      └─ render ─► kyverno/clusterpolicy.yaml (same rules)
```
The artifact digest is the only identity that crosses a stage boundary.
Tags, file names and repository paths are inputs to policy, never identities.

## Modules (`scpipe/`)
| module | responsibility | fails closed on |
| --- | --- | --- |
| `digest.py` | `sha256:<64 hex>` parse/compare, streaming file hash | any other algorithm or form |
| `sbom.py` | requirements -> CycloneDX 1.5, canonical JSON, validation | ranges, URLs, `-e`, extra indexes, include cycles |
| `sign.py` | DSSE PAE, ECDSA P-256 sign/verify, key handling | unknown key id, other curves, non-canonical DER/base64, >16 MiB |
| `provenance.py` | in-toto statements: SLSA v1 provenance, SBOM attestation | non-sha256 subjects, short commits, malformed refs |
| `gate.py` | policy load, four checks, Kyverno rendering | unknown policy keys, missing evidence |
| `cli.py` | `python -m scpipe {digest,sbom,sign,provenance,verify,gate}` | exit 0 allow / 1 deny / 2 cannot evaluate |

## Gate decision
`evaluate(image, attestations, policy)` runs all four checks and reports every
reason, so one run explains the whole failure:
1. **image** - pinned by digest, repository on the allow list with a `/`
   boundary, artifact bytes hash to that digest, digest not revoked.
2. **signature** - each envelope verifies under a trusted key; the payload
   type is inside the signature, so an SBOM cannot pose as provenance.
3. **provenance** - a signed SLSA statement *about this digest* from the exact
   trusted builder, expected repository and an allowed ref.
4. **sbom** - a signed CycloneDX statement about this digest; denied
   names/versions, one-edit look-alikes of protected names, internal names
   only at their pinned version.

Unsigned or unrelated statements are ignored rather than trusted, so an
attacker adding extra evidence can never turn a deny into an allow.

## One policy, two enforcers
`policy/gate-policy.yaml` is the single source of truth. `--emit-kyverno`
renders it into a `ClusterPolicy` with a `verifyImages` rule (keyless
attestor, `verifyDigest`, `mutateDigest`, SLSA and CycloneDX conditions)
and a `restrict-image-repositories` rule. `tests/test_gate.py` fails if the
committed YAML drifts from the rendering. Edit distance and revocation have
no Kyverno equivalent and stay Python-only (measured in README 4.3).

## Evaluation harness (`scripts/`)
- `attacks.py` - 25 attacks + 1 honest release built from fresh keys and
  run through the real `gate.evaluate` -> `results/attacks.csv`.
- `kyverno_compare.py` - Kyverno's verdict per scenario derived from the
  committed ClusterPolicy (+ `kyverno/cli-test/` for the real Kyverno CLI).
- `bench.py` - time/bytes per stage -> `results/bench.csv`.
- `ci_live.py` - CI-only helpers: SLSA predicate for cosign, syft vs scpipe SBOM diff.

## Trust boundaries
Trusted: protected `main`, the CI workflow identity, keys/roots in the policy.
Untrusted: registry contents, tags, package indexes, any runner not named
as a builder, every attestation until its signature and subject check out.
