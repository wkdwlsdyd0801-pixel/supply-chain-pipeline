"""Admission gate: each check denies on its own, and only full evidence allows."""
import json

import pytest
import yaml

from scpipe.cli import main
from scpipe.digest import bytes_digest
from scpipe.gate import (PolicyError, evaluate, kyverno_from_policy, load_policy,
                         looks_like, parse_image_ref, repo_allowed)
from scpipe.provenance import sbom_statement, slsa_provenance, statement_bytes
from scpipe.sbom import Package, build_sbom, canonical_json
from scpipe.sign import PAYLOAD_TYPE_INTOTO, generate_key, key_id, sign_envelope

REPO = "https://github.com/OWNER/supply-chain-pipeline"
BUILDER = REPO + "/.github/workflows/ci.yml@refs/heads/main"
DIGEST = bytes_digest(b"demo-image")
IMAGE = f"ghcr.io/OWNER/demo-app@{DIGEST}"
KEY = generate_key()
TRUSTED = {key_id(KEY.public_key()): KEY.public_key()}


@pytest.fixture(scope="module")
def policy():
    return load_policy("policy/gate-policy.yaml")


def prov_env(digest=DIGEST, key=KEY, **kw):
    args = dict(builder_id=BUILDER, repository=REPO, ref="refs/heads/main",
                commit="c" * 40, workflow=".github/workflows/ci.yml")
    args.update(kw)
    stmt = slsa_provenance("demo-app", digest, **args)
    return sign_envelope(statement_bytes(stmt), PAYLOAD_TYPE_INTOTO, key)


def sbom_env(pkgs=(Package("cryptography", "44.0.2"),), digest=DIGEST, key=KEY):
    stmt = sbom_statement("demo-app", digest, build_sbom("demo-app", "0.1.0", list(pkgs)))
    return sign_envelope(statement_bytes(stmt), PAYLOAD_TYPE_INTOTO, key)


def run(policy, image=IMAGE, envs=None, **kw):
    envs = [prov_env(), sbom_env()] if envs is None else envs
    return evaluate(image, envs, policy, TRUSTED, **kw)


def test_full_evidence_is_allowed(policy):
    d = run(policy)
    assert d.allow and d.reasons == [] and all(d.checks.values())


def test_tag_only_reference_denied(policy):
    d = run(policy, image="ghcr.io/OWNER/demo-app:1.0")
    assert not d.allow and not d.checks["image"]
    assert any("by tag" in r for r in d.reasons)


@pytest.mark.parametrize("image", [
    f"ghcr.io/OWNER-evil/demo-app@{DIGEST}",   # prefix trick
    f"docker.io/library/demo-app@{DIGEST}",
])
def test_repository_allow_list(policy, image):
    assert not run(policy, image=image).checks["image"]


def test_artifact_must_match_digest(policy):
    d = run(policy, artifact_digest=bytes_digest(b"other bytes"))
    assert not d.checks["image"]


def test_revoked_digest_denied_even_with_valid_evidence(policy):
    policy.revoked_digests.add(DIGEST.split(":")[1])
    try:
        d = run(policy)
        assert not d.allow and any("revoked" in r for r in d.reasons)
    finally:
        policy.revoked_digests.clear()


def test_no_attestations_denied(policy):
    d = run(policy, envs=[])
    assert not d.allow
    assert not d.checks["signature"] and not d.checks["provenance"] and not d.checks["sbom"]


def test_untrusted_key_denied(policy):
    other = generate_key()
    d = run(policy, envs=[prov_env(key=other), sbom_env(key=other)])
    assert not d.allow and not d.checks["signature"]


def test_tampered_envelope_denied(policy):
    env = prov_env()
    stmt = json.loads(__import__("base64").b64decode(env["payload"]))
    stmt["predicate"]["runDetails"]["builder"]["id"] = "evil"
    env["payload"] = __import__("base64").b64encode(canonical_json(stmt)).decode()
    d = run(policy, envs=[env, sbom_env()])
    assert not d.allow and not d.checks["provenance"]


def test_evidence_about_another_image_does_not_count(policy):
    other = bytes_digest(b"other-image")
    d = run(policy, envs=[prov_env(digest=other), sbom_env(digest=other)])
    assert d.checks["signature"]          # signatures are fine...
    assert not d.checks["provenance"]     # ...but say nothing about THIS digest
    assert not d.checks["sbom"]


@pytest.mark.parametrize("kw", [
    {"builder_id": "https://github.com/attacker/fork/.github/workflows/ci.yml@refs/heads/main"},
    {"repository": "https://github.com/attacker/supply-chain-pipeline"},
    {"ref": "refs/heads/feature-unreviewed"},
])
def test_untrusted_provenance_denied(policy, kw):
    d = run(policy, envs=[prov_env(**kw), sbom_env()])
    assert not d.allow and not d.checks["provenance"]


@pytest.mark.parametrize("pkg, needle", [
    (Package("event-stream", "3.3.6"), "flatmap-stream"),
    (Package("ctx", "0.2.6"), "ctx"),
    (Package("pyyaml", "5.3.1"), "CVE-2020-14343"),
    (Package("reqeusts", "2.31.0"), "typosquat"),
    (Package("py-yaml", "6.0.2"), "typosquat"),
    (Package("scpipe-internal-utils", "99.0.0"), "expected ==1.4.2"),
])
def test_sbom_rules_deny(policy, pkg, needle):
    d = run(policy, envs=[prov_env(), sbom_env(pkgs=[pkg])])
    assert not d.allow and not d.checks["sbom"]
    assert any(needle in r for r in d.reasons), d.reasons


def test_safe_versions_and_internal_pin_allowed(policy):
    pkgs = [Package("pyyaml", "6.0.2"), Package("event-stream", "4.0.1"),
            Package("scpipe-internal-utils", "1.4.2")]
    assert run(policy, envs=[prov_env(), sbom_env(pkgs=pkgs)]).allow


def test_missing_sbom_denied_when_required(policy):
    assert not run(policy, envs=[prov_env()]).checks["sbom"]


def test_image_ref_parsing():
    r = parse_image_ref(f"localhost:5000/demo-app:1.0@{DIGEST}")
    assert (r.repository, r.tag, r.digest) == ("localhost:5000/demo-app", "1.0", DIGEST)
    assert parse_image_ref("localhost:5000/demo-app").tag is None  # port, not tag
    for bad in ["", "app@sha256:ABC", f"app@{DIGEST.upper()}", "a b"]:
        with pytest.raises(ValueError):
            parse_image_ref(bad)


def test_repo_prefix_boundary():
    assert repo_allowed("ghcr.io/o/app", ["ghcr.io/o"])
    assert not repo_allowed("ghcr.io/o-evil/app", ["ghcr.io/o"])


def test_lookalike_detection():
    prot = {"requests", "urllib3", "pyyaml"}
    assert looks_like("requests", prot) is None          # the real one
    assert looks_like("requets", prot) == "requests"     # deletion
    assert looks_like("rqeuests", prot) == "requests"    # transposition
    assert looks_like("urllib4", prot) == "urllib3"      # substitution
    assert looks_like("py-yaml", prot) == "pyyaml"       # separator
    assert looks_like("flask", prot) is None


@pytest.mark.parametrize("patch, msg", [
    ({"provenance": {"trusted_builder": ["x"]}}, "unknown key"),       # typo
    ({"provenance": {"trusted_builders": []}}, "must not be empty"),
    ({"image": {"revoked_digests": ["sha256:abc"]}}, "revoked_digests"),
    ({"kind": "Other"}, "GatePolicy"),
])
def test_bad_policy_fails_closed(tmp_path, patch, msg):
    doc = yaml.safe_load(open("policy/gate-policy.yaml"))
    doc.update(patch)
    p = tmp_path / "p.yaml"
    p.write_text(yaml.safe_dump(doc))
    with pytest.raises(PolicyError, match=msg):
        load_policy(p)


def test_committed_kyverno_policy_matches_gate_policy(policy):
    # Drift guard: editing gate-policy.yaml without re-rendering fails CI.
    with open("kyverno/clusterpolicy.yaml") as fh:
        assert yaml.safe_load(fh) == kyverno_from_policy(policy)


def test_kyverno_rendering_covers_policy(policy):
    rule = kyverno_from_policy(policy)["spec"]["rules"][0]["verifyImages"][0]
    assert rule["verifyDigest"] and rule["required"] and rule["mutateDigest"]
    types = [a["type"] for a in rule["attestations"]]
    assert types == ["https://slsa.dev/provenance/v1", "https://cyclonedx.org/bom"]
    keys = " ".join(c["key"] for c in rule["attestations"][1]["conditions"][0]["all"])
    for name in ("event-stream", "ctx", "pyyaml", "scpipe-internal-utils"):
        assert f"'{name}'" in keys


def test_gate_cli_end_to_end(tmp_path, capsys):
    key = tmp_path / "k.key"
    assert main(["sign", "--gen-key", str(key)]) == 0
    art = tmp_path / "image.tar"
    art.write_bytes(b"image")
    dig = bytes_digest(b"image")
    prov = tmp_path / "prov.json"
    assert main(["provenance", "--artifact", str(art), "--key", str(key),
                 "--builder-id", BUILDER, "--repository", REPO, "--ref", "refs/heads/main",
                 "--commit", "d" * 40, "-o", str(prov)]) == 0
    sbom, att = tmp_path / "s.json", tmp_path / "att.json"
    assert main(["sbom", "--name", "demo-app", "--version", "1", "-o", str(sbom)]) == 0
    assert main(["sign", str(sbom), "--key", str(key), "--sbom-for", str(art), "-o", str(att)]) == 0
    gate = ["gate", "--policy", "policy/gate-policy.yaml", "--pub", f"{key}.pub",
            "--attestation", str(prov), "--attestation", str(att), "--artifact", str(art)]
    capsys.readouterr()
    assert main(gate + ["--image", f"ghcr.io/OWNER/demo-app@{dig}", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["allow"] is True
    assert main(gate + ["--image", "ghcr.io/OWNER/demo-app:latest"]) == 1
    assert main(["gate", "--policy", str(tmp_path / "missing.yaml"), "--image", "x"]) == 2
    out = tmp_path / "cp.yaml"
    assert main(["gate", "--policy", "policy/gate-policy.yaml", "--emit-kyverno", "-o", str(out)]) == 0
    assert yaml.safe_load(out.read_text())["kind"] == "ClusterPolicy"


def test_kyverno_restricts_repositories_with_slash_boundary(policy):
    from scpipe.gate import kyverno_repo_patterns
    rules = kyverno_from_policy(policy)["spec"]["rules"]
    assert [r["name"] for r in rules] == ["verify-signature-provenance-sbom",
                                          "restrict-image-repositories"]
    assert kyverno_repo_patterns(["ghcr.io/o/"]) == ["ghcr.io/o/*", "ghcr.io/o@*", "ghcr.io/o:*"]
