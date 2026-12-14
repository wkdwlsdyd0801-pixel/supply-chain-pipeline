"""SLSA provenance + SBOM attestations: binding and policy checks."""
import json

import pytest

from scpipe.digest import bytes_digest
from scpipe.provenance import (BUILD_TYPE, CYCLONEDX_PREDICATE, ProvenancePolicy,
                               StatementError, check_provenance,
                               check_sbom_statement, parse_statement,
                               sbom_statement, slsa_provenance, statement_bytes,
                               subject_matches)
from scpipe.sbom import Package, build_sbom

ART = bytes_digest(b"image-tarball")
OTHER = bytes_digest(b"swapped-image")
BUILDER = "https://github.com/OWNER/supply-chain-pipeline/.github/workflows/ci.yml@refs/heads/main"
REPO = "https://github.com/OWNER/supply-chain-pipeline"
COMMIT = "a" * 40


def prov(**kw):
    args = dict(builder_id=BUILDER, repository=REPO, ref="refs/heads/main",
                commit=COMMIT, workflow=".github/workflows/ci.yml")
    args.update(kw)
    return slsa_provenance("demo-app.tar", ART, **args)


POLICY = ProvenancePolicy({BUILDER}, REPO)


def test_valid_provenance_accepted():
    stmt = prov()
    assert stmt["predicate"]["buildDefinition"]["buildType"] == BUILD_TYPE
    assert check_provenance(stmt, ART, POLICY) == []


def test_deterministic_and_no_wallclock():
    assert statement_bytes(prov()) == statement_bytes(prov())
    assert "metadata" not in prov()["predicate"]["runDetails"]
    md = prov(source_date_epoch=0)["predicate"]["runDetails"]["metadata"]
    assert md["startedOn"] == "1970-01-01T00:00:00Z"


def test_swapped_artifact_rejected():
    assert "no subject matches the artifact digest" in check_provenance(prov(), OTHER, POLICY)


@pytest.mark.parametrize("kw,needle", [
    ({"builder_id": "https://evil.example/laptop"}, "builder"),
    ({"builder_id": BUILDER + "-evil"}, "builder"),          # no prefix matching
    ({"repository": "https://github.com/attacker/fork"}, "repository"),
    ({"ref": "refs/heads/feature-unreviewed"}, "source ref"),
])
def test_policy_violations(kw, needle):
    errs = check_provenance(prov(**kw), ART, POLICY)
    assert any(needle in e for e in errs), errs


def test_release_tag_allowed():
    assert check_provenance(prov(ref="refs/tags/v1.2.0"), ART, POLICY) == []


def test_weak_hash_subject_never_matches():
    stmt = prov()
    stmt["subject"][0]["digest"] = {"md5": "0" * 32}
    assert not subject_matches(stmt, ART)
    stmt["subject"][0]["digest"] = {"sha256": ART.split(":")[1].upper()}
    assert not subject_matches(stmt, ART)  # non-canonical spelling


@pytest.mark.parametrize("kw", [{"commit": "main"}, {"commit": "A" * 40},
                                {"ref": "main"}, {"repository": "http://x"}])
def test_bad_inputs_refused(kw):
    with pytest.raises(StatementError):
        prov(**kw)


def test_materials_recorded_by_digest():
    sb = bytes_digest(b"sbom")
    deps = prov(materials={"file:sbom.json": sb})["predicate"]["buildDefinition"]["resolvedDependencies"]
    assert {"uri": "file:sbom.json", "digest": {"sha256": sb.split(":")[1]}} in deps


def _sbom():
    return build_sbom("demo-app", "0.1.0", [Package("pyyaml", "6.0.2")], [], {})


def test_sbom_statement_binding():
    stmt = sbom_statement("demo-app.tar", ART, _sbom())
    assert stmt["predicateType"] == CYCLONEDX_PREDICATE
    assert check_sbom_statement(stmt, ART) == []
    assert any("subject" in e for e in check_sbom_statement(stmt, OTHER))


def test_parse_statement_frame():
    assert parse_statement(statement_bytes(prov()))["predicateType"].endswith("/v1")
    for bad in (b"[]", b"not json", json.dumps({"_type": "x"}).encode(),
                json.dumps({"_type": "https://in-toto.io/Statement/v1", "subject": []}).encode()):
        with pytest.raises(StatementError):
            parse_statement(bad)
