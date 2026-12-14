"""CI live-job helpers: the SLSA predicate passes the gate's checks; SBOM diff finds D7."""
from scripts.ci_live import sbom_diff, slsa_predicate
from scpipe.sbom import Package, build_sbom

REPO = "https://github.com/OWNER/supply-chain-pipeline"
BUILDER = REPO + "/.github/workflows/ci.yml@refs/heads/main"


def test_slsa_predicate_has_the_fields_kyverno_checks():
    p = slsa_predicate("sha256:" + "a" * 64, REPO, "refs/heads/main", "b" * 40, BUILDER)
    assert p["runDetails"]["builder"]["id"] == BUILDER
    assert p["buildDefinition"]["externalParameters"]["repository"] == REPO
    assert p["buildDefinition"]["externalParameters"]["ref"] == "refs/heads/main"


def test_sbom_diff_reports_undeclared_image_packages():
    syft = {"components": [
        {"type": "library", "name": "pip", "version": "24.0", "purl": "pkg:pypi/pip@24.0"},
        {"type": "library", "name": "PyYAML", "version": "6.0.1", "purl": "pkg:pypi/pyyaml@6.0.1"},
        {"type": "library", "name": "libc6", "version": "2.36", "purl": "pkg:deb/debian/libc6@2.36",
         "components": [{"name": "Evil_Pkg", "version": "1", "purl": "pkg:pypi/evil-pkg@1"}]},
    ]}
    ours = build_sbom("demo-app", "1", [Package("pyyaml", "6.0.2"), Package("cryptography", "44.0.2")])
    d = sbom_diff(syft, ours)
    assert d["only_in_image"] == ["evil-pkg==1", "pip==24.0"]
    assert d["only_in_declared"] == ["cryptography==44.0.2"]
    assert d["version_mismatch"] == ["pyyaml: image 6.0.1 / declared 6.0.2"]
