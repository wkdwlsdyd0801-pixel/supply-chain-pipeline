"""SBOM generator: strict parsing, CycloneDX shape, and byte-level determinism."""
import json

import pytest

from scpipe.cli import main
from scpipe.digest import file_digest
from scpipe.sbom import (Package, SBOMError, build_sbom, canonical_json, merge_packages,
                         normalize_name, parse_requirements, purl_pypi, sbom_digest,
                         validate_sbom)

H1 = "a" * 64
H2 = "B" * 64  # uppercase on purpose: must be normalised to lowercase


def _req(tmp_path, text, name="requirements.txt"):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


# --- parsing ---------------------------------------------------------------

def test_parses_pins_hashes_comments_and_continuations(tmp_path):
    p = _req(tmp_path, f"""# comment
PyYAML==6.0.2  # inline comment
cryptography==44.0.2 \\
    --hash=sha256:{H2} \\
    --hash=sha256:{H1}
requests[socks]==2.32.3 ; python_version >= "3.9"
""")
    pkgs = {p.name: p for p in parse_requirements(p)}
    assert pkgs["pyyaml"].version == "6.0.2"
    assert pkgs["cryptography"].hashes == (H1, H2.lower())  # sorted + lowercased
    assert pkgs["requests"].version == "2.32.3"


@pytest.mark.parametrize("line", [
    "requests>=2.0",            # range: build decides the version
    "requests",                 # no version at all
    "requests==2.*",            # wildcard is not an exact pin
    "requests===2.0",           # arbitrary equality: not supported
    "-e git+https://example.invalid/x.git#egg=x",
    "--extra-index-url https://example.invalid/simple",  # dependency confusion vector
    "https://example.invalid/pkg.whl",
])
def test_rejects_anything_not_exactly_pinned(tmp_path, line):
    with pytest.raises(SBOMError):
        parse_requirements(_req(tmp_path, line + "\n"))


def test_follows_includes_and_detects_cycles(tmp_path):
    _req(tmp_path, "-r base.txt\npytest==8.3.5\n", "dev.txt")
    _req(tmp_path, "PyYAML==6.0.2\n", "base.txt")
    names = sorted(p.name for p in parse_requirements(tmp_path / "dev.txt"))
    assert names == ["pytest", "pyyaml"]
    _req(tmp_path, "-r b.txt\n", "a.txt")
    _req(tmp_path, "-r a.txt\n", "b.txt")
    with pytest.raises(SBOMError, match="cycle"):
        parse_requirements(tmp_path / "a.txt")


def test_repository_requirements_are_valid():
    # The project's own pins must pass its own rules.
    assert {p.name for p in parse_requirements("requirements-dev.txt")} >= {"cryptography", "pytest"}


# --- identifiers -----------------------------------------------------------

def test_name_normalisation_collapses_spellings():
    assert normalize_name("Py_YAML") == normalize_name("py.yaml") == normalize_name("PY-yaml")
    with pytest.raises(SBOMError):
        normalize_name("bad name")


def test_purl_encodes_version_metacharacters():
    assert purl_pypi("Django", "5.0") == "pkg:pypi/django@5.0"
    assert purl_pypi("torch", "2.1+cpu") == "pkg:pypi/torch@2.1%2Bcpu"


def test_conflicting_versions_are_an_error():
    with pytest.raises(SBOMError, match="conflicting"):
        merge_packages([Package("x", "1.0"), Package("x", "1.1")])
    merged = merge_packages([Package("x", "1.0", (H1,)), Package("x", "1.0", ("c" * 64,))])
    assert merged[0].hashes == (H1, "c" * 64)


# --- document shape --------------------------------------------------------

def _doc(tmp_path, pkgs=None, **kw):
    f = tmp_path / "app.py"
    if not f.exists():
        f.write_bytes(b"print('hi')\n")
    pkgs = pkgs or [Package("pyyaml", "6.0.2", (H1,)), Package("cryptography", "44.0.2")]
    return build_sbom("demo-app", "1.0.0", pkgs, [f], root=tmp_path, **kw)


def test_cyclonedx_shape_and_validation(tmp_path):
    doc = _doc(tmp_path, licenses={"PyYAML": "MIT", "cryptography": "Apache-2.0 OR BSD-3-Clause"})
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.5"
    assert validate_sbom(doc) == []
    by_ref = {c["bom-ref"]: c for c in doc["components"]}
    assert by_ref["pkg:pypi/pyyaml@6.0.2"]["licenses"] == [{"license": {"id": "MIT"}}]
    assert by_ref["pkg:pypi/cryptography@44.0.2"]["licenses"] == [
        {"expression": "Apache-2.0 OR BSD-3-Clause"}]
    f = by_ref["file:app.py"]
    assert f["hashes"][0]["content"] == file_digest(tmp_path / "app.py").split(":")[1]
    assert set(doc["dependencies"][0]["dependsOn"]) == set(by_ref)
    assert "timestamp" not in doc["metadata"]  # no wall clock by default


def test_validate_catches_tampering(tmp_path):
    doc = _doc(tmp_path)
    bad = json.loads(canonical_json(doc))
    libs = [c for c in bad["components"] if c["type"] == "library"]
    libs[0]["purl"] = "pkg:pypi/evil@9.9"  # entry claims to be another package
    bad["components"].append(dict(libs[1]))  # shadow entry with same bom-ref
    libs[1]["hashes"] = [{"alg": "MD5", "content": "00"}]
    bad["dependencies"][0]["dependsOn"].append("pkg:pypi/ghost@1")
    errs = " | ".join(validate_sbom(bad))
    for needle in ("purl does not match", "duplicate bom-ref", "bad hash", "unknown ref"):
        assert needle in errs


# --- determinism -----------------------------------------------------------

def test_same_input_same_bytes_regardless_of_order(tmp_path):
    a = _doc(tmp_path, pkgs=[Package("b", "1"), Package("a", "2")])
    b = _doc(tmp_path, pkgs=[Package("a", "2"), Package("b", "1")])
    assert canonical_json(a) == canonical_json(b)
    assert sbom_digest(a) == sbom_digest(b)


def test_any_change_changes_digest_and_serial(tmp_path):
    base = _doc(tmp_path)
    bumped = _doc(tmp_path, pkgs=[Package("pyyaml", "6.0.3", (H1,)), Package("cryptography", "44.0.2")])
    (tmp_path / "app.py").write_bytes(b"print('pwned')\n")
    edited = _doc(tmp_path)
    digests = {sbom_digest(d) for d in (base, bumped, edited)}
    serials = {d["serialNumber"] for d in (base, bumped, edited)}
    assert len(digests) == 3 and len(serials) == 3


def test_source_date_epoch_is_the_only_clock(tmp_path):
    a = _doc(tmp_path, source_date_epoch=1700000000)
    b = _doc(tmp_path, source_date_epoch=1700000000)
    assert a["metadata"]["timestamp"] == "2023-11-14T22:13:20Z"
    assert canonical_json(a) == canonical_json(b)


# --- CLI -------------------------------------------------------------------

def test_cli_writes_file_and_prints_its_digest(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    req = _req(tmp_path, "PyYAML==6.0.2\n")
    app = tmp_path / "app.py"
    app.write_bytes(b"x")
    out = tmp_path / "demo.sbom.json"
    argv = ["sbom", "--name", "demo", "--version", "1", "-r", str(req),
            "-f", str(app), "--root", str(tmp_path), "-o", str(out)]
    assert main(argv) == 0
    printed = capsys.readouterr().out.split()[0]
    assert printed == file_digest(out)  # digest == bytes on disk
    assert main(argv) == 0
    assert capsys.readouterr().out.split()[0] == printed  # rerun: identical


def test_cli_fails_closed_on_unpinned(tmp_path, capsys):
    req = _req(tmp_path, "requests>=2\n")
    assert main(["sbom", "--name", "d", "--version", "1", "-r", str(req)]) == 1
    assert "pin" in capsys.readouterr().err
