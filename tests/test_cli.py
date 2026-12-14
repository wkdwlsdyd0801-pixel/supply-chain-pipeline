"""CLI contract: 0 = success/allow, 1 = reject/deny, 2 = could not evaluate."""
import pytest

from scpipe.cli import main
from scpipe.digest import bytes_digest


def test_digest_command(tmp_path, capsys):
    p = tmp_path / "f"
    p.write_bytes(b"abc")
    assert main(["digest", str(p)]) == 0
    assert capsys.readouterr().out.startswith(bytes_digest(b"abc"))


def test_gate_without_arguments_is_a_usage_error():
    with pytest.raises(SystemExit) as e:  # argparse: --policy is required
        main(["gate"])
    assert e.value.code == 2


def test_sign_provenance_verify_end_to_end(tmp_path, capsys):
    key = tmp_path / "k.key"
    assert main(["sign", "--gen-key", str(key)]) == 0
    assert main(["sign", "--gen-key", str(key)]) == 1  # never overwrite a key
    art = tmp_path / "app.tar"
    art.write_bytes(b"image")
    env = tmp_path / "prov.json"
    builder = "https://github.com/o/r/.github/workflows/ci.yml@refs/heads/main"
    assert main(["provenance", "--artifact", str(art), "--key", str(key),
                 "--builder-id", builder, "--repository", "https://github.com/o/r",
                 "--ref", "refs/heads/main", "--commit", "b" * 40, "-o", str(env)]) == 0
    verify = ["verify", str(env), "--pub", f"{key}.pub", "--artifact", str(art),
              "--trusted-builder", builder, "--repository", "https://github.com/o/r"]
    assert main(verify) == 0
    art.write_bytes(b"swapped")  # same name, different bytes
    assert main(verify) == 1
    assert "no subject matches" in capsys.readouterr().err


def test_sbom_attestation_cli(tmp_path):
    key = tmp_path / "k.key"
    main(["sign", "--gen-key", str(key)])
    art = tmp_path / "app.tar"
    art.write_bytes(b"image")
    sbom = tmp_path / "s.json"
    assert main(["sbom", "--name", "app", "--version", "1", "-o", str(sbom)]) == 0
    env = tmp_path / "att.json"
    assert main(["sign", str(sbom), "--key", str(key), "--sbom-for", str(art), "-o", str(env)]) == 0
    assert main(["verify", str(env), "--pub", f"{key}.pub", "--artifact", str(art)]) == 0
