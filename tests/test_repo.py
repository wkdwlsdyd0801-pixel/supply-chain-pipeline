"""Repository hygiene: everything in this folder is published, so the
release checks that matter for a supply-chain project are tested too."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCKERFILES = [ROOT / "Dockerfile", ROOT / "demo-app" / "Dockerfile"]


def _tracked_files():
    # Mirror .gitignore's intent: generated output and caches are not published.
    skip = {"__pycache__", ".pytest_cache", "out", ".venv", ".idea"}
    for p in ROOT.rglob("*"):
        if p.is_file() and not skip.intersection(p.relative_to(ROOT).parts):
            yield p


def test_containers_drop_root():
    # WHY: the last USER decides who the process runs as; root in a container
    # turns any app bug into write access to the image and mounted volumes.
    for df in DOCKERFILES:
        users = re.findall(r"^USER\s+(\S+)", df.read_text(), re.M)
        assert users and users[-1] not in {"root", "0"}, df


def test_demo_base_image_is_overridable_by_digest():
    # CI passes BASE_IMAGE=<tag>@sha256:... ; FROM must use it.
    text = (ROOT / "demo-app" / "Dockerfile").read_text()
    assert re.search(r"^FROM \$\{BASE_IMAGE\}$", text, re.M)


def test_requirements_are_exact_pins():
    # A range (>=, ~=) lets the next install pull a different artifact.
    for req in ("requirements.txt", "requirements-dev.txt"):
        for line in (ROOT / req).read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if line and not line.startswith("-r "):
                assert re.fullmatch(r"[A-Za-z0-9._-]+==[0-9][0-9A-Za-z.]*", line), line


def test_no_private_keys_or_tokens_committed():
    # Test keys are generated at runtime into out/ (gitignored), never stored.
    patterns = [rb"-----BEGIN [A-Z ]*PRIVATE KEY-----", rb"ghp_[A-Za-z0-9]{36}",
                rb"AKIA[0-9A-Z]{16}", rb"COSIGN_PASSWORD=\S"]
    me = Path(__file__).resolve()
    for p in _tracked_files():
        if p.resolve() == me:
            continue
        data = p.read_bytes()
        for pat in patterns:
            assert not re.search(pat, data), f"{pat!r} in {p}"
    assert not list(ROOT.glob("*.key")) and not list(ROOT.glob("*.pem"))


def test_env_example_has_no_values_for_secrets():
    for line in (ROOT / ".env.example").read_text().splitlines():
        if line.startswith("SCPIPE_KEY_PASSWORD="):
            assert line == "SCPIPE_KEY_PASSWORD="
