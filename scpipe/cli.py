"""Command-line entry point: ``python -m scpipe <stage> ...``.

Each stage is a sub-command so the CI workflow can run them as separate,
individually auditable steps (build -> sbom -> sign -> provenance -> gate).
Exit codes are part of the contract: 0 = success / allow, 1 = rejected /
deny, 2 = the gate could not run (bad policy). A step that cannot decide
never exits 0: a pipeline step that silently passes is worse than one that fails.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .digest import bytes_digest, file_digest
from .gate import (PolicyError, evaluate_files, kyverno_from_policy,
                   kyverno_yaml, load_policy)
from .provenance import (CYCLONEDX_PREDICATE, SLSA_PREDICATE, ProvenancePolicy,
                         StatementError, check_provenance, check_sbom_statement,
                         parse_statement, sbom_statement, slsa_provenance,
                         statement_bytes)
from .sbom import (SBOMError, build_sbom, canonical_json, parse_requirements,
                   sbom_digest, source_date_epoch_from_env, validate_sbom)
from .sign import (PAYLOAD_TYPE_INTOTO, VerificationError, generate_key, key_id,
                   load_envelope, load_private_key, password_from_env,
                   private_key_pem, public_key_pem, sign_envelope, trusted_keys,
                   verify_envelope)


def _cmd_digest(args: argparse.Namespace) -> int:
    # The one stage that works from day one: everything else keys on this.
    for path in args.files:
        print(f"{file_digest(path)}  {path}")
    return 0


def _cmd_sbom(args: argparse.Namespace) -> int:
    try:
        pkgs = [p for r in args.requirements for p in parse_requirements(r)]
        licenses = {}
        if args.licenses:
            # Explicit name -> SPDX map, not installed metadata: what happens
            # to be installed on the build host must not change the SBOM.
            with open(args.licenses, encoding="utf-8") as fh:
                licenses = json.load(fh)
        doc = build_sbom(args.name, args.version, pkgs, args.file, licenses,
                         root=args.root, source_date_epoch=source_date_epoch_from_env())
    except (SBOMError, OSError, json.JSONDecodeError) as e:
        print(f"scpipe sbom: {e}", file=sys.stderr)
        return 1
    problems = validate_sbom(doc)
    if problems:  # never emit an SBOM the gate would later reject
        print("scpipe sbom: invalid output: " + "; ".join(problems), file=sys.stderr)
        return 1
    data = canonical_json(doc)
    if args.output:
        with open(args.output, "wb") as fh:
            fh.write(data)
        # Digest of the exact bytes on disk: this is what gets signed next.
        print(f"{sbom_digest(doc)}  {args.output}")
    else:
        sys.stdout.write(data.decode() + "\n")
    return 0


def _write_envelope(env: dict, output: str | None) -> None:
    data = canonical_json(env)
    if output:
        Path(output).write_bytes(data)
        print(f"{file_digest(output)}  {output}")
    else:
        sys.stdout.write(data.decode() + "\n")


def _load_signing_key(path: str):
    return load_private_key(Path(path).read_bytes(), password_from_env())


def _cmd_sign(args: argparse.Namespace) -> int:
    try:
        if args.gen_key:
            key = generate_key()
            path = Path(args.gen_key)
            path.parent.mkdir(parents=True, exist_ok=True)
            # O_EXCL + 0600: never overwrite an existing key, never world-readable.
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(private_key_pem(key, password_from_env()))
            Path(str(path) + ".pub").write_bytes(public_key_pem(key.public_key()))
            print(f"keyid {key_id(key.public_key())}  {path}.pub")
            return 0
        if not (args.key and args.file):
            print("scpipe sign: --key and FILE are required (or --gen-key)", file=sys.stderr)
            return 1
        body = Path(args.file).read_bytes()
        ptype = args.payload_type
        if args.sbom_for:
            # Wrap the SBOM in an in-toto statement bound to the artifact digest.
            stmt = sbom_statement(Path(args.sbom_for).name, file_digest(args.sbom_for),
                                  json.loads(body))
            body, ptype = statement_bytes(stmt), PAYLOAD_TYPE_INTOTO
        env = sign_envelope(body, ptype, _load_signing_key(args.key))
    except (OSError, ValueError, StatementError) as e:
        print(f"scpipe sign: {e}", file=sys.stderr)
        return 1
    _write_envelope(env, args.output)
    return 0


def _cmd_provenance(args: argparse.Namespace) -> int:
    try:
        materials = {}
        for m in args.material:
            uri, _, dig = m.rpartition("=")
            materials[uri] = dig
        stmt = slsa_provenance(
            Path(args.artifact).name, file_digest(args.artifact),
            builder_id=args.builder_id, repository=args.repository, ref=args.ref,
            commit=args.commit, workflow=args.workflow,
            invocation_id=args.invocation_id, materials=materials,
            source_date_epoch=source_date_epoch_from_env())
        env = sign_envelope(statement_bytes(stmt), PAYLOAD_TYPE_INTOTO,
                            _load_signing_key(args.key))
    except (OSError, ValueError, StatementError, SBOMError) as e:
        print(f"scpipe provenance: {e}", file=sys.stderr)
        return 1
    _write_envelope(env, args.output)
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    """Verify one envelope; for in-toto statements also check subject/policy.

    Exit 0 = trusted, 1 = rejected (with every reason on stderr).
    """
    try:
        keys = trusted_keys(args.pub)
        v = verify_envelope(load_envelope(args.envelope), keys, args.payload_type)
        problems = []
        if v.payload_type == PAYLOAD_TYPE_INTOTO:
            stmt = parse_statement(v.payload)
            if args.artifact:
                digest = file_digest(args.artifact)
                if stmt["predicateType"] == SLSA_PREDICATE:
                    policy = ProvenancePolicy(set(args.trusted_builder), args.repository)
                    if args.allowed_ref:
                        policy.allowed_refs = args.allowed_ref
                    problems = check_provenance(stmt, digest, policy)
                elif stmt["predicateType"] == CYCLONEDX_PREDICATE:
                    problems = check_sbom_statement(stmt, digest)
                else:
                    problems = [f"unknown predicateType {stmt['predicateType']!r}"]
    except (OSError, ValueError, VerificationError, StatementError) as e:
        print(f"scpipe verify: REJECT: {e}", file=sys.stderr)
        return 1
    if problems:
        for p in problems:
            print(f"scpipe verify: REJECT: {p}", file=sys.stderr)
        return 1
    print(f"OK keyid={v.keyid} payload={bytes_digest(v.payload)}")
    return 0


def _cmd_gate(args: argparse.Namespace) -> int:
    try:
        policy = load_policy(args.policy)
        if args.emit_kyverno:
            text = ("# GENERATED by: python -m scpipe gate --policy policy/gate-policy.yaml "
                    "--emit-kyverno -o kyverno/clusterpolicy.yaml\n"
                    + kyverno_yaml(kyverno_from_policy(policy)))
            if args.output:
                Path(args.output).write_text(text, encoding="utf-8")
            else:
                sys.stdout.write(text)
            return 0
        if not args.image:
            print("scpipe gate: --image is required", file=sys.stderr)
            return 2
        dec = evaluate_files(args.image, args.attestation, policy,
                             extra_pubs=args.pub, artifact=args.artifact)
    except (PolicyError, OSError, ValueError) as e:
        # Could not even evaluate: distinct exit code, never "allow".
        print(f"scpipe gate: ERROR: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(dec.to_json())
    else:
        print(("ALLOW " if dec.allow else "DENY ") + dec.image)
        for r in dec.reasons:
            print(f"  - {r}", file=sys.stderr)
    return 0 if dec.allow else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="scpipe", description=__doc__.splitlines()[0])
    p.add_argument("--version", action="version", version=f"scpipe {__version__}")
    sub = p.add_subparsers(dest="stage", required=True)

    d = sub.add_parser("digest", help="print sha256 digests of files")
    d.add_argument("files", nargs="+")
    d.set_defaults(func=_cmd_digest)

    s = sub.add_parser("sbom", help="generate a deterministic CycloneDX 1.5 SBOM")
    s.add_argument("--name", required=True, help="artifact name (metadata.component)")
    s.add_argument("--version", required=True, help="artifact version")
    s.add_argument("-r", "--requirements", action="append", default=[],
                   help="pinned requirements file (repeatable)")
    s.add_argument("-f", "--file", action="append", default=[],
                   help="file shipped in the artifact, hashed into the SBOM (repeatable)")
    s.add_argument("--licenses", help="JSON map {package: SPDX id or expression}")
    s.add_argument("--root", default=".", help="base dir for file names in the SBOM")
    s.add_argument("-o", "--output", help="write SBOM here and print its digest")
    s.set_defaults(func=_cmd_sbom)

    g = sub.add_parser("sign", help="sign a file into a DSSE envelope (ECDSA P-256)")
    g.add_argument("file", nargs="?", help="payload to sign (e.g. an SBOM)")
    g.add_argument("--key", help="PEM private key (password from SCPIPE_KEY_PASSWORD)")
    g.add_argument("--gen-key", metavar="PATH", help="create a local test key PATH (+ PATH.pub)")
    g.add_argument("--payload-type", default="application/octet-stream")
    g.add_argument("--sbom-for", metavar="ARTIFACT",
                   help="treat FILE as an SBOM and attest it for ARTIFACT (in-toto)")
    g.add_argument("-o", "--output")
    g.set_defaults(func=_cmd_sign)

    v = sub.add_parser("provenance", help="emit a signed SLSA v1 provenance statement")
    v.add_argument("--artifact", required=True, help="built artifact (subject)")
    v.add_argument("--key", required=True)
    v.add_argument("--builder-id", required=True)
    v.add_argument("--repository", required=True, help="https:// source repo URL")
    v.add_argument("--ref", required=True, help="refs/heads/... or refs/tags/...")
    v.add_argument("--commit", required=True, help="full git commit hash")
    v.add_argument("--workflow", default=".github/workflows/ci.yml")
    v.add_argument("--invocation-id")
    v.add_argument("--material", action="append", default=[], metavar="URI=sha256:HEX")
    v.add_argument("-o", "--output")
    v.set_defaults(func=_cmd_provenance)

    c = sub.add_parser("verify", help="verify a DSSE envelope (+ statement policy)")
    c.add_argument("envelope")
    c.add_argument("--pub", action="append", required=True, help="trusted public key (repeatable)")
    c.add_argument("--payload-type", default=PAYLOAD_TYPE_INTOTO)
    c.add_argument("--artifact", help="artifact the statement must be about")
    c.add_argument("--trusted-builder", action="append", default=[])
    c.add_argument("--repository", help="required source repository")
    c.add_argument("--allowed-ref", action="append", help="glob, default main + v* tags")
    c.set_defaults(func=_cmd_verify)

    a = sub.add_parser("gate", help="admission decision: verify all evidence, allow or deny")
    a.add_argument("--policy", required=True, help="GatePolicy YAML (policy/gate-policy.yaml)")
    a.add_argument("--image", help="image reference, ideally repo@sha256:...")
    a.add_argument("--attestation", action="append", default=[],
                   help="DSSE envelope: provenance or SBOM attestation (repeatable)")
    a.add_argument("--pub", action="append", default=[], help="extra trusted public key")
    a.add_argument("--artifact", help="artifact bytes that must match the image digest")
    a.add_argument("--json", action="store_true", help="print the full decision as JSON")
    a.add_argument("--emit-kyverno", action="store_true",
                   help="render the policy as a Kyverno ClusterPolicy instead")
    a.add_argument("-o", "--output")
    a.set_defaults(func=_cmd_gate)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
