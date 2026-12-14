"""DSSE envelopes signed with ECDSA P-256: the format cosign uses for attestations.

DSSE (Dead Simple Signing Envelope) signs ``PAE(payloadType, payload)`` rather
than the raw payload. The type is therefore part of what is signed: an
attacker cannot take a valid signature over an SBOM and re-present it as a
provenance statement (a "type confusion" attack on naive ``sign(bytes)``).

Verification here is deliberately strict and fails closed:

* only P-256 public keys are trusted (no silent downgrade to a weaker curve);
* base64 is decoded in validating mode (no ignored garbage characters);
* signatures must be canonical DER, so one signature has exactly one encoding;
* the payload type must equal the one the caller expects;
* at least one signature must come from a *trusted* key id and verify.

Keys here are local test keys. In CI the same envelopes are produced with
cosign keyless signing (GitHub OIDC -> Fulcio certificate) instead.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)

PAYLOAD_TYPE_INTOTO = "application/vnd.in-toto+json"

# Refuse to even parse giant envelopes: verification runs at admission time,
# and an attacker-controlled 2 GB "attestation" must not stall the gate.
MAX_ENVELOPE_BYTES = 16 << 20


class VerificationError(Exception):
    """Any reason an envelope must not be trusted."""


# --------------------------------------------------------------------------- keys

def generate_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def private_key_pem(key: ec.EllipticCurvePrivateKey, password: bytes | None = None) -> bytes:
    # Encrypt at rest when a password is given; unencrypted is only for
    # throwaway test keys, which .gitignore (*.key, *.pem) keeps out of git.
    enc = (serialization.BestAvailableEncryption(password) if password
           else serialization.NoEncryption())
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8, enc)


def public_key_pem(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def load_private_key(data: bytes, password: bytes | None = None) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(data, password=password)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ValueError("signing key must be ECDSA P-256")
    return key


def load_public_key(data: bytes) -> ec.EllipticCurvePublicKey:
    key = serialization.load_pem_public_key(data)
    # Pin the algorithm: accepting "any key the PEM contains" lets a verifier
    # be pointed at an RSA-512 or P-192 key without anyone noticing.
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        raise ValueError("trusted key must be ECDSA P-256")
    return key


def key_id(pub: ec.EllipticCurvePublicKey) -> str:
    """sha256 of the DER SubjectPublicKeyInfo: stable, content-derived key id."""
    der = pub.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def password_from_env() -> bytes | None:
    v = os.environ.get("SCPIPE_KEY_PASSWORD")
    return v.encode() if v else None


# --------------------------------------------------------------------------- DSSE

def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE v1 Pre-Authentication Encoding.

    Lengths are byte lengths, so neither field can be extended into the other
    (``type="a b"`` vs ``type="a", payload="b..."`` encode differently).
    """
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def _b64d(value, what: str) -> bytes:
    if not isinstance(value, str):
        raise VerificationError(f"{what} must be a base64 string")
    try:
        # validate=True: non-alphabet characters are an error, not skipped.
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as e:
        raise VerificationError(f"{what} is not valid base64: {e}") from None


def sign_envelope(payload: bytes, payload_type: str,
                  key: ec.EllipticCurvePrivateKey) -> dict:
    sig = key.sign(pae(payload_type, payload), ec.ECDSA(hashes.SHA256()))
    return {
        "payload": base64.b64encode(payload).decode(),
        "payloadType": payload_type,
        "signatures": [{"keyid": key_id(key.public_key()),
                        "sig": base64.b64encode(sig).decode()}],
    }


@dataclass(frozen=True)
class Verified:
    payload: bytes
    payload_type: str
    keyid: str  # the trusted key that produced the accepted signature


def _canonical_der(sig: bytes) -> bool:
    # ECDSA DER has alternative encodings (BER lengths, leading zeros) that
    # OpenSSL may tolerate; re-encoding and comparing rejects all of them so
    # an attacker cannot mint "new" signatures that dodge a seen-signature list.
    try:
        r, s = decode_dss_signature(sig)
    except ValueError:
        return False
    return encode_dss_signature(r, s) == sig


def verify_envelope(envelope: dict, trusted: dict[str, ec.EllipticCurvePublicKey],
                    expected_type: str) -> Verified:
    """Return the verified payload, or raise VerificationError.

    ``trusted`` maps key id -> public key. A signature whose key id is unknown
    is ignored (it may be a co-signer we do not trust), but at least one
    trusted signature must verify; no signatures at all is a failure.
    """
    if not isinstance(envelope, dict):
        raise VerificationError("envelope must be a JSON object")
    ptype = envelope.get("payloadType")
    # Check the type before any crypto: wrong-type envelopes never reach verify().
    if ptype != expected_type:
        raise VerificationError(f"payloadType {ptype!r} != expected {expected_type!r}")
    payload = _b64d(envelope.get("payload"), "payload")
    sigs = envelope.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        raise VerificationError("envelope has no signatures")
    msg = pae(ptype, payload)
    reasons = []
    for i, entry in enumerate(sigs):
        if not isinstance(entry, dict):
            reasons.append(f"signature {i}: not an object")
            continue
        kid = entry.get("keyid", "")
        pub = trusted.get(kid)
        if pub is None:
            reasons.append(f"signature {i}: untrusted keyid {kid!r}")
            continue
        sig = _b64d(entry.get("sig"), f"signature {i}")
        if not _canonical_der(sig):
            reasons.append(f"signature {i}: non-canonical DER")
            continue
        try:
            pub.verify(sig, msg, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            reasons.append(f"signature {i}: bad signature")
            continue
        return Verified(payload, ptype, kid)
    raise VerificationError("no trusted signature verified: " + "; ".join(reasons))


def load_envelope(path: str | Path) -> dict:
    p = Path(path)
    if p.stat().st_size > MAX_ENVELOPE_BYTES:
        raise VerificationError(f"envelope larger than {MAX_ENVELOPE_BYTES} bytes")
    try:
        return json.loads(p.read_bytes())
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise VerificationError(f"envelope is not JSON: {e}") from None


def trusted_keys(pem_paths: list[str | Path]) -> dict[str, ec.EllipticCurvePublicKey]:
    out = {}
    for path in pem_paths:
        pub = load_public_key(Path(path).read_bytes())
        out[key_id(pub)] = pub
    return out
