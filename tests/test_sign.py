"""DSSE signing: valid envelopes verify, every tampering variant is rejected."""
import base64
import copy

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from scpipe.sign import (PAYLOAD_TYPE_INTOTO, VerificationError, generate_key,
                         key_id, load_private_key, load_public_key, pae,
                         private_key_pem, public_key_pem, sign_envelope,
                         verify_envelope)

T = PAYLOAD_TYPE_INTOTO


@pytest.fixture(scope="module")
def key():
    return generate_key()


@pytest.fixture(scope="module")
def trusted(key):
    return {key_id(key.public_key()): key.public_key()}


def test_pae_matches_dsse_spec():
    # Test vector from the DSSE v1 protocol description.
    assert pae("http://example.com/HelloWorld", b"hello world") == \
        b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"


def test_roundtrip(key, trusted):
    env = sign_envelope(b'{"a":1}', T, key)
    v = verify_envelope(env, trusted, T)
    assert v.payload == b'{"a":1}' and v.keyid == key_id(key.public_key())


def test_tampered_payload_rejected(key, trusted):
    env = sign_envelope(b"good", T, key)
    env["payload"] = base64.b64encode(b"evil").decode()
    with pytest.raises(VerificationError, match="bad signature"):
        verify_envelope(env, trusted, T)


def test_type_confusion_rejected(key, trusted):
    # A signature over an SBOM blob must not be accepted as in-toto.
    env = sign_envelope(b"x", "application/vnd.cyclonedx+json", key)
    with pytest.raises(VerificationError, match="payloadType"):
        verify_envelope(env, trusted, T)
    env["payloadType"] = T  # relabel: the PAE no longer matches
    with pytest.raises(VerificationError, match="bad signature"):
        verify_envelope(env, trusted, T)


def test_untrusted_key_rejected(key):
    other = generate_key()
    env = sign_envelope(b"x", T, other)
    with pytest.raises(VerificationError, match="untrusted keyid"):
        verify_envelope(env, {key_id(key.public_key()): key.public_key()}, T)


def test_spoofed_keyid_rejected(key, trusted):
    # Attacker signs with their own key but claims the trusted key id.
    env = sign_envelope(b"x", T, generate_key())
    env["signatures"][0]["keyid"] = key_id(key.public_key())
    with pytest.raises(VerificationError, match="bad signature"):
        verify_envelope(env, trusted, T)


def test_one_trusted_signature_among_untrusted_is_enough(key, trusted):
    env = sign_envelope(b"x", T, key)
    extra = sign_envelope(b"x", T, generate_key())["signatures"]
    env["signatures"] = extra + env["signatures"]
    assert verify_envelope(env, trusted, T).payload == b"x"


@pytest.mark.parametrize("mutate", [
    lambda e: e.pop("signatures"),
    lambda e: e.__setitem__("signatures", []),
    lambda e: e.__setitem__("payload", "!!not base64!!"),
    lambda e: e["signatures"][0].__setitem__("sig", "AAAA"),
    lambda e: e["signatures"].__setitem__(0, "str"),
])
def test_malformed_envelopes_rejected(key, trusted, mutate):
    env = copy.deepcopy(sign_envelope(b"x", T, key))
    mutate(env)
    with pytest.raises(VerificationError):
        verify_envelope(env, trusted, T)


def test_non_canonical_der_rejected(key, trusted):
    env = sign_envelope(b"x", T, key)
    der = base64.b64decode(env["signatures"][0]["sig"])
    r, s = decode_dss_signature(der)
    assert r and s
    # BER long-form length (0x81 LL) is the same signature, different bytes.
    ber = b"\x30\x81" + bytes([der[1]]) + der[2:]
    env["signatures"][0]["sig"] = base64.b64encode(ber).decode()
    with pytest.raises(VerificationError, match="non-canonical"):
        verify_envelope(env, trusted, T)


def test_key_pem_roundtrip_with_password(key):
    pem = private_key_pem(key, b"pw")
    assert b"ENCRYPTED" in pem
    assert key_id(load_private_key(pem, b"pw").public_key()) == key_id(key.public_key())
    assert key_id(load_public_key(public_key_pem(key.public_key()))) == key_id(key.public_key())


def test_wrong_curve_rejected():
    p384 = ec.generate_private_key(ec.SECP384R1())
    with pytest.raises(ValueError, match="P-256"):
        load_public_key(public_key_pem(p384.public_key()))
    with pytest.raises(ValueError, match="P-256"):
        load_private_key(private_key_pem(p384))
