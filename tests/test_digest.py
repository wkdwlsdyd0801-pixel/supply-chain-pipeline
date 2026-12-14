"""Digest helpers are the shared identity of every stage: test them hard."""
import hashlib

import pytest

from scpipe.digest import bytes_digest, digests_equal, file_digest, parse_digest

HEX = hashlib.sha256(b"hello").hexdigest()


def test_file_and_bytes_digest_agree(tmp_path):
    p = tmp_path / "a.bin"
    p.write_bytes(b"hello")
    assert file_digest(p) == bytes_digest(b"hello") == "sha256:" + HEX


def test_large_file_is_chunked(tmp_path):
    # > 1 chunk so the streaming loop runs more than once.
    data = b"x" * ((1 << 20) * 2 + 7)
    p = tmp_path / "big.bin"
    p.write_bytes(data)
    assert file_digest(p) == "sha256:" + hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize(
    "bad",
    [
        "sha256:" + HEX.upper(),        # case variant must not alias
        "sha512:" + HEX,                # wrong algorithm
        HEX,                            # missing prefix
        "sha256:" + HEX[:-1],           # truncated
        "sha256:" + HEX + "\n",         # trailing newline
        " sha256:" + HEX,               # leading space
        None,
    ],
)
def test_parse_digest_rejects_non_canonical(bad):
    with pytest.raises(ValueError):
        parse_digest(bad)


def test_digests_equal():
    d = "sha256:" + HEX
    assert digests_equal(d, d)
    assert not digests_equal(d, bytes_digest(b"other"))
    with pytest.raises(ValueError):
        digests_equal(d, d.upper())
