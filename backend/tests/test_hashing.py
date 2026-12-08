"""Tests for the hashing module (SHA-256, HMAC-SHA-256, fingerprints)."""

import base64
import hashlib

import pytest
from Crypto.PublicKey import RSA

from app.crypto.hashing_module import (
    fingerprint,
    hmac_sha256,
    sha256,
    sha256_hex,
    verify_hash,
    verify_hmac,
)

# Known-answer test vectors
ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"  # FIPS 180-2
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
RFC4231_KEY = b"Jefe"  # RFC 4231, test case 2
RFC4231_DATA = b"what do ya want for nothing?"
RFC4231_TAG = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"


@pytest.fixture(scope="module")
def rsa_key() -> RSA.RsaKey:
    return RSA.generate(2048)


# --------------------------------------------------------------------------
# SHA-256
# --------------------------------------------------------------------------

def test_sha256_known_answers():
    assert sha256_hex(b"abc") == ABC_SHA256
    assert sha256_hex(b"") == EMPTY_SHA256
    assert sha256(b"abc") == bytes.fromhex(ABC_SHA256)
    assert len(sha256(b"anything")) == 32


def test_sha256_hex_is_lowercase_64_chars():
    digest = sha256_hex(b"hello")
    assert len(digest) == 64
    assert digest == digest.lower()


def test_one_bit_change_changes_hash():
    assert sha256_hex(b"hello") != sha256_hex(b"hellp")


def test_verify_hash_accepts_correct_hash():
    assert verify_hash(b"abc", ABC_SHA256)
    assert verify_hash(b"abc", ABC_SHA256.upper())  # case-insensitive


@pytest.mark.parametrize("bad", ["", "00" * 32, ABC_SHA256[:-1], "zz", "é" * 64, None])
def test_verify_hash_rejects_wrong_or_malformed(bad):
    assert verify_hash(b"abc", bad) is False


def test_verify_hash_detects_tampered_data():
    assert verify_hash(b"abd", ABC_SHA256) is False


# --------------------------------------------------------------------------
# HMAC-SHA-256
# --------------------------------------------------------------------------

def test_hmac_known_answer():
    assert hmac_sha256(RFC4231_KEY, RFC4231_DATA).hex() == RFC4231_TAG


def test_verify_hmac_round_trip():
    tag = hmac_sha256(b"secret", b"payload")
    assert len(tag) == 32
    assert verify_hmac(b"secret", b"payload", tag)


def test_verify_hmac_rejects_wrong_key():
    tag = hmac_sha256(b"secret", b"payload")
    assert verify_hmac(b"other-key", b"payload", tag) is False


def test_verify_hmac_rejects_tampered_data():
    tag = hmac_sha256(b"secret", b"payload")
    assert verify_hmac(b"secret", b"payloaD", tag) is False


def test_verify_hmac_rejects_tampered_tag():
    tag = bytearray(hmac_sha256(b"secret", b"payload"))
    tag[0] ^= 0x01
    assert verify_hmac(b"secret", b"payload", bytes(tag)) is False


@pytest.mark.parametrize("bad_tag", [b"", b"\x00" * 31, b"\x00" * 33, "not-bytes"])
def test_verify_hmac_rejects_malformed_tag(bad_tag):
    assert verify_hmac(b"secret", b"payload", bad_tag) is False


def test_hmac_rejects_empty_key():
    with pytest.raises(ValueError):
        hmac_sha256(b"", b"payload")
    assert verify_hmac(b"", b"payload", b"\x00" * 32) is False


# --------------------------------------------------------------------------
# Fingerprints
# --------------------------------------------------------------------------

def _pem_body_der(pem: bytes) -> bytes:
    """Decode a PEM's base64 body independently of PyCryptodome."""
    lines = [l for l in pem.decode().strip().splitlines() if not l.startswith("-----")]
    return base64.b64decode("".join(lines))


def test_fingerprint_format(rsa_key):
    fp = fingerprint(rsa_key.public_key().export_key())
    pairs = fp.split(":")
    assert len(pairs) == 32
    assert all(len(p) == 2 and p == p.upper() for p in pairs)
    int(fp.replace(":", ""), 16)  # valid hex


def test_fingerprint_is_sha256_of_der(rsa_key):
    pem = rsa_key.public_key().export_key()
    expected = hashlib.sha256(_pem_body_der(pem)).hexdigest().upper()
    assert fingerprint(pem).replace(":", "") == expected


def test_fingerprint_is_stable_and_ignores_pem_whitespace(rsa_key):
    pem = rsa_key.public_key().export_key()
    reformatted = pem.replace(b"\n", b"\r\n") + b"\n"
    assert fingerprint(pem) == fingerprint(pem) == fingerprint(reformatted)


def test_fingerprint_of_private_key_matches_public(rsa_key):
    assert fingerprint(rsa_key.export_key()) == fingerprint(rsa_key.public_key().export_key())


def test_different_keys_have_different_fingerprints(rsa_key):
    other = RSA.generate(2048)
    assert fingerprint(rsa_key.public_key().export_key()) != fingerprint(
        other.public_key().export_key()
    )


def test_fingerprint_rejects_garbage():
    with pytest.raises(ValueError):
        fingerprint(b"-----BEGIN PUBLIC KEY-----\nnot a key\n-----END PUBLIC KEY-----")
