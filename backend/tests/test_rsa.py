"""Tests for rsa_module: key generation, RSA-OAEP encryption and RSA-PSS signatures.

Run from the backend/ folder:  pytest tests/test_rsa.py -v
"""

import os

import pytest
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

from app.crypto.rsa_module import (
    generate_rsa_keypair,
    rsa_decrypt,
    rsa_encrypt,
    rsa_sign,
    rsa_verify,
)
from app.exceptions import DecryptionError

# RSA key generation is slow (~0.5 s), so each key pair is created once and
# shared by every test in this file (scope="module").


@pytest.fixture(scope="module")
def alice():
    """Alice's key pair: (private_key_pem, public_key_pem)."""
    return generate_rsa_keypair()


@pytest.fixture(scope="module")
def bob():
    """Bob's key pair, used as the 'wrong key' in negative tests."""
    return generate_rsa_keypair()


def flip_bit(data: bytes, index: int = 10) -> bytes:
    """Return a copy of data with one bit changed: simulates tampering."""
    changed = bytearray(data)
    changed[index] ^= 0x01
    return bytes(changed)


# ---------------------------------------------------------------------------
# Key generation
# ---------------------------------------------------------------------------

class TestKeyGeneration:
    def test_returns_pem_bytes(self, alice):
        private_pem, public_pem = alice
        assert isinstance(private_pem, bytes) and isinstance(public_pem, bytes)
        assert private_pem.startswith(b"-----BEGIN PRIVATE KEY-----")
        assert public_pem.startswith(b"-----BEGIN PUBLIC KEY-----")

    def test_key_is_2048_bits_with_standard_exponent(self, alice):
        key = RSA.import_key(alice[0])
        assert key.size_in_bits() == 2048
        assert key.e == 65537

    def test_public_key_matches_private_key(self, alice):
        private_pem, public_pem = alice
        derived = RSA.import_key(private_pem).public_key().export_key()
        assert derived == RSA.import_key(public_pem).export_key()

    def test_public_pem_contains_no_private_part(self, alice):
        assert not RSA.import_key(alice[1]).has_private()

    def test_each_call_generates_a_new_key(self, alice, bob):
        assert alice[0] != bob[0]
        assert alice[1] != bob[1]

    @pytest.mark.parametrize("bits", [512, 1024, 2047])
    def test_rejects_keys_shorter_than_2048_bits(self, bits):
        with pytest.raises(ValueError):
            generate_rsa_keypair(bits)


# ---------------------------------------------------------------------------
# RSA-OAEP encryption / decryption
# ---------------------------------------------------------------------------

class TestEncryption:
    def test_roundtrip_aes_session_key(self, alice):
        private_pem, public_pem = alice
        session_key = os.urandom(32)  # what hybrid_crypto actually encrypts
        assert rsa_decrypt(private_pem, rsa_encrypt(public_pem, session_key)) == session_key

    def test_ciphertext_length_equals_key_size(self, alice):
        assert len(rsa_encrypt(alice[1], b"hello")) == 256

    def test_encryption_is_randomized(self, alice):
        # OAEP padding is random: same input must never give the same ciphertext.
        assert rsa_encrypt(alice[1], b"same") != rsa_encrypt(alice[1], b"same")

    def test_ciphertext_does_not_contain_plaintext(self, alice):
        secret = b"top secret session key!!"
        assert secret not in rsa_encrypt(alice[1], secret)

    @pytest.mark.parametrize("length", [0, 1, 32, 190])
    def test_accepts_inputs_up_to_190_bytes(self, alice, length):
        data = os.urandom(length)
        assert rsa_decrypt(alice[0], rsa_encrypt(alice[1], data)) == data

    def test_rejects_input_longer_than_190_bytes(self, alice):
        with pytest.raises(ValueError, match="too long"):
            rsa_encrypt(alice[1], b"x" * 191)

    def test_wrong_private_key_fails(self, alice, bob):
        ciphertext = rsa_encrypt(alice[1], b"for alice only")
        with pytest.raises(DecryptionError):
            rsa_decrypt(bob[0], ciphertext)

    def test_tampered_ciphertext_fails(self, alice):
        ciphertext = rsa_encrypt(alice[1], b"do not modify")
        with pytest.raises(DecryptionError):
            rsa_decrypt(alice[0], flip_bit(ciphertext))

    def test_truncated_ciphertext_fails(self, alice):
        ciphertext = rsa_encrypt(alice[1], b"do not cut")
        with pytest.raises(DecryptionError):
            rsa_decrypt(alice[0], ciphertext[:-1])

    def test_all_failures_give_the_same_error_message(self, alice, bob):
        # No oracle: wrong key and tampering must be indistinguishable.
        ciphertext = rsa_encrypt(alice[1], b"x")
        with pytest.raises(DecryptionError) as wrong_key:
            rsa_decrypt(bob[0], ciphertext)
        with pytest.raises(DecryptionError) as tampered:
            rsa_decrypt(alice[0], flip_bit(ciphertext))
        assert str(wrong_key.value) == str(tampered.value)

    def test_uses_sha256_not_default_sha1(self, alice):
        # Ciphertext made with OAEP-SHA1 (the library default) must be rejected,
        # proving our module really uses SHA-256 as the contract requires.
        sha1_cipher = PKCS1_OAEP.new(RSA.import_key(alice[1]))
        with pytest.raises(DecryptionError):
            rsa_decrypt(alice[0], sha1_cipher.encrypt(b"x"))


# ---------------------------------------------------------------------------
# RSA-PSS signatures
# ---------------------------------------------------------------------------

class TestSignatures:
    def test_valid_signature_verifies(self, alice):
        signature = rsa_sign(alice[0], b"message from alice")
        assert rsa_verify(alice[1], b"message from alice", signature) is True

    def test_signature_length_equals_key_size(self, alice):
        assert len(rsa_sign(alice[0], b"x")) == 256

    def test_signing_is_randomized_but_both_verify(self, alice):
        sig1 = rsa_sign(alice[0], b"same")
        sig2 = rsa_sign(alice[0], b"same")
        assert sig1 != sig2  # random PSS salt
        assert rsa_verify(alice[1], b"same", sig1)
        assert rsa_verify(alice[1], b"same", sig2)

    def test_modified_data_fails(self, alice):
        signature = rsa_sign(alice[0], b"pay 10 EGP")
        assert rsa_verify(alice[1], b"pay 99 EGP", signature) is False

    def test_wrong_public_key_fails(self, alice, bob):
        # Impersonation: Bob's key cannot verify Alice's signature and vice versa.
        signature = rsa_sign(alice[0], b"hi")
        assert rsa_verify(bob[1], b"hi", signature) is False

    def test_tampered_signature_fails(self, alice):
        signature = rsa_sign(alice[0], b"hi")
        assert rsa_verify(alice[1], b"hi", flip_bit(signature)) is False

    @pytest.mark.parametrize("bad_signature", [b"", b"junk", b"\x00" * 256, b"\xff" * 300])
    def test_malformed_signature_returns_false_without_raising(self, alice, bad_signature):
        assert rsa_verify(alice[1], b"hi", bad_signature) is False

    def test_large_data_can_be_signed(self, alice):
        # Unlike encryption, signing has no size limit: only the SHA-256 digest is signed.
        data = os.urandom(1_000_000)
        assert rsa_verify(alice[1], data, rsa_sign(alice[0], data))

    def test_uses_32_byte_salt(self, alice):
        # Contract: PSS salt = SHA-256 digest size. A verifier expecting a
        # 32-byte salt must accept our signatures.
        signature = rsa_sign(alice[0], b"x")
        verifier = pss.new(RSA.import_key(alice[1]), salt_bytes=32)
        verifier.verify(SHA256.new(b"x"), signature)  # raises if salt differs


# ---------------------------------------------------------------------------
# Invalid keys: programming errors raise ValueError
# ---------------------------------------------------------------------------

class TestInvalidKeys:
    @pytest.mark.parametrize("bad_pem", [b"", b"not a key", b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"])
    def test_garbage_public_key(self, bad_pem):
        with pytest.raises(ValueError):
            rsa_encrypt(bad_pem, b"x")
        with pytest.raises(ValueError):
            rsa_verify(bad_pem, b"x", b"sig")

    def test_garbage_private_key(self):
        with pytest.raises(ValueError):
            rsa_decrypt(b"not a key", b"x" * 256)
        with pytest.raises(ValueError):
            rsa_sign(b"not a key", b"x")

    def test_public_key_cannot_decrypt(self, alice):
        with pytest.raises(ValueError, match="private key"):
            rsa_decrypt(alice[1], rsa_encrypt(alice[1], b"x"))

    def test_public_key_cannot_sign(self, alice):
        with pytest.raises(ValueError, match="private key"):
            rsa_sign(alice[1], b"x")

    def test_private_key_accepted_where_public_key_expected(self, alice):
        # Only the public half is used, so this is safe and convenient.
        ciphertext = rsa_encrypt(alice[0], b"x")
        assert rsa_decrypt(alice[0], ciphertext) == b"x"
