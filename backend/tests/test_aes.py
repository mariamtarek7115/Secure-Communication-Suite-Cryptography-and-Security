"""Tests for the aes module."""
"""Unit tests for AES-256-GCM and HKDF-SHA256.

Owner: Mariam Ibrahim.

Tests cover:
- Key generation
- Encryption and decryption
- Nonce generation
- Tampering detection
- Invalid inputs
- HKDF key derivation and separation
- Error safety (exception type and message contents)
- Standard cryptographic test vectors
"""

import pytest

from app.crypto.aes_module import (
    generate_aes_key,
    aes_encrypt,
    aes_decrypt,
    derive_key,
    KEY_SIZE,
    NONCE_SIZE,
    TAG_SIZE,
)

from app.exceptions import CryptoError, DecryptionError


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def aes_key():
    """Generate a fresh AES-256 key for each test."""
    return generate_aes_key()


@pytest.fixture
def plaintext():
    """Provide a sample plaintext message."""
    return b"Secure Communication Suite"


def flip_first_bit(data: bytes) -> bytes:
    """Modify one bit to simulate message tampering."""
    return bytes([data[0] ^ 1]) + data[1:]


# ---------------------------------------------------------------------------
# AES key generation tests
# ---------------------------------------------------------------------------

def test_key_generation():
    key = generate_aes_key()

    assert isinstance(key, bytes)
    assert len(key) == KEY_SIZE


def test_random_keys():
    key1 = generate_aes_key()
    key2 = generate_aes_key()

    assert key1 != key2


# ---------------------------------------------------------------------------
# AES encryption and decryption tests
# ---------------------------------------------------------------------------

def test_encrypt_decrypt(aes_key, plaintext):
    nonce, ciphertext, tag = aes_encrypt(aes_key, plaintext)

    decrypted = aes_decrypt(aes_key, nonce, ciphertext, tag)

    assert decrypted == plaintext


def test_encryption_output_sizes(aes_key, plaintext):
    nonce, ciphertext, tag = aes_encrypt(aes_key, plaintext)

    assert len(nonce) == NONCE_SIZE
    assert len(tag) == TAG_SIZE
    assert len(ciphertext) == len(plaintext)


def test_encryption_output_types(aes_key, plaintext):
    nonce, ciphertext, tag = aes_encrypt(aes_key, plaintext)

    assert isinstance(nonce, bytes)
    assert isinstance(ciphertext, bytes)
    assert isinstance(tag, bytes)


def test_unique_nonce(aes_key, plaintext):
    nonce1, ciphertext1, tag1 = aes_encrypt(aes_key, plaintext)
    nonce2, ciphertext2, tag2 = aes_encrypt(aes_key, plaintext)

    assert nonce1 != nonce2
    assert ciphertext1 != ciphertext2


def test_many_unique_nonces(aes_key):
    """1,000 encryptions with one key give 1,000 different nonces."""
    nonces = {aes_encrypt(aes_key, b"same")[0] for _ in range(1000)}

    assert len(nonces) == 1000


def test_many_messages_one_key(aes_key):
    """Verify that multiple messages can be encrypted and decrypted
under the same key using a fresh nonce for every encryption."""
    for i in range(50):
        message = f"message {i}".encode()
        nonce, ciphertext, tag = aes_encrypt(aes_key, message)

        assert aes_decrypt(aes_key, nonce, ciphertext, tag) == message


@pytest.mark.parametrize("message", [
    b"",
    b"A",
    b"Hello World",
    b"A" * 16,
    b"A" * 17,
    b"A" * 1024,
    b"A" * (1024 * 1024),
    "Hello, مرحبا بالعالم".encode("utf-8"),
])
def test_different_message_sizes(aes_key, message):
    nonce, ciphertext, tag = aes_encrypt(aes_key, message)

    assert aes_decrypt(
        aes_key, nonce, ciphertext, tag
    ) == message


def test_binary_data(aes_key):
    message = bytes(range(256))

    nonce, ciphertext, tag = aes_encrypt(aes_key, message)

    assert aes_decrypt(
        aes_key, nonce, ciphertext, tag
    ) == message


def test_supported_binary_types(aes_key, plaintext):
    nonce, ciphertext, tag = aes_encrypt(
        bytearray(aes_key),
        memoryview(plaintext)
    )

    result = aes_decrypt(
        memoryview(aes_key),
        bytearray(nonce),
        memoryview(ciphertext),
        bytearray(tag)
    )

    assert result == plaintext


# ---------------------------------------------------------------------------
# AES security and tampering tests
# ---------------------------------------------------------------------------

def test_wrong_key(aes_key, plaintext):
    nonce, ciphertext, tag = aes_encrypt(aes_key, plaintext)

    wrong_key = flip_first_bit(aes_key)

    with pytest.raises(DecryptionError):
        aes_decrypt(wrong_key, nonce, ciphertext, tag)


def test_tampered_ciphertext(aes_key, plaintext):
    nonce, ciphertext, tag = aes_encrypt(aes_key, plaintext)

    tampered = flip_first_bit(ciphertext)

    with pytest.raises(DecryptionError):
        aes_decrypt(aes_key, nonce, tampered, tag)


def test_tampered_nonce(aes_key, plaintext):
    nonce, ciphertext, tag = aes_encrypt(aes_key, plaintext)

    tampered_nonce = flip_first_bit(nonce)

    with pytest.raises(DecryptionError):
        aes_decrypt(
            aes_key, tampered_nonce, ciphertext, tag
        )


def test_tampered_tag(aes_key, plaintext):
    nonce, ciphertext, tag = aes_encrypt(aes_key, plaintext)

    tampered_tag = flip_first_bit(tag)

    with pytest.raises(DecryptionError):
        aes_decrypt(
            aes_key, nonce, ciphertext, tampered_tag
        )


def test_truncated_ciphertext(aes_key, plaintext):
    nonce, ciphertext, tag = aes_encrypt(aes_key, plaintext)

    with pytest.raises(DecryptionError):
        aes_decrypt(
            aes_key, nonce, ciphertext[:-1], tag
        )


def test_extended_ciphertext(aes_key, plaintext):
    nonce, ciphertext, tag = aes_encrypt(aes_key, plaintext)

    with pytest.raises(DecryptionError):
        aes_decrypt(aes_key, nonce, ciphertext + b"\x00", tag)


def test_tag_from_other_message(aes_key):
    nonce1, ciphertext1, _ = aes_encrypt(aes_key, b"message one")
    _, _, tag2 = aes_encrypt(aes_key, b"message two")

    with pytest.raises(DecryptionError):
        aes_decrypt(aes_key, nonce1, ciphertext1, tag2)


# ---------------------------------------------------------------------------
# Error safety tests
# ---------------------------------------------------------------------------

def test_decryption_error_is_crypto_error(aes_key, plaintext):
    """The API maps every CryptoError to HTTP 400 (contract section 9)."""
    nonce, ciphertext, tag = aes_encrypt(aes_key, plaintext)

    with pytest.raises(CryptoError):
        aes_decrypt(generate_aes_key(), nonce, ciphertext, tag)


def test_error_message_leaks_nothing(aes_key):
    nonce, ciphertext, tag = aes_encrypt(aes_key, b"secret 100 EGP")

    with pytest.raises(DecryptionError) as info:
        aes_decrypt(aes_key, nonce, flip_first_bit(ciphertext), tag)

    assert aes_key.hex() not in str(info.value)
    assert "100 EGP" not in str(info.value)


# ---------------------------------------------------------------------------
# AES invalid input tests
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("size", [0, 15, 16, 24, 31, 33, 64])
def test_invalid_encryption_key_length(size):
    with pytest.raises(ValueError):
        aes_encrypt(bytes(size), b"Hello")


def test_invalid_decryption_key_length(aes_key, plaintext):
    nonce, ciphertext, tag = aes_encrypt(aes_key, plaintext)

    with pytest.raises(DecryptionError):
        aes_decrypt(b"short", nonce, ciphertext, tag)


@pytest.mark.parametrize("size", [0, 8, 11, 13, 16])
def test_invalid_nonce_length(aes_key, plaintext, size):
    nonce, ciphertext, tag = aes_encrypt(aes_key, plaintext)

    with pytest.raises(DecryptionError):
        aes_decrypt(aes_key, bytes(size), ciphertext, tag)


@pytest.mark.parametrize("size", [0, 8, 15, 17, 32])
def test_invalid_tag_length(aes_key, plaintext, size):
    nonce, ciphertext, tag = aes_encrypt(aes_key, plaintext)

    with pytest.raises(DecryptionError):
        aes_decrypt(aes_key, nonce, ciphertext, bytes(size))


@pytest.mark.parametrize("invalid", [None, 123, "Hello", [], {}])
def test_invalid_plaintext_type(aes_key, invalid):
    with pytest.raises(TypeError):
        aes_encrypt(aes_key, invalid)


def test_invalid_encryption_key_type():
    with pytest.raises(TypeError):
        aes_encrypt("not a binary key", b"Hello")


@pytest.mark.parametrize("index", [0, 1, 2, 3])
def test_invalid_decryption_input_types(
    aes_key, plaintext, index
):
    nonce, ciphertext, tag = aes_encrypt(aes_key, plaintext)

    arguments = [aes_key, nonce, ciphertext, tag]
    arguments[index] = "invalid"

    with pytest.raises(TypeError):
        aes_decrypt(*arguments)


# ---------------------------------------------------------------------------
# HKDF functionality tests
# ---------------------------------------------------------------------------

def test_hkdf_default_length(aes_key):
    key = derive_key(aes_key, b"securesuite/v1/aes")

    assert len(key) == 32
    assert isinstance(key, bytes)


def test_hkdf_deterministic(aes_key):
    key1 = derive_key(aes_key, b"securesuite/v1/aes")
    key2 = derive_key(aes_key, b"securesuite/v1/aes")

    assert key1 == key2


def test_hkdf_key_separation(aes_key):
    encryption_key = derive_key(
        aes_key, b"securesuite/v1/aes"
    )

    authentication_key = derive_key(
        aes_key, b"securesuite/v1/hmac"
    )

    assert encryption_key != authentication_key


def test_hkdf_different_secrets(aes_key):
    secret2 = flip_first_bit(aes_key)

    key1 = derive_key(aes_key, b"encryption")
    key2 = derive_key(secret2, b"encryption")

    assert key1 != key2


def test_hkdf_different_salts(aes_key):
    key1 = derive_key(
        aes_key, b"encryption", salt=b"salt-one"
    )

    key2 = derive_key(
        aes_key, b"encryption", salt=b"salt-two"
    )

    assert key1 != key2


def test_hkdf_same_salt(aes_key):
    salt = b"shared-salt"

    key1 = derive_key(aes_key, b"encryption", salt)
    key2 = derive_key(aes_key, b"encryption", salt)

    assert key1 == key2


def test_hkdf_default_salt(aes_key):
    key1 = derive_key(aes_key, b"encryption")
    key2 = derive_key(
        aes_key, b"encryption", salt=bytes(32)
    )

    assert key1 == key2


@pytest.mark.parametrize("length", [1, 16, 32, 64, 128, 8160])
def test_hkdf_custom_length(aes_key, length):
    result = derive_key(
        aes_key, b"encryption", length=length
    )

    assert len(result) == length


def test_hkdf_with_aes_encryption(aes_key, plaintext):
    derived_key = derive_key(
        aes_key, b"securesuite/v1/aes"
    )

    nonce, ciphertext, tag = aes_encrypt(
        derived_key, plaintext
    )

    assert aes_decrypt(
        derived_key, nonce, ciphertext, tag
    ) == plaintext

def test_hkdf_supported_binary_types(aes_key):
    expected = derive_key(
        aes_key,
        b"encryption",
        salt=b"salt"
    )

    result = derive_key(
        bytearray(aes_key),
        memoryview(b"encryption"),
        salt=bytearray(b"salt")
    )

    assert result == expected

# ---------------------------------------------------------------------------
# HKDF invalid input tests
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("length", [0, -1, 8161, 10000,
                                   1.5, "32", True, None])
def test_hkdf_invalid_output_length(aes_key, length):
    with pytest.raises(ValueError):
        derive_key(aes_key, b"encryption", length=length)


@pytest.mark.parametrize("size", [0, 1, 8, 15])
def test_hkdf_short_secret(size):
    with pytest.raises(ValueError):
        derive_key(bytes(size), b"encryption")


def test_hkdf_empty_info(aes_key):
    with pytest.raises(ValueError):
        derive_key(aes_key, b"")


def test_hkdf_invalid_secret_type():
    with pytest.raises(TypeError):
        derive_key("invalid secret", b"encryption")


def test_hkdf_invalid_info_type(aes_key):
    with pytest.raises(TypeError):
        derive_key(aes_key, "encryption")


def test_hkdf_invalid_salt_type(aes_key):
    with pytest.raises(TypeError):
        derive_key(
            aes_key, b"encryption", salt="invalid salt"
        )


# ---------------------------------------------------------------------------
# Standard cryptographic test vectors
# ---------------------------------------------------------------------------

def test_aes256_gcm_known_vector():
    """NIST GCM specification, test case 14 (AES-256, zero key and IV)."""

    key = bytes(32)
    nonce = bytes(12)

    ciphertext = bytes.fromhex(
        "cea7403d4d606b6e074ec5d3baf39d18"
    )

    tag = bytes.fromhex(
        "d0d1c8a799996bf0265b98b5d48ab919"
    )

    expected_plaintext = bytes(16)

    result = aes_decrypt(key, nonce, ciphertext, tag)

    assert result == expected_plaintext


def test_hkdf_rfc5869_vector():
    """RFC 5869, Appendix A.1: SHA-256 test case 1."""

    input_key = bytes.fromhex("0b" * 22)

    salt = bytes.fromhex(
        "000102030405060708090a0b0c"
    )

    info = bytes.fromhex(
        "f0f1f2f3f4f5f6f7f8f9"
    )

    expected = bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a"
        "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )

    result = derive_key(
        input_key=input_key,
        info=info,
        salt=salt,
        length=42
    )

    assert result == expected

def test_aes256_gcm_encryption_vector(monkeypatch):
    """Verify AES-256-GCM encryption against a known-answer vector."""

    key = bytes(32)
    nonce = bytes(12)
    plaintext = bytes(16)

    expected_ciphertext = bytes.fromhex(
        "cea7403d4d606b6e074ec5d3baf39d18"
    )

    expected_tag = bytes.fromhex(
        "d0d1c8a799996bf0265b98b5d48ab919"
    )

    monkeypatch.setattr(
        "app.crypto.aes_module.get_random_bytes",
        lambda size: nonce
    )

    actual_nonce, ciphertext, tag = aes_encrypt(
        key, plaintext
    )

    assert actual_nonce == nonce
    assert ciphertext == expected_ciphertext
    assert tag == expected_tag    