
"""AES symmetric encryption (block cipher module) + HKDF key derivation.

Owner: Mariam Ibrahim.
Contract: docs/interface_contract.md, section 4.1.

What this module does
---------------------
- AES-256-GCM provides confidentiality and authenticated integrity.
  Unauthorized modifications to the ciphertext, nonce or authentication
  tag are detected during decryption.

- HKDF-SHA-256 derives separate cryptographic sub-keys from a
  high-entropy secret, such as an AES key and an HMAC key.

Why a fresh nonce for every message
-----------------------------------
The original project skeleton reused a single cipher object.

Reusing a nonce with the same AES-GCM key compromises confidentiality
and can enable authentication tag forgery.

Therefore, aes_encrypt() creates a new cipher object with a fresh
random 12-byte nonce on every call.

Error policy
------------
- Invalid argument types raise TypeError.
- Invalid encryption key lengths raise ValueError.
- Invalid decryption input sizes and failed authentication raise
  DecryptionError.
- Invalid HKDF parameters raise ValueError.

Error messages never contain secret keys or plaintext.
"""

from __future__ import annotations

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF
from Crypto.Random import get_random_bytes

from app.exceptions import DecryptionError


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

KEY_SIZE = 32       # 256-bit AES key
NONCE_SIZE = 12     # 96-bit GCM nonce
TAG_SIZE = 16       # 128-bit authentication tag

# Maximum HKDF output length according to RFC 5869.
_HKDF_MAX_LENGTH = 255 * SHA256.digest_size


# ---------------------------------------------------------------------------
# Internal validation helper
# ---------------------------------------------------------------------------

def _require_bytes(name: str, value: object) -> None:
    """Validate that a value is a supported binary data type."""

    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(
            f"{name} must be bytes, not {type(value).__name__}"
        )


# ---------------------------------------------------------------------------
# AES-256 key generation
# ---------------------------------------------------------------------------

def generate_aes_key() -> bytes:
    """Generate a cryptographically secure random 256-bit AES key.

    Returns:
        A random 32-byte key generated using the operating system's
        cryptographically secure random number generator.
    """

    return get_random_bytes(KEY_SIZE)


# ---------------------------------------------------------------------------
# AES-256-GCM encryption
# ---------------------------------------------------------------------------

def aes_encrypt(
    key: bytes,
    plaintext: bytes
) -> tuple[bytes, bytes, bytes]:
    """Encrypt plaintext using AES-256-GCM.

    A fresh random nonce and a new cipher object are created for
    every encryption operation.

    Args:
        key: A 32-byte AES-256 secret key.
        plaintext: The original message as bytes.

    Returns:
        A tuple containing:
            nonce: 12-byte nonce.
            ciphertext: Encrypted plaintext.
            tag: 16-byte authentication tag.

    Raises:
        TypeError: If an input is not a supported binary type.
        ValueError: If the AES key is not 32 bytes.
    """

    # Validate input types.
    _require_bytes("key", key)
    _require_bytes("plaintext", plaintext)

    # Normalize supported binary types to bytes.
    key = bytes(key)
    plaintext = bytes(plaintext)

    # Validate AES-256 key size.
    if len(key) != KEY_SIZE:
        raise ValueError(
            f"AES-256 key must be {KEY_SIZE} bytes, "
            f"got {len(key)}"
        )

    # Generate a fresh nonce for this encryption.
    nonce = get_random_bytes(NONCE_SIZE)

    # Create a new AES-GCM cipher.
    cipher = AES.new(
        key,
        AES.MODE_GCM,
        nonce=nonce,
        mac_len=TAG_SIZE
    )

    # Encrypt plaintext and generate the authentication tag.
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)

    # Return values in the order defined by the interface contract.
    return nonce, ciphertext, tag


# ---------------------------------------------------------------------------
# AES-256-GCM decryption
# ---------------------------------------------------------------------------

def aes_decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes
) -> bytes:
    """Decrypt and authenticate AES-256-GCM ciphertext.

    Plaintext is returned only if authentication succeeds.

    Args:
        key: The original 32-byte AES key.
        nonce: The original 12-byte nonce.
        ciphertext: The encrypted message.
        tag: The original 16-byte authentication tag.

    Returns:
        The original plaintext as bytes.

    Raises:
        TypeError: If an input is not a supported binary type.
        DecryptionError: If cryptographic input sizes are invalid
            or authentication fails.
    """

    # Validate input types.
    _require_bytes("key", key)
    _require_bytes("nonce", nonce)
    _require_bytes("ciphertext", ciphertext)
    _require_bytes("tag", tag)

    # Normalize binary inputs before validating their lengths.
    key = bytes(key)
    nonce = bytes(nonce)
    ciphertext = bytes(ciphertext)
    tag = bytes(tag)

    # Validate cryptographic input sizes.
    if (
        len(key) != KEY_SIZE
        or len(nonce) != NONCE_SIZE
        or len(tag) != TAG_SIZE
    ):
        raise DecryptionError()

    try:
        # Recreate the cipher using the original key and nonce.
        cipher = AES.new(
            key,
            AES.MODE_GCM,
            nonce=nonce,
            mac_len=TAG_SIZE
        )

        # Decrypt and verify the authentication tag.
        return cipher.decrypt_and_verify(ciphertext, tag)

    except ValueError:
        # Reject invalid or tampered encrypted messages.
        # Suppress the underlying library exception.
        raise DecryptionError() from None


# ---------------------------------------------------------------------------
# HKDF-SHA-256 key derivation
# ---------------------------------------------------------------------------

def derive_key(
    input_key: bytes,
    info: bytes,
    salt: bytes | None = None,
    length: int = 32
) -> bytes:
    """Derive a cryptographic sub-key using HKDF-SHA-256.

    HKDF follows RFC 5869 and uses an extract-and-expand process
    to derive keys from existing high-entropy secret material.

    Different context labels allow separate keys to be derived
    from the same original secret.

    Example:
        aes_key = derive_key(
            session_secret,
            b"securesuite/v1/aes"
        )

        hmac_key = derive_key(
            session_secret,
            b"securesuite/v1/hmac"
        )

    HKDF is not intended for password hashing because it is
    computationally fast.

    Args:
        input_key: High-entropy secret material of at least 16 bytes.
        info: Non-empty context label identifying the key's purpose.
        salt: Optional non-secret salt. None uses the default
            zero-filled salt defined by RFC 5869.
        length: Requested output length from 1 to 8160 bytes.
            Defaults to 32 bytes.

    Returns:
        Derived key material of the requested length.

    Raises:
        TypeError: If binary inputs have invalid types.
        ValueError: If the secret is too short, the context label
            is empty, or the requested length is invalid.
    """

    # Validate input types.
    _require_bytes("input_key", input_key)
    _require_bytes("info", info)

    if salt is not None:
        _require_bytes("salt", salt)

    # Normalize binary inputs.
    input_key = bytes(input_key)
    info = bytes(info)

    if salt is not None:
        salt = bytes(salt)

    # Enforce the application's minimum secret length.
    if len(input_key) < 16:
        raise ValueError(
            "input_key must be at least 16 bytes "
            "of high-entropy material"
        )

    # Require a context label for key separation.
    if len(info) == 0:
        raise ValueError(
            "info must not be empty: "
            "label what the derived key is for"
        )

    # Validate the requested HKDF output length.
    if (
        not isinstance(length, int)
        or isinstance(length, bool)
        or not 1 <= length <= _HKDF_MAX_LENGTH
    ):
        raise ValueError(
            f"length must be an int between 1 "
            f"and {_HKDF_MAX_LENGTH}"
        )

    # Perform HKDF Extract and Expand using SHA-256.
    return HKDF(
        master=input_key,
        key_len=length,
        salt=salt,
        hashmod=SHA256,
        num_keys=1,
        context=info
    )
