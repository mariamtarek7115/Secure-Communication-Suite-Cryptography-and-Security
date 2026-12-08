"""Secure storage of keys at rest (encrypted private keys).

Owner: Jana. Contract: docs/interface_contract.md, section 5.1.

A private key is never stored in the clear. It is encrypted with AES-256-GCM
under a key derived from the user's password with scrypt:

    password + random salt --scrypt--> 32-byte AES key
    private key PEM --AES-256-GCM--> nonce, ciphertext, tag

Stored blob layout (one self-contained bytes value):

    salt (16) | nonce (12) | tag (16) | ciphertext (rest)

Neither the password nor the derived AES key is ever stored.
"""

from Crypto.Cipher import AES
from Crypto.Protocol.KDF import scrypt
from Crypto.Random import get_random_bytes

from app.exceptions import AuthenticationError, DecryptionError

SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32  # AES-256

# scrypt cost parameters (OWASP recommendation): N = 2^17, r = 8, p = 1.
# Uses ~128 MiB of memory per call, which makes password guessing expensive.
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1

HEADER_SIZE = SALT_SIZE + NONCE_SIZE + TAG_SIZE


def _derive_key(password: str, salt: bytes) -> bytes:
    """Derive the 32-byte AES key from the password and salt with scrypt."""
    return scrypt(
        password.encode("utf-8"), salt,
        key_len=KEY_SIZE, N=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
    )


def encrypt_private_key(private_key_pem: bytes, password: str) -> bytes:
    """Encrypt a private key PEM with a key derived from the password.

    A fresh random salt and nonce are used on every call, so encrypting the
    same key with the same password twice gives two different blobs.
    Returns salt + nonce + tag + ciphertext.
    """
    salt = get_random_bytes(SALT_SIZE)
    nonce = get_random_bytes(NONCE_SIZE)
    key = _derive_key(password, salt)

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_SIZE)
    ciphertext, tag = cipher.encrypt_and_digest(private_key_pem)
    return salt + nonce + tag + ciphertext


def decrypt_private_key(blob: bytes, password: str) -> bytes:
    """Decrypt a blob made by encrypt_private_key() and return the private key PEM.

    Raises AuthenticationError if the password is wrong (the GCM tag fails).
    Raises DecryptionError if the blob is too short to be valid.
    """
    if len(blob) <= HEADER_SIZE:
        raise DecryptionError("Stored private key is corrupted.")

    salt = blob[:SALT_SIZE]
    nonce = blob[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
    tag = blob[SALT_SIZE + NONCE_SIZE:HEADER_SIZE]
    ciphertext = blob[HEADER_SIZE:]

    key = _derive_key(password, salt)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_SIZE)
    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        # GCM tag mismatch: wrong password (or a tampered blob).
        raise AuthenticationError() from None
