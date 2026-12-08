"""SHA-256 hashing, HMAC-SHA-256 and public key fingerprints.

See section 4.3 of docs/interface_contract.md.

Three tools, three different guarantees:
- SHA-256 hash: detects ANY change to data, but anyone can recompute it,
  so on its own it does not stop a deliberate attacker.
- HMAC-SHA-256: a hash mixed with a secret key. Only someone holding the key
  can produce a valid tag (used for login tokens).
- Fingerprint: a short SHA-256 "ID card" for a public key, so two users can
  compare it out of band and detect a swapped (substituted) key.

All comparisons of hashes and tags use hmac.compare_digest (constant time),
so an attacker cannot learn how many leading bytes matched from the timing.
"""

import hashlib
import hmac

from Crypto.PublicKey import RSA

DIGEST_SIZE = 32  # bytes in a SHA-256 digest / HMAC-SHA-256 tag


# --------------------------------------------------------------------------
# SHA-256
# --------------------------------------------------------------------------

def sha256(data: bytes) -> bytes:
    """Return the raw 32-byte SHA-256 digest of data."""
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    """Return the SHA-256 digest of data as lowercase hex (64 characters)."""
    return hashlib.sha256(data).hexdigest()


def verify_hash(data: bytes, expected_hex: str) -> bool:
    """Check that sha256_hex(data) equals expected_hex, in constant time.

    Hex case is ignored. Returns False (never raises) for a mismatch or a
    malformed expected_hex.
    """
    if not isinstance(expected_hex, str):
        return False
    actual = sha256_hex(data).encode("ascii")
    expected = expected_hex.strip().lower().encode("utf-8")
    return hmac.compare_digest(actual, expected)


# --------------------------------------------------------------------------
# Public key fingerprints
# --------------------------------------------------------------------------

def fingerprint(public_key_pem: bytes) -> str:
    """Return the SHA-256 fingerprint of a public key.

    The hash is taken over the key's DER (SubjectPublicKeyInfo) encoding, so
    the result does not depend on PEM line breaks or whitespace. Formatted as
    32 uppercase hex pairs joined by colons, e.g. "3A:F1:...:9C".

    If a private key PEM is passed by mistake, the fingerprint of its public
    half is returned (the private key is never hashed).
    Raises ValueError if the input is not a valid RSA key.
    """
    key = RSA.import_key(public_key_pem).public_key()
    der = key.export_key(format="DER")
    digest = sha256(der).hex().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


# --------------------------------------------------------------------------
# HMAC-SHA-256
# --------------------------------------------------------------------------

def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Return the 32-byte HMAC-SHA-256 tag of data under key.

    Only someone holding key can produce a tag that verify_hmac() accepts.
    Raises ValueError if key is empty.
    """
    if not key:
        raise ValueError("HMAC key must not be empty")
    return hmac.new(key, data, hashlib.sha256).digest()


def verify_hmac(key: bytes, data: bytes, tag: bytes) -> bool:
    """Check an HMAC-SHA-256 tag in constant time.

    Returns False (never raises) for a wrong tag, a wrong-length tag or an
    empty key.
    """
    if not key or not isinstance(tag, (bytes, bytearray)):
        return False
    expected = hmac.new(key, data, hashlib.sha256).digest()
    return hmac.compare_digest(expected, bytes(tag))
