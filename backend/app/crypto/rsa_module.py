"""RSA public key cryptosystem: key generation, RSA-OAEP encryption and RSA-PSS signatures.

Owner: Mariam Tarek. Contract: docs/interface_contract.md, section 4.2.

Role in the suite:
- RSA-OAEP encrypts the per-message AES session key with the recipient's public key,
  and a second copy with the sender's (encrypt to self), so only those two private
  keys can recover it (key transport).
- RSA-PSS signs each message with the sender's private key, so anyone holding the
  sender's public key can confirm who sent it and that it was not modified.

Parameters (fixed for v1):
- 2048-bit keys (minimum accepted), public exponent 65537
- OAEP: SHA-256, MGF1-SHA-256, empty label
- PSS:  SHA-256, MGF1-SHA-256, salt length = 32 bytes (digest size, per RFC 8017)

Keys cross module boundaries as PEM bytes only (see contract section 1).
"""

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

from app.exceptions import DecryptionError

MIN_KEY_BITS = 2048
PUBLIC_EXPONENT = 65537
PSS_SALT_BYTES = SHA256.digest_size  # 32


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _load_public_key(public_key_pem: bytes) -> RSA.RsaKey:
    """PEM -> public key object. Raises ValueError if the PEM is not a valid RSA key.

    A private key PEM is also accepted; only its public half is used.
    """
    try:
        key = RSA.import_key(public_key_pem)
    except (ValueError, IndexError, TypeError) as exc:
        raise ValueError("invalid RSA public key") from exc
    return key.public_key()


def _load_private_key(private_key_pem: bytes) -> RSA.RsaKey:
    """PEM -> private key object. Raises ValueError if it is invalid or only a public key."""
    try:
        key = RSA.import_key(private_key_pem)
    except (ValueError, IndexError, TypeError) as exc:
        raise ValueError("invalid RSA private key") from exc
    if not key.has_private():
        raise ValueError("expected an RSA private key, got a public key")
    return key


def _oaep_max_input(key: RSA.RsaKey) -> int:
    """Largest message RSA-OAEP can encrypt: k - 2*hLen - 2 (190 bytes for RSA-2048 + SHA-256)."""
    return key.size_in_bytes() - 2 * SHA256.digest_size - 2


# ---------------------------------------------------------------------------
# Key generation
# ---------------------------------------------------------------------------

def generate_rsa_keypair(bits: int = MIN_KEY_BITS) -> tuple[bytes, bytes]:
    """Generate a new RSA key pair.

    Returns (private_key_pem, public_key_pem).
    - private key: PKCS#8 PEM, NOT encrypted. key_storage must protect it at rest.
    - public key:  SubjectPublicKeyInfo PEM ("-----BEGIN PUBLIC KEY-----").

    Raises ValueError if bits < 2048.
    """
    if bits < MIN_KEY_BITS:
        raise ValueError(f"RSA keys must be at least {MIN_KEY_BITS} bits")

    key = RSA.generate(bits, e=PUBLIC_EXPONENT)  # uses a cryptographically secure RNG
    private_key_pem = key.export_key(format="PEM", pkcs=8)
    public_key_pem = key.public_key().export_key(format="PEM")
    return private_key_pem, public_key_pem


def public_key_from_private(private_key_pem: bytes) -> bytes:
    """Return the public key PEM that belongs to a private key.

    Same format as generate_rsa_keypair()'s public key. Used by hybrid_crypto to
    wrap the sender's own copy of the session key with exactly the key pair
    that signs the message. Raises ValueError if the private key is invalid.
    """
    return _load_private_key(private_key_pem).public_key().export_key(format="PEM")


# ---------------------------------------------------------------------------
# RSA-OAEP: encryption (used for the AES session key)
# ---------------------------------------------------------------------------

def rsa_encrypt(public_key_pem: bytes, data: bytes) -> bytes:
    """Encrypt data with RSA-OAEP-SHA256 using the recipient's public key.

    Output is always key-size bytes (256 for RSA-2048) and is different every call,
    because OAEP adds random padding.

    Raises ValueError if the key is invalid or data is longer than the OAEP limit
    (190 bytes for RSA-2048). Use hybrid encryption for anything larger.
    """
    key = _load_public_key(public_key_pem)
    max_len = _oaep_max_input(key)
    if len(data) > max_len:
        raise ValueError(
            f"data too long for RSA-OAEP: {len(data)} bytes (max {max_len}); "
            "encrypt it with AES and RSA-encrypt only the AES key"
        )
    cipher = PKCS1_OAEP.new(key, hashAlgo=SHA256)
    return cipher.encrypt(data)


def rsa_decrypt(private_key_pem: bytes, ciphertext: bytes) -> bytes:
    """Decrypt RSA-OAEP-SHA256 ciphertext with the recipient's private key.

    Raises DecryptionError if the ciphertext was not made for this key or was modified.
    Raises ValueError if the private key itself is invalid.
    """
    key = _load_private_key(private_key_pem)
    cipher = PKCS1_OAEP.new(key, hashAlgo=SHA256)
    try:
        return cipher.decrypt(ciphertext)
    except (ValueError, TypeError) as exc:
        # One generic error for every failure reason: revealing *why* OAEP
        # decryption failed can leak information to an attacker.
        raise DecryptionError() from exc


# ---------------------------------------------------------------------------
# RSA-PSS: signatures (prove who sent a message)
# ---------------------------------------------------------------------------

def rsa_sign(private_key_pem: bytes, data: bytes) -> bytes:
    """Sign data with RSA-PSS using the sender's private key.

    Pass the raw data: it is hashed with SHA-256 here, then the digest is signed.
    PSS adds a random salt, so signing the same data twice gives different signatures;
    both verify.

    Raises ValueError if the private key is invalid.
    """
    key = _load_private_key(private_key_pem)
    digest = SHA256.new(data)
    signer = pss.new(key, salt_bytes=PSS_SALT_BYTES)
    return signer.sign(digest)


def rsa_verify(public_key_pem: bytes, data: bytes, signature: bytes) -> bool:
    """Check an RSA-PSS signature against data and the sender's public key.

    Returns True if valid, False if the signature is wrong, malformed, or was made
    with a different key or for different data. Never raises on a bad signature.

    Raises ValueError only if the public key itself is invalid (a programming or
    data error, not an attack on the signature).
    """
    key = _load_public_key(public_key_pem)
    digest = SHA256.new(data)
    verifier = pss.new(key, salt_bytes=PSS_SALT_BYTES)
    try:
        verifier.verify(digest, signature)
        return True
    except (ValueError, TypeError):
        return False
