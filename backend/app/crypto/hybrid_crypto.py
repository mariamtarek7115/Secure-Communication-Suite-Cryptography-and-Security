"""Hybrid encryption pipeline: the full send / receive flow.

Owner: Mariam Tarek. Contract: docs/interface_contract.md, section 4.5.

This module does not implement any algorithm itself. It calls the other crypto
modules in the right order:

    aes_module        AES-256-GCM encrypts the message body (fast, any size)
    rsa_module        RSA-OAEP encrypts the AES session key; RSA-PSS signs
    hashing_module    SHA-256 content hash; sender key fingerprint
    integrity_module  content-hash check; replay protection

Why hybrid? RSA can only encrypt ~190 bytes and is slow; AES is fast but needs
a shared key. So each message gets a fresh random AES key that encrypts the
data, and RSA delivers that key to the recipient.

The other modules are imported as modules (aes_module.aes_encrypt) rather than
as names (from aes_module import aes_encrypt). This file therefore loads even
before teammates' modules are finished, and tests can swap in stand-ins.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import TYPE_CHECKING

from app.crypto import aes_module, hashing_module, integrity_module, rsa_module
from app.exceptions import CryptoError, DecryptionError, InvalidSignatureError
from app.schemas import (
    PROTOCOL_VERSION,
    Algorithms,
    DecryptedMessage,
    EncryptedMessage,
    b64decode,
    b64encode,
)

if TYPE_CHECKING:  # only for type hints; avoids needing ReplayGuard at import time
    from app.crypto.integrity_module import ReplayGuard

# The only algorithm suite this version accepts (see Algorithms in schemas.py).
SUPPORTED_ALGORITHMS = Algorithms()

# Receive-pipeline steps, in the order they run. A CryptoError raised by a step
# carries its name in `exc.step` (used by the message details panel).
RECEIVE_STEPS = (
    "protocol",        # 0. version and algorithms supported
    "content_hash",    # 1. SHA-256 content hash
    "signature",       # 2. RSA-PSS signature
    "freshness",       # 3. replay / timestamp window
    "session_key",     # 4. RSA-OAEP session key decryption
    "body",            # 5. AES-GCM decryption + tag check
)


@contextmanager
def _step(name: str) -> Iterator[None]:
    """Tag any CryptoError raised inside the block with the pipeline step name."""
    try:
        yield
    except CryptoError as exc:
        if exc.step is None:
            exc.step = name
        raise


# ---------------------------------------------------------------------------
# Send
# ---------------------------------------------------------------------------

def encrypt_message(
    plaintext: str,
    sender: str,
    recipient: str,
    sender_private_key_pem: bytes,
    recipient_public_key_pem: bytes,
) -> EncryptedMessage:
    """Encrypt, hash and sign a message for one recipient.

    Steps (contract 4.5, send pipeline):
      1. Generate a fresh random AES-256 session key (never reused).
      2. AES-GCM encrypt the plaintext -> nonce, ciphertext, tag.
      3. RSA-OAEP encrypt the session key with the recipient's public key.
      4. Build the message header and encrypted content.
      5. content_hash = SHA-256 of the signing payload.
      6. signature = RSA-PSS of the signing payload with the sender's private key.

    Returns the complete EncryptedMessage, ready to send or store.
    Raises ValueError if a key is invalid.
    """
    # 1-2. Encrypt the body with a one-time AES key.
    session_key = aes_module.generate_aes_key()
    nonce, ciphertext, tag = aes_module.aes_encrypt(session_key, plaintext.encode("utf-8"))

    # 3. Only the recipient's private key can recover the session key.
    encrypted_key = rsa_module.rsa_encrypt(recipient_public_key_pem, session_key)

    # 4. Header + encrypted content. message_id and timestamp are filled in by
    #    the schema. content_hash and signature are placeholders until steps 5-6:
    #    signing_payload() excludes both fields, so the placeholders never affect it.
    message = EncryptedMessage(
        sender=sender,
        recipient=recipient,
        encrypted_key=b64encode(encrypted_key),
        nonce=b64encode(nonce),
        ciphertext=b64encode(ciphertext),
        tag=b64encode(tag),
        content_hash="",
        signature="",
    )

    # 5-6. Hash and sign everything above, so no field can be changed unnoticed.
    payload = message.signing_payload()
    content_hash = hashing_module.sha256_hex(payload)
    signature = rsa_module.rsa_sign(sender_private_key_pem, payload)

    return message.model_copy(
        update={"content_hash": content_hash, "signature": b64encode(signature)}
    )


# ---------------------------------------------------------------------------
# Receive
# ---------------------------------------------------------------------------

def verify_message(
    message: EncryptedMessage,
    sender_public_key_pem: bytes,
    replay_guard: ReplayGuard,
) -> None:
    """Run the verification steps 0-3 of the receive pipeline. Decrypts nothing.

    Needs only the sender's PUBLIC key, so anyone holding it (including the
    sender) can check a message's protocol, integrity, signature and freshness.
    Raises CryptoError, IntegrityError, InvalidSignatureError, ReplayError or
    ExpiredMessageError, tagged with the failing step's name (exc.step).
    """
    # 0. Reject anything we did not agree on. Prevents a "downgrade" to weaker
    #    algorithms if more options are ever added.
    with _step("protocol"):
        if message.version != PROTOCOL_VERSION or message.algorithms != SUPPORTED_ALGORITHMS:
            raise CryptoError("Unsupported protocol version or algorithms.")

    payload = message.signing_payload()

    # 1. Integrity: has any field changed since it was hashed?
    with _step("content_hash"):
        integrity_module.check_content_hash(message)

    # 2. Authenticity: did the claimed sender really sign it?
    with _step("signature"):
        signature = b64decode(message.signature)
        if not rsa_module.rsa_verify(sender_public_key_pem, payload, signature):
            raise InvalidSignatureError()

    # 3. Freshness. Done only after the signature check, so an attacker cannot
    #    send a forged message with a real message's ID to get the real one rejected.
    with _step("freshness"):
        replay_guard.check_and_record(message.message_id, message.timestamp)


def decrypt_message(
    message: EncryptedMessage,
    recipient_private_key_pem: bytes,
    sender_public_key_pem: bytes,
    replay_guard: ReplayGuard,
) -> DecryptedMessage:
    """Verify and decrypt a received message.

    Every check runs BEFORE any decryption, cheapest first (contract 4.5):
      0. Protocol version and algorithms are the ones we support  -> CryptoError
      1. Content hash matches the message                          -> IntegrityError
      2. RSA-PSS signature is valid for the sender's public key    -> InvalidSignatureError
      3. Not a replay, timestamp inside the window                 -> ReplayError / ExpiredMessageError
      4. RSA-OAEP decrypt the session key                          -> DecryptionError
      5. AES-GCM decrypt the body and verify its tag               -> DecryptionError

    Steps 0-3 are verify_message(). Returns a DecryptedMessage only if every
    step passed; otherwise the first failing step raises (with exc.step set)
    and nothing is decrypted.
    """
    verify_message(message, sender_public_key_pem, replay_guard)

    # 4. Recover the one-time AES key (only our private key can).
    with _step("session_key"):
        session_key = rsa_module.rsa_decrypt(
            recipient_private_key_pem, b64decode(message.encrypted_key)
        )

    # 5. Decrypt the body; AES-GCM also verifies its tag.
    with _step("body"):
        plaintext_bytes = aes_module.aes_decrypt(
            session_key,
            b64decode(message.nonce),
            b64decode(message.ciphertext),
            b64decode(message.tag),
        )
        try:
            plaintext = plaintext_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DecryptionError() from exc

    return DecryptedMessage(
        message_id=message.message_id,
        sender=message.sender,
        recipient=message.recipient,
        timestamp=message.timestamp,
        plaintext=plaintext,
        algorithms=message.algorithms,
        content_hash=message.content_hash,
        signature_valid=True,
        sender_fingerprint=hashing_module.fingerprint(sender_public_key_pem),
    )
