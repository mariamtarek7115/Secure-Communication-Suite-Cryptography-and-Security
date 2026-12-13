"""Shared message format (Pydantic models) used by every module.

This is the single source of truth for what a secure message looks like
when it travels between users, the backend and the frontend.
See docs/interface_contract.md for the functions that produce and consume it.

Conventions:
- Inside Python, crypto functions work with raw `bytes`.
- On the wire (JSON / database / frontend), binary values are base64 strings.
  Use `b64encode` / `b64decode` below to convert; never roll your own.
- Timestamps are Unix seconds (UTC), as integers.
"""

import base64
import binascii
import json
import time
import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

# Version of this message format. Bump it if the fields change.
#   v1: session key wrapped for the recipient only (encrypted_key)
#   v2: + a second copy wrapped for the sender (encrypted_key_sender), so the
#       sender can read her own sent messages ("encrypt to self")
PROTOCOL_VERSION = 2
SUPPORTED_VERSIONS = (1, 2)   # v1 messages stored before the upgrade still open


# --------------------------------------------------------------------------
# Base64 helpers (shared by all modules)
# --------------------------------------------------------------------------

def b64encode(data: bytes) -> str:
    """Raw bytes -> base64 text, for putting binary data in JSON."""
    return base64.b64encode(data).decode("ascii")


def b64decode(text: str) -> bytes:
    """Base64 text -> raw bytes. Raises ValueError on invalid input."""
    try:
        return base64.b64decode(text, validate=True)
    except binascii.Error as exc:
        raise ValueError("invalid base64 data") from exc


# --------------------------------------------------------------------------
# Algorithms
# --------------------------------------------------------------------------

class Algorithms(BaseModel):
    """Names of the algorithms used to protect a message.

    Sent with every message so the receiver (and the UI's message details
    panel) knows exactly how it was protected.
    """

    model_config = ConfigDict(frozen=True)

    symmetric: str = "AES-256-GCM"        # encrypts the message body
    key_transport: str = "RSA-2048-OAEP-SHA256"  # encrypts the AES session key
    signature: str = "RSA-2048-PSS-SHA256"       # proves who sent the message
    hash: str = "SHA-256"                 # digest of the signed fields


# --------------------------------------------------------------------------
# The encrypted message (wire format)
# --------------------------------------------------------------------------

class EncryptedMessage(BaseModel):
    """A secure message as it is sent, stored and displayed.

    Produced by `hybrid_crypto.encrypt_message()` and opened by
    `hybrid_crypto.decrypt_message()` for the recipient (with `encrypted_key`)
    or the sender (with `encrypted_key_sender`).
    This is all the database stores: ciphertext and public data only. The server
    decrypts it again only when the logged-in recipient or sender opens it
    (trusted-server model, see docs/architecture.md section 5). 
    """

    # --- header (who, when, how) ---
    version: int = PROTOCOL_VERSION
    message_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    sender: str                      # sender's username
    recipient: str                   # recipient's username
    timestamp: int = Field(default_factory=lambda: int(time.time()))
    algorithms: Algorithms = Field(default_factory=Algorithms)

    # --- encrypted content (all base64) ---
    encrypted_key: str   # AES session key, encrypted with recipient's RSA public key
    # The same session key, encrypted with the SENDER's RSA public key (v2+).
    # None only in v1 messages; hybrid_crypto rejects a v2 message without it.
    encrypted_key_sender: str | None = None
    nonce: str           # AES-GCM nonce (12 bytes), unique per message
    ciphertext: str      # message body encrypted with AES-GCM
    tag: str             # AES-GCM authentication tag (16 bytes)

    # --- integrity and authenticity ---
    content_hash: str    # SHA-256 (hex) of signing_payload()
    signature: str       # RSA-PSS signature (base64) by the sender's private key

    @field_validator("encrypted_key", "encrypted_key_sender", "nonce", "ciphertext", "tag", "signature")
    @classmethod
    def _must_be_base64(cls, value: str | None) -> str | None:
        if value is not None:
            b64decode(value)  # raises ValueError -> Pydantic validation error
        return value

    def signing_payload(self) -> bytes:
        """The exact bytes that get hashed and signed.

        Covers every field except `content_hash` and `signature` themselves,
        so changing ANY part of the message (sender, timestamp, ciphertext,
        encrypted key...) breaks the signature.

        Uses a canonical JSON encoding (sorted keys, no spaces) so the sender
        and receiver always produce byte-for-byte identical input.

        `encrypted_key_sender` is included when present (v2), so it cannot be
        swapped or altered unnoticed. When absent (v1) it is left out entirely,
        so v1 messages stored before the upgrade hash exactly as they did then.
        Removing it from a v2 message is caught by hybrid_crypto (step 0) and
        would change the hash anyway.
        """
        fields = self.model_dump(exclude={"content_hash", "signature"})
        if fields["encrypted_key_sender"] is None:
            del fields["encrypted_key_sender"]
        return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")


# --------------------------------------------------------------------------
# Result of receiving a message
# --------------------------------------------------------------------------

class DecryptedMessage(BaseModel):
    """What the receiver gets back after a message passes every check.

    Returned by `hybrid_crypto.decrypt_message()`. If any check fails, that
    function raises an error instead (see the contract), so a
    DecryptedMessage always means: authentic, unmodified, and not a replay.
    """

    message_id: str
    sender: str
    recipient: str
    timestamp: int
    plaintext: str
    algorithms: Algorithms
    content_hash: str
    signature_valid: bool = True
    sender_fingerprint: str   # SHA-256 fingerprint of the sender's public key
    # Which wrapped copy of the session key was opened: the recipient's
    # (encrypted_key) or the sender's own (encrypted_key_sender).
    key_copy: Literal["recipient", "sender"] = "recipient"
