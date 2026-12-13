"""Security details of one stored message, for the message details panel.

Owner: Mariam Tarek. Route: GET /api/messages/{message_id}/details.

Builds a report of the envelope (public / encrypted data only) and the result of
each receive-pipeline step. No crypto is implemented here:

- The RECIPIENT's report, and the SENDER's for a version-2 message, come from
  the normal opening path (communication.open_stored_message ->
  hybrid_crypto.decrypt_message). The recipient unwraps `encrypted_key`, the
  sender her own copy `encrypted_key_sender`; `key_copy` says which was used.
  When a check fails, the error's `step` attribute says which step it was.
- A version-1 message has no sender copy, so its SENDER cannot decrypt it.
  Steps 0-3 need only the sender's public key, so they run via
  hybrid_crypto.verify_message; steps 4-5 are reported as recipient-only.

The report NEVER contains the plaintext, private keys, the session key or any
server secret: only fields already stored in the database as ciphertext, plus
public key fingerprints and pass/fail results.
"""

import json

from sqlalchemy.orm import Session

from app.communication import communication
from app.config import get_settings
from app.crypto import hybrid_crypto
from app.crypto.integrity_module import ReplayGuard
from app.database.models import Key, Message
from app.exceptions import (
    CryptoError,
    DecryptionError,
    ExpiredMessageError,
    IntegrityError,
    InvalidSignatureError,
    ReplayError,
)
from app.key_management import key_manager
from app.schemas import EncryptedMessage, b64decode

# Step statuses
PASSED = "passed"
FAILED = "failed"
NOT_RUN = "not_run"                 # an earlier step failed, so this one never ran
RECIPIENT_ONLY = "recipient_only"   # needs the recipient's private key

# Overall outcomes
VERIFIED = "verified"               # recipient: every step passed
REJECTED = "rejected"               # some step failed
SENDER_CHECKED = "sender_checked"   # sender of a v1 message: steps 0-3 passed, 4-5 recipient-only

# Envelope fields shown in the panel (all stored as ciphertext / public data).
# encrypted_key_sender is None for version-1 messages.
ENVELOPE_FIELDS = ("ciphertext", "encrypted_key", "encrypted_key_sender", "nonce", "tag",
                   "content_hash", "signature")
BASE64_FIELDS = ("ciphertext", "encrypted_key", "encrypted_key_sender", "nonce", "tag", "signature")

RECIPIENT_ONLY_DETAIL = (
    "Sent before sender copies were added: only the recipient's private key can open it."
)
KEY_COPY_DETAIL = {
    "recipient": "Unwrapped the recipient's copy (encrypted_key) with your private key.",
    "sender": "Unwrapped your sender copy (encrypted_key_sender) with your private key.",
}

# Fallback when an error was raised outside the pipeline (no `step` attribute),
# e.g. communication's check that the stored routing data matches the signed header.
_STEP_BY_ERROR = {
    IntegrityError: "content_hash",
    InvalidSignatureError: "signature",
    ExpiredMessageError: "freshness",
    ReplayError: "freshness",
    DecryptionError: "session_key",
}


def _step_definitions(message: EncryptedMessage, window_seconds: int) -> list[dict]:
    """The six receive steps, labelled with the algorithms this message declares."""
    algorithms = message.algorithms
    return [
        {"id": "protocol", "label": "Protocol version and algorithms supported",
         "algorithm": f"Protocol v{message.version}"},
        {"id": "content_hash", "label": "Content hash matches",
         "algorithm": algorithms.hash},
        {"id": "signature", "label": "Sender's signature verified",
         "algorithm": algorithms.signature},
        {"id": "freshness", "label": "Timestamp fresh (replay check)",
         "algorithm": f"±{window_seconds} s window, unique message ID"},
        {"id": "session_key", "label": "Session key decrypted",
         "algorithm": algorithms.key_transport},
        {"id": "body", "label": "Message decrypted and AES-GCM tag verified",
         "algorithm": algorithms.symmetric},
    ]


def _failed_step(exc: CryptoError) -> str:
    """Which pipeline step raised exc."""
    if exc.step in hybrid_crypto.RECEIVE_STEPS:
        return exc.step
    for error_type, step in _STEP_BY_ERROR.items():
        if isinstance(exc, error_type):
            return step
    return "protocol"


def _apply_results(steps: list[dict], failed: str | None, failure: CryptoError | None,
                   last_step_run: str) -> None:
    """Fill in each step's status: passed up to the failure, then not run.

    last_step_run is the final step the viewer can perform when nothing fails
    ("body" when the viewer holds a key copy, "freshness" for the sender of a
    version-1 message).
    """
    reached_end = False
    for step in steps:
        if reached_end:
            step["status"], step["detail"] = (
                (RECIPIENT_ONLY, RECIPIENT_ONLY_DETAIL)
                if failed is None else (NOT_RUN, "Skipped: an earlier check failed.")
            )
        elif step["id"] == failed:
            step["status"], step["detail"] = FAILED, failure.message
            step["error"] = type(failure).__name__
            reached_end = True
        else:
            step["status"], step["detail"] = PASSED, None
        if step["id"] == last_step_run and failed is None:
            reached_end = True
        step.setdefault("error", None)


def _fingerprint(db: Session, key_id: int) -> str | None:
    key = db.get(Key, key_id)
    return key.fingerprint if key else None


def _byte_sizes(message: EncryptedMessage) -> dict[str, int]:
    """Decoded size of each envelope field present (no sender copy in version 1)."""
    sizes = {
        field: len(b64decode(value))
        for field in BASE64_FIELDS
        if (value := getattr(message, field)) is not None
    }
    sizes["content_hash"] = len(message.content_hash) // 2   # hex: 2 characters per byte
    return sizes


def get_message_details(db: Session, username: str, message_id: str) -> dict:
    """The security report for one message the user sent or received.

    Raises MessageNotFoundError (HTTP 404) if the message does not exist or the
    user is neither its sender nor its recipient, and AuthenticationError (401)
    if the viewer's private key is locked.
    """
    row: Message = communication.get_message_row(db, username, message_id)
    message = EncryptedMessage.model_validate_json(row.payload_json)
    window = get_settings().replay_window_seconds
    steps = _step_definitions(message, window)
    is_recipient = row.recipient == username
    # The sender holds a key copy from version 2 on. A v2 message whose sender
    # copy was removed still takes this path, so step 0 reports the removal.
    key_copy = "recipient" if is_recipient else (
        "sender" if message.version >= hybrid_crypto.SENDER_COPY_VERSION else None
    )

    failure: CryptoError | None = None
    try:
        if key_copy:
            # The normal opening path; the plaintext it returns is discarded here.
            communication.open_stored_message(db, username, row)
        else:
            # Freshness is judged at the moment the server stored the message,
            # exactly as communication.open_stored_message does.
            guard = ReplayGuard(window_seconds=window, clock=lambda: row.created_at)
            sender_public_key = key_manager.get_public_key_by_id(db, row.sender_key_id)
            hybrid_crypto.verify_message(message, sender_public_key, guard)
    except CryptoError as exc:
        failure = exc

    failed = _failed_step(failure) if failure else None
    _apply_results(steps, failed, failure, last_step_run="body" if key_copy else "freshness")
    if key_copy and failure is None:
        steps[hybrid_crypto.RECEIVE_STEPS.index("session_key")]["detail"] = KEY_COPY_DETAIL[key_copy]

    if failure:
        outcome = REJECTED
    else:
        outcome = VERIFIED if key_copy else SENDER_CHECKED

    return {
        "message_id": message.message_id,
        "sender": message.sender,
        "recipient": message.recipient,
        "timestamp": message.timestamp,
        "received_at": row.created_at,
        "viewer_role": "recipient" if is_recipient else "sender",
        "key_copy": key_copy,     # which wrapped session key the viewer opens; None: no copy
        "algorithms": message.algorithms,
        "sender_fingerprint": _fingerprint(db, row.sender_key_id),
        "recipient_fingerprint": _fingerprint(db, row.recipient_key_id),
        "envelope": {field: getattr(message, field) for field in ENVELOPE_FIELDS},
        "sizes": _byte_sizes(message),
        "verification": {
            "outcome": outcome,
            "error": type(failure).__name__ if failure else None,
            "steps": steps,
        },
        # Exactly what is stored in the database: ciphertext and public data only.
        "raw_envelope": json.loads(row.payload_json),
    }
