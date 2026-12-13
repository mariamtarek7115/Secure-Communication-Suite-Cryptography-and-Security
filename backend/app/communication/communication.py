"""Secure message exchange between users (applies the hybrid crypto pipeline).

Owner: Nada. Contract: docs/interface_contract.md, section 8.

    send_message()   fetch keys -> hybrid_crypto.encrypt_message() -> store -> push over WebSocket
    get_inbox()      the encrypted messages a user received
    open_message()   verify + decrypt one stored message with the user's unlocked private key

The server stores ONLY the EncryptedMessage (ciphertext, encrypted session keys,
hash, signature). The plaintext exists in memory while a message is encrypted
and while it is opened for its sender or recipient, and is never written to the
database or to a log.

Who can open a message (encrypt to self, protocol version 2)
------------------------------------------------------------
The session key is wrapped twice: `encrypted_key` for the recipient and
`encrypted_key_sender` for the sender. The recipient opens a message with
their key copy, the sender with theirs, so both can read it after a reload.
Anyone else gets 404. Version-1 messages have no sender copy: the recipient
still opens them, the sender sees error "NoSenderCopy".

Replay protection for stored messages
-------------------------------------
`decrypt_message()` runs a ReplayGuard check: the message ID must be new and
the timestamp within REPLAY_WINDOW_SECONDS (contract 4.4). A chat re-opens the
same stored message every time the conversation is shown, so a single shared
guard would reject every message on its second viewing (ReplayError) and
everything older than five minutes (ExpiredMessageError). Instead:

- Uniqueness: `messages.message_id` is UNIQUE in the database, so the same
  message can be stored, and therefore delivered, only once. A second insert
  with the same ID is rejected as a ReplayError.
- Freshness: each opening uses a guard whose clock is the moment the server
  stored the message (`messages.created_at`). The signed timestamp must be
  within the window of that moment. An old captured message re-inserted later
  (for example by someone with write access to the database) is rejected
  with ExpiredMessageError.
- Integrity, signature and the AES-GCM tag are re-verified on EVERY opening.

Security events (contract 4.7): each outcome (verified, or the check that
failed) is recorded once per message, viewer and server run, so reloading a
conversation does not flood the dashboard with duplicate events. A message that
fails a check after it was verified is still recorded, and the sender and the
recipient each get their own event.
"""

import threading

from sqlalchemy import exc as sa_exc
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.communication.websocket_manager import manager
from app.config import get_settings
from app.crypto import hybrid_crypto
from app.crypto.integrity_module import ReplayGuard
from app.database.models import Key, Message, User
from app.exceptions import (
    AuthenticationError,
    CryptoError,
    IntegrityError,
    KeyNotFoundError,
    ReplayError,
    SecureSuiteError,
)
from app.key_management import key_manager
from app.schemas import DecryptedMessage, EncryptedMessage
from app.security_log import EventType, event_type_for, security_log

MAX_PLAINTEXT_LENGTH = 4000      # characters per message
DEFAULT_LIMIT = 200              # messages returned per inbox / conversation request
NO_SENDER_COPY = "NoSenderCopy"  # the sender views a version-1 message (sent before sender copies)


class MessageNotFoundError(SecureSuiteError):
    """No such message, or the user is neither its sender nor its recipient (HTTP 404).

    The same error for both cases, so users cannot probe other people's message IDs.
    """

    http_status = 404
    default_message = "Message not found."


class InvalidRecipientError(SecureSuiteError):
    """The recipient is missing, unknown or the sender themselves (HTTP 422)."""

    http_status = 422
    default_message = "Invalid recipient."


# ---------------------------------------------------------------------------
# Sending
# ---------------------------------------------------------------------------

def send_message(db: Session, sender: str, recipient: str, plaintext: str) -> EncryptedMessage:
    """Encrypt, sign and store a message, then push it to the recipient in real time.

    Steps:
      1. Look up the recipient's active public key (key directory).
      2. Take the sender's private key, unlocked in memory at login.
      3. hybrid_crypto.encrypt_message(): AES-256-GCM body, session key RSA-OAEP
         wrapped for the recipient and for the sender,
         SHA-256 content hash, RSA-PSS signature.
      4. Store the EncryptedMessage with the ids of both keys (so it still opens
         after a key rotation).
      5. Push it over WebSocket to the recipient and the sender's other tabs.

    Raises InvalidRecipientError (unknown recipient or yourself), AuthenticationError
    (private key locked: log in again) or ReplayError (duplicate message ID).
    """
    if recipient == sender:
        raise InvalidRecipientError("You cannot send a message to yourself.")
    if not plaintext or len(plaintext) > MAX_PLAINTEXT_LENGTH:
        raise InvalidRecipientError(f"A message must be 1 to {MAX_PLAINTEXT_LENGTH} characters.")

    try:
        recipient_key_id = key_manager.get_active_key_id(db, recipient)
    except KeyNotFoundError:
        raise InvalidRecipientError("Recipient not found.") from None
    recipient_public_key = key_manager.get_public_key_by_id(db, recipient_key_id)

    sender_key_id = key_manager.get_active_key_id(db, sender)
    try:
        sender_private_key = key_manager.get_private_key_by_id(sender, sender_key_id)
    except KeyNotFoundError:
        # Happens after a server restart: the token is still valid, the key is not unlocked.
        raise AuthenticationError("Your private key is locked. Please log in again.") from None

    message = hybrid_crypto.encrypt_message(
        plaintext, sender, recipient, sender_private_key, recipient_public_key
    )

    db.add(Message(
        message_id=message.message_id,
        sender=sender,
        recipient=recipient,
        timestamp=message.timestamp,
        payload_json=message.model_dump_json(),
        sender_key_id=sender_key_id,
        recipient_key_id=recipient_key_id,
    ))
    try:
        db.commit()
    except sa_exc.IntegrityError:  # UNIQUE(message_id): this message was already stored
        db.rollback()
        raise ReplayError() from None

    manager.notify(recipient, message)
    manager.notify(sender, message)   # the sender's other open tabs
    return message


# ---------------------------------------------------------------------------
# Reading (ciphertext only)
# ---------------------------------------------------------------------------

def _to_encrypted(row: Message) -> EncryptedMessage:
    return EncryptedMessage.model_validate_json(row.payload_json)


def get_inbox(db: Session, username: str, limit: int = DEFAULT_LIMIT) -> list[EncryptedMessage]:
    """The newest `limit` messages the user received, oldest first. Still encrypted."""
    rows = db.scalars(
        select(Message)
        .where(Message.recipient == username)
        .order_by(Message.timestamp.desc(), Message.id.desc())
        .limit(limit)
    ).all()
    return [_to_encrypted(row) for row in reversed(rows)]


def get_conversation_rows(
    db: Session, username: str, other: str, limit: int = DEFAULT_LIMIT
) -> list[Message]:
    """The newest `limit` messages exchanged between two users (both directions), oldest first."""
    rows = db.scalars(
        select(Message)
        .where(or_(
            (Message.sender == username) & (Message.recipient == other),
            (Message.sender == other) & (Message.recipient == username),
        ))
        .order_by(Message.timestamp.desc(), Message.id.desc())
        .limit(limit)
    ).all()
    return list(reversed(rows))


def get_message_row(db: Session, username: str, message_id: str) -> Message:
    """The stored message, if the user sent or received it. Raises MessageNotFoundError."""
    row = db.scalar(select(Message).where(Message.message_id == message_id))
    if row is None or username not in (row.sender, row.recipient):
        raise MessageNotFoundError()
    return row


def list_contacts(db: Session, username: str) -> list[dict]:
    """Every other user with an active key, for the chat's contact list.

    Each entry: {username, fingerprint, online, last_message_at}. Users who
    exchanged messages with `username` come first (most recent first), then
    the rest alphabetically.
    """
    users = db.execute(
        select(User.username, Key.fingerprint)
        .join(Key, Key.user_id == User.id)
        .where(Key.is_active.is_(True), User.username != username)
    ).all()

    last_at: dict[str, int] = {}
    pairs = db.execute(
        select(Message.sender, Message.recipient, func.max(Message.timestamp))
        .where(or_(Message.sender == username, Message.recipient == username))
        .group_by(Message.sender, Message.recipient)
    ).all()
    for sender, recipient, latest in pairs:
        other = recipient if sender == username else sender
        last_at[other] = max(last_at.get(other, 0), latest)

    online = manager.online_users()
    contacts = [
        {
            "username": name,
            "fingerprint": fingerprint,
            "online": name in online,
            "last_message_at": last_at.get(name),
        }
        for name, fingerprint in users
    ]
    contacts.sort(key=lambda c: (-(c["last_message_at"] or 0), c["username"]))
    return contacts


# ---------------------------------------------------------------------------
# Opening (verify, then decrypt)
# ---------------------------------------------------------------------------

# (message_id, viewer, event type) already in the security log during this server run.
_logged_outcomes: set[tuple[str, str, str]] = set()
_logged_lock = threading.Lock()


def _first_time(message_id: str, username: str, event_type: EventType) -> bool:
    """True the first time this viewer gets this outcome for this message (per server run).

    Reloading a conversation does not repeat an event, but a message that later
    fails a check is still logged, and the sender and the recipient each get
    their own event (a message rejected for both counts as two rejections).
    """
    key = (message_id, username, EventType(event_type).value)
    with _logged_lock:
        if key in _logged_outcomes:
            return False
        _logged_outcomes.add(key)
        return True


def open_stored_message(db: Session, username: str, row: Message) -> DecryptedMessage:
    """Verify and decrypt a stored message for its recipient or its sender.

    The recipient unwraps `encrypted_key` with the key the message was sent to;
    the sender unwraps `encrypted_key_sender` with the key that signed it.

    Raises KeyNotFoundError if `username` is neither, or if the sender opens a
    version-1 message (no sender copy); AuthenticationError if the private key
    is locked; or a CryptoError subclass if any check fails (IntegrityError,
    InvalidSignatureError, ReplayError, ExpiredMessageError, DecryptionError).
    Records the outcome in the security log.
    """
    if username == row.recipient:
        key_copy, key_id = "recipient", row.recipient_key_id
    elif username == row.sender:
        key_copy, key_id = "sender", row.sender_key_id
    else:
        raise KeyNotFoundError("Only the sender and the recipient can open this message.")

    try:
        private_key = key_manager.get_private_key_by_id(username, key_id)
    except KeyNotFoundError:
        raise AuthenticationError("Your private key is locked. Please log in again.") from None
    sender_public_key = key_manager.get_public_key_by_id(db, row.sender_key_id)

    # Freshness is judged at the moment the server received the message (see module docstring).
    guard = ReplayGuard(
        window_seconds=get_settings().replay_window_seconds,
        clock=lambda: row.created_at,
    )

    try:
        message = _to_encrypted(row)
        # The routing columns decide who may read a message; they must match the signed header.
        if (message.message_id, message.sender, message.recipient) != (
            row.message_id, row.sender, row.recipient
        ):
            raise IntegrityError("Stored routing data does not match the signed message header.")
        decrypted = hybrid_crypto.decrypt_message(
            message, private_key, sender_public_key, guard, key_copy=key_copy
        )
    except CryptoError as exc:
        if _first_time(row.message_id, username, event_type_for(exc)):
            security_log.record_crypto_failure(exc, username=username, message_id=row.message_id)
        raise

    if _first_time(row.message_id, username, EventType.MESSAGE_VERIFIED):
        security_log.record(
            EventType.MESSAGE_VERIFIED, username=username, message_id=row.message_id
        )
    return decrypted


def open_message(db: Session, username: str, message_id: str) -> DecryptedMessage:
    """Verify and decrypt one message with the user's unlocked private key.

    Raises MessageNotFoundError, KeyNotFoundError (the sender opens a version-1
    message), AuthenticationError (key locked) or a CryptoError subclass.
    """
    return open_stored_message(db, username, get_message_row(db, username, message_id))


def view_message(db: Session, username: str, row: Message) -> dict:
    """{encrypted, decrypted, error} for one stored message (contract section 9).

    Never raises for a failed check: `decrypted` is None and `error` names the
    failed check, e.g. "InvalidSignatureError". The sender of a version-1
    message gets error "NoSenderCopy": it was sent before sender copies were
    added, so only the recipient's private key can open it.
    Raises AuthenticationError if the user's private key is locked.
    """
    encrypted = _to_encrypted(row)
    if username != row.recipient and encrypted.version < hybrid_crypto.SENDER_COPY_VERSION:
        return {"encrypted": encrypted, "decrypted": None, "error": NO_SENDER_COPY}
    try:
        decrypted = open_stored_message(db, username, row)
    except CryptoError as exc:
        return {"encrypted": encrypted, "decrypted": None, "error": type(exc).__name__}
    return {"encrypted": encrypted, "decrypted": decrypted, "error": None}
