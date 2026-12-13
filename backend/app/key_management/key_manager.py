"""Key generation, distribution and life cycle (unlock, lock, rotation).

Owner: Jana. Contract: docs/interface_contract.md, section 5.2.

- Public keys and encrypted private keys are stored in the `keys` table.
- At login, all of the user's private keys are decrypted and kept in server
  memory only, until logout (lock_private_key), session expiry (same lifetime
  as the login token) or a server restart.
- Rotation creates a new key pair and marks the old one inactive. Old rows are
  never deleted: messages sent before the rotation still point to them
  (messages.sender_key_id / recipient_key_id).
"""

import threading
import time
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.crypto import hashing_module, rsa_module
from app.database.models import Key, User
from app.exceptions import KeyNotFoundError
from app.key_management import key_storage
from app.schemas import b64decode, b64encode
from app.security_log import EventType, security_log


@dataclass
class _UnlockedKeys:
    """One logged-in user's decrypted private keys (memory only)."""
    active_key_id: int
    expires_at: float                                     # time.monotonic() deadline
    keys: dict[int, bytes] = field(default_factory=dict)  # key_id -> private key PEM


_unlocked: dict[str, _UnlockedKeys] = {}   # username -> unlocked keys
_unlocked_lock = threading.Lock()          # requests run in several threads


def _get_unlocked(username: str) -> _UnlockedKeys | None:
    """Return the user's unlocked keys, or None. Expired sessions are wiped here.

    Must be called with _unlocked_lock held.
    """
    session = _unlocked.get(username)
    if session is not None and time.monotonic() >= session.expires_at:
        del _unlocked[username]   # session expired: the user must log in again
        return None
    return session


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _get_user(db: Session, username: str) -> User:
    user = db.scalar(select(User).where(User.username == username))
    if user is None:
        raise KeyNotFoundError()
    return user


def _get_active_key(db: Session, username: str) -> Key:
    key = db.scalar(
        select(Key).join(User).where(User.username == username, Key.is_active.is_(True))
    )
    if key is None:
        raise KeyNotFoundError()
    return key


def _new_key_row(user_id: int, password: str) -> tuple[Key, bytes]:
    """Generate an RSA key pair and build its (unsaved) row.

    Returns (row, private_key_pem). The row holds only the encrypted private key.
    """
    private_key_pem, public_key_pem = rsa_module.generate_rsa_keypair()
    blob = key_storage.encrypt_private_key(private_key_pem, password)
    row = Key(
        user_id=user_id,
        public_key_pem=public_key_pem.decode("ascii"),
        encrypted_private_key=b64encode(blob),
        fingerprint=hashing_module.fingerprint(public_key_pem),
        is_active=True,
    )
    return row, private_key_pem


# ---------------------------------------------------------------------------
# Generation and distribution
# ---------------------------------------------------------------------------

def create_user_keys(db: Session, username: str, password: str) -> bytes:
    """Generate the user's first key pair and store it. Returns the public key PEM.

    Called by register_user() after the user row is saved.
    """
    user = _get_user(db, username)
    row, _ = _new_key_row(user.id, password)
    db.add(row)
    db.commit()
    return row.public_key_pem.encode("ascii")


def get_public_key(db: Session, username: str) -> bytes:
    """Return the user's active public key PEM. Raises KeyNotFoundError."""
    return _get_active_key(db, username).public_key_pem.encode("ascii")


def get_fingerprint(db: Session, username: str) -> str:
    """Return the fingerprint of the user's active public key. Raises KeyNotFoundError."""
    return _get_active_key(db, username).fingerprint


def get_active_key_id(db: Session, username: str) -> int:
    """Return the id of the user's active key (stored with each message). Raises KeyNotFoundError."""
    return _get_active_key(db, username).id


def get_public_key_by_id(db: Session, key_id: int) -> bytes:
    """Return the public key PEM of any key, active or not. Raises KeyNotFoundError."""
    key = db.get(Key, key_id)
    if key is None:
        raise KeyNotFoundError()
    return key.public_key_pem.encode("ascii")


# ---------------------------------------------------------------------------
# Unlock / lock (private keys in memory)
# ---------------------------------------------------------------------------

def unlock_private_key(db: Session, username: str, password: str) -> None:
    """Called at login: decrypt all of the user's private keys into memory.

    Old (rotated) keys are unlocked too, so messages sent before a rotation
    can still be opened. The keys are wiped automatically after the login
    token's lifetime, even if the user never logs out.
    Raises AuthenticationError if the password is wrong.
    """
    active = _get_active_key(db, username)
    rows = db.scalars(select(Key).where(Key.user_id == active.user_id)).all()
    keys = {
        row.id: key_storage.decrypt_private_key(b64decode(row.encrypted_private_key), password)
        for row in rows
    }
    lifetime = get_settings().access_token_expire_minutes * 60
    with _unlocked_lock:
        _unlocked[username] = _UnlockedKeys(
            active_key_id=active.id, expires_at=time.monotonic() + lifetime, keys=keys
        )


def get_private_key(username: str) -> bytes:
    """Return the user's active private key. Raises KeyNotFoundError if not unlocked."""
    with _unlocked_lock:
        session = _get_unlocked(username)
        if session is None:
            raise KeyNotFoundError()
        return session.keys[session.active_key_id]


def get_private_key_by_id(username: str, key_id: int) -> bytes:
    """Return one of the user's private keys, active or not.

    Raises KeyNotFoundError if the user is not unlocked or the key is not theirs.
    """
    with _unlocked_lock:
        session = _get_unlocked(username)
        if session is None or key_id not in session.keys:
            raise KeyNotFoundError()
        return session.keys[key_id]


def lock_private_key(username: str) -> None:
    """Called at logout: remove the user's private keys from memory."""
    with _unlocked_lock:
        _unlocked.pop(username, None)


# ---------------------------------------------------------------------------
# Rotation
# ---------------------------------------------------------------------------

def rotate_keys(db: Session, username: str, password: str) -> bytes:
    """Create a new key pair and mark the old one inactive (it is kept, not deleted).

    The password must be the user's current one: it is checked by decrypting
    the active private key. Raises AuthenticationError if it is wrong.
    Returns the new public key PEM.
    """
    old = _get_active_key(db, username)
    key_storage.decrypt_private_key(b64decode(old.encrypted_private_key), password)

    row, private_key_pem = _new_key_row(old.user_id, password)
    old.is_active = False
    db.add(row)
    db.commit()   # both changes are saved together, or neither is
    security_log.record(
        EventType.KEY_ROTATED,
        username=username,
        detail="New key pair created; old key kept for earlier messages.",
    )

    with _unlocked_lock:
        session = _get_unlocked(username)
        if session is not None:
            session.keys[row.id] = private_key_pem
            session.active_key_id = row.id
    return row.public_key_pem.encode("ascii")
