"""User authentication: password hashing, registration, login, lockout and access tokens.

Owner: Habiba. Contract: docs/interface_contract.md, section 6.
The User table lives in app/database/models.py (Jana).

How a user proves who they are
------------------------------
1. Registration: the password is checked against the policy, then stored only as a
   salted Argon2id hash (RFC 9106). The user's RSA key pair is created (key_manager).
2. Login: the password is checked against that hash. Too many failures lock the
   account for a while (brute-force protection). Accounts created before the switch
   to Argon2id still hold a bcrypt hash: it is still accepted, and replaced by an
   Argon2id hash at the user's next successful login (nobody is locked out).
3. Every later request carries an access token. The token is signed with an
   HMAC-SHA-256 tag under the server's secret key, so the server can check that it
   issued the token itself and that nobody changed it, without a database lookup.

Token format (no JWT library: every byte is ours and explainable)
-----------------------------------------------------------------
    token   = b64url(payload) + "." + b64url(tag)
    payload = UTF-8 JSON {"sub": username, "iat": issued_at, "exp": expires_at, "jti": random_id}
    tag     = hashing_module.hmac_sha256(SECRET_KEY, b64url(payload))

There is no "alg" field, so the classic JWT attacks ("alg": "none", or switching the
algorithm) cannot happen: the server always uses HMAC-SHA-256.
"""

import base64
import binascii
import json
import re
import secrets
import threading
import time
from dataclasses import dataclass, field

import bcrypt   # only to check legacy hashes of accounts created before Argon2id
from argon2 import PasswordHasher
from argon2 import exceptions as argon2_exc
from sqlalchemy import exc as sa_exc
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.crypto import hashing_module
from app.database.models import User
from app.exceptions import (
    AuthenticationError,
    CurrentPasswordError,
    SecureSuiteError,
    UserExistsError,
    WeakPasswordError,
)
from app.key_management import key_manager
from app.security_log import EventType, security_log

# ---------------------------------------------------------------------------
# Policy settings
# ---------------------------------------------------------------------------

# Argon2id with argon2-cffi's defaults: RFC 9106's recommended low-memory profile
# (time_cost=3, memory_cost=64 MiB, parallelism=4, 16-byte salt, 32-byte hash).
# The parameters are stored inside each hash, so they can be raised later: older
# hashes still verify and are upgraded at the next login.
_password_hasher = PasswordHasher()

ARGON2ID_PREFIX = "$argon2id$"
LEGACY_BCRYPT_PREFIXES = ("$2a$", "$2b$", "$2y$")   # hashes stored before Argon2id

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 256       # characters; Argon2 has no length limit, this caps the work

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")

MAX_FAILED_ATTEMPTS = 5         # failures allowed inside the window ...
FAILURE_WINDOW_SECONDS = 15 * 60
LOCKOUT_SECONDS = 5 * 60        # ... before the account is locked for this long

MAX_TOKEN_LENGTH = 1024         # anything longer is rejected before decoding

# ---------------------------------------------------------------------------
# Passwords
# ---------------------------------------------------------------------------


def hash_password(password: str) -> str:
    """Hash a password with Argon2id and a fresh random salt.

    The result ("$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>") contains the
    algorithm, its parameters and the salt, so it is all that needs to be stored.
    Two users with the same password get different hashes.
    Raises WeakPasswordError if the password is longer than MAX_PASSWORD_LENGTH.
    """
    if len(password) > MAX_PASSWORD_LENGTH:
        raise WeakPasswordError(f"Password must be at most {MAX_PASSWORD_LENGTH} characters.")
    return _password_hasher.hash(password)


def _is_legacy_bcrypt(password_hash: str) -> bool:
    return isinstance(password_hash, str) and password_hash.startswith(LEGACY_BCRYPT_PREFIXES)


def verify_password(password: str, password_hash: str) -> bool:
    """Return True if the password matches the stored hash (Argon2id, or legacy bcrypt).

    Never raises: a malformed hash, an unknown format or an over-long password
    simply returns False. Both libraries compare in constant time.
    """
    try:
        if not isinstance(password, str) or len(password) > MAX_PASSWORD_LENGTH:
            return False
        if isinstance(password_hash, str) and password_hash.startswith(ARGON2ID_PREFIX):
            return _password_hasher.verify(password_hash, password)
        if _is_legacy_bcrypt(password_hash):
            return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("ascii"))
        return False
    except (argon2_exc.VerificationError, argon2_exc.InvalidHashError,
            ValueError, TypeError, UnicodeError):
        return False


def _needs_rehash(password_hash: str) -> bool:
    """True for a legacy bcrypt hash, or an Argon2id hash with outdated parameters."""
    if _is_legacy_bcrypt(password_hash):
        return True
    try:
        return _password_hasher.check_needs_rehash(password_hash)
    except (argon2_exc.InvalidHashError, ValueError):
        return False


def _verify_and_upgrade(db: Session, user: User, password: str) -> bool:
    """Check the user's password; if it is right and the stored hash is old, replace it.

    The one password check used by login and by verify_current_password (key
    rotation), so both upgrade the same way. A legacy bcrypt hash (or an Argon2id
    hash with older parameters) is replaced by a fresh Argon2id hash and saved:
    users move to Argon2id silently at their next login. If saving fails, the
    password was still right: the check succeeds and the upgrade is retried later.

    Only the login hash changes. The private key stays encrypted under its own
    password-derived key (key_storage), which is not touched here.
    """
    if not verify_password(password, user.password_hash):
        return False
    if _needs_rehash(user.password_hash):
        try:
            user.password_hash = hash_password(password)
            db.commit()
        except (sa_exc.SQLAlchemyError, WeakPasswordError):
            db.rollback()
    return True


def validate_password_strength(password: str) -> None:
    """Check the password policy. Raises WeakPasswordError with the reason.

    Policy: at least 8 characters, at least one letter and one digit, at most
    256 characters.
    """
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LENGTH:
        raise WeakPasswordError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    if not any(ch.isalpha() for ch in password):
        raise WeakPasswordError("Password must contain at least one letter.")
    if not any(ch.isdigit() for ch in password):
        raise WeakPasswordError("Password must contain at least one digit.")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise WeakPasswordError(f"Password must be at most {MAX_PASSWORD_LENGTH} characters.")


def validate_username(username: str) -> None:
    """Usernames: 3 to 32 characters, letters, digits, '_', '.', '-'.

    Raises ValueError (the API checks the same rule first and returns 422).
    """
    if not isinstance(username, str) or not USERNAME_PATTERN.fullmatch(username):
        raise ValueError("Username must be 3-32 characters: letters, digits, '_', '.', '-'.")


_dummy_hash: str | None = None
_dummy_hash_lock = threading.Lock()


def _get_dummy_hash() -> str:
    """A real Argon2id hash of a random password, used when the username does not exist.

    Checking against it takes as long as a real check, so the response time does not
    reveal whether a username is registered (user enumeration).
    """
    global _dummy_hash
    with _dummy_hash_lock:
        if _dummy_hash is None:
            _dummy_hash = hash_password(secrets.token_urlsafe(16))
        return _dummy_hash


# ---------------------------------------------------------------------------
# Login lockout (brute-force protection)
# ---------------------------------------------------------------------------


@dataclass
class _LoginRecord:
    failures: list[float] = field(default_factory=list)   # monotonic times of recent failures
    locked_until: float = 0.0


_login_records: dict[str, _LoginRecord] = {}   # _record_key(username) -> record (in memory)
_login_lock = threading.Lock()                 # requests run in several threads
_record_key_secret = secrets.token_bytes(32)   # per server run; never stored


def _record_key(username: str) -> str:
    """Pseudonym for a username in the lockout table (HMAC-SHA-256, random per run).

    Attempts for usernames that do not exist are locked out too, so the table
    holds whatever names attackers try: they are kept only as this keyed hash.
    """
    name = username if isinstance(username, str) else repr(username)
    return hashing_module.hmac_sha256(_record_key_secret, name.encode("utf-8")).hex()


def _lockout_seconds(username: str) -> int:
    """Seconds until the account's lock ends (rounded up), or 0 if it is not locked."""
    now = time.monotonic()
    with _login_lock:
        record = _login_records.get(_record_key(username))
        if record is not None and record.locked_until > now:
            return int(record.locked_until - now) + 1
    return 0


def _lockout_error(error_class: type[SecureSuiteError], username: str) -> SecureSuiteError | None:
    """The error to raise if the account is locked, else None.

    The error carries retry_after (seconds): main.py sends it as the standard
    Retry-After header, so the frontend can count down to the end of the lock
    without reading the message text.
    """
    remaining = _lockout_seconds(username)
    if not remaining:
        return None
    error = error_class(f"Too many failed login attempts. Try again in {remaining} seconds.")
    error.retry_after = remaining
    return error


def _check_not_locked(username: str) -> None:
    """Raise AuthenticationError if the account is currently locked."""
    error = _lockout_error(AuthenticationError, username)
    if error:
        raise error


def _record_failure(username: str) -> None:
    """Count one failed login; lock the account when the limit is reached."""
    now = time.monotonic()
    with _login_lock:
        record = _login_records.setdefault(_record_key(username), _LoginRecord())
        record.failures = [t for t in record.failures if now - t < FAILURE_WINDOW_SECONDS]
        record.failures.append(now)
        if len(record.failures) >= MAX_FAILED_ATTEMPTS:
            record.locked_until = now + LOCKOUT_SECONDS
            record.failures.clear()


def _record_success(username: str) -> None:
    """A successful login clears the failure count."""
    with _login_lock:
        _login_records.pop(_record_key(username), None)


def failed_attempts(username: str) -> int:
    """Number of recent failed logins for a username (for the security dashboard)."""
    now = time.monotonic()
    with _login_lock:
        record = _login_records.get(_record_key(username))
        if record is None:
            return 0
        return sum(1 for t in record.failures if now - t < FAILURE_WINDOW_SECONDS)


# ---------------------------------------------------------------------------
# Registration and login
# ---------------------------------------------------------------------------


def get_user(db: Session, username: str) -> User | None:
    """Return the user with this username, or None."""
    return db.scalar(select(User).where(User.username == username))


def register_user(db: Session, username: str, password: str) -> User:
    """Create a new user and their RSA key pair.

    Steps: validate the password, check the username is free, store the Argon2id hash,
    then call key_manager.create_user_keys(), which encrypts the private key with
    the password. Both rows are saved in one transaction: if key creation fails, the
    user is not created either.
    Raises UserExistsError, WeakPasswordError (ValueError for an invalid username).
    """
    validate_username(username)
    validate_password_strength(password)
    if get_user(db, username) is not None:
        raise UserExistsError()

    user = User(username=username, password_hash=hash_password(password))
    db.add(user)
    try:
        db.flush()   # user gets an id; visible to create_user_keys in this transaction
    except sa_exc.IntegrityError:
        db.rollback()   # someone registered the same name at the same moment
        raise UserExistsError() from None

    try:
        key_manager.create_user_keys(db, username, password)   # commits user + keys
    except Exception:
        db.rollback()
        raise
    db.refresh(user)
    return user


def _report_login_failure(user: User | None, reason: str) -> None:
    """Security dashboard: an event for a real user, only a count for an unknown name."""
    if user is None:
        security_log.count(EventType.LOGIN_FAILED)
    else:
        security_log.record(EventType.LOGIN_FAILED, username=user.username, detail=reason)


def authenticate_user(db: Session, username: str, password: str) -> User:
    """Check a username and password. Returns the User.

    Raises AuthenticationError with the same message for an unknown user and a
    wrong password, and a lockout message after too many failures.

    Every failure is reported to the security dashboard (LOGIN_FAILED). For an
    existing user it is an event in their log; for an unknown username it is only
    counted, so no attempted name is stored. The password is never recorded.
    """
    user = get_user(db, username) if isinstance(username, str) else None
    try:
        _check_not_locked(username)
    except AuthenticationError:
        _report_login_failure(user, "Attempt during lockout")
        raise
    if user is None:
        verify_password(password, _get_dummy_hash())   # same time cost as a real check
        _record_failure(username)
        _report_login_failure(None, "Unknown username")
        raise AuthenticationError()
    if not _verify_and_upgrade(db, user, password):
        _record_failure(username)
        _report_login_failure(user, "Wrong password")
        raise AuthenticationError()
    _record_success(username)
    return user


def verify_current_password(db: Session, username: str, password: str, *, action: str) -> None:
    """Confirm a logged-in user's current password before a sensitive action.

    Used by key rotation. Shares the login lockout and the security dashboard:
    - account locked out: refused, even with the right password;
    - wrong password: counts toward the lockout and "Failed logins", and adds a
      LOGIN_FAILED event "Wrong password (<action>)" for the user;
    - right password: clears the failure count, like a successful login, and
      upgrades a legacy bcrypt hash to Argon2id (same _verify_and_upgrade as login).

    Raises CurrentPasswordError (HTTP 403, never 401: the login token is still
    valid, so the user must stay logged in). The password is never recorded.
    """
    user = get_user(db, username) if isinstance(username, str) else None
    lockout = _lockout_error(CurrentPasswordError, username)
    if lockout:
        _report_login_failure(user, f"Attempt during lockout ({action})")
        raise lockout
    if user is None or not _verify_and_upgrade(db, user, password):
        _record_failure(username)
        _report_login_failure(user, f"Wrong password ({action})")
        raise CurrentPasswordError()
    _record_success(username)


# ---------------------------------------------------------------------------
# Access tokens (HMAC-SHA-256 signed)
# ---------------------------------------------------------------------------


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    """Strict base64url decoding (no padding expected). Raises ValueError."""
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.b64decode(padded, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("bad base64") from exc


_revoked: dict[str, int] = {}   # jti -> exp, for tokens logged out before they expire
_revoked_lock = threading.Lock()


def create_access_token(username: str) -> str:
    """Issue a signed access token for username, valid for
    settings.access_token_expire_minutes (default 60 minutes)."""
    settings = get_settings()
    now = int(time.time())
    payload = {
        "sub": username,
        "iat": now,
        "exp": now + settings.access_token_expire_minutes * 60,
        "jti": secrets.token_urlsafe(16),   # unique id, so a single token can be revoked
    }
    payload_b64 = _b64url_encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    tag = hashing_module.hmac_sha256(settings.secret_key_bytes, payload_b64.encode("ascii"))
    return f"{payload_b64}.{_b64url_encode(tag)}"


def _decode_token(token: str) -> dict:
    """Verify the tag and expiry; return the payload. Raises AuthenticationError."""
    if not isinstance(token, str) or len(token) > MAX_TOKEN_LENGTH or token.count(".") != 1:
        raise AuthenticationError("Invalid or expired token.")
    payload_b64, tag_b64 = token.split(".")
    try:
        tag = _b64url_decode(tag_b64)
        payload_bytes = _b64url_decode(payload_b64)
    except ValueError:
        raise AuthenticationError("Invalid or expired token.") from None

    # 1. Signature first: never parse data an attacker could have forged.
    key = get_settings().secret_key_bytes
    if not hashing_module.verify_hmac(key, payload_b64.encode("ascii"), tag):
        raise AuthenticationError("Invalid or expired token.")

    # 2. Structure.
    try:
        payload = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise AuthenticationError("Invalid or expired token.") from None
    if (
        not isinstance(payload, dict)
        or not isinstance(payload.get("sub"), str)
        or not isinstance(payload.get("exp"), int)
        or not isinstance(payload.get("jti"), str)
    ):
        raise AuthenticationError("Invalid or expired token.")

    # 3. Expiry and logout.
    if payload["exp"] <= int(time.time()):
        raise AuthenticationError("Invalid or expired token.")
    with _revoked_lock:
        if payload["jti"] in _revoked:
            raise AuthenticationError("Invalid or expired token.")
    return payload


def get_username_from_token(token: str) -> str:
    """Return the username inside a valid token.

    Checks the HMAC tag (constant time, via verify_hmac), the expiry and whether the
    token was logged out. Raises AuthenticationError if the token is invalid or expired.
    """
    return _decode_token(token)["sub"]


def revoke_token(token: str) -> None:
    """Log a token out: it is rejected from now on, even before it expires.

    Raises AuthenticationError if the token is not valid in the first place.
    The list is in memory; expired entries are cleaned up on each call.
    """
    payload = _decode_token(token)
    now = int(time.time())
    with _revoked_lock:
        for jti, exp in list(_revoked.items()):
            if exp <= now:
                del _revoked[jti]
        _revoked[payload["jti"]] = payload["exp"]
