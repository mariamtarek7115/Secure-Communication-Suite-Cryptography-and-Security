"""Tests for the authentication module and its API routes.

Owner: Habiba. Run from backend/:  pytest tests/test_auth.py -v

Key management is replaced by a small fake in most tests, so these tests check
authentication on its own. One test at the end runs the real key manager.
"""

import base64
import json
import time

import bcrypt
import pytest
from argon2 import PasswordHasher

from app.crypto import hashing_module, rsa_module
from app.database import models

if not hasattr(models, "User"):
    pytest.skip("needs database/models.py (Jana) to be merged", allow_module_level=True)

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.authentication import auth_module
from app.database.models import Base, User
from app.database.session import get_db
from app.exceptions import AuthenticationError, UserExistsError, WeakPasswordError
from app.key_management import key_manager
from app.main import create_app

PASSWORD = "correct horse 1"
WRONG_PASSWORD = "wrong horse 2"

hashing_ready = pytest.mark.skipif(
    not hasattr(hashing_module, "hmac_sha256"),
    reason="needs hashing_module (Lujy) to be merged",
)
real_keys_ready = pytest.mark.skipif(
    not (
        hasattr(rsa_module, "generate_rsa_keypair")
        and hasattr(hashing_module, "fingerprint")
        and hasattr(key_manager, "create_user_keys")
    ),
    reason="needs rsa_module, hashing_module and key_manager to be merged",
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def fast_argon2(monkeypatch):
    """Cheap Argon2id parameters so the tests run fast. The real code uses RFC 9106's
    defaults (time_cost=3, 64 MiB, parallelism=4)."""
    monkeypatch.setattr(auth_module, "_password_hasher", PasswordHasher(time_cost=1, memory_cost=8, parallelism=1))
    monkeypatch.setattr(auth_module, "_dummy_hash", None)


@pytest.fixture(autouse=True)
def clean_state():
    """Every test starts with no failed logins and no revoked tokens."""
    auth_module._login_records.clear()
    auth_module._revoked.clear()
    yield
    auth_module._login_records.clear()
    auth_module._revoked.clear()


class FakeKeyManager:
    """Records the calls authentication makes to key management."""

    def __init__(self):
        self.created, self.unlocked, self.locked = [], [], []

    def create_user_keys(self, db, username, password):
        self.created.append(username)
        db.commit()   # the real one commits the user + key rows together
        return b"PUBLIC KEY"

    def get_fingerprint(self, db, username):
        return "AA:BB:CC"

    def unlock_private_key(self, db, username, password):
        self.unlocked.append(username)

    def lock_private_key(self, username):
        self.locked.append(username)


@pytest.fixture
def fake_keys(monkeypatch):
    fake = FakeKeyManager()
    for name in ("create_user_keys", "get_fingerprint", "unlock_private_key", "lock_private_key"):
        monkeypatch.setattr(key_manager, name, getattr(fake, name), raising=False)
    return fake


@pytest.fixture
def db():
    """A fresh, empty in-memory database for each test."""
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
    yield session
    session.close()
    engine.dispose()


@pytest.fixture
def client(db):
    app = create_app()
    app.dependency_overrides[get_db] = lambda: db
    with TestClient(app) as test_client:
        yield test_client


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


# ---------------------------------------------------------------------------
# Password hashing
# ---------------------------------------------------------------------------

def test_hash_and_verify_password():
    password_hash = auth_module.hash_password(PASSWORD)
    assert password_hash.startswith("$argon2id$")
    assert PASSWORD not in password_hash
    assert auth_module.verify_password(PASSWORD, password_hash)
    assert not auth_module.verify_password(WRONG_PASSWORD, password_hash)


def test_same_password_gives_different_hashes():
    """A random salt per hash: equal passwords cannot be spotted in the database."""
    assert auth_module.hash_password(PASSWORD) != auth_module.hash_password(PASSWORD)


def test_verify_password_never_raises_on_bad_hash():
    assert auth_module.verify_password(PASSWORD, "not-a-hash") is False
    assert auth_module.verify_password(PASSWORD, "") is False
    assert auth_module.verify_password(PASSWORD, "$argon2id$v=19$broken") is False
    assert auth_module.verify_password(PASSWORD, "$2b$12$broken") is False


@pytest.mark.parametrize(
    "password",
    ["short1", "onlyletters", "1234567890", "a1" * 129, ""],
    ids=["too-short", "no-digit", "no-letter", "over-256-characters", "empty"],
)
def test_weak_passwords_rejected(password):
    with pytest.raises(WeakPasswordError):
        auth_module.validate_password_strength(password)


def test_strong_password_accepted():
    auth_module.validate_password_strength(PASSWORD)


def test_long_passwords_accepted_up_to_the_cap():
    """No more 72-byte limit: 100 Arabic letters (200 bytes) are fine, the cap is
    256 characters, and every character counts (no silent truncation)."""
    long_password = "س" * 100 + "1"
    auth_module.validate_password_strength(long_password)
    auth_module.validate_password_strength("a1" * 128)
    with pytest.raises(WeakPasswordError):
        auth_module.validate_password_strength("a1" * 128 + "x")
    password_hash = auth_module.hash_password(long_password)
    assert auth_module.verify_password(long_password, password_hash)
    assert not auth_module.verify_password("س" * 100 + "2", password_hash)


def test_hash_password_rejects_over_long_password():
    with pytest.raises(WeakPasswordError):
        auth_module.hash_password("a1" * 200)
    assert auth_module.verify_password("a1" * 200, auth_module.hash_password(PASSWORD)) is False


# ---------------------------------------------------------------------------
# Registration and login
# ---------------------------------------------------------------------------

def test_register_stores_hash_not_password(db, fake_keys):
    user = auth_module.register_user(db, "mariam", PASSWORD)
    assert user.id is not None
    assert user.password_hash != PASSWORD
    assert auth_module.verify_password(PASSWORD, user.password_hash)
    assert fake_keys.created == ["mariam"]


def test_register_duplicate_username(db, fake_keys):
    auth_module.register_user(db, "mariam", PASSWORD)
    with pytest.raises(UserExistsError):
        auth_module.register_user(db, "mariam", "another pass 3")


def test_register_weak_password_creates_nothing(db, fake_keys):
    with pytest.raises(WeakPasswordError):
        auth_module.register_user(db, "mariam", "weak")
    assert auth_module.get_user(db, "mariam") is None
    assert fake_keys.created == []


def test_register_rolls_back_if_key_creation_fails(db, monkeypatch):
    def broken(db, username, password):
        raise RuntimeError("key generation failed")

    monkeypatch.setattr(key_manager, "create_user_keys", broken, raising=False)
    with pytest.raises(RuntimeError):
        auth_module.register_user(db, "mariam", PASSWORD)
    assert auth_module.get_user(db, "mariam") is None


def test_authenticate_success(db, fake_keys):
    auth_module.register_user(db, "mariam", PASSWORD)
    assert auth_module.authenticate_user(db, "mariam", PASSWORD).username == "mariam"


def test_unknown_user_and_wrong_password_look_the_same(db, fake_keys):
    """Same error and message: the response does not reveal which usernames exist."""
    auth_module.register_user(db, "mariam", PASSWORD)
    with pytest.raises(AuthenticationError) as wrong_password:
        auth_module.authenticate_user(db, "mariam", WRONG_PASSWORD)
    with pytest.raises(AuthenticationError) as unknown_user:
        auth_module.authenticate_user(db, "nobody", PASSWORD)
    assert str(wrong_password.value) == str(unknown_user.value)


def test_dummy_hash_for_unknown_users_is_argon2id():
    """Unknown usernames are checked against an Argon2id hash, so they cost as much
    time as a wrong password for a (new) real account."""
    assert auth_module._get_dummy_hash().startswith("$argon2id$")


# ---------------------------------------------------------------------------
# Migration from bcrypt: old accounts keep working and are upgraded at login
# ---------------------------------------------------------------------------

def _legacy_bcrypt_hash(password: str) -> str:
    """A hash like the ones stored before the switch ($2b$12$..., cost 4 for speed)."""
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=4)).decode("ascii")


def _add_legacy_user(db, username: str = "olduser") -> User:
    user = User(username=username, password_hash=_legacy_bcrypt_hash(PASSWORD))
    db.add(user)
    db.commit()
    return user


def test_new_users_get_an_argon2id_hash(db, fake_keys):
    user = auth_module.register_user(db, "mariam", PASSWORD)
    assert user.password_hash.startswith("$argon2id$")
    db.expire_all()
    assert auth_module.get_user(db, "mariam").password_hash.startswith("$argon2id$")


def test_verify_password_accepts_legacy_bcrypt_hash():
    legacy = _legacy_bcrypt_hash(PASSWORD)
    assert auth_module.verify_password(PASSWORD, legacy)
    assert not auth_module.verify_password(WRONG_PASSWORD, legacy)


def test_legacy_bcrypt_user_logs_in_and_is_upgraded(db, fake_keys):
    _add_legacy_user(db)
    assert auth_module.authenticate_user(db, "olduser", PASSWORD).username == "olduser"
    db.expire_all()   # read the row again from the database
    stored = auth_module.get_user(db, "olduser").password_hash
    assert stored.startswith("$argon2id$")
    assert auth_module.verify_password(PASSWORD, stored)
    # And the upgraded account keeps working.
    assert auth_module.authenticate_user(db, "olduser", PASSWORD).username == "olduser"


def test_legacy_bcrypt_user_wrong_password_fails_and_is_not_upgraded(db, fake_keys):
    user = _add_legacy_user(db)
    old_hash = user.password_hash
    with pytest.raises(AuthenticationError) as wrong_password:
        auth_module.authenticate_user(db, "olduser", WRONG_PASSWORD)
    with pytest.raises(AuthenticationError) as unknown_user:
        auth_module.authenticate_user(db, "nobody", PASSWORD)
    assert str(wrong_password.value) == str(unknown_user.value)   # same message as before
    assert auth_module.failed_attempts("olduser") == 1
    db.expire_all()
    assert auth_module.get_user(db, "olduser").password_hash == old_hash


def test_argon2id_user_wrong_password_fails(db, fake_keys):
    auth_module.register_user(db, "mariam", PASSWORD)
    with pytest.raises(AuthenticationError):
        auth_module.authenticate_user(db, "mariam", WRONG_PASSWORD)
    assert auth_module.failed_attempts("mariam") == 1


def test_legacy_bcrypt_user_is_locked_out_like_everyone(db, fake_keys):
    _add_legacy_user(db)
    for _ in range(auth_module.MAX_FAILED_ATTEMPTS):
        with pytest.raises(AuthenticationError):
            auth_module.authenticate_user(db, "olduser", WRONG_PASSWORD)
    with pytest.raises(AuthenticationError, match="Too many failed login attempts"):
        auth_module.authenticate_user(db, "olduser", PASSWORD)
    db.expire_all()
    assert auth_module.get_user(db, "olduser").password_hash.startswith("$2b$")


def test_verify_current_password_upgrades_legacy_hash(db, fake_keys):
    """Key rotation's password check is the same verify-and-upgrade as login."""
    _add_legacy_user(db)
    auth_module.verify_current_password(db, "olduser", PASSWORD, action="key rotation")
    db.expire_all()
    assert auth_module.get_user(db, "olduser").password_hash.startswith("$argon2id$")


def test_argon2id_hash_with_old_parameters_is_upgraded(db, fake_keys, monkeypatch):
    """Raising the Argon2 parameters later upgrades existing hashes at the next login."""
    auth_module.register_user(db, "mariam", PASSWORD)
    old_hash = auth_module.get_user(db, "mariam").password_hash
    monkeypatch.setattr(
        auth_module, "_password_hasher", PasswordHasher(time_cost=2, memory_cost=16, parallelism=1)
    )
    auth_module.authenticate_user(db, "mariam", PASSWORD)
    db.expire_all()
    new_hash = auth_module.get_user(db, "mariam").password_hash
    assert new_hash != old_hash and "m=16,t=2,p=1" in new_hash


def test_login_still_succeeds_if_saving_the_upgrade_fails(db, fake_keys, monkeypatch):
    _add_legacy_user(db)

    def broken_commit():
        raise auth_module.sa_exc.OperationalError("UPDATE users", {}, Exception("disk full"))

    monkeypatch.setattr(db, "commit", broken_commit)
    assert auth_module.authenticate_user(db, "olduser", PASSWORD).username == "olduser"


def test_api_legacy_bcrypt_user_can_log_in(client, db, fake_keys):
    _add_legacy_user(db)
    response = client.post("/api/auth/login", json={"username": "olduser", "password": PASSWORD})
    assert response.status_code == 200
    db.expire_all()
    assert auth_module.get_user(db, "olduser").password_hash.startswith("$argon2id$")


def test_lockout_after_repeated_failures(db, fake_keys):
    auth_module.register_user(db, "mariam", PASSWORD)
    for _ in range(auth_module.MAX_FAILED_ATTEMPTS):
        with pytest.raises(AuthenticationError):
            auth_module.authenticate_user(db, "mariam", WRONG_PASSWORD)
    # Now even the correct password is refused until the lockout ends.
    with pytest.raises(AuthenticationError, match="Too many failed"):
        auth_module.authenticate_user(db, "mariam", PASSWORD)


def test_lockout_expires(db, fake_keys, monkeypatch):
    auth_module.register_user(db, "mariam", PASSWORD)
    for _ in range(auth_module.MAX_FAILED_ATTEMPTS):
        with pytest.raises(AuthenticationError):
            auth_module.authenticate_user(db, "mariam", WRONG_PASSWORD)
    later = time.monotonic() + auth_module.LOCKOUT_SECONDS + 1
    monkeypatch.setattr(auth_module.time, "monotonic", lambda: later)
    assert auth_module.authenticate_user(db, "mariam", PASSWORD).username == "mariam"


def test_success_resets_failure_count(db, fake_keys):
    auth_module.register_user(db, "mariam", PASSWORD)
    for _ in range(auth_module.MAX_FAILED_ATTEMPTS - 1):
        with pytest.raises(AuthenticationError):
            auth_module.authenticate_user(db, "mariam", WRONG_PASSWORD)
    auth_module.authenticate_user(db, "mariam", PASSWORD)
    assert auth_module.failed_attempts("mariam") == 0


def test_unknown_users_are_locked_out_too(db, fake_keys):
    """Otherwise the lockout itself would reveal which usernames exist."""
    for _ in range(auth_module.MAX_FAILED_ATTEMPTS):
        with pytest.raises(AuthenticationError):
            auth_module.authenticate_user(db, "nobody", WRONG_PASSWORD)
    with pytest.raises(AuthenticationError, match="Too many failed"):
        auth_module.authenticate_user(db, "nobody", WRONG_PASSWORD)


# ---------------------------------------------------------------------------
# Access tokens
# ---------------------------------------------------------------------------

@hashing_ready
def test_token_round_trip():
    token = auth_module.create_access_token("mariam")
    assert auth_module.get_username_from_token(token) == "mariam"


@hashing_ready
def test_tokens_are_unique():
    assert auth_module.create_access_token("mariam") != auth_module.create_access_token("mariam")


@hashing_ready
def test_tampered_payload_rejected():
    """Changing the username without the server key breaks the HMAC tag."""
    token = auth_module.create_access_token("mariam")
    payload_b64, tag_b64 = token.split(".")
    payload = json.loads(base64.urlsafe_b64decode(payload_b64 + "=="))
    payload["sub"] = "jana"
    forged = _b64url(json.dumps(payload).encode()) + "." + tag_b64
    with pytest.raises(AuthenticationError):
        auth_module.get_username_from_token(forged)


@hashing_ready
def test_tampered_tag_rejected():
    token = auth_module.create_access_token("mariam")
    payload_b64, tag_b64 = token.split(".")
    flipped = ("A" if tag_b64[0] != "A" else "B") + tag_b64[1:]
    with pytest.raises(AuthenticationError):
        auth_module.get_username_from_token(f"{payload_b64}.{flipped}")


@hashing_ready
def test_token_signed_with_other_key_rejected():
    payload = _b64url(json.dumps(
        {"sub": "mariam", "iat": 0, "exp": int(time.time()) + 600, "jti": "x"}
    ).encode())
    tag = _b64url(hashing_module.hmac_sha256(b"attacker-guessed-key", payload.encode()))
    with pytest.raises(AuthenticationError):
        auth_module.get_username_from_token(f"{payload}.{tag}")


@hashing_ready
def test_expired_token_rejected(monkeypatch):
    token = auth_module.create_access_token("mariam")
    expire_seconds = auth_module.get_settings().access_token_expire_minutes * 60
    future = time.time() + expire_seconds + 1
    monkeypatch.setattr(auth_module.time, "time", lambda: future)
    with pytest.raises(AuthenticationError):
        auth_module.get_username_from_token(token)


@hashing_ready
@pytest.mark.parametrize(
    "token",
    ["", "no-dot", "a.b.c", "!!!.???", "x" * 2000, "e30.AAAA"],
    ids=["empty", "no-dot", "two-dots", "bad-base64", "too-long", "short-tag"],
)
def test_malformed_tokens_rejected(token):
    with pytest.raises(AuthenticationError):
        auth_module.get_username_from_token(token)


@hashing_ready
def test_revoked_token_rejected():
    token = auth_module.create_access_token("mariam")
    other = auth_module.create_access_token("mariam")
    auth_module.revoke_token(token)
    with pytest.raises(AuthenticationError):
        auth_module.get_username_from_token(token)
    assert auth_module.get_username_from_token(other) == "mariam"   # other sessions unaffected


# ---------------------------------------------------------------------------
# API routes
# ---------------------------------------------------------------------------

def test_api_register(client, fake_keys):
    response = client.post("/api/auth/register", json={"username": "mariam", "password": PASSWORD})
    assert response.status_code == 201
    assert response.json() == {"username": "mariam", "fingerprint": "AA:BB:CC"}


def test_api_register_errors(client, fake_keys):
    body = {"username": "mariam", "password": PASSWORD}
    client.post("/api/auth/register", json=body)
    assert client.post("/api/auth/register", json=body).status_code == 409
    weak = client.post("/api/auth/register", json={"username": "jana", "password": "weak"})
    assert weak.status_code == 422
    assert weak.json()["error"] == "WeakPasswordError"
    bad_name = client.post("/api/auth/register", json={"username": "a b", "password": PASSWORD})
    assert bad_name.status_code == 422


@hashing_ready
def test_api_login_me_logout(client, fake_keys):
    client.post("/api/auth/register", json={"username": "mariam", "password": PASSWORD})

    response = client.post("/api/auth/login", json={"username": "mariam", "password": PASSWORD})
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["username"] == "mariam"
    assert fake_keys.unlocked == ["mariam"]   # private key unlocked at login

    headers = {"Authorization": f"Bearer {body['access_token']}"}
    assert client.get("/api/auth/me", headers=headers).json()["username"] == "mariam"

    assert client.post("/api/auth/logout", headers=headers).json() == {"ok": True}
    assert fake_keys.locked == ["mariam"]     # private key wiped at logout
    assert client.get("/api/auth/me", headers=headers).status_code == 401   # token revoked


def test_api_login_wrong_password(client, fake_keys):
    client.post("/api/auth/register", json={"username": "mariam", "password": PASSWORD})
    response = client.post("/api/auth/login", json={"username": "mariam", "password": WRONG_PASSWORD})
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid credentials."
    assert fake_keys.unlocked == []
    assert "Retry-After" not in response.headers   # only a lockout sends it


def test_api_lockout_sends_retry_after(client, fake_keys):
    """The lockout response carries Retry-After (seconds left), the same number as in
    the message, so the frontend can count down to the end of the lock."""
    client.post("/api/auth/register", json={"username": "mariam", "password": PASSWORD})
    for _ in range(auth_module.MAX_FAILED_ATTEMPTS):
        client.post("/api/auth/login", json={"username": "mariam", "password": WRONG_PASSWORD})
    response = client.post("/api/auth/login", json={"username": "mariam", "password": PASSWORD})
    assert response.status_code == 401
    seconds = int(response.headers["Retry-After"])
    assert 0 < seconds <= auth_module.LOCKOUT_SECONDS
    assert response.json()["detail"] == f"Too many failed login attempts. Try again in {seconds} seconds."


def test_api_protected_route_needs_token(client, fake_keys):
    assert client.get("/api/auth/me").status_code == 401
    assert client.post("/api/auth/logout").status_code == 401
    bad = {"Authorization": "Bearer not.a-token"}
    assert client.get("/api/auth/me", headers=bad).status_code == 401


# ---------------------------------------------------------------------------
# With the real key manager
# ---------------------------------------------------------------------------

@real_keys_ready
def test_full_flow_with_real_key_manager(client, monkeypatch):
    """Register creates a real RSA key pair; login unlocks it; logout wipes it."""
    from app.key_management import key_storage
    monkeypatch.setattr(key_storage, "SCRYPT_N", 2**10)   # fast scrypt for tests
    key_manager._unlocked.clear()

    registered = client.post("/api/auth/register", json={"username": "mariam", "password": PASSWORD})
    assert registered.status_code == 201
    assert len(registered.json()["fingerprint"].split(":")) == 32

    token = client.post(
        "/api/auth/login", json={"username": "mariam", "password": PASSWORD}
    ).json()["access_token"]
    assert key_manager.get_private_key("mariam").startswith(b"-----BEGIN")

    client.post("/api/auth/logout", headers={"Authorization": f"Bearer {token}"})
    with pytest.raises(Exception):
        key_manager.get_private_key("mariam")
