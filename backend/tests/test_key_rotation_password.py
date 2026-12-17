"""Tests for the current-password check on key rotation (POST /api/keys/rotate).

Owner: Mariam Tarek. Run from backend/:  pytest tests/test_key_rotation_password.py -v

Bug fixed: a wrong current password on rotate returned 401, and the frontend
treats every 401 as an expired session, so the user was logged out. Now:
- 401 only for a missing/invalid/expired token;
- 403 for a wrong current password or a locked-out account (user stays logged in);
- wrong rotate passwords share the login lockout and the "Failed logins" counter;
- 500 (not counted as a failed login) if the verified password still cannot
  decrypt the stored private key.

Everything runs through the real HTTP API with real login tokens. Only Argon2id
cost, scrypt cost and RSA key generation are sped up.
"""

import itertools
import json
import logging

import bcrypt
import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import schemas
from app.authentication import auth_module
from app.communication import communication, websocket_manager
from app.crypto import rsa_module
from app.database.models import Base, Key, User
from app.database.session import get_db
from app.key_management import key_manager, key_storage
from app.main import create_app
from app.security_log import EventType, security_log

PASSWORD = "Correct horse 1!"
WRONG_PASSWORD = "Wrong-Password-9431"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def keypair_pool():
    return [rsa_module.generate_rsa_keypair() for _ in range(4)]


@pytest.fixture(autouse=True)
def fast_crypto(monkeypatch, keypair_pool):
    pool = itertools.cycle(keypair_pool)
    monkeypatch.setattr(rsa_module, "generate_rsa_keypair", lambda bits=2048: next(pool))
    monkeypatch.setattr(key_storage, "SCRYPT_N", 2**10)
    monkeypatch.setattr(   # cheap Argon2id; real code: RFC 9106 defaults
        auth_module, "_password_hasher", PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
    )
    monkeypatch.setattr(auth_module, "_dummy_hash", None)


@pytest.fixture(autouse=True)
def clean_state():
    def reset():
        auth_module._login_records.clear()
        auth_module._revoked.clear()
        key_manager._unlocked.clear()
        security_log.clear()
        communication._logged_outcomes.clear()
        websocket_manager.manager._connections.clear()
    reset()
    yield
    reset()


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
    yield session
    session.close()
    engine.dispose()


@pytest.fixture
def client(db):
    app = create_app()
    app.dependency_overrides[get_db] = lambda: db
    return TestClient(app)


def register(client, username: str) -> None:
    response = client.post("/api/auth/register", json={"username": username, "password": PASSWORD})
    assert response.status_code == 201


def login(client, username: str, password: str = PASSWORD):
    return client.post("/api/auth/login", json={"username": username, "password": password})


def auth_header(client, username: str) -> dict:
    response = login(client, username)
    assert response.status_code == 200
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


@pytest.fixture
def alice(client):
    """alice, registered and logged in: her Authorization header."""
    register(client, "alice")
    return auth_header(client, "alice")


def rotate(client, headers: dict, password: str):
    return client.post("/api/keys/rotate", json={"password": password}, headers=headers)


def still_logged_in(client, headers: dict) -> bool:
    return client.get("/api/auth/me", headers=headers).status_code == 200


def active_fingerprint(client, headers: dict) -> str:
    return client.get("/api/auth/me", headers=headers).json()["fingerprint"]


def login_failed_count() -> int:
    return security_log.counts()[EventType.LOGIN_FAILED.value]


def recorded_state() -> str:
    events = [e.model_dump_json() for e in security_log.recent(limit=10_000)]
    return json.dumps([events, security_log.counts(), list(auth_module._login_records)])


# ---------------------------------------------------------------------------
# Wrong password: 403, the user stays logged in, nothing changes
# ---------------------------------------------------------------------------

class TestWrongPassword:
    def test_returns_403_not_401(self, client, alice):
        response = rotate(client, alice, WRONG_PASSWORD)
        assert response.status_code == 403
        assert response.json() == {"detail": "Wrong password.", "error": "CurrentPasswordError"}
        assert "WWW-Authenticate" not in response.headers

    def test_key_is_unchanged_and_user_stays_logged_in(self, client, db, alice):
        before = active_fingerprint(client, alice)
        rotate(client, alice, WRONG_PASSWORD)
        assert still_logged_in(client, alice)
        assert active_fingerprint(client, alice) == before
        assert len(db.scalars(select(Key)).all()) == 1   # no new key row

    def test_missing_token_is_still_401(self, client, alice):
        assert client.post("/api/keys/rotate", json={"password": PASSWORD}).status_code == 401

    def test_counts_as_a_failed_login_with_an_event(self, client, alice):
        rotate(client, alice, WRONG_PASSWORD)
        assert login_failed_count() == 1
        [event] = [e for e in security_log.recent(username="alice")
                   if e.event_type is EventType.LOGIN_FAILED]
        assert event.detail == "Wrong password (key rotation)"
        dashboard = client.get("/api/dashboard/stats", headers=alice).json()
        assert dashboard["events"]["login_failed"] == 1

    def test_attempted_password_is_never_stored(self, client, alice, caplog):
        caplog.set_level(logging.DEBUG)
        for _ in range(auth_module.MAX_FAILED_ATTEMPTS + 1):   # includes a lockout attempt
            rotate(client, alice, WRONG_PASSWORD)
        assert WRONG_PASSWORD not in recorded_state()
        assert WRONG_PASSWORD not in caplog.text


# ---------------------------------------------------------------------------
# Correct password: rotates, and old messages still open for both sides
# ---------------------------------------------------------------------------

class TestCorrectPassword:
    def test_rotates_the_key(self, client, alice):
        before = active_fingerprint(client, alice)
        response = rotate(client, alice, PASSWORD)
        assert response.status_code == 200
        assert response.json()["fingerprint"] != before
        assert active_fingerprint(client, alice) == response.json()["fingerprint"]
        assert login_failed_count() == 0

    def test_old_sent_and_received_messages_still_open(self, client, alice):
        register(client, "bob")
        bob = auth_header(client, "bob")
        sent = client.post("/api/messages/send", json={"recipient": "bob", "plaintext": "from alice"},
                           headers=alice).json()
        received = client.post("/api/messages/send", json={"recipient": "alice", "plaintext": "from bob"},
                               headers=bob).json()

        assert rotate(client, alice, PASSWORD).status_code == 200

        # In the same session, and after logging in again.
        for headers in (alice, auth_header(client, "alice")):
            for msg, text in ((sent, "from alice"), (received, "from bob")):
                view = client.get(f"/api/messages/{msg['message_id']}", headers=headers).json()
                assert view["error"] is None and view["decrypted"]["plaintext"] == text
        for msg, text in ((sent, "from alice"), (received, "from bob")):
            view = client.get(f"/api/messages/{msg['message_id']}", headers=bob).json()
            assert view["error"] is None and view["decrypted"]["plaintext"] == text

    def test_correct_password_clears_earlier_failures(self, client, alice):
        for _ in range(auth_module.MAX_FAILED_ATTEMPTS - 1):
            rotate(client, alice, WRONG_PASSWORD)
        assert rotate(client, alice, PASSWORD).status_code == 200
        assert auth_module.failed_attempts("alice") == 0

    def test_new_account_hash_is_argon2id_before_and_after(self, client, db, alice):
        assert stored_hash(db, "alice").startswith("$argon2id$")
        assert rotate(client, alice, PASSWORD).status_code == 200
        assert stored_hash(db, "alice").startswith("$argon2id$")


# ---------------------------------------------------------------------------
# Accounts created before Argon2id (bcrypt hash): rotation still works
# ---------------------------------------------------------------------------

def stored_hash(db, username: str) -> str:
    db.expire_all()
    return db.scalar(select(User).where(User.username == username)).password_hash


@pytest.fixture
def legacy_alice(client, db, alice):
    """alice, logged in, whose login hash is an old bcrypt one. Her private key is
    untouched: it is encrypted under its own password-derived key (key_storage)."""
    user = db.scalar(select(User).where(User.username == "alice"))
    user.password_hash = bcrypt.hashpw(PASSWORD.encode(), bcrypt.gensalt(rounds=4)).decode()
    db.commit()
    return alice


class TestLegacyBcryptAccount:
    def test_correct_password_rotates_and_upgrades_the_hash(self, client, db, legacy_alice):
        before = active_fingerprint(client, legacy_alice)
        response = rotate(client, legacy_alice, PASSWORD)
        assert response.status_code == 200
        assert response.json()["fingerprint"] != before
        assert stored_hash(db, "alice").startswith("$argon2id$")
        assert login(client, "alice").status_code == 200   # still logs in afterwards

    def test_wrong_password_is_403_and_hash_unchanged(self, client, db, legacy_alice):
        before = stored_hash(db, "alice")
        response = rotate(client, legacy_alice, WRONG_PASSWORD)
        assert response.status_code == 403
        assert still_logged_in(client, legacy_alice)
        assert login_failed_count() == 1
        assert stored_hash(db, "alice") == before

    def test_login_upgrades_and_private_key_still_unlocks(self, client, db, legacy_alice):
        assert login(client, "alice").status_code == 200   # unlocks the private key too
        assert stored_hash(db, "alice").startswith("$argon2id$")
        assert rotate(client, legacy_alice, PASSWORD).status_code == 200


# ---------------------------------------------------------------------------
# The same lockout as login
# ---------------------------------------------------------------------------

class TestLockout:
    def test_wrong_rotate_passwords_lock_the_account(self, client, alice):
        for _ in range(auth_module.MAX_FAILED_ATTEMPTS):
            assert rotate(client, alice, WRONG_PASSWORD).status_code == 403
        assert login_failed_count() == auth_module.MAX_FAILED_ATTEMPTS
        # Login is now locked too, with the usual message.
        response = login(client, "alice")
        assert response.status_code == 401
        assert "Too many failed login attempts" in response.json()["detail"]

    def test_rotate_refused_during_lockout_even_with_the_right_password(self, client, alice):
        for _ in range(auth_module.MAX_FAILED_ATTEMPTS):
            rotate(client, alice, WRONG_PASSWORD)
        before = active_fingerprint(client, alice)

        response = rotate(client, alice, PASSWORD)
        assert response.status_code == 403                       # not 401: no logout
        assert response.json()["error"] == "CurrentPasswordError"
        assert response.json()["detail"].startswith("Too many failed login attempts. Try again in")
        assert still_logged_in(client, alice)
        assert active_fingerprint(client, alice) == before
        assert login_failed_count() == auth_module.MAX_FAILED_ATTEMPTS + 1
        assert security_log.recent(username="alice")[0].detail == "Attempt during lockout (key rotation)"

    def test_failed_logins_lock_rotation_too(self, client, alice):
        for _ in range(auth_module.MAX_FAILED_ATTEMPTS):
            assert login(client, "alice", WRONG_PASSWORD).status_code == 401
        response = rotate(client, alice, PASSWORD)
        assert response.status_code == 403
        assert "Too many failed login attempts" in response.json()["detail"]

    def test_lockout_message_matches_login(self, client, alice):
        for _ in range(auth_module.MAX_FAILED_ATTEMPTS):
            rotate(client, alice, WRONG_PASSWORD)
        login_detail = login(client, "alice").json()["detail"]
        rotate_detail = rotate(client, alice, PASSWORD).json()["detail"]
        prefix = "Too many failed login attempts. Try again in "
        assert login_detail.startswith(prefix) and rotate_detail.startswith(prefix)
        assert login_detail.endswith(" seconds.") and rotate_detail.endswith(" seconds.")

    def test_rotate_lockout_sends_retry_after(self, client, alice):
        for _ in range(auth_module.MAX_FAILED_ATTEMPTS):
            rotate(client, alice, WRONG_PASSWORD)
        response = rotate(client, alice, PASSWORD)
        assert response.status_code == 403
        seconds = int(response.headers["Retry-After"])
        assert 0 < seconds <= auth_module.LOCKOUT_SECONDS
        assert f"Try again in {seconds} seconds." in response.json()["detail"]


# ---------------------------------------------------------------------------
# Verified password, but the stored key will not decrypt: 500, not a failed login
# ---------------------------------------------------------------------------

def corrupt_tag(blob: bytes) -> bytes:
    """Same length, one bit flipped: the AES-GCM tag no longer verifies."""
    return blob[:-1] + bytes([blob[-1] ^ 0x01])


def truncate(_blob: bytes) -> bytes:
    """Too short to be a valid encrypted key."""
    return b"x" * 10


class TestCorruptedStoredKey:
    @pytest.mark.parametrize("damage", [corrupt_tag, truncate], ids=["bad-tag", "truncated"])
    def test_returns_500_and_is_not_a_failed_login(self, client, db, alice, damage, caplog):
        caplog.set_level(logging.DEBUG)
        row = db.scalar(select(Key).where(Key.is_active))
        row.encrypted_private_key = schemas.b64encode(damage(schemas.b64decode(row.encrypted_private_key)))
        db.commit()
        before = active_fingerprint(client, alice)

        response = rotate(client, alice, PASSWORD)

        assert response.status_code == 500
        assert response.json() == {
            "detail": "Key rotation failed. Please try again later.",
            "error": "KeyRotationError",
        }
        # Not a wrong password: no failed login, no lockout progress, no event.
        assert login_failed_count() == 0
        assert auth_module.failed_attempts("alice") == 0
        assert all(e.event_type is not EventType.LOGIN_FAILED for e in security_log.recent(limit=10_000))
        # Nothing changed, and the user is still logged in.
        assert active_fingerprint(client, alice) == before
        assert len(db.scalars(select(Key)).all()) == 1
        assert still_logged_in(client, alice)
        # Logged server-side, without secrets.
        errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
        assert errors and "Key rotation failed after the password check" in errors[0].getMessage()
        assert PASSWORD not in caplog.text
        assert "PRIVATE KEY" not in caplog.text
