"""Tests for the security dashboard counters: failed logins, real rejections, demo tally.

Owner: Mariam Tarek. Run from backend/:  pytest tests/test_dashboard_counters.py -v

Covers the fix for two dashboard bugs:
- failed logins were never counted or logged (the lockout tracked them privately);
- real message rejections could be lost (one log entry per message, shared by
  every viewer and outcome), and demo attacks looked like they should count.

Uses the real auth module, crypto pipeline, key manager and security log, with an
in-memory database. Only Argon2id cost, RSA key generation and scrypt are sped up.
"""

import itertools
import json
import logging

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import schemas
from app.api import dashboard_routes
from app.authentication import auth_module
from app.authentication.dependencies import get_current_username
from app.communication import communication, websocket_manager
from app.crypto import rsa_module
from app.database.models import Base, Message, User
from app.database.session import get_db
from app.exceptions import AuthenticationError, IntegrityError
from app.key_management import key_manager, key_storage
from app.main import create_app
from app.security_log import EventType, security_log

PASSWORD = "Correct horse 1!"
WRONG_PASSWORD = "Wrong-Password-9431"
UNKNOWN_USER = "ghost-user-5521"
SECRET_TEXT = "The vault code is 7391. Do not share."
REJECTION_EVENTS = ("integrity_failed", "signature_failed", "replay_blocked",
                    "expired_blocked", "decryption_failed", "crypto_error")


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def keypair_pool():
    return [rsa_module.generate_rsa_keypair() for _ in range(3)]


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
        dashboard_routes.reset_demo_tally()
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
def mariam(db):
    """A user with a password only (enough for authenticate_user)."""
    db.add(User(username="mariam", password_hash=auth_module.hash_password(PASSWORD)))
    db.commit()
    return "mariam"


@pytest.fixture
def users(db):
    """alice and bob with real key pairs, logged in (private keys unlocked)."""
    for name in ("alice", "bob"):
        db.add(User(username=name, password_hash="not-a-real-hash"))
        db.commit()
        key_manager.create_user_keys(db, name, PASSWORD)
        key_manager.unlock_private_key(db, name, PASSWORD)
    return db


@pytest.fixture
def app(db):
    application = create_app()
    application.dependency_overrides[get_db] = lambda: db
    return application


def client_as(app, username: str) -> TestClient:
    app.dependency_overrides[get_current_username] = lambda: username
    return TestClient(app)


def stats(app, username: str = "alice") -> dict:
    response = client_as(app, username).get("/api/dashboard/stats")
    assert response.status_code == 200
    return response.json()


def failed_login(db, username: str, password: str = WRONG_PASSWORD) -> None:
    with pytest.raises(AuthenticationError):
        auth_module.authenticate_user(db, username, password)


def login_failed_count() -> int:
    return security_log.counts()[EventType.LOGIN_FAILED.value]


def everything_recorded() -> str:
    """All security-log state and the lockout table, as text, to search for leaks."""
    events = [e.model_dump_json() for e in security_log.recent(limit=10_000)]
    return json.dumps([events, security_log.counts(), list(auth_module._login_records)])


def tamper_ciphertext(db, message_id: str) -> None:
    row = db.scalar(select(Message).where(Message.message_id == message_id))
    payload = json.loads(row.payload_json)
    raw = bytearray(schemas.b64decode(payload["ciphertext"]))
    raw[0] ^= 0x01
    payload["ciphertext"] = schemas.b64encode(bytes(raw))
    row.payload_json = json.dumps(payload)
    db.commit()


# ---------------------------------------------------------------------------
# Bug A: failed logins
# ---------------------------------------------------------------------------

class TestFailedLogins:
    def test_wrong_password_is_counted_and_logged(self, db, mariam):
        failed_login(db, mariam)
        assert login_failed_count() == 1
        [event] = security_log.recent(username="mariam")
        assert event.event_type is EventType.LOGIN_FAILED
        assert event.detail == "Wrong password"

    def test_every_failure_counts(self, db, mariam):
        for _ in range(3):
            failed_login(db, mariam)
        assert login_failed_count() == 3
        assert len(security_log.recent(username="mariam")) == 3

    def test_unknown_username_counts_globally_without_an_event(self, db):
        failed_login(db, UNKNOWN_USER)
        assert login_failed_count() == 1
        assert security_log.recent(limit=10_000) == []   # no event at all, for anyone

    def test_attempts_during_lockout_are_counted(self, db, mariam):
        for _ in range(auth_module.MAX_FAILED_ATTEMPTS):
            failed_login(db, mariam)
        with pytest.raises(AuthenticationError, match="Too many failed"):
            auth_module.authenticate_user(db, mariam, PASSWORD)   # even the right password
        assert login_failed_count() == auth_module.MAX_FAILED_ATTEMPTS + 1
        assert security_log.recent(username="mariam")[0].detail == "Attempt during lockout"

    def test_lockout_attempts_for_unknown_usernames_are_only_counted(self, db):
        for _ in range(auth_module.MAX_FAILED_ATTEMPTS + 2):
            failed_login(db, UNKNOWN_USER)
        assert login_failed_count() == auth_module.MAX_FAILED_ATTEMPTS + 2
        assert security_log.recent(limit=10_000) == []

    def test_successful_login_is_not_a_failure(self, db, mariam):
        auth_module.authenticate_user(db, mariam, PASSWORD)
        assert login_failed_count() == 0

    def test_dashboard_shows_failed_logins(self, app, db, mariam):
        failed_login(db, mariam)
        failed_login(db, UNKNOWN_USER)
        body = stats(app, "mariam")
        assert body["events"]["login_failed"] == 2
        assert [e["event_type"] for e in body["recent_events"]] == ["login_failed"]


class TestNothingSensitiveIsStored:
    def test_failed_login_never_stores_the_password(self, app, db, mariam, caplog):
        caplog.set_level(logging.DEBUG)
        client = TestClient(app)
        for username in (mariam, UNKNOWN_USER):
            response = client.post("/api/auth/login", json={"username": username, "password": WRONG_PASSWORD})
            assert response.status_code == 401
        for _ in range(auth_module.MAX_FAILED_ATTEMPTS):   # and during lockout
            client.post("/api/auth/login", json={"username": mariam, "password": WRONG_PASSWORD})

        assert WRONG_PASSWORD not in everything_recorded()
        assert WRONG_PASSWORD not in caplog.text

    def test_unknown_username_is_stored_nowhere(self, app, db, caplog):
        caplog.set_level(logging.DEBUG)
        client = TestClient(app)
        for _ in range(auth_module.MAX_FAILED_ATTEMPTS + 1):   # includes lockout attempts
            response = client.post("/api/auth/login", json={"username": UNKNOWN_USER, "password": WRONG_PASSWORD})
            assert response.status_code == 401

        assert login_failed_count() == auth_module.MAX_FAILED_ATTEMPTS + 1
        assert UNKNOWN_USER not in everything_recorded()   # events, counters, lockout table
        assert UNKNOWN_USER not in caplog.text             # application logs
        assert UNKNOWN_USER not in json.dumps(stats(app, "mariam"))

    def test_lockout_still_works_without_storing_names(self, db):
        for _ in range(auth_module.MAX_FAILED_ATTEMPTS):
            failed_login(db, UNKNOWN_USER)
        with pytest.raises(AuthenticationError, match="Too many failed"):
            auth_module.authenticate_user(db, UNKNOWN_USER, WRONG_PASSWORD)
        assert auth_module.failed_attempts(UNKNOWN_USER) == 0   # cleared when the lock started
        assert UNKNOWN_USER not in list(auth_module._login_records)


# ---------------------------------------------------------------------------
# Bug B: real message rejections
# ---------------------------------------------------------------------------

class TestRealRejections:
    def test_tampered_stored_message_counts_as_a_rejection(self, app, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        tamper_ciphertext(users, msg.message_id)
        with pytest.raises(IntegrityError):
            communication.open_message(users, "bob", msg.message_id)

        body = stats(app, "bob")
        assert body["events"]["integrity_failed"] == 1
        assert body["messages_rejected"] == 1
        assert body["recent_events"][0]["event_type"] == "integrity_failed"
        assert body["recent_events"][0]["message_id"] == msg.message_id

    def test_rejection_counted_through_the_chat_view(self, app, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        tamper_ciphertext(users, msg.message_id)
        [view] = client_as(app, "bob").get("/api/messages/conversation/alice").json()
        assert view["error"] == "IntegrityError"
        assert stats(app, "bob")["messages_rejected"] == 1

    def test_reloading_does_not_count_again(self, app, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        tamper_ciphertext(users, msg.message_id)
        for _ in range(3):
            client_as(app, "bob").get("/api/messages/conversation/alice")
        assert stats(app, "bob")["messages_rejected"] == 1

    def test_message_verified_earlier_then_tampered_is_still_counted(self, app, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        communication.open_message(users, "bob", msg.message_id)   # verified first
        tamper_ciphertext(users, msg.message_id)
        with pytest.raises(IntegrityError):
            communication.open_message(users, "bob", msg.message_id)
        body = stats(app, "bob")
        assert body["messages_verified"] == 1
        assert body["messages_rejected"] == 1

    def test_sender_and_recipient_each_get_a_rejection(self, app, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        tamper_ciphertext(users, msg.message_id)
        for viewer in ("alice", "bob"):
            with pytest.raises(IntegrityError):
                communication.open_message(users, viewer, msg.message_id)
        assert stats(app)["messages_rejected"] == 2   # two rejections, one per affected user
        for viewer in ("alice", "bob"):
            assert stats(app, viewer)["recent_events"][0]["event_type"] == "integrity_failed"

    def test_rejection_events_hold_no_plaintext(self, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        tamper_ciphertext(users, msg.message_id)
        with pytest.raises(IntegrityError):
            communication.open_message(users, "bob", msg.message_id)
        assert SECRET_TEXT not in everything_recorded()


# ---------------------------------------------------------------------------
# Tampering demo: its own tally, never the real counters
# ---------------------------------------------------------------------------

class TestDemoTally:
    def test_demo_runs_update_the_demo_tally_only(self, app):
        client = client_as(app, "alice")
        for name in dashboard_routes.ATTACKS:
            assert client.post("/api/dashboard/tamper-demo", json={"attack": name}).status_code == 200

        body = stats(app)
        attacks = len(dashboard_routes.ATTACKS)
        assert body["demo"]["runs"] == attacks
        assert body["demo"]["accepted"] == 1             # the control message
        assert body["demo"]["rejected"] == attacks - 1
        assert body["demo"]["unexpected"] == 0
        assert sum(body["demo"]["by_check"].values()) == attacks - 1

        # The real-traffic numbers did not move.
        assert body["messages_rejected"] == 0
        assert body["messages_verified"] == 0
        assert all(body["events"][e] == 0 for e in REJECTION_EVENTS)
        # Each run is still in the user's log, as a demo event.
        assert body["events"]["tamper_demo"] == attacks
        assert {e["event_type"] for e in body["recent_events"]} == {"tamper_demo"}

    def test_demo_tally_starts_empty(self, app):
        assert stats(app)["demo"] == {"runs": 0, "rejected": 0, "accepted": 0, "unexpected": 0, "by_check": {}}
