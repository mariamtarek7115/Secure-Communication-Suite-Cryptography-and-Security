"""Tests for the communication module, the message routes and the WebSocket.

Owner: Nada. Run from backend/:  pytest tests/test_communication.py -v

Uses the real crypto pipeline, key manager and token code. Only two things are
sped up: RSA key pairs are generated once and reused, and the password KDF
(scrypt) uses a lower cost.
"""

import itertools
import json
import logging
import threading
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.websockets import WebSocketDisconnect

from app import schemas
from app.api import message_routes
from app.authentication import auth_module
from app.authentication.dependencies import get_current_username
from app.communication import communication, websocket_manager
from app.communication.communication import InvalidRecipientError, MessageNotFoundError
from app.communication.websocket_manager import TokenRedactingFilter, WebSocketManager, redact_tokens
from app.crypto import hashing_module, rsa_module
from app.database.models import Base, Message, User
from app.database.session import get_db
from app.exceptions import (
    AuthenticationError,
    ExpiredMessageError,
    IntegrityError,
    ReplayError,
)
from app.key_management import key_manager, key_storage
from app.main import create_app
from app.security_log import EventType, security_log

PASSWORD = "correct horse 1"
SECRET_TEXT = "The vault code is 7391. Do not share."


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def keypair_pool():
    """Six real RSA-2048 key pairs, generated once for the whole test run."""
    return [rsa_module.generate_rsa_keypair() for _ in range(6)]


@pytest.fixture(autouse=True)
def fast_keys(monkeypatch, keypair_pool):
    """Reuse pre-generated key pairs and a cheap scrypt cost (the real code is unchanged)."""
    pool = itertools.cycle(keypair_pool)
    monkeypatch.setattr(rsa_module, "generate_rsa_keypair", lambda bits=2048: next(pool))
    monkeypatch.setattr(key_storage, "SCRYPT_N", 2**10)


@pytest.fixture(autouse=True)
def clean_state():
    """No unlocked keys, revoked tokens, log entries or connections leak between tests."""
    def reset():
        key_manager._unlocked.clear()
        auth_module._revoked.clear()
        security_log.clear()
        communication._logged_outcomes.clear()
        websocket_manager.manager._connections.clear()
    reset()
    yield
    reset()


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


def add_user(db, username: str, unlock: bool = True) -> None:
    """Create a user with a real key pair; unlock the private key as login would."""
    db.add(User(username=username, password_hash="not-a-real-hash"))
    db.commit()
    key_manager.create_user_keys(db, username, PASSWORD)
    if unlock:
        key_manager.unlock_private_key(db, username, PASSWORD)


@pytest.fixture
def users(db):
    """alice and bob, both logged in (private keys unlocked)."""
    add_user(db, "alice")
    add_user(db, "bob")
    return db


@pytest.fixture
def app(db):
    application = create_app()
    application.dependency_overrides[get_db] = lambda: db
    return application


def client_as(app, username: str) -> TestClient:
    """HTTP client logged in as `username` (token checking is tested by test_auth.py)."""
    app.dependency_overrides[get_current_username] = lambda: username
    return TestClient(app)


def stored_row(db, message_id: str) -> Message:
    return db.scalar(select(Message).where(Message.message_id == message_id))


# ---------------------------------------------------------------------------
# Sending and storage
# ---------------------------------------------------------------------------

class TestSendMessage:
    def test_returns_signed_encrypted_message(self, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        assert (msg.sender, msg.recipient) == ("alice", "bob")
        assert msg.content_hash == hashing_module.sha256_hex(msg.signing_payload())
        assert msg.signature and msg.ciphertext and msg.encrypted_key

    def test_database_holds_only_ciphertext(self, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        row = stored_row(users, msg.message_id)
        everything_stored = " ".join(str(v) for v in vars(row).values())
        assert SECRET_TEXT not in everything_stored
        assert "7391" not in everything_stored
        assert schemas.EncryptedMessage.model_validate_json(row.payload_json) == msg

    def test_records_the_key_ids_used(self, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        row = stored_row(users, msg.message_id)
        assert row.sender_key_id == key_manager.get_active_key_id(users, "alice")
        assert row.recipient_key_id == key_manager.get_active_key_id(users, "bob")

    def test_same_text_twice_gives_different_ciphertexts(self, users):
        a = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        b = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        assert a.ciphertext != b.ciphertext and a.encrypted_key != b.encrypted_key
        assert a.nonce != b.nonce

    def test_unknown_recipient_rejected(self, users):
        with pytest.raises(InvalidRecipientError):
            communication.send_message(users, "alice", "nobody", SECRET_TEXT)

    def test_cannot_message_yourself(self, users):
        with pytest.raises(InvalidRecipientError):
            communication.send_message(users, "alice", "alice", SECRET_TEXT)

    @pytest.mark.parametrize("text", ["", "x" * (communication.MAX_PLAINTEXT_LENGTH + 1)])
    def test_bad_length_rejected(self, users, text):
        with pytest.raises(InvalidRecipientError):
            communication.send_message(users, "alice", "bob", text)

    def test_locked_private_key_asks_to_log_in_again(self, users):
        key_manager.lock_private_key("alice")
        with pytest.raises(AuthenticationError):
            communication.send_message(users, "alice", "bob", SECRET_TEXT)

    def test_duplicate_message_id_rejected_as_replay(self, users, monkeypatch):
        fixed = schemas.uuid.uuid4()
        monkeypatch.setattr(schemas.uuid, "uuid4", lambda: fixed)
        communication.send_message(users, "alice", "bob", SECRET_TEXT)
        with pytest.raises(ReplayError):
            communication.send_message(users, "alice", "bob", "second copy")
        assert len(users.scalars(select(Message)).all()) == 1


# ---------------------------------------------------------------------------
# Opening (verify, then decrypt)
# ---------------------------------------------------------------------------

class TestOpenMessage:
    def test_recipient_reads_the_plaintext(self, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        opened = communication.open_message(users, "bob", msg.message_id)
        assert opened.plaintext == SECRET_TEXT
        assert opened.signature_valid
        assert opened.sender_fingerprint == key_manager.get_fingerprint(users, "alice")

    def test_reopening_is_not_a_replay(self, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        for _ in range(3):
            assert communication.open_message(users, "bob", msg.message_id).plaintext == SECRET_TEXT

    def test_old_message_still_opens_later(self, users, monkeypatch):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        later = time.time() + 3600   # an hour later, well past the 5-minute window
        monkeypatch.setattr(time, "time", lambda: later)
        assert communication.open_message(users, "bob", msg.message_id).plaintext == SECRET_TEXT

    def test_message_stored_long_after_it_was_signed_is_expired(self, users):
        """An old captured message re-inserted into the database later is rejected."""
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        row = stored_row(users, msg.message_id)
        row.created_at = msg.timestamp + 3600
        users.commit()
        with pytest.raises(ExpiredMessageError):
            communication.open_message(users, "bob", msg.message_id)

    def test_sender_opens_with_her_own_key_copy(self, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        opened = communication.open_message(users, "alice", msg.message_id)
        assert opened.plaintext == SECRET_TEXT and opened.key_copy == "sender"

    def test_third_party_gets_not_found(self, users):
        add_user(users, "carol")
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        with pytest.raises(MessageNotFoundError):
            communication.open_message(users, "carol", msg.message_id)

    def test_unknown_message_id(self, users):
        with pytest.raises(MessageNotFoundError):
            communication.open_message(users, "bob", "no-such-id")

    def test_locked_key_asks_to_log_in_again(self, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        key_manager.lock_private_key("bob")
        with pytest.raises(AuthenticationError):
            communication.open_message(users, "bob", msg.message_id)

    def test_tampered_ciphertext_in_database_detected(self, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        row = stored_row(users, msg.message_id)
        payload = json.loads(row.payload_json)
        payload["ciphertext"] = schemas.b64encode(b"\x00" + schemas.b64decode(payload["ciphertext"])[1:])
        row.payload_json = json.dumps(payload)
        users.commit()
        with pytest.raises(IntegrityError):
            communication.open_message(users, "bob", msg.message_id)

    def test_rerouted_message_detected(self, users):
        """Changing the routing column (who sent it) without the signed header is caught."""
        add_user(users, "carol")
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        row = stored_row(users, msg.message_id)
        row.sender = "carol"
        users.commit()
        with pytest.raises(IntegrityError):
            communication.open_message(users, "bob", msg.message_id)

    def test_opens_after_both_users_rotate_keys(self, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        key_manager.rotate_keys(users, "alice", PASSWORD)
        key_manager.rotate_keys(users, "bob", PASSWORD)
        assert communication.open_message(users, "bob", msg.message_id).plaintext == SECRET_TEXT


class TestSecurityLog:
    def test_success_logged_once(self, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        communication.open_message(users, "bob", msg.message_id)
        communication.open_message(users, "bob", msg.message_id)
        assert security_log.counts()[EventType.MESSAGE_VERIFIED.value] == 1
        event = security_log.recent(username="bob")[0]
        assert event.message_id == msg.message_id

    def test_failure_logged_once_with_check_name(self, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        row = stored_row(users, msg.message_id)
        row.payload_json = row.payload_json.replace(msg.content_hash, "0" * 64)
        users.commit()
        for _ in range(2):
            with pytest.raises(IntegrityError):
                communication.open_message(users, "bob", msg.message_id)
        assert security_log.counts()[EventType.INTEGRITY_FAILED.value] == 1

    def test_no_plaintext_in_log(self, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        communication.open_message(users, "bob", msg.message_id)
        assert all(SECRET_TEXT not in e.model_dump_json() for e in security_log.recent(limit=500))


# ---------------------------------------------------------------------------
# Inbox, conversation, contacts
# ---------------------------------------------------------------------------

class TestReading:
    def test_inbox_has_only_received_messages(self, users):
        received = communication.send_message(users, "alice", "bob", "to bob")
        communication.send_message(users, "bob", "alice", "to alice")
        inbox = communication.get_inbox(users, "bob")
        assert [m.message_id for m in inbox] == [received.message_id]

    def test_conversation_both_directions_in_order(self, users):
        add_user(users, "carol")
        a = communication.send_message(users, "alice", "bob", "one")
        b = communication.send_message(users, "bob", "alice", "two")
        communication.send_message(users, "carol", "bob", "not in this conversation")
        rows = communication.get_conversation_rows(users, "alice", "bob")
        assert [r.message_id for r in rows] == [a.message_id, b.message_id]

    def test_view_opens_sent_messages_for_the_sender(self, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        row = stored_row(users, msg.message_id)
        view = communication.view_message(users, "alice", row)
        assert view["error"] is None
        assert view["decrypted"].plaintext == SECRET_TEXT
        assert view["decrypted"].key_copy == "sender"

    def test_contacts_exclude_self_and_sort_by_recent_chat(self, users):
        add_user(users, "carol")
        add_user(users, "dave")
        communication.send_message(users, "carol", "alice", "hi")
        contacts = communication.list_contacts(users, "alice")
        names = [c["username"] for c in contacts]
        assert names == ["carol", "bob", "dave"]
        assert contacts[0]["last_message_at"] is not None
        assert contacts[1]["fingerprint"] == key_manager.get_fingerprint(users, "bob")


# ---------------------------------------------------------------------------
# HTTP routes
# ---------------------------------------------------------------------------

class TestRoutes:
    def test_routes_need_a_token(self, app):
        client = TestClient(app)
        assert client.post("/api/messages/send", json={"recipient": "bob", "plaintext": "x"}).status_code == 401
        assert client.get("/api/messages/inbox").status_code == 401
        assert client.get("/api/messages/contacts").status_code == 401

    def test_send_returns_ciphertext_only(self, app, users):
        response = client_as(app, "alice").post(
            "/api/messages/send", json={"recipient": "bob", "plaintext": SECRET_TEXT}
        )
        assert response.status_code == 201
        assert SECRET_TEXT not in response.text
        assert response.json()["sender"] == "alice"
        assert response.headers["cache-control"] == "no-store"

    def test_send_validation(self, app, users):
        client = client_as(app, "alice")
        assert client.post("/api/messages/send", json={"recipient": "bob", "plaintext": ""}).status_code == 422
        assert client.post("/api/messages/send", json={"recipient": "alice", "plaintext": "x"}).status_code == 422
        assert client.post("/api/messages/send", json={"recipient": "nobody", "plaintext": "x"}).status_code == 422

    def test_recipient_reads_details(self, app, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        body = client_as(app, "bob").get(f"/api/messages/{msg.message_id}").json()
        assert body["error"] is None
        assert body["decrypted"]["plaintext"] == SECRET_TEXT
        assert body["encrypted"]["ciphertext"] == msg.ciphertext

    def test_details_report_failed_check(self, app, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        row = stored_row(users, msg.message_id)
        row.payload_json = row.payload_json.replace(msg.signature, schemas.b64encode(b"\x00" * 256))
        users.commit()
        body = client_as(app, "bob").get(f"/api/messages/{msg.message_id}").json()
        assert body["decrypted"] is None and body["error"] == "InvalidSignatureError"

    def test_details_hidden_from_others(self, app, users):
        add_user(users, "carol")
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        assert client_as(app, "carol").get(f"/api/messages/{msg.message_id}").status_code == 404

    def test_conversation_and_contacts(self, app, users):
        communication.send_message(users, "alice", "bob", "hello bob")
        communication.send_message(users, "bob", "alice", "hello alice")
        client = client_as(app, "bob")
        views = client.get("/api/messages/conversation/alice").json()
        assert [v["error"] for v in views] == [None, None]
        assert views[0]["decrypted"]["plaintext"] == "hello bob"
        assert views[1]["decrypted"]["plaintext"] == "hello alice"
        contacts = client.get("/api/messages/contacts").json()
        assert [c["username"] for c in contacts] == ["alice"]

    def test_inbox_route(self, app, users):
        msg = communication.send_message(users, "alice", "bob", SECRET_TEXT)
        inbox = client_as(app, "bob").get("/api/messages/inbox").json()
        assert [m["message_id"] for m in inbox] == [msg.message_id]


# ---------------------------------------------------------------------------
# WebSocket
# ---------------------------------------------------------------------------

class TestWebSocket:
    def test_rejects_missing_or_bad_token(self, app):
        client = TestClient(app)
        for url in ("/ws", "/ws?token=not-a-token"):
            with client.websocket_connect(url) as ws:
                with pytest.raises(WebSocketDisconnect) as closed:
                    ws.receive_text()
            assert closed.value.code == message_routes.WS_UNAUTHORIZED

    def test_rejects_foreign_origin(self, app, users):
        token = auth_module.create_access_token("bob")
        with TestClient(app).websocket_connect(
            f"/ws?token={token}", headers={"origin": "https://evil.example"}
        ) as ws:
            with pytest.raises(WebSocketDisconnect) as closed:
                ws.receive_text()
        assert closed.value.code == message_routes.WS_FORBIDDEN_ORIGIN

    def test_recipient_receives_encrypted_message_live(self, app, users):
        token = auth_module.create_access_token("bob")
        client = client_as(app, "alice")
        with client.websocket_connect(f"/ws?token={token}") as ws:
            response = client.post("/api/messages/send", json={"recipient": "bob", "plaintext": SECRET_TEXT})
            pushed = ws.receive_text()
        assert SECRET_TEXT not in pushed
        assert json.loads(pushed)["message_id"] == response.json()["message_id"]

    def test_logout_closes_socket(self, app, users, monkeypatch):
        monkeypatch.setattr(message_routes, "TOKEN_RECHECK_SECONDS", 0.05)
        token = auth_module.create_access_token("bob")
        with TestClient(app).websocket_connect(f"/ws?token={token}") as ws:
            auth_module.revoke_token(token)
            with pytest.raises(WebSocketDisconnect) as closed:
                ws.receive_text()
        assert closed.value.code == message_routes.WS_UNAUTHORIZED

    def test_contact_shows_online_while_connected(self, app, users):
        token = auth_module.create_access_token("bob")
        client = client_as(app, "alice")
        with client.websocket_connect(f"/ws?token={token}"):
            assert client.get("/api/messages/contacts").json()[0]["online"] is True
        assert client.get("/api/messages/contacts").json()[0]["online"] is False


class TestWebSocketManager:
    def test_notify_without_connections_does_nothing(self):
        WebSocketManager().notify("bob", None)   # must not raise

    def test_notify_from_worker_thread_reaches_every_tab(self):
        import asyncio

        class FakeSocket:
            def __init__(self):
                self.sent = []

            async def accept(self):
                pass

            async def send_text(self, data):
                self.sent.append(data)

        async def scenario():
            mgr = WebSocketManager()
            tabs = [FakeSocket(), FakeSocket()]
            for tab in tabs:
                await mgr.connect("bob", tab)
            msg = schemas.EncryptedMessage(
                sender="alice", recipient="bob", encrypted_key="AA==", nonce="AA==",
                ciphertext="AA==", tag="AA==", content_hash="", signature="AA==",
            )
            worker = threading.Thread(target=mgr.notify, args=("bob", msg))
            worker.start()
            worker.join()
            for _ in range(20):
                await asyncio.sleep(0.01)
                if all(tab.sent for tab in tabs):
                    break
            mgr.disconnect("bob", tabs[0])
            return tabs, mgr

        tabs, mgr = asyncio.run(scenario())
        assert all(len(tab.sent) == 1 for tab in tabs)
        assert mgr.online_users() == {"bob"}


class TestLogRedaction:
    def test_redacts_token_in_url(self):
        assert redact_tokens("/ws?token=abc.def&x=1") == "/ws?token=***&x=1"

    def test_filter_cleans_uvicorn_style_record(self):
        record = logging.LogRecord(
            "uvicorn.error", logging.INFO, __file__, 1,
            '%s - "WebSocket %s" [accepted]', ("127.0.0.1:5000", "/ws?token=SECRET.TAG"), None,
        )
        TokenRedactingFilter().filter(record)
        assert "SECRET" not in record.getMessage()

    def test_installed_on_uvicorn_logger(self):
        assert any(isinstance(f, TokenRedactingFilter) for f in logging.getLogger("uvicorn.error").filters)
