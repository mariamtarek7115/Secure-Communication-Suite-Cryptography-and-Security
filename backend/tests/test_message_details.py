"""Tests for the message details endpoint: GET /api/messages/{message_id}/details.

Owner: Mariam Tarek. Run from backend/:  pytest tests/test_message_details.py -v

Uses the real crypto pipeline, key manager and database models (in-memory
SQLite). As in test_communication.py, only RSA key generation and the scrypt
cost are sped up; the code under test is unchanged.
"""

import hashlib
import itertools
import json
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import schemas
from app.authentication import auth_module
from app.authentication.dependencies import get_current_username
from app.communication import communication, websocket_manager
from app.config import get_settings
from app.crypto import rsa_module
from app.database.models import Base, Message, User
from app.database.session import get_db
from app.exceptions import DecryptionError
from app.key_management import key_manager, key_storage
from app.main import create_app
from app.security_log import security_log

PASSWORD = "correct horse 1"
SECRET_TEXT = "The vault code is 7391. Do not share."
STEP_IDS = ["protocol", "content_hash", "signature", "freshness", "session_key", "body"]


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def keypair_pool():
    return [rsa_module.generate_rsa_keypair() for _ in range(3)]


@pytest.fixture(autouse=True)
def fast_keys(monkeypatch, keypair_pool):
    pool = itertools.cycle(keypair_pool)
    monkeypatch.setattr(rsa_module, "generate_rsa_keypair", lambda bits=2048: next(pool))
    monkeypatch.setattr(key_storage, "SCRYPT_N", 2**10)


@pytest.fixture(autouse=True)
def clean_state():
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
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
    yield session
    session.close()
    engine.dispose()


@pytest.fixture
def users(db):
    """alice, bob and eve, all logged in (private keys unlocked)."""
    for name in ("alice", "bob", "eve"):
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


@pytest.fixture
def message(users):
    """A genuine message from alice to bob, stored by the real send path."""
    return communication.send_message(users, "alice", "bob", SECRET_TEXT)


def client_as(app, username: str) -> TestClient:
    """Client logged in as `username` (token checking itself is covered by test_auth.py)."""
    app.dependency_overrides[get_current_username] = lambda: username
    return TestClient(app)


def details_url(message_id: str) -> str:
    return f"/api/messages/{message_id}/details"


def statuses(body: dict) -> dict[str, str]:
    return {step["id"]: step["status"] for step in body["verification"]["steps"]}


def tamper_stored(db, message_id: str, **changes) -> None:
    """Change fields of the stored EncryptedMessage JSON, as an attacker with DB access would."""
    row = db.scalar(select(Message).where(Message.message_id == message_id))
    payload = json.loads(row.payload_json)
    payload.update(changes)
    row.payload_json = json.dumps(payload)
    db.commit()


def stored_payload(db, message_id: str) -> dict:
    row = db.scalar(select(Message).where(Message.message_id == message_id))
    return json.loads(row.payload_json)


def resign_stored(db, message_id: str, **changes) -> None:
    """Change stored fields, then recompute the hash and re-sign with alice's real key.

    Simulates a message as alice's own client produced it (e.g. an older protocol
    version), not an attack: the result has a valid hash and signature.
    """
    forged = schemas.EncryptedMessage.model_validate(stored_payload(db, message_id) | changes)
    forged = forged.model_copy(update={"content_hash": hashlib.sha256(forged.signing_payload()).hexdigest()})
    alice_private = key_manager.get_private_key_by_id("alice", key_manager.get_active_key_id(db, "alice"))
    signature = schemas.b64encode(rsa_module.rsa_sign(alice_private, forged.signing_payload()))
    row = db.scalar(select(Message).where(Message.message_id == message_id))
    row.payload_json = forged.model_copy(update={"signature": signature}).model_dump_json()
    db.commit()


def make_version_1(db, message_id: str) -> None:
    """Rewrite a stored message as protocol version 1 sent it: no sender copy."""
    resign_stored(db, message_id, version=1, encrypted_key_sender=None)


def flip_b64(value: str) -> str:
    raw = bytearray(schemas.b64decode(value))
    raw[0] ^= 0x01
    return schemas.b64encode(bytes(raw))


# ---------------------------------------------------------------------------
# Who may view the details
# ---------------------------------------------------------------------------

class TestAccess:
    def test_recipient_sees_every_step_passed(self, app, message):
        response = client_as(app, "bob").get(details_url(message.message_id))
        assert response.status_code == 200
        body = response.json()
        assert body["viewer_role"] == "recipient"
        assert body["verification"]["outcome"] == "verified"
        assert body["verification"]["error"] is None
        assert [s["id"] for s in body["verification"]["steps"]] == STEP_IDS
        assert set(statuses(body).values()) == {"passed"}

    def test_recipient_uses_the_recipient_key_copy(self, app, message):
        body = client_as(app, "bob").get(details_url(message.message_id)).json()
        assert body["key_copy"] == "recipient"
        session_step = body["verification"]["steps"][4]
        assert "encrypted_key)" in session_step["detail"]

    def test_sender_sees_every_step_passed_with_her_key_copy(self, app, message):
        body = client_as(app, "alice").get(details_url(message.message_id)).json()
        assert body["viewer_role"] == "sender"
        assert body["key_copy"] == "sender"
        assert body["verification"]["outcome"] == "verified"
        assert set(statuses(body).values()) == {"passed"}
        session_step = body["verification"]["steps"][4]
        assert "encrypted_key_sender" in session_step["detail"]

    def test_sender_of_a_version_1_message_sees_recipient_only_steps(self, app, users, message):
        make_version_1(users, message.message_id)
        body = client_as(app, "alice").get(details_url(message.message_id)).json()
        assert body["viewer_role"] == "sender"
        assert body["key_copy"] is None
        assert body["verification"]["outcome"] == "sender_checked"
        assert statuses(body) == {
            "protocol": "passed", "content_hash": "passed", "signature": "passed",
            "freshness": "passed", "session_key": "recipient_only", "body": "recipient_only",
        }
        assert "Sent before sender copies were added" in body["verification"]["steps"][4]["detail"]
        assert body["envelope"]["encrypted_key_sender"] is None
        assert "encrypted_key_sender" not in body["sizes"]

    def test_recipient_of_a_version_1_message_sees_every_step_passed(self, app, users, message):
        make_version_1(users, message.message_id)
        body = client_as(app, "bob").get(details_url(message.message_id)).json()
        assert body["verification"]["outcome"] == "verified"
        assert set(statuses(body).values()) == {"passed"}
        assert body["algorithms"] and body["verification"]["steps"][0]["algorithm"] == "Protocol v1"

    def test_other_user_gets_404(self, app, message):
        response = client_as(app, "eve").get(details_url(message.message_id))
        assert response.status_code == 404
        assert response.json()["error"] == "MessageNotFoundError"

    def test_other_users_cannot_tell_real_ids_from_unknown_ones(self, app, message):
        eve = client_as(app, "eve")
        real = eve.get(details_url(message.message_id))
        unknown = eve.get(details_url("00000000-0000-0000-0000-000000000000"))
        assert (real.status_code, real.json()) == (unknown.status_code, unknown.json())

    def test_unauthenticated_request_gets_401(self, app, message):
        response = TestClient(app).get(details_url(message.message_id))
        assert response.status_code == 401

    def test_invalid_token_gets_401(self, app, message):
        response = TestClient(app).get(
            details_url(message.message_id), headers={"Authorization": "Bearer not-a-token"}
        )
        assert response.status_code == 401

    def test_works_with_a_real_login_token(self, app, message):
        token = auth_module.create_access_token("bob")
        response = TestClient(app).get(
            details_url(message.message_id), headers={"Authorization": f"Bearer {token}"}
        )
        assert response.status_code == 200
        assert response.json()["verification"]["outcome"] == "verified"

    def test_response_is_never_cached(self, app, message):
        response = client_as(app, "bob").get(details_url(message.message_id))
        assert response.headers["cache-control"] == "no-store"


# ---------------------------------------------------------------------------
# What the response contains, and what it must never contain
# ---------------------------------------------------------------------------

class TestContents:
    def test_envelope_matches_the_stored_message(self, app, message):
        body = client_as(app, "bob").get(details_url(message.message_id)).json()
        for field in ("ciphertext", "encrypted_key", "encrypted_key_sender", "nonce", "tag",
                      "content_hash", "signature"):
            assert body["envelope"][field] == getattr(message, field)
        assert body["raw_envelope"] == json.loads(message.model_dump_json())
        assert (body["sender"], body["recipient"]) == ("alice", "bob")

    def test_algorithms_come_from_the_message(self, app, message):
        body = client_as(app, "bob").get(details_url(message.message_id)).json()
        assert body["algorithms"] == message.algorithms.model_dump()
        algorithm_by_step = {s["id"]: s["algorithm"] for s in body["verification"]["steps"]}
        assert algorithm_by_step["signature"] == message.algorithms.signature
        assert algorithm_by_step["session_key"] == message.algorithms.key_transport
        assert algorithm_by_step["body"] == message.algorithms.symmetric
        assert algorithm_by_step["content_hash"] == message.algorithms.hash

    def test_fingerprints_and_sizes(self, app, users, message):
        body = client_as(app, "bob").get(details_url(message.message_id)).json()
        assert body["sender_fingerprint"] == key_manager.get_fingerprint(users, "alice")
        assert body["recipient_fingerprint"] == key_manager.get_fingerprint(users, "bob")
        assert body["sizes"] == {
            "ciphertext": len(SECRET_TEXT.encode()), "encrypted_key": 256,
            "encrypted_key_sender": 256, "nonce": 12, "tag": 16, "signature": 256,
            "content_hash": 32,
        }

    @pytest.mark.parametrize("viewer", ["alice", "bob"])
    def test_response_contains_no_secrets(self, app, users, message, viewer):
        text = client_as(app, viewer).get(details_url(message.message_id)).text

        # No plaintext.
        assert SECRET_TEXT not in text and "7391" not in text
        # No private key, in any form.
        assert "PRIVATE KEY" not in text
        for user in ("alice", "bob"):
            key_id = key_manager.get_active_key_id(users, user)
            private_pem = key_manager.get_private_key_by_id(user, key_id)
            assert private_pem.decode() not in text
            assert schemas.b64encode(private_pem) not in text
        # No session key: recover the real one and make sure it is not in the response.
        bob_private = key_manager.get_private_key_by_id("bob", key_manager.get_active_key_id(users, "bob"))
        session_key = rsa_module.rsa_decrypt(bob_private, schemas.b64decode(message.encrypted_key))
        assert schemas.b64encode(session_key) not in text
        assert session_key.hex() not in text
        # No server secret.
        assert get_settings().secret_key not in text
        # No plaintext field at all (the chat already shows the text to the recipient).
        assert '"plaintext"' not in text


# ---------------------------------------------------------------------------
# Tampered messages: the failed step is shown, later steps did not run
# ---------------------------------------------------------------------------

class TestTampering:
    def test_tampered_ciphertext_fails_the_hash_step(self, app, users, message):
        tamper_stored(users, message.message_id, ciphertext=flip_b64(message.ciphertext))
        body = client_as(app, "bob").get(details_url(message.message_id)).json()
        assert body["verification"]["outcome"] == "rejected"
        assert body["verification"]["error"] == "IntegrityError"
        assert statuses(body) == {
            "protocol": "passed", "content_hash": "failed", "signature": "not_run",
            "freshness": "not_run", "session_key": "not_run", "body": "not_run",
        }
        failed = next(s for s in body["verification"]["steps"] if s["status"] == "failed")
        assert failed["error"] == "IntegrityError" and failed["detail"]

    def test_tampered_ciphertext_with_recomputed_hash_fails_the_signature_step(self, app, users, message):
        forged = message.model_copy(update={"ciphertext": flip_b64(message.ciphertext)})
        new_hash = hashlib.sha256(forged.signing_payload()).hexdigest()   # attackers can recompute a hash
        tamper_stored(users, message.message_id, ciphertext=forged.ciphertext, content_hash=new_hash)

        body = client_as(app, "bob").get(details_url(message.message_id)).json()
        assert body["verification"]["error"] == "InvalidSignatureError"
        assert statuses(body)["content_hash"] == "passed"
        assert statuses(body)["signature"] == "failed"
        assert statuses(body)["body"] == "not_run"

    def test_sender_also_sees_a_tampered_message_rejected(self, app, users, message):
        tamper_stored(users, message.message_id, signature=flip_b64(message.signature))
        body = client_as(app, "alice").get(details_url(message.message_id)).json()
        assert body["verification"]["outcome"] == "rejected"
        assert statuses(body)["signature"] == "failed"

    def test_old_message_fails_the_freshness_step(self, app, users, message):
        row = users.scalar(select(Message).where(Message.message_id == message.message_id))
        row.created_at = message.timestamp + get_settings().replay_window_seconds + 60
        users.commit()
        body = client_as(app, "bob").get(details_url(message.message_id)).json()
        assert body["verification"]["error"] == "ExpiredMessageError"
        assert statuses(body)["freshness"] == "failed"
        assert statuses(body)["signature"] == "passed"

    def test_wrong_session_key_fails_the_session_key_step(self, app, users, message):
        # A valid, correctly signed message whose session key was encrypted for someone else:
        # steps 0-3 pass, step 4 fails. Re-signing needs alice's private key.
        alice_private = key_manager.get_private_key_by_id("alice", key_manager.get_active_key_id(users, "alice"))
        eve_public = key_manager.get_public_key(users, "eve")
        foreign_key = rsa_module.rsa_encrypt(eve_public, b"k" * 32)
        forged = message.model_copy(update={"encrypted_key": schemas.b64encode(foreign_key)})
        forged = forged.model_copy(update={"content_hash": hashlib.sha256(forged.signing_payload()).hexdigest()})
        signature = rsa_module.rsa_sign(alice_private, forged.signing_payload())
        tamper_stored(users, message.message_id, encrypted_key=forged.encrypted_key,
                      content_hash=forged.content_hash, signature=schemas.b64encode(signature))

        body = client_as(app, "bob").get(details_url(message.message_id)).json()
        assert body["verification"]["error"] == "DecryptionError"
        assert statuses(body)["freshness"] == "passed"
        assert statuses(body)["session_key"] == "failed"
        assert statuses(body)["body"] == "not_run"


# ---------------------------------------------------------------------------
# The sender's key copy (encrypted_key_sender) is protected like every other field
# ---------------------------------------------------------------------------

class TestSenderKeyCopy:
    @pytest.mark.parametrize("viewer", ["alice", "bob"])
    def test_tampered_sender_copy_fails_the_hash_step(self, app, users, message, viewer):
        tamper_stored(users, message.message_id,
                      encrypted_key_sender=flip_b64(message.encrypted_key_sender))
        body = client_as(app, viewer).get(details_url(message.message_id)).json()
        assert body["verification"]["outcome"] == "rejected"
        assert body["verification"]["error"] == "IntegrityError"
        assert statuses(body)["content_hash"] == "failed"

    def test_tampered_sender_copy_with_recomputed_hash_fails_the_signature_step(self, app, users, message):
        forged = message.model_copy(update={"encrypted_key_sender": flip_b64(message.encrypted_key_sender)})
        new_hash = hashlib.sha256(forged.signing_payload()).hexdigest()
        tamper_stored(users, message.message_id,
                      encrypted_key_sender=forged.encrypted_key_sender, content_hash=new_hash)
        body = client_as(app, "alice").get(details_url(message.message_id)).json()
        assert body["verification"]["error"] == "InvalidSignatureError"
        assert statuses(body)["signature"] == "failed"

    @pytest.mark.parametrize("viewer", ["alice", "bob"])
    def test_removed_sender_copy_fails_the_protocol_step(self, app, users, message, viewer):
        tamper_stored(users, message.message_id, encrypted_key_sender=None)
        body = client_as(app, viewer).get(details_url(message.message_id)).json()
        assert body["verification"]["outcome"] == "rejected"
        assert statuses(body)["protocol"] == "failed"
        assert statuses(body)["content_hash"] == "not_run"

    def test_wrong_sender_copy_fails_the_session_key_step_for_the_sender_only(self, app, users, message):
        # Correctly signed, but the sender copy is wrapped for eve: only alice's opening fails.
        eve_public = key_manager.get_public_key(users, "eve")
        foreign = schemas.b64encode(rsa_module.rsa_encrypt(eve_public, b"k" * 32))
        resign_stored(users, message.message_id, encrypted_key_sender=foreign)

        alice = client_as(app, "alice").get(details_url(message.message_id)).json()
        assert alice["verification"]["error"] == "DecryptionError"
        assert statuses(alice)["session_key"] == "failed"
        bob = client_as(app, "bob").get(details_url(message.message_id)).json()
        assert bob["verification"]["outcome"] == "verified"

    def test_sender_copy_never_reveals_the_session_key(self, app, users, message):
        alice_private = key_manager.get_private_key_by_id("alice", key_manager.get_active_key_id(users, "alice"))
        session_key = rsa_module.rsa_decrypt(alice_private, schemas.b64decode(message.encrypted_key_sender))
        for viewer in ("alice", "bob"):
            for url in (details_url(message.message_id), f"/api/messages/{message.message_id}",
                        "/api/messages/conversation/" + ("bob" if viewer == "alice" else "alice")):
                text = client_as(app, viewer).get(url).text
                assert schemas.b64encode(session_key) not in text and session_key.hex() not in text
                assert "PRIVATE KEY" not in text


# ---------------------------------------------------------------------------
# Chat views (encrypt to self): both ends read a message after a reload
# ---------------------------------------------------------------------------

def conversation(app, viewer: str, other: str) -> list[dict]:
    """GET the conversation as a freshly loaded page would."""
    response = client_as(app, viewer).get(f"/api/messages/conversation/{other}")
    assert response.status_code == 200
    return response.json()


class TestChatAfterReload:
    def test_sender_reads_her_own_stored_message(self, app, message):
        for _ in range(2):   # first load, then a reload: re-opening is not a replay
            [view] = conversation(app, "alice", "bob")
            assert view["error"] is None
            assert view["decrypted"]["plaintext"] == SECRET_TEXT
            assert view["decrypted"]["key_copy"] == "sender"

    def test_recipient_still_reads_it(self, app, message):
        [view] = conversation(app, "bob", "alice")
        assert view["error"] is None
        assert view["decrypted"]["plaintext"] == SECRET_TEXT
        assert view["decrypted"]["key_copy"] == "recipient"

    def test_single_message_route_opens_for_both_ends(self, app, message):
        for viewer in ("alice", "bob"):
            body = client_as(app, viewer).get(f"/api/messages/{message.message_id}").json()
            assert body["decrypted"]["plaintext"] == SECRET_TEXT

    def test_third_user_gets_404(self, app, message):
        eve = client_as(app, "eve")
        assert eve.get(f"/api/messages/{message.message_id}").status_code == 404
        assert eve.get(details_url(message.message_id)).status_code == 404
        assert conversation(app, "eve", "alice") == []

    def test_third_user_cannot_open_either_copy(self, users, message):
        eve_private = key_manager.get_private_key_by_id("eve", key_manager.get_active_key_id(users, "eve"))
        for field in ("encrypted_key", "encrypted_key_sender"):
            with pytest.raises(DecryptionError):
                rsa_module.rsa_decrypt(eve_private, schemas.b64decode(getattr(message, field)))

    def test_message_older_than_the_replay_window_still_opens(self, app, message, monkeypatch):
        a_day_later = time.time() + 24 * 3600
        monkeypatch.setattr(time, "time", lambda: a_day_later)
        communication._logged_outcomes.clear()   # as after a server restart
        for viewer, other in (("alice", "bob"), ("bob", "alice")):
            [view] = conversation(app, viewer, other)
            assert view["error"] is None and view["decrypted"]["plaintext"] == SECRET_TEXT
            body = client_as(app, viewer).get(details_url(message.message_id)).json()
            assert body["verification"]["outcome"] == "verified"

    def test_tampered_sender_copy_shows_rejected_in_the_chat(self, app, users, message):
        tamper_stored(users, message.message_id,
                      encrypted_key_sender=flip_b64(message.encrypted_key_sender))
        for viewer, other in (("alice", "bob"), ("bob", "alice")):
            [view] = conversation(app, viewer, other)
            assert view["decrypted"] is None and view["error"] == "IntegrityError"

    def test_removed_sender_copy_shows_rejected_in_the_chat(self, app, users, message):
        tamper_stored(users, message.message_id, encrypted_key_sender=None)
        for viewer, other in (("alice", "bob"), ("bob", "alice")):
            [view] = conversation(app, viewer, other)
            assert view["decrypted"] is None and view["error"] == "CryptoError"

    def test_version_1_message_opens_for_the_recipient_and_is_locked_for_the_sender(self, app, users, message):
        make_version_1(users, message.message_id)
        [bob_view] = conversation(app, "bob", "alice")
        assert bob_view["error"] is None and bob_view["decrypted"]["plaintext"] == SECRET_TEXT
        [alice_view] = conversation(app, "alice", "bob")
        assert alice_view["decrypted"] is None
        assert alice_view["error"] == communication.NO_SENDER_COPY
        assert alice_view["encrypted"]["version"] == 1
        assert alice_view["encrypted"].get("encrypted_key_sender") is None

    def test_version_1_locked_view_logs_no_security_event(self, app, users, message):
        make_version_1(users, message.message_id)
        security_log.clear()
        conversation(app, "alice", "bob")
        assert security_log.recent() == []
