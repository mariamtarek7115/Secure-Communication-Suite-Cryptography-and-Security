"""Tests for the key management module.

Owner: Jana. Run from backend/:  pytest tests/test_key_management.py -v
"""

import pytest
from argon2 import PasswordHasher
from Crypto.PublicKey import RSA
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.authentication import auth_module
from app.authentication.dependencies import get_current_username
from app.crypto import hashing_module, rsa_module
from app.database.models import Base, Key, User
from app.database.session import get_db
from app.main import create_app
from app.exceptions import AuthenticationError, DecryptionError, KeyNotFoundError
from app.key_management import key_manager, key_storage
from app.security_log import EventType, security_log

PASSWORD = "correct horse 1"
WRONG_PASSWORD = "wrong horse 2"
FAKE_PEM = b"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0B\n-----END PRIVATE KEY-----\n"

teammates_ready = pytest.mark.skipif(
    not (hasattr(rsa_module, "generate_rsa_keypair") and hasattr(hashing_module, "fingerprint")),
    reason="needs rsa_module (Mariam Tarek) and hashing_module (Lujy) to be merged",
)


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def fast_scrypt(monkeypatch):
    """Lower scrypt's cost so the tests run fast. The real code uses N = 2**17."""
    monkeypatch.setattr(key_storage, "SCRYPT_N", 2**10)
    monkeypatch.setattr(   # cheap Argon2id; real code: RFC 9106 defaults
        auth_module, "_password_hasher", PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
    )


@pytest.fixture(autouse=True)
def clear_unlocked_keys():
    """Every test starts with no user logged in."""
    key_manager._unlocked.clear()
    auth_module._login_records.clear()
    yield
    key_manager._unlocked.clear()
    auth_module._login_records.clear()


@pytest.fixture
def db():
    """A fresh, empty in-memory database for each test."""
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    yield session
    session.close()
    engine.dispose()


@pytest.fixture
def app(db):
    """The FastAPI app, using the test database instead of scs.db."""
    application = create_app()
    application.dependency_overrides[get_db] = lambda: db
    return application


@pytest.fixture
def client_as_alice(app):
    """An HTTP client already logged in as alice.

    Token checking belongs to the authentication module and is not tested here.
    """
    app.dependency_overrides[get_current_username] = lambda: "alice"
    return TestClient(app)


def add_user(db, username: str = "alice") -> None:
    db.add(User(username=username, password_hash=auth_module.hash_password(PASSWORD)))
    db.commit()


def same_key_pair(private_key_pem: bytes, public_key_pem: bytes) -> bool:
    """True if the private key belongs to the public key."""
    derived = RSA.import_key(private_key_pem).public_key().export_key()
    return derived == RSA.import_key(public_key_pem).export_key()


# ---------------------------------------------------------------------------
# key_storage: private keys at rest
# ---------------------------------------------------------------------------

class TestKeyStorage:
    def test_round_trip(self):
        blob = key_storage.encrypt_private_key(FAKE_PEM, PASSWORD)
        assert key_storage.decrypt_private_key(blob, PASSWORD) == FAKE_PEM

    def test_wrong_password_raises(self):
        blob = key_storage.encrypt_private_key(FAKE_PEM, PASSWORD)
        with pytest.raises(AuthenticationError):
            key_storage.decrypt_private_key(blob, WRONG_PASSWORD)

    def test_same_input_gives_different_blobs(self):
        """Fresh random salt and nonce on every call."""
        first = key_storage.encrypt_private_key(FAKE_PEM, PASSWORD)
        second = key_storage.encrypt_private_key(FAKE_PEM, PASSWORD)
        assert first != second

    def test_blob_layout(self):
        blob = key_storage.encrypt_private_key(FAKE_PEM, PASSWORD)
        assert len(blob) == key_storage.HEADER_SIZE + len(FAKE_PEM)

    def test_blob_hides_private_key(self):
        blob = key_storage.encrypt_private_key(FAKE_PEM, PASSWORD)
        assert b"PRIVATE KEY" not in blob

    def test_tampered_blob_raises(self):
        blob = bytearray(key_storage.encrypt_private_key(FAKE_PEM, PASSWORD))
        blob[-1] ^= 0x01   # flip one bit of the ciphertext
        with pytest.raises(AuthenticationError):
            key_storage.decrypt_private_key(bytes(blob), PASSWORD)

    def test_truncated_blob_raises(self):
        blob = key_storage.encrypt_private_key(FAKE_PEM, PASSWORD)
        with pytest.raises(DecryptionError):
            key_storage.decrypt_private_key(blob[:key_storage.HEADER_SIZE], PASSWORD)


# ---------------------------------------------------------------------------
# key_manager: generation, distribution, life cycle
# ---------------------------------------------------------------------------

@teammates_ready
class TestKeyManager:
    def test_create_user_keys_stores_public_key_and_fingerprint(self, db):
        add_user(db)
        public_pem = key_manager.create_user_keys(db, "alice", PASSWORD)
        assert public_pem.startswith(b"-----BEGIN PUBLIC KEY-----")
        assert key_manager.get_public_key(db, "alice") == public_pem
        assert key_manager.get_fingerprint(db, "alice") == hashing_module.fingerprint(public_pem)

    def test_no_plaintext_private_key_in_database(self, db):
        add_user(db)
        key_manager.create_user_keys(db, "alice", PASSWORD)
        row = db.scalars(select(Key)).one()
        assert "PRIVATE KEY" not in row.encrypted_private_key
        assert "PRIVATE KEY" not in row.public_key_pem

    def test_unknown_user_raises(self, db):
        with pytest.raises(KeyNotFoundError):
            key_manager.get_public_key(db, "nobody")

    def test_private_key_locked_until_login(self, db):
        add_user(db)
        key_manager.create_user_keys(db, "alice", PASSWORD)
        with pytest.raises(KeyNotFoundError):
            key_manager.get_private_key("alice")

    def test_unlock_gives_matching_private_key(self, db):
        add_user(db)
        public_pem = key_manager.create_user_keys(db, "alice", PASSWORD)
        key_manager.unlock_private_key(db, "alice", PASSWORD)
        assert same_key_pair(key_manager.get_private_key("alice"), public_pem)

    def test_unlock_with_wrong_password_raises(self, db):
        add_user(db)
        key_manager.create_user_keys(db, "alice", PASSWORD)
        with pytest.raises(AuthenticationError):
            key_manager.unlock_private_key(db, "alice", WRONG_PASSWORD)
        with pytest.raises(KeyNotFoundError):
            key_manager.get_private_key("alice")

    def test_lock_removes_key_from_memory(self, db):
        add_user(db)
        key_manager.create_user_keys(db, "alice", PASSWORD)
        key_manager.unlock_private_key(db, "alice", PASSWORD)
        key_manager.lock_private_key("alice")
        with pytest.raises(KeyNotFoundError):
            key_manager.get_private_key("alice")

    def test_keys_wiped_when_session_expires(self, db, monkeypatch):
        """A user who never logs out must not keep an unlocked key forever."""
        add_user(db)
        key_manager.create_user_keys(db, "alice", PASSWORD)
        key_manager.unlock_private_key(db, "alice", PASSWORD)

        expires_at = key_manager._unlocked["alice"].expires_at
        monkeypatch.setattr(key_manager.time, "monotonic", lambda: expires_at + 1)

        with pytest.raises(KeyNotFoundError):
            key_manager.get_private_key("alice")
        assert "alice" not in key_manager._unlocked

    def test_rotation_keeps_old_key_inactive(self, db):
        add_user(db)
        old_pem = key_manager.create_user_keys(db, "alice", PASSWORD)
        old_id = key_manager.get_active_key_id(db, "alice")

        new_pem = key_manager.rotate_keys(db, "alice", PASSWORD)

        assert new_pem != old_pem
        assert key_manager.get_public_key(db, "alice") == new_pem
        assert key_manager.get_active_key_id(db, "alice") != old_id
        rows = db.scalars(select(Key)).all()
        assert len(rows) == 2                          # old key not deleted
        assert sum(row.is_active for row in rows) == 1  # exactly one active
        assert key_manager.get_public_key_by_id(db, old_id) == old_pem

    def test_rotation_with_wrong_password_changes_nothing(self, db):
        add_user(db)
        old_pem = key_manager.create_user_keys(db, "alice", PASSWORD)
        with pytest.raises(AuthenticationError):
            key_manager.rotate_keys(db, "alice", WRONG_PASSWORD)
        assert key_manager.get_public_key(db, "alice") == old_pem
        assert len(db.scalars(select(Key)).all()) == 1

    def test_rotation_records_key_rotated_event(self, db):
        security_log.clear()
        add_user(db)
        key_manager.create_user_keys(db, "alice", PASSWORD)
        key_manager.rotate_keys(db, "alice", PASSWORD)
        events = security_log.recent(username="alice")
        assert [e.event_type for e in events] == [EventType.KEY_ROTATED]

    def test_failed_rotation_records_no_event(self, db):
        security_log.clear()
        add_user(db)
        key_manager.create_user_keys(db, "alice", PASSWORD)
        with pytest.raises(AuthenticationError):
            key_manager.rotate_keys(db, "alice", WRONG_PASSWORD)
        assert security_log.recent(username="alice") == []

    def test_old_messages_readable_after_rotation(self, db):
        """Point A: after rotation and a new login, the old private key is still available."""
        add_user(db)
        old_pem = key_manager.create_user_keys(db, "alice", PASSWORD)
        old_id = key_manager.get_active_key_id(db, "alice")
        new_pem = key_manager.rotate_keys(db, "alice", PASSWORD)

        key_manager.unlock_private_key(db, "alice", PASSWORD)

        assert same_key_pair(key_manager.get_private_key_by_id("alice", old_id), old_pem)
        assert same_key_pair(key_manager.get_private_key("alice"), new_pem)

    def test_rotation_while_logged_in_updates_memory(self, db):
        add_user(db)
        key_manager.create_user_keys(db, "alice", PASSWORD)
        key_manager.unlock_private_key(db, "alice", PASSWORD)
        new_pem = key_manager.rotate_keys(db, "alice", PASSWORD)
        assert same_key_pair(key_manager.get_private_key("alice"), new_pem)

    def test_cannot_get_another_users_private_key(self, db):
        add_user(db, "alice")
        add_user(db, "bob")
        key_manager.create_user_keys(db, "alice", PASSWORD)
        key_manager.create_user_keys(db, "bob", PASSWORD)
        bob_key_id = key_manager.get_active_key_id(db, "bob")
        key_manager.unlock_private_key(db, "alice", PASSWORD)
        with pytest.raises(KeyNotFoundError):
            key_manager.get_private_key_by_id("alice", bob_key_id)


# ---------------------------------------------------------------------------
# key_routes: HTTP API
# ---------------------------------------------------------------------------

class TestKeyRoutesAuth:
    def test_lookup_without_token_returns_401(self, app):
        response = TestClient(app).get("/api/keys/alice")
        assert response.status_code == 401

    def test_rotate_without_token_returns_401(self, app):
        response = TestClient(app).post("/api/keys/rotate", json={"password": PASSWORD})
        assert response.status_code == 401


@teammates_ready
class TestKeyRoutes:
    def test_lookup_returns_public_key_and_fingerprint(self, db, client_as_alice):
        add_user(db, "bob")
        public_pem = key_manager.create_user_keys(db, "bob", PASSWORD)

        response = client_as_alice.get("/api/keys/bob")

        assert response.status_code == 200
        assert response.json() == {
            "username": "bob",
            "public_key_pem": public_pem.decode("ascii"),
            "fingerprint": hashing_module.fingerprint(public_pem),
        }

    def test_lookup_unknown_user_returns_404(self, client_as_alice):
        assert client_as_alice.get("/api/keys/nobody").status_code == 404

    def test_rotate_returns_new_key(self, db, client_as_alice):
        add_user(db)
        old_pem = key_manager.create_user_keys(db, "alice", PASSWORD)

        response = client_as_alice.post("/api/keys/rotate", json={"password": PASSWORD})

        assert response.status_code == 200
        body = response.json()
        assert body["public_key_pem"] != old_pem.decode("ascii")
        assert body["public_key_pem"] == key_manager.get_public_key(db, "alice").decode("ascii")
        assert body["fingerprint"] == key_manager.get_fingerprint(db, "alice")

    def test_rotate_with_wrong_password_returns_403(self, db, client_as_alice):
        # 403, not 401: a 401 makes the frontend log the user out.
        add_user(db)
        key_manager.create_user_keys(db, "alice", PASSWORD)
        response = client_as_alice.post("/api/keys/rotate", json={"password": WRONG_PASSWORD})
        assert response.status_code == 403
