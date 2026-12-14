"""Tests for the Crypto playground, part 2 (app/api/playground_crypto_routes.py).

Owner: Mariam Tarek. Run from backend/:  pytest tests/test_playground_crypto_routes.py -v

Also checks that EVERY playground route (part 1 included) needs a login token,
and that the RSA demo key pair is separate from users' keys and from the
dashboard's tampering-demo keys.

Uses real RSA keys (the demo key pair is generated once for this module).
"""

import base64
import hashlib
import hmac as std_hmac

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import dashboard_routes, playground_crypto_routes
from app.authentication.dependencies import get_current_username
from app.config import get_settings
from app.crypto import hashing_module, rsa_module
from app.database.models import Base, Key, User
from app.database.session import get_db
from app.key_management import key_manager, key_storage
from app.main import create_app

PREFIX = "/api/playground"
RSA_MAX = playground_crypto_routes.RSA_OAEP_MAX_BYTES


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text: str) -> bytes:
    return base64.b64decode(text)


def flip_first_byte(b64_value: str) -> str:
    data = bytearray(unb64(b64_value))
    data[0] ^= 0x01
    return b64(bytes(data))


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module", autouse=True)
def fresh_demo_keys():
    """Generate the playground and dashboard demo keys with the REAL generator.

    Other test modules swap in a small pool of pre-made key pairs; clearing the
    caches makes sure these tests see genuinely independent keys.
    """
    playground_crypto_routes._demo_rsa_keys.cache_clear()
    dashboard_routes._demo_keys.cache_clear()
    yield
    playground_crypto_routes._demo_rsa_keys.cache_clear()
    dashboard_routes._demo_keys.cache_clear()


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
    yield session
    session.close()
    engine.dispose()


@pytest.fixture
def app(db):
    application = create_app()
    application.dependency_overrides[get_db] = lambda: db
    return application


@pytest.fixture
def client(app):
    """Logged in as a test user (token checking itself is tested in test_auth.py)."""
    app.dependency_overrides[get_current_username] = lambda: "playground-tester"
    return TestClient(app)


def post(client, path: str, body: dict | None = None):
    return client.post(PREFIX + path, json=body if body is not None else None)


def ok(response) -> dict:
    assert response.status_code == 200, response.text
    return response.json()


# ---------------------------------------------------------------------------
# Every playground route needs a login
# ---------------------------------------------------------------------------

ALL_ROUTES = [
    ("post", "/aes/keygen"), ("post", "/aes/encrypt"), ("post", "/aes/decrypt"), ("post", "/hkdf"),
    ("post", "/sha256"), ("post", "/hmac"), ("post", "/hmac/verify"),
    ("get", "/rsa/public-key"), ("post", "/rsa/encrypt"), ("post", "/rsa/decrypt"),
    ("post", "/rsa/sign"), ("post", "/rsa/verify"), ("post", "/benchmark"),
]


@pytest.mark.parametrize("method, path", ALL_ROUTES)
def test_every_playground_route_needs_a_token(app, method, path):
    client = TestClient(app)   # no login
    response = getattr(client, method)(PREFIX + path, **({"json": {}} if method == "post" else {}))
    assert response.status_code == 401
    assert response.json()["error"] == "AuthenticationError"


@pytest.mark.parametrize("method, path", ALL_ROUTES)
def test_a_bad_token_is_rejected(app, method, path):
    client = TestClient(app, headers={"Authorization": "Bearer not-a-token"})
    response = getattr(client, method)(PREFIX + path, **({"json": {}} if method == "post" else {}))
    assert response.status_code == 401


# ---------------------------------------------------------------------------
# SHA-256
# ---------------------------------------------------------------------------

class TestSha256:
    def test_matches_hashlib(self, client):
        body = ok(post(client, "/sha256", {"text": "Hello, playground!"}))
        assert body["digest_hex"] == hashlib.sha256(b"Hello, playground!").hexdigest()
        assert body["digest_bytes"] == 32 and body["input_bytes"] == 18
        assert body["algorithm"] == "SHA-256"

    def test_counts_utf8_bytes(self, client):
        assert ok(post(client, "/sha256", {"text": "é"}))["input_bytes"] == 2

    def test_empty_text(self, client):
        assert ok(post(client, "/sha256", {"text": ""}))["digest_hex"] == hashlib.sha256(b"").hexdigest()

    def test_one_character_changes_about_half_the_bits(self, client):
        a = int(ok(post(client, "/sha256", {"text": "transfer 100"}))["digest_hex"], 16)
        b = int(ok(post(client, "/sha256", {"text": "transfer 900"}))["digest_hex"], 16)
        assert 64 < bin(a ^ b).count("1") < 192   # avalanche: ~128 of 256 bits

    def test_size_limit(self, client):
        assert post(client, "/sha256", {"text": "x" * 10_001}).status_code == 422

    def test_unexpected_fields_rejected(self, client):
        assert post(client, "/sha256", {"text": "a", "extra": 1}).status_code == 422


# ---------------------------------------------------------------------------
# HMAC-SHA-256
# ---------------------------------------------------------------------------

class TestHmac:
    def test_generated_key_and_correct_tag(self, client):
        body = ok(post(client, "/hmac", {"message": "pay alice 10"}))
        key = unb64(body["key"])
        assert body["key_was_generated"] and len(key) == 32
        assert unb64(body["tag"]) == std_hmac.new(key, b"pay alice 10", hashlib.sha256).digest()
        assert body["tag_bytes"] == 32

    def test_given_key_is_used(self, client):
        key = b"k" * 20
        body = ok(post(client, "/hmac", {"message": "m", "key": b64(key)}))
        assert not body["key_was_generated"]
        assert unb64(body["tag"]) == hashing_module.hmac_sha256(key, b"m")

    def test_verify_accepts_the_right_tag(self, client):
        made = ok(post(client, "/hmac", {"message": "pay alice 10"}))
        body = ok(post(client, "/hmac/verify", {"message": "pay alice 10", "key": made["key"], "tag": made["tag"]}))
        assert body["valid"] is True

    def test_wrong_key_fails(self, client):
        made = ok(post(client, "/hmac", {"message": "pay alice 10"}))
        other_key = b64(b"\x01" * 32)
        body = ok(post(client, "/hmac/verify", {"message": "pay alice 10", "key": other_key, "tag": made["tag"]}))
        assert body["valid"] is False

    def test_modified_message_fails(self, client):
        made = ok(post(client, "/hmac", {"message": "pay alice 10"}))
        body = ok(post(client, "/hmac/verify", {"message": "pay alice 90", "key": made["key"], "tag": made["tag"]}))
        assert body["valid"] is False

    def test_modified_tag_fails(self, client):
        made = ok(post(client, "/hmac", {"message": "m"}))
        tag = flip_first_byte(made["tag"])
        assert ok(post(client, "/hmac/verify", {"message": "m", "key": made["key"], "tag": tag}))["valid"] is False

    @pytest.mark.parametrize("key", [b"short", b"x" * 65])
    def test_key_size_limits(self, client, key):
        assert post(client, "/hmac", {"message": "m", "key": b64(key)}).status_code == 422

    def test_invalid_base64_rejected_without_echo(self, client):
        response = post(client, "/hmac/verify", {"message": "secret text", "key": "!!!not-b64!!!", "tag": "AA=="})
        assert response.status_code == 422
        assert "secret text" not in response.text and "!!!not-b64!!!" not in response.text


# ---------------------------------------------------------------------------
# RSA with the demo key pair
# ---------------------------------------------------------------------------

class TestRsa:
    def test_public_key_only(self, client):
        body = ok(client.get(PREFIX + "/rsa/public-key"))
        pem = body["public_key_pem"].encode("ascii")
        assert body["key_bits"] == 2048 and body["max_plaintext_bytes"] == 190
        assert body["fingerprint"] == hashing_module.fingerprint(pem)
        assert "PRIVATE" not in client.get(PREFIX + "/rsa/public-key").text

    def test_key_pair_is_generated_once(self, client):
        first = ok(client.get(PREFIX + "/rsa/public-key"))["fingerprint"]
        assert ok(client.get(PREFIX + "/rsa/public-key"))["fingerprint"] == first

    def test_encrypt_decrypt_round_trip(self, client):
        enc = ok(post(client, "/rsa/encrypt", {"plaintext": "AES key goes here"}))
        assert enc["ciphertext_bytes"] == 256 and enc["plaintext_bytes"] == 17
        dec = ok(post(client, "/rsa/decrypt", {"ciphertext": enc["ciphertext"]}))
        assert dec["plaintext"] == "AES key goes here"

    def test_oaep_is_randomised(self, client):
        a = ok(post(client, "/rsa/encrypt", {"plaintext": "same"}))["ciphertext"]
        b = ok(post(client, "/rsa/encrypt", {"plaintext": "same"}))["ciphertext"]
        assert a != b

    def test_190_bytes_is_the_limit(self, client):
        assert ok(post(client, "/rsa/encrypt", {"plaintext": "x" * RSA_MAX}))["plaintext_bytes"] == RSA_MAX
        assert post(client, "/rsa/encrypt", {"plaintext": "x" * (RSA_MAX + 1)}).status_code == 422

    def test_limit_counts_utf8_bytes(self, client):
        response = post(client, "/rsa/encrypt", {"plaintext": "é" * 96})   # 96 chars, 192 bytes
        assert response.status_code == 422
        assert "192 bytes" in response.text

    def test_tampered_ciphertext_is_rejected(self, client):
        enc = ok(post(client, "/rsa/encrypt", {"plaintext": "hello"}))
        response = post(client, "/rsa/decrypt", {"ciphertext": flip_first_byte(enc["ciphertext"])})
        assert response.status_code == 400
        assert response.json()["error"] == "DecryptionError"
        assert response.headers["Cache-Control"] == "no-store"

    def test_ciphertext_for_another_key_is_rejected(self, client):
        _, other_public = rsa_module.generate_rsa_keypair()
        foreign = b64(rsa_module.rsa_encrypt(other_public, b"hello"))
        assert post(client, "/rsa/decrypt", {"ciphertext": foreign}).status_code == 400

    def test_sign_and_verify(self, client):
        signed = ok(post(client, "/rsa/sign", {"message": "I owe Bob 10"}))
        assert signed["signature_bytes"] == 256 and signed["algorithm"] == "RSA-PSS-SHA256"
        body = ok(post(client, "/rsa/verify", {"message": "I owe Bob 10", "signature": signed["signature"]}))
        assert body["valid"] is True

    def test_signature_verifies_with_the_public_key(self, client):
        pem = ok(client.get(PREFIX + "/rsa/public-key"))["public_key_pem"].encode("ascii")
        signed = ok(post(client, "/rsa/sign", {"message": "m"}))
        assert rsa_module.rsa_verify(pem, b"m", unb64(signed["signature"]))

    def test_tampered_signature_fails(self, client):
        signed = ok(post(client, "/rsa/sign", {"message": "I owe Bob 10"}))
        tampered = flip_first_byte(signed["signature"])
        assert ok(post(client, "/rsa/verify", {"message": "I owe Bob 10", "signature": tampered}))["valid"] is False

    def test_modified_message_fails(self, client):
        signed = ok(post(client, "/rsa/sign", {"message": "I owe Bob 10"}))
        assert ok(post(client, "/rsa/verify", {"message": "I owe Bob 99", "signature": signed["signature"]}))["valid"] is False

    def test_signature_from_another_key_fails(self, client):
        other_private, _ = rsa_module.generate_rsa_keypair()
        foreign = b64(rsa_module.rsa_sign(other_private, b"m"))
        assert ok(post(client, "/rsa/verify", {"message": "m", "signature": foreign}))["valid"] is False

    def test_oversized_signature_rejected(self, client):
        assert post(client, "/rsa/verify", {"message": "m", "signature": b64(b"x" * 600)}).status_code == 422


# ---------------------------------------------------------------------------
# The demo key pair is separate from everything else
# ---------------------------------------------------------------------------

class TestDemoKeySeparation:
    def test_differs_from_user_keys_and_dashboard_demo_keys(self, client, db, monkeypatch):
        monkeypatch.setattr(key_storage, "SCRYPT_N", 2**10)
        for name in ("alice", "bob"):
            db.add(User(username=name, password_hash="not-a-real-hash"))
            db.commit()
            key_manager.create_user_keys(db, name, "Correct horse 1!")
        key_manager.rotate_keys(db, "alice", "Correct horse 1!")   # include an inactive key

        playground = ok(client.get(PREFIX + "/rsa/public-key"))["fingerprint"]

        user_fingerprints = {row.fingerprint for row in db.scalars(select(Key)).all()}
        assert len(user_fingerprints) == 3
        demo = dashboard_routes._demo_keys()
        dashboard_fingerprints = {
            hashing_module.fingerprint(demo.sender_public),
            hashing_module.fingerprint(demo.recipient_public),
        }
        assert playground not in user_fingerprints
        assert playground not in dashboard_fingerprints

    def test_never_written_to_the_database(self, client, db):
        ok(client.get(PREFIX + "/rsa/public-key"))
        ok(post(client, "/rsa/sign", {"message": "m"}))
        assert db.scalars(select(Key)).all() == []

    def test_users_cannot_sign_with_the_demo_key_by_accident(self, client, db, monkeypatch):
        """A user's own key never verifies a playground signature, and vice versa."""
        monkeypatch.setattr(key_storage, "SCRYPT_N", 2**10)
        db.add(User(username="carol", password_hash="not-a-real-hash"))
        db.commit()
        carol_public = key_manager.create_user_keys(db, "carol", "Correct horse 1!")
        signed = ok(post(client, "/rsa/sign", {"message": "m"}))
        assert not rsa_module.rsa_verify(carol_public, b"m", unb64(signed["signature"]))


# ---------------------------------------------------------------------------
# Benchmark
# ---------------------------------------------------------------------------

class TestBenchmark:
    def test_shape_and_fixed_workload(self, client):
        body = ok(post(client, "/benchmark"))
        assert "Indicative" in body["note"]
        ops = {(r["operation"], r["algorithm"], r["data_bytes"]) for r in body["results"]}
        assert ("Encrypt", "AES-256-GCM", 190) in ops and ("Decrypt", "RSA-2048-OAEP", 190) in ops
        for row in body["results"]:
            assert row["median_ms"] >= 0
            assert row["runs"] in (playground_crypto_routes.BENCH_AES_RUNS, playground_crypto_routes.BENCH_RSA_RUNS)

    def test_ratio_is_rsa_over_aes(self, client):
        body = ok(post(client, "/benchmark"))
        for c in body["comparisons"]:
            if c["aes_ms"] > 0:
                assert c["ratio"] == pytest.approx(c["rsa_ms"] / c["aes_ms"])
        decrypt = next(c for c in body["comparisons"] if c["label"].startswith("Decrypt"))
        assert decrypt["rsa_ms"] > decrypt["aes_ms"]   # RSA private-key operations are much slower

    def test_takes_no_input(self, client):
        # The workload cannot be changed by the client: any body is ignored.
        body = client.post(PREFIX + "/benchmark", json={"runs": 10**9}).json()
        assert all(r["runs"] <= playground_crypto_routes.BENCH_AES_RUNS for r in body["results"])


# ---------------------------------------------------------------------------
# Caching and secrets
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("method, path, body", [
    ("post", "/sha256", {"text": "a"}),
    ("post", "/hmac", {"message": "a"}),
    ("get", "/rsa/public-key", None),
    ("post", "/rsa/encrypt", {"plaintext": "a"}),
    ("post", "/rsa/sign", {"message": "a"}),
    ("post", "/benchmark", None),
])
def test_responses_are_never_cached(client, method, path, body):
    kwargs = {"json": body} if method == "post" and body is not None else {}
    response = getattr(client, method)(PREFIX + path, **kwargs)
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"


def test_no_private_keys_or_server_secret_in_any_response(client, db, monkeypatch):
    monkeypatch.setattr(key_storage, "SCRYPT_N", 2**10)
    db.add(User(username="dave", password_hash="not-a-real-hash"))
    db.commit()
    key_manager.create_user_keys(db, "dave", "Correct horse 1!")
    key_manager.unlock_private_key(db, "dave", "Correct horse 1!")
    try:
        dave_private = key_manager.get_private_key("dave")
        texts = [
            client.get(PREFIX + "/rsa/public-key").text,
            post(client, "/rsa/encrypt", {"plaintext": "a"}).text,
            post(client, "/rsa/sign", {"message": "a"}).text,
            post(client, "/hmac", {"message": "a"}).text,
            post(client, "/benchmark").text,
        ]
        demo_private = playground_crypto_routes._demo_private_key()
        for text in texts:
            assert "PRIVATE KEY" not in text
            assert demo_private.decode() not in text and b64(demo_private) not in text
            assert dave_private.decode() not in text
            assert get_settings().secret_key not in text
    finally:
        key_manager._unlocked.clear()
