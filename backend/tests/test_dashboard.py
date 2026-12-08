"""Tests for the security dashboard routes and the tampering demo.

The tampering demo runs the real hybrid_crypto pipeline. Its tests are skipped
until the RSA, AES and hybrid modules are merged (they are stubs before that).
"""

import pytest
from fastapi.testclient import TestClient

from app.api import dashboard_routes
from app.api.dashboard_routes import ATTACKS, CHECK_NAMES, get_current_username, run_tamper_demo
from app.crypto import aes_module, hybrid_crypto, rsa_module
from app.main import create_app
from app.security_log import EventType, security_log

CRYPTO_READY = all(
    hasattr(module, name)
    for module, name in [
        (hybrid_crypto, "encrypt_message"),
        (hybrid_crypto, "decrypt_message"),
        (rsa_module, "generate_rsa_keypair"),
        (aes_module, "aes_encrypt"),
    ]
)
needs_crypto = pytest.mark.skipif(
    not CRYPTO_READY, reason="hybrid_crypto / rsa_module / aes_module not merged yet"
)


@pytest.fixture
def app():
    application = create_app()
    application.dependency_overrides[get_current_username] = lambda: "alice"
    security_log.clear()
    yield application
    security_log.clear()


@pytest.fixture
def client(app) -> TestClient:
    return TestClient(app)


# --------------------------------------------------------------------------
# Authentication
# --------------------------------------------------------------------------

@pytest.mark.parametrize(
    "method, path",
    [("get", "/api/dashboard/stats"), ("get", "/api/dashboard/attacks"),
     ("post", "/api/dashboard/tamper-demo")],
)
def test_routes_require_a_token(method, path):
    client = TestClient(create_app())   # no dependency override
    if method == "post":
        response = client.post(path, json={"attack": "none"})
    else:
        response = client.get(path)
    assert response.status_code == 401


# --------------------------------------------------------------------------
# Stats
# --------------------------------------------------------------------------

def test_stats_shape(client):
    response = client.get("/api/dashboard/stats")
    assert response.status_code == 200
    body = response.json()
    assert set(body["database"]) == {"users", "active_keys", "messages"}
    assert set(body["events"]) == {t.value for t in EventType}
    assert body["messages_verified"] == 0
    assert body["messages_rejected"] == 0


def test_stats_counts_and_shows_only_own_events(client):
    security_log.record(EventType.MESSAGE_VERIFIED, username="alice")
    security_log.record(EventType.SIGNATURE_FAILED, username="alice")
    security_log.record(EventType.REPLAY_BLOCKED, username="bob")
    body = client.get("/api/dashboard/stats").json()

    assert body["messages_verified"] == 1
    assert body["messages_rejected"] == 2            # global counts
    assert {e["username"] for e in body["recent_events"]} == {"alice"}
    assert body["recent_events"][0]["event_type"] == "signature_failed"   # newest first


def test_stats_survive_missing_database(client, monkeypatch):
    def broken():
        raise RuntimeError("no database")

    monkeypatch.setattr(dashboard_routes.db_session, "SessionLocal", broken, raising=False)
    body = client.get("/api/dashboard/stats").json()
    assert body["database"] == {"users": None, "active_keys": None, "messages": None}


# --------------------------------------------------------------------------
# Attack list
# --------------------------------------------------------------------------

def test_attack_list(client):
    attacks = client.get("/api/dashboard/attacks").json()
    assert [a["attack"] for a in attacks] == list(ATTACKS)
    for a in attacks:
        if a["expected_error"]:
            assert a["expected_check"] == CHECK_NAMES[a["expected_error"]]


def test_every_expected_error_has_a_check_name():
    for attack in ATTACKS.values():
        assert attack.expected_error is None or attack.expected_error in CHECK_NAMES


def test_unknown_attack_is_rejected(client):
    response = client.post("/api/dashboard/tamper-demo", json={"attack": "nope"})
    assert response.status_code == 400
    assert "ciphertext" in response.json()["detail"]   # lists the valid names


# --------------------------------------------------------------------------
# Tampering demo (real crypto)
# --------------------------------------------------------------------------

@needs_crypto
@pytest.mark.parametrize("attack", list(ATTACKS))
def test_each_attack_is_caught_by_the_intended_check(attack):
    result = run_tamper_demo(attack)
    assert result.behaved_as_expected, f"{attack}: got {result.error}"
    assert result.error == ATTACKS[attack].expected_error


@needs_crypto
def test_control_message_is_accepted_and_decrypted():
    result = run_tamper_demo("none")
    assert result.accepted
    assert result.decrypted_plaintext == dashboard_routes.DEMO_PLAINTEXT
    assert result.detected_by is None


@needs_crypto
def test_tampered_field_preview_changes():
    result = run_tamper_demo("signature")
    assert result.tampered_field == "signature"
    assert result.original_value != result.tampered_value
    assert result.decrypted_plaintext is None


@needs_crypto
def test_tamper_demo_route_records_event(client):
    response = client.post("/api/dashboard/tamper-demo", json={"attack": "impersonation"})
    assert response.status_code == 200
    body = response.json()
    assert body["accepted"] is False
    assert body["detected_by"] == "RSA-PSS signature"

    events = security_log.recent(username="alice")
    assert events[0].event_type is EventType.TAMPER_DEMO
    assert "InvalidSignatureError" in events[0].detail
