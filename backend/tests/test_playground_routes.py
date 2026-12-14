"""Tests for the Crypto playground API (app/api/playground_routes.py).

Owner: Mariam Ibrahim.

Run from the backend directory:
    python -m pytest tests/test_playground_routes.py -v

Uses FastAPI's TestClient, so no server needs to be running.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.authentication.dependencies import get_current_username
from app.config import Settings
from app.crypto.aes_module import aes_decrypt, derive_key
from app.main import create_app
from app.schemas import b64decode, b64encode

KEYGEN = "/api/playground/aes/keygen"
ENCRYPT = "/api/playground/aes/encrypt"
DECRYPT = "/api/playground/aes/decrypt"
HKDF = "/api/playground/hkdf"


@pytest.fixture(scope="module")
def client():
    """One app instance for all tests in this file, logged in as a test user.

    The playground routes need a login token; token checking itself is tested
    in test_auth.py, and the 401 without a token in test_playground_crypto_routes.py.
    """
    app = create_app(Settings(app_env="test"))
    app.dependency_overrides[get_current_username] = lambda: "playground-tester"
    with TestClient(app) as test_client:
        yield test_client


def _encrypt(client, plaintext="Hello, playground!", **extra):
    response = client.post(ENCRYPT, json={"plaintext": plaintext, **extra})
    assert response.status_code == 200, response.text
    return response.json()


def _decrypt_body(encrypted):
    return {field: encrypted[field] for field in ("key", "nonce", "ciphertext", "tag")}


def _flip_first_bit(b64_value: str) -> str:
    data = bytearray(b64decode(b64_value))
    data[0] ^= 1
    return b64encode(bytes(data))


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def test_router_is_registered(client):
    health = client.get("/api/health").json()
    assert "playground_routes" in health["routes"]


# ---------------------------------------------------------------------------
# Keygen
# ---------------------------------------------------------------------------

def test_keygen_returns_32_byte_key(client):
    response = client.post(KEYGEN)
    assert response.status_code == 200
    body = response.json()
    assert body["algorithm"] == "AES-256-GCM"
    assert body["key_bytes"] == 32
    assert len(b64decode(body["key"])) == 32


def test_keygen_keys_are_unique(client):
    keys = {client.post(KEYGEN).json()["key"] for _ in range(20)}
    assert len(keys) == 20


def test_keygen_key_works_with_encrypt_and_decrypt(client):
    key = client.post(KEYGEN).json()["key"]
    encrypted = _encrypt(client, "with generated key", key=key)
    assert encrypted["key"] == key
    assert client.post(DECRYPT, json=_decrypt_body(encrypted)).json()["plaintext"] == "with generated key"


def test_old_unprefixed_paths_are_gone(client):
    assert client.post("/api/playground/encrypt", json={"plaintext": "x"}).status_code == 404


# ---------------------------------------------------------------------------
# Encrypt
# ---------------------------------------------------------------------------

def test_encrypt_returns_expected_fields_and_sizes(client):
    result = _encrypt(client, "secret text")

    assert result["algorithm"] == "AES-256-GCM"
    assert result["key_was_generated"] is True
    assert len(b64decode(result["key"])) == 32
    assert len(b64decode(result["nonce"])) == 12
    assert len(b64decode(result["tag"])) == 16
    assert result["plaintext_bytes"] == result["ciphertext_bytes"] == len(b"secret text")


def test_encrypt_output_decrypts_with_aes_module(client):
    """The API really uses AES-256-GCM: its output decrypts with aes_module."""
    result = _encrypt(client, "check with the module")
    plaintext = aes_decrypt(*(b64decode(result[f]) for f in ("key", "nonce", "ciphertext", "tag")))
    assert plaintext == b"check with the module"


def test_utf8_byte_count(client):
    result = _encrypt(client, "مرحبا 🔐")
    assert result["plaintext_bytes"] == len("مرحبا 🔐".encode("utf-8"))


def test_empty_plaintext_allowed(client):
    result = _encrypt(client, "")
    assert result["ciphertext"] == ""
    assert client.post(DECRYPT, json=_decrypt_body(result)).json()["plaintext"] == ""


def test_new_key_each_time_without_key(client):
    assert _encrypt(client)["key"] != _encrypt(client)["key"]


def test_same_key_still_gives_new_nonce_and_ciphertext(client):
    """The demo the page shows: same key + same text -> different output."""
    first = _encrypt(client, "same text")
    second = _encrypt(client, "same text", key=first["key"])

    assert second["key_was_generated"] is False
    assert second["key"] == first["key"]
    assert second["nonce"] != first["nonce"]
    assert second["ciphertext"] != first["ciphertext"]


@pytest.mark.parametrize("bad_key", ["not base64!!", b64encode(b"k" * 16), b64encode(b"k" * 33)])
def test_encrypt_rejects_bad_key(client, bad_key):
    response = client.post(ENCRYPT, json={"plaintext": "x", "key": bad_key})
    assert response.status_code == 422


def test_encrypt_rejects_oversized_plaintext(client):
    response = client.post(ENCRYPT, json={"plaintext": "a" * 10_001})
    assert response.status_code == 422


def test_encrypt_requires_plaintext(client):
    assert client.post(ENCRYPT, json={}).status_code == 422


# ---------------------------------------------------------------------------
# Decrypt
# ---------------------------------------------------------------------------

def test_round_trip(client):
    encrypted = _encrypt(client, "round trip ✓")
    response = client.post(DECRYPT, json=_decrypt_body(encrypted))

    assert response.status_code == 200
    body = response.json()
    assert body["plaintext"] == "round trip ✓"
    assert body["tag_verified"] is True
    assert b64decode(body["plaintext_b64"]) == "round trip ✓".encode("utf-8")


@pytest.mark.parametrize("field", ["key", "nonce", "ciphertext", "tag"])
def test_tampering_any_field_is_rejected(client, field):
    """Change one bit of any field -> HTTP 400 DecryptionError, no plaintext."""
    body = _decrypt_body(_encrypt(client, "do not change me"))
    body[field] = _flip_first_bit(body[field])

    response = client.post(DECRYPT, json=body)

    assert response.status_code == 400
    assert response.json()["error"] == "DecryptionError"
    assert "do not change me" not in response.text


@pytest.mark.parametrize("field, size", [("nonce", 8), ("tag", 12), ("key", 16)])
def test_wrong_sizes_rejected_as_decryption_error(client, field, size):
    body = _decrypt_body(_encrypt(client))
    body[field] = b64encode(b"x" * size)

    response = client.post(DECRYPT, json=body)

    assert response.status_code == 400
    assert response.json()["error"] == "DecryptionError"


def test_decrypt_rejects_non_base64(client):
    body = _decrypt_body(_encrypt(client))
    body["ciphertext"] = "not base64!!"
    assert client.post(DECRYPT, json=body).status_code == 422


def test_decrypt_requires_all_fields(client):
    body = _decrypt_body(_encrypt(client))
    del body["tag"]
    assert client.post(DECRYPT, json=body).status_code == 422


# ---------------------------------------------------------------------------
# HKDF
# ---------------------------------------------------------------------------

def test_hkdf_default_labels_give_different_keys(client):
    response = client.post(HKDF, json={})
    assert response.status_code == 200
    body = response.json()

    assert body["algorithm"] == "HKDF-SHA-256"
    assert body["secret_was_generated"] is True
    assert [k["label"] for k in body["keys"]] == ["securesuite/v1/aes", "securesuite/v1/hmac"]
    assert body["keys"][0]["key"] != body["keys"][1]["key"]


def test_hkdf_matches_aes_module(client):
    secret = b"s" * 32
    body = client.post(HKDF, json={"secret": b64encode(secret), "labels": ["demo"],
                                     "salt": b64encode(b"salt")}).json()

    assert body["secret_was_generated"] is False
    assert b64decode(body["keys"][0]["key"]) == derive_key(secret, b"demo", salt=b"salt")


def test_hkdf_is_deterministic_for_same_secret(client):
    request = {
        "secret": b64encode(b"s" * 32),
        "labels": ["a", "b"],
    }

    first = client.post(HKDF, json=request)
    second = client.post(HKDF, json=request)

    assert first.status_code == 200
    assert second.status_code == 200

    first_body = first.json()
    second_body = second.json()

    assert first_body["keys"] == second_body["keys"]
    assert first_body["secret"] == second_body["secret"]


def test_hkdf_custom_length(client):
    body = client.post(HKDF, json={"labels": ["x"], "length": 16}).json()
    assert len(b64decode(body["keys"][0]["key"])) == 16


@pytest.mark.parametrize("request_body", [
    {"secret": b64encode(b"short")},                  # under 16 bytes
    {"secret": "not base64!!"},
    {"salt": "not base64!!"},
    {"labels": []},
    {"labels": ["same", "same"]},
    {"labels": [""]},
    {"labels": ["x" * 65]},
    {"labels": [f"l{i}" for i in range(6)]},          # more than 5
    {"length": 0},
    {"length": 65},
])
def test_hkdf_rejects_invalid_input(client, request_body):
    assert client.post(HKDF, json=request_body).status_code == 422

# ---------------------------------------------------------------------------
# Response security and execution time
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("endpoint, payload", [
    (KEYGEN, None),
    (ENCRYPT, {"plaintext": "demo"}),
    (HKDF, {}),
])
def test_sensitive_responses_are_not_cached(client, endpoint, payload):
    response = client.post(endpoint, json=payload)

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("endpoint, payload", [
    (KEYGEN, None),
    (ENCRYPT, {"plaintext": "demo"}),
    (HKDF, {}),
])
def test_execution_time_is_reported(client, endpoint, payload):
    response = client.post(endpoint, json=payload)

    assert response.status_code == 200
    assert response.json()["execution_time_ms"] >= 0


def test_decrypt_response_security(client):
    encrypted = _encrypt(client, "demo")
    response = client.post(DECRYPT, json=_decrypt_body(encrypted))

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["execution_time_ms"] >= 0


def test_failed_decryption_is_not_cached(client):
    body = _decrypt_body(_encrypt(client))
    body["tag"] = _flip_first_bit(body["tag"])

    response = client.post(DECRYPT, json=body)

    assert response.status_code == 400
    assert response.headers["cache-control"] == "no-store"


def test_validation_error_does_not_expose_key(client):
    invalid_key = "sensitive-invalid-demo-key"

    response = client.post(
        ENCRYPT,
        json={"plaintext": "demo", "key": invalid_key},
    )

    assert response.status_code == 422
    assert invalid_key not in response.text
    assert response.headers["cache-control"] == "no-store"

    for error in response.json()["detail"]:
        assert "input" not in error
        assert "ctx" not in error


def test_unexpected_fields_are_rejected(client):
    response = client.post(
        ENCRYPT,
        json={"plaintext": "demo", "unexpected": True},
    )

    assert response.status_code == 422


# ---------------------------------------------------------------------------
# Additional input limits
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("request_body", [
    {"secret": b64encode(b"s" * 1025)},
    {"salt": b64encode(b"s" * 1025)},
    {"labels": ["   "]},
    {"length": True},
    {"length": 1.5},
])
def test_hkdf_additional_validation(client, request_body):
    response = client.post(HKDF, json=request_body)

    assert response.status_code == 422


def test_oversized_ciphertext_is_rejected(client):
    body = _decrypt_body(_encrypt(client))
    body["ciphertext"] = b64encode(b"x" * 40001)

    response = client.post(DECRYPT, json=body)

    assert response.status_code == 422


# ---------------------------------------------------------------------------
# Additional HKDF behavior
# ---------------------------------------------------------------------------

def test_hkdf_different_salts_produce_different_keys(client):
    request = {
        "secret": b64encode(b"s" * 32),
        "labels": ["demo"],
        "salt": b64encode(b"salt-one"),
    }

    first = client.post(HKDF, json=request)
    request["salt"] = b64encode(b"salt-two")
    second = client.post(HKDF, json=request)

    assert first.status_code == 200
    assert second.status_code == 200

    assert first.json()["keys"][0]["key"] != second.json()["keys"][0]["key"]


@pytest.mark.parametrize("length", [1, 32, 64])
def test_hkdf_output_length_boundaries(client, length):
    response = client.post(
        HKDF,
        json={"labels": ["demo"], "length": length},
    )

    assert response.status_code == 200
    assert response.json()["key_bytes"] == length
    assert len(b64decode(response.json()["keys"][0]["key"])) == length
