"""Tests for hybrid_crypto: the full send / receive pipeline.

Run from the backend/ folder:  pytest tests/test_hybrid.py -v

Stand-ins for unfinished modules
--------------------------------
hybrid_crypto calls aes_module (Mariam Ibrahim), hashing_module and
integrity_module (Lujy). Until those are merged, this file supplies small
stand-ins that follow the interface contract.

The switch is automatic, per function: if the real function exists, the
real one is used; if not, the stand-in is. Once teammates merge their code,
these tests run against it with no edits, and catch any contract mismatch.
A warning in the pytest summary lists which stand-ins are still in use.
"""

import hashlib
import hmac
import json
import threading
import time
import warnings

import pytest
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

from app.crypto import aes_module, hashing_module, hybrid_crypto, integrity_module, rsa_module
from app.crypto.hybrid_crypto import RECEIVE_STEPS, decrypt_message, encrypt_message, verify_message
from app.crypto.rsa_module import generate_rsa_keypair, rsa_sign, rsa_verify
from app.exceptions import (
    CryptoError,
    DecryptionError,
    ExpiredMessageError,
    IntegrityError,
    InvalidSignatureError,
    KeyNotFoundError,
    ReplayError,
)
from app.schemas import Algorithms, DecryptedMessage, EncryptedMessage, b64decode, b64encode

# ===========================================================================
# Stand-ins (contract sections 4.1, 4.3, 4.4). Delete once all modules exist.
# ===========================================================================


def _fake_aes_encrypt(key: bytes, plaintext: bytes) -> tuple[bytes, bytes, bytes]:
    cipher = AES.new(key, AES.MODE_GCM, nonce=get_random_bytes(12))
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return cipher.nonce, ciphertext, tag


def _fake_aes_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    try:
        return AES.new(key, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ciphertext, tag)
    except (ValueError, KeyError) as exc:
        raise DecryptionError() from exc


def _fake_sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fake_fingerprint(public_key_pem: bytes) -> str:
    der = RSA.import_key(public_key_pem).public_key().export_key(format="DER")
    return ":".join(f"{byte:02X}" for byte in hashlib.sha256(der).digest())


def _fake_check_content_hash(message: EncryptedMessage) -> None:
    expected = hashlib.sha256(message.signing_payload()).hexdigest()
    if not hmac.compare_digest(expected, message.content_hash):
        raise IntegrityError()


class _FakeReplayGuard:
    def __init__(self, window_seconds: int = 300) -> None:
        self.window_seconds = window_seconds
        self._seen: set[str] = set()
        self._lock = threading.Lock()

    def check_and_record(self, message_id: str, timestamp: int) -> None:
        if abs(time.time() - timestamp) > self.window_seconds:
            raise ExpiredMessageError()
        with self._lock:
            if message_id in self._seen:
                raise ReplayError()
            self._seen.add(message_id)


STAND_INS = {
    (aes_module, "generate_aes_key"): lambda: get_random_bytes(32),
    (aes_module, "aes_encrypt"): _fake_aes_encrypt,
    (aes_module, "aes_decrypt"): _fake_aes_decrypt,
    (hashing_module, "sha256_hex"): _fake_sha256_hex,
    (hashing_module, "fingerprint"): _fake_fingerprint,
    (integrity_module, "check_content_hash"): _fake_check_content_hash,
    (integrity_module, "ReplayGuard"): _FakeReplayGuard,
}


@pytest.fixture(scope="module", autouse=True)
def use_stand_ins_where_needed():
    """Install a stand-in only for functions the real modules do not define yet."""
    with pytest.MonkeyPatch.context() as patch:
        missing = []
        for (module, name), stand_in in STAND_INS.items():
            if not hasattr(module, name):
                patch.setattr(module, name, stand_in, raising=False)
                missing.append(f"{module.__name__.rsplit('.', 1)[-1]}.{name}")
        if missing:
            warnings.warn("test_hybrid is using stand-ins for: " + ", ".join(missing))
        yield


# ===========================================================================
# Fixtures and helpers
# ===========================================================================


@pytest.fixture(scope="module")
def alice():
    return generate_rsa_keypair()  # (private_pem, public_pem)


@pytest.fixture(scope="module")
def bob():
    return generate_rsa_keypair()


@pytest.fixture(scope="module")
def mallory():
    """The attacker: has her own valid key pair, but not Alice's or Bob's private keys."""
    return generate_rsa_keypair()


@pytest.fixture
def guard():
    """A fresh replay guard (real one if Lujy's module is merged)."""
    return integrity_module.ReplayGuard(window_seconds=300)


@pytest.fixture
def message(alice, bob):
    """A genuine message from Alice to Bob."""
    return encrypt_message("Meet at 5pm", "alice", "bob", alice[0], bob[1])


def receive(msg, bob, alice, guard=None):
    """Bob receives msg, believing it comes from Alice."""
    return decrypt_message(msg, bob[0], alice[1], guard or integrity_module.ReplayGuard())


def rehash(msg: EncryptedMessage) -> EncryptedMessage:
    """Recompute content_hash: an attacker can do this, since SHA-256 needs no key."""
    return msg.model_copy(update={"content_hash": hashlib.sha256(msg.signing_payload()).hexdigest()})


def resign(msg: EncryptedMessage, private_key_pem: bytes) -> EncryptedMessage:
    """Recompute hash AND signature with the given private key."""
    msg = rehash(msg)
    signature = rsa_sign(private_key_pem, msg.signing_payload())
    return msg.model_copy(update={"signature": b64encode(signature)})


def flip_b64(value: str) -> str:
    """Flip one bit inside a base64 field."""
    raw = bytearray(b64decode(value))
    raw[0] ^= 0x01
    return b64encode(bytes(raw))


def assert_rejected_by(expected: type, msg, bob, alice, guard=None):
    """The message must be rejected by EXACTLY this check (not a parent or child class).

    Checking the exact type proves which pipeline step caught the attack.
    """
    with pytest.raises(CryptoError) as caught:
        receive(msg, bob, alice, guard)
    assert caught.type is expected, f"expected {expected.__name__}, got {caught.type.__name__}"


# ===========================================================================
# Sending
# ===========================================================================


class TestEncryptMessage:
    def test_builds_a_complete_message(self, message):
        assert isinstance(message, EncryptedMessage)
        assert (message.sender, message.recipient) == ("alice", "bob")
        assert message.version == 2   # v2: carries the sender's key copy
        assert message.algorithms == Algorithms()

    def test_field_sizes_match_the_algorithms(self, message):
        assert len(b64decode(message.encrypted_key)) == 256  # RSA-2048 output
        assert len(b64decode(message.nonce)) == 12           # GCM nonce
        assert len(b64decode(message.tag)) == 16             # GCM tag
        assert len(b64decode(message.signature)) == 256      # RSA-2048 signature
        assert len(message.content_hash) == 64               # SHA-256 hex

    def test_ciphertext_hides_the_plaintext(self, message):
        assert b"Meet at 5pm" not in b64decode(message.ciphertext)
        assert "Meet at 5pm" not in message.model_dump_json()

    def test_content_hash_covers_the_signing_payload(self, message):
        assert message.content_hash == hashlib.sha256(message.signing_payload()).hexdigest()

    def test_signature_is_alices(self, message, alice, mallory):
        signature = b64decode(message.signature)
        assert rsa_verify(alice[1], message.signing_payload(), signature)
        assert not rsa_verify(mallory[1], message.signing_payload(), signature)

    def test_session_key_is_32_bytes_and_only_bob_can_open_it(self, message, bob):
        session_key = rsa_module.rsa_decrypt(bob[0], b64decode(message.encrypted_key))
        assert len(session_key) == 32

    def test_same_text_twice_gives_unrelated_messages(self, alice, bob):
        m1 = encrypt_message("same", "alice", "bob", alice[0], bob[1])
        m2 = encrypt_message("same", "alice", "bob", alice[0], bob[1])
        assert m1.message_id != m2.message_id
        assert m1.encrypted_key != m2.encrypted_key  # fresh session key each time
        assert m1.nonce != m2.nonce
        assert m1.ciphertext != m2.ciphertext

    def test_timestamp_is_now(self, message):
        assert abs(message.timestamp - time.time()) < 5


# ===========================================================================
# Receiving: genuine messages
# ===========================================================================


class TestDecryptMessage:
    def test_roundtrip(self, message, alice, bob):
        result = receive(message, bob, alice)
        assert isinstance(result, DecryptedMessage)
        assert result.plaintext == "Meet at 5pm"
        assert (result.sender, result.recipient) == ("alice", "bob")
        assert result.message_id == message.message_id
        assert result.content_hash == message.content_hash
        assert result.signature_valid is True

    def test_sender_fingerprint_identifies_alice(self, message, alice, bob):
        fingerprint = receive(message, bob, alice).sender_fingerprint
        assert fingerprint == hashing_module.fingerprint(alice[1])
        assert len(fingerprint.split(":")) == 32

    @pytest.mark.parametrize(
        "text",
        ["", "a", "Hello Bob 👋", "مرحبا يا بوب", "x" * 100_000],
        ids=["empty", "one-char", "emoji", "arabic", "100KB"],
    )
    def test_any_text_survives(self, text, alice, bob):
        # Hybrid encryption has no size limit: RSA only carries the 32-byte key.
        msg = encrypt_message(text, "alice", "bob", alice[0], bob[1])
        assert receive(msg, bob, alice).plaintext == text

    def test_survives_json_transport(self, message, alice, bob):
        # What actually happens: the message travels as JSON and is parsed back.
        parsed = EncryptedMessage.model_validate_json(message.model_dump_json())
        assert receive(parsed, bob, alice).plaintext == "Meet at 5pm"


# ===========================================================================
# Receiving: attacks. Each must be caught by the intended step.
# ===========================================================================

TAMPERS = {
    "sender": lambda m: {"sender": "mallory"},
    "recipient": lambda m: {"recipient": "eve"},
    "timestamp": lambda m: {"timestamp": m.timestamp + 1},
    "message_id": lambda m: {"message_id": "00000000-0000-0000-0000-000000000000"},
    "ciphertext": lambda m: {"ciphertext": flip_b64(m.ciphertext)},
    "nonce": lambda m: {"nonce": flip_b64(m.nonce)},
    "tag": lambda m: {"tag": flip_b64(m.tag)},
    "encrypted_key": lambda m: {"encrypted_key": flip_b64(m.encrypted_key)},
    "encrypted_key_sender": lambda m: {"encrypted_key_sender": flip_b64(m.encrypted_key_sender)},
}


class TestTampering:
    @pytest.mark.parametrize("field", TAMPERS)
    def test_changed_field_is_caught_by_hash(self, field, message, alice, bob):
        # Naive attacker: changes a field and leaves the hash alone.
        tampered = message.model_copy(update=TAMPERS[field](message))
        assert_rejected_by(IntegrityError, tampered, bob, alice)

    @pytest.mark.parametrize("field", TAMPERS)
    def test_changed_field_with_new_hash_is_caught_by_signature(self, field, message, alice, bob):
        # Smarter attacker: also recomputes the hash. Only the signature stops this.
        tampered = rehash(message.model_copy(update=TAMPERS[field](message)))
        assert_rejected_by(InvalidSignatureError, tampered, bob, alice)

    def test_changed_content_hash(self, message, alice, bob):
        tampered = message.model_copy(update={"content_hash": "0" * 64})
        assert_rejected_by(IntegrityError, tampered, bob, alice)

    def test_changed_signature(self, message, alice, bob):
        tampered = message.model_copy(update={"signature": flip_b64(message.signature)})
        assert_rejected_by(InvalidSignatureError, tampered, bob, alice)


class TestImpersonation:
    def test_mallory_cannot_send_as_alice(self, mallory, alice, bob):
        forged = encrypt_message("Send me your password", "alice", "bob", mallory[0], bob[1])
        assert_rejected_by(InvalidSignatureError, forged, bob, alice)

    def test_verifying_with_the_wrong_public_key_fails(self, message, mallory, bob):
        # Bob looks up the wrong sender key: the signature must not match.
        assert_rejected_by(InvalidSignatureError, message, bob, mallory)


class TestConfidentiality:
    def test_only_the_recipient_can_decrypt(self, message, alice, mallory):
        # Mallory intercepts Bob's message: valid signature, but not her key.
        with pytest.raises(DecryptionError):
            decrypt_message(message, mallory[0], alice[1], integrity_module.ReplayGuard())


class TestReplay:
    def test_same_message_twice_is_rejected(self, message, alice, bob, guard):
        receive(message, bob, alice, guard)
        assert_rejected_by(ReplayError, message, bob, alice, guard)

    def test_old_message_is_rejected(self, message, alice, bob):
        # Genuinely signed by Alice, but 10 minutes old.
        old = resign(message.model_copy(update={"timestamp": int(time.time()) - 600}), alice[0])
        assert_rejected_by(ExpiredMessageError, old, bob, alice)

    def test_message_from_the_future_is_rejected(self, message, alice, bob):
        future = resign(message.model_copy(update={"timestamp": int(time.time()) + 600}), alice[0])
        assert_rejected_by(ExpiredMessageError, future, bob, alice)

    def test_forged_copy_cannot_burn_the_real_message_id(self, message, alice, bob, mallory, guard):
        # Mallory sends a forgery reusing the real message's ID before it arrives.
        # It must fail the signature check WITHOUT recording the ID, so the
        # genuine message is still accepted afterwards.
        forgery = resign(message.model_copy(update={"ciphertext": flip_b64(message.ciphertext)}), mallory[0])
        assert_rejected_by(InvalidSignatureError, forgery, bob, alice, guard)
        assert receive(message, bob, alice, guard).plaintext == "Meet at 5pm"


class TestDowngrade:
    def test_weaker_algorithm_is_rejected(self, message, alice, bob):
        weaker = Algorithms(symmetric="DES-CBC")
        assert_rejected_by(CryptoError, resign(message.model_copy(update={"algorithms": weaker}), alice[0]), bob, alice)

    def test_unknown_version_is_rejected(self, message, alice, bob):
        assert_rejected_by(CryptoError, resign(message.model_copy(update={"version": 3}), alice[0]), bob, alice)


class TestVerifyBeforeDecrypt:
    def test_no_decryption_happens_for_a_forged_message(self, message, alice, bob, monkeypatch):
        # Spy: fail loudly if hybrid_crypto tries to decrypt anything.
        def must_not_be_called(*args, **kwargs):
            raise AssertionError("decryption ran before verification")

        monkeypatch.setattr(hybrid_crypto.rsa_module, "rsa_decrypt", must_not_be_called)
        monkeypatch.setattr(hybrid_crypto.aes_module, "aes_decrypt", must_not_be_called)

        forged = rehash(message.model_copy(update={"sender": "mallory"}))
        assert_rejected_by(InvalidSignatureError, forged, bob, alice)


class TestVerifyMessage:
    """verify_message() runs steps 0-3 with only the sender's PUBLIC key (used by the
    message details panel, so the sender can check their own sent message)."""

    def test_genuine_message_verifies_without_any_private_key(self, message, alice, guard):
        assert verify_message(message, alice[1], guard) is None

    def test_forgery_is_rejected(self, message, mallory, guard):
        with pytest.raises(InvalidSignatureError):
            verify_message(message, mallory[1], guard)

    def test_decrypts_nothing(self, message, alice, guard, monkeypatch):
        def must_not_be_called(*args, **kwargs):
            raise AssertionError("verify_message must not decrypt")

        monkeypatch.setattr(hybrid_crypto.rsa_module, "rsa_decrypt", must_not_be_called)
        monkeypatch.setattr(hybrid_crypto.aes_module, "aes_decrypt", must_not_be_called)
        verify_message(message, alice[1], guard)


class TestFailedStepIsNamed:
    """Each rejection carries the name of the pipeline step that raised it (exc.step),
    without changing the error type or message."""

    def test_steps_are_listed_in_pipeline_order(self):
        assert RECEIVE_STEPS == ("protocol", "content_hash", "signature", "freshness", "session_key", "body")

    @pytest.mark.parametrize(
        ("make_attack", "expected_step"),
        [
            (lambda m, a, b, x: resign(m.model_copy(update={"version": 3}), a[0]), "protocol"),
            (lambda m, a, b, x: m.model_copy(update={"sender": "mallory"}), "content_hash"),
            (lambda m, a, b, x: rehash(m.model_copy(update={"sender": "mallory"})), "signature"),
            (lambda m, a, b, x: resign(m.model_copy(update={"timestamp": int(time.time()) - 600}), a[0]), "freshness"),
            (lambda m, a, b, x: resign(m.model_copy(update={
                "encrypted_key": b64encode(rsa_module.rsa_encrypt(x[1], b"k" * 32))}), a[0]), "session_key"),
            (lambda m, a, b, x: resign(m.model_copy(update={"tag": flip_b64(m.tag)}), a[0]), "body"),
        ],
        ids=["protocol", "content_hash", "signature", "freshness", "session_key", "body"],
    )
    def test_each_step_names_itself(self, make_attack, expected_step, message, alice, bob, mallory):
        attacked = make_attack(message, alice, bob, mallory)
        with pytest.raises(CryptoError) as caught:
            receive(attacked, bob, alice)
        assert caught.value.step == expected_step

    def test_step_does_not_change_the_generic_message(self, message, alice, bob, mallory):
        # Wrong session key (step 4) and bad tag (step 5) still look identical to the caller.
        wrong_key = resign(message.model_copy(update={
            "encrypted_key": b64encode(rsa_module.rsa_encrypt(mallory[1], b"k" * 32))}), alice[0])
        bad_tag = resign(message.model_copy(update={"tag": flip_b64(message.tag)}), alice[0])
        with pytest.raises(DecryptionError) as first:
            receive(wrong_key, bob, alice)
        with pytest.raises(DecryptionError) as second:
            receive(bad_tag, bob, alice)
        assert str(first.value) == str(second.value)


# ===========================================================================
# Encrypt to self (protocol v2) and old v1 messages
# ===========================================================================


def as_v1(msg: EncryptedMessage, sender_private_key_pem: bytes) -> EncryptedMessage:
    """A genuine v1 message, as stored before encrypt-to-self: no sender copy, signed by the sender."""
    return resign(msg.model_copy(update={"version": 1, "encrypted_key_sender": None}), sender_private_key_pem)


class TestEncryptToSelf:
    def test_both_copies_wrap_the_same_session_key(self, message, alice, bob):
        for_bob = rsa_module.rsa_decrypt(bob[0], b64decode(message.encrypted_key))
        for_alice = rsa_module.rsa_decrypt(alice[0], b64decode(message.encrypted_key_sender))
        assert for_bob == for_alice and len(for_bob) == 32
        assert message.encrypted_key != message.encrypted_key_sender   # two separate RSA-OAEP wraps

    def test_sender_opens_her_own_message(self, message, alice, guard):
        result = decrypt_message(message, alice[0], alice[1], guard, key_copy="sender")
        assert result.plaintext == "Meet at 5pm"
        assert result.key_copy == "sender"
        assert result.sender_fingerprint == hashing_module.fingerprint(alice[1])

    def test_recipient_result_says_recipient_copy(self, message, alice, bob):
        assert receive(message, bob, alice).key_copy == "recipient"

    def test_each_reader_needs_their_own_copy(self, message, alice, bob):
        # Alice's key does not open Bob's copy, and Bob's key does not open Alice's.
        with pytest.raises(DecryptionError) as alice_wrong:
            decrypt_message(message, alice[0], alice[1], integrity_module.ReplayGuard())
        with pytest.raises(DecryptionError) as bob_wrong:
            decrypt_message(message, bob[0], alice[1], integrity_module.ReplayGuard(), key_copy="sender")
        assert alice_wrong.value.step == bob_wrong.value.step == "session_key"

    @pytest.mark.parametrize("key_copy", ["recipient", "sender"])
    def test_third_party_opens_neither_copy(self, message, alice, mallory, key_copy):
        with pytest.raises(DecryptionError):
            decrypt_message(message, mallory[0], alice[1], integrity_module.ReplayGuard(), key_copy=key_copy)

    @pytest.mark.parametrize("key_copy", ["recipient", "sender"])
    def test_removed_sender_copy_is_rejected(self, message, alice, bob, key_copy):
        # Rejected for both readers, and NOT mistaken for an old v1 message: even
        # recomputing the hash and re-signing with Alice's own key does not help,
        # because a v2 message without the sender copy is malformed (step 0).
        private = alice[0] if key_copy == "sender" else bob[0]
        stripped = message.model_copy(update={"encrypted_key_sender": None})
        for attempt in (stripped, rehash(stripped), resign(stripped, alice[0])):
            with pytest.raises(CryptoError) as caught:
                decrypt_message(attempt, private, alice[1], integrity_module.ReplayGuard(), key_copy=key_copy)
            assert caught.type is CryptoError and caught.value.step == "protocol"

    def test_swapped_sender_copy_is_rejected(self, message, alice, bob, mallory):
        # Replace the sender copy with one wrapped for Mallory and recompute the hash.
        swapped = rehash(message.model_copy(update={
            "encrypted_key_sender": b64encode(rsa_module.rsa_encrypt(mallory[1], b"k" * 32))}))
        assert_rejected_by(InvalidSignatureError, swapped, bob, alice)

    def test_sender_copy_is_in_the_signed_payload(self, message):
        assert message.encrypted_key_sender.encode() in message.signing_payload()


class TestVersion1Messages:
    """Messages stored before encrypt-to-self (v1) must keep working."""

    def test_v1_payload_is_byte_identical_to_the_old_format(self, message, alice):
        old = as_v1(message, alice[0])
        old_style = old.model_dump(exclude={"content_hash", "signature", "encrypted_key_sender"})
        expected = json.dumps(old_style, sort_keys=True, separators=(",", ":")).encode()
        assert old.signing_payload() == expected
        assert b"encrypted_key_sender" not in old.signing_payload()

    def test_v1_opens_for_the_recipient(self, message, alice, bob):
        result = receive(as_v1(message, alice[0]), bob, alice)
        assert result.plaintext == "Meet at 5pm" and result.key_copy == "recipient"

    def test_v1_has_no_copy_for_the_sender(self, message, alice, guard):
        with pytest.raises(KeyNotFoundError):
            decrypt_message(as_v1(message, alice[0]), alice[0], alice[1], guard, key_copy="sender")
        assert guard.seen_count() == 0   # nothing was verified or recorded

    def test_v1_with_a_sender_copy_is_rejected(self, message, alice, bob):
        mixed = resign(message.model_copy(update={"version": 1}), alice[0])
        assert_rejected_by(CryptoError, mixed, bob, alice)

    def test_survives_json_round_trip_without_the_field(self, message, alice, bob):
        stored = as_v1(message, alice[0]).model_dump_json(exclude={"encrypted_key_sender"})
        parsed = EncryptedMessage.model_validate_json(stored)
        assert parsed.encrypted_key_sender is None
        assert receive(parsed, bob, alice).plaintext == "Meet at 5pm"
