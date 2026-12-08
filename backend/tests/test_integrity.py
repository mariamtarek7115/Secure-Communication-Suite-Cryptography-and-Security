"""Tests for the integrity module: content hash checks, tampering and replay protection."""

import threading

import pytest

from app.crypto.hashing_module import sha256_hex
from app.crypto.integrity_module import ReplayGuard, check_content_hash
from app.exceptions import (
    CryptoError,
    ExpiredMessageError,
    IntegrityError,
    ReplayError,
)
from app.schemas import EncryptedMessage, b64decode, b64encode

NOW = 1_800_000_000


class FakeClock:
    """Controllable clock so tests never depend on real time."""

    def __init__(self, now: float = NOW) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def make_message(**overrides) -> EncryptedMessage:
    """Build a message with a correct content_hash.

    The encrypted fields are random-looking placeholders: these tests only
    exercise the hash check, not real encryption (that is hybrid_crypto's job).
    """
    fields = dict(
        sender="alice",
        recipient="bob",
        timestamp=NOW,
        encrypted_key=b64encode(b"\x01" * 256),
        nonce=b64encode(b"\x02" * 12),
        ciphertext=b64encode(b"secret message body"),
        tag=b64encode(b"\x03" * 16),
        content_hash="",
        signature=b64encode(b"\x04" * 256),
    )
    fields.update(overrides)
    msg = EncryptedMessage(**fields)
    return msg.model_copy(update={"content_hash": sha256_hex(msg.signing_payload())})


def flip_first_byte(b64_text: str) -> str:
    raw = bytearray(b64decode(b64_text))
    raw[0] ^= 0x01
    return b64encode(bytes(raw))


# --------------------------------------------------------------------------
# check_content_hash and tampering
# --------------------------------------------------------------------------

def test_untouched_message_passes():
    check_content_hash(make_message())  # does not raise


@pytest.mark.parametrize("field", ["encrypted_key", "nonce", "ciphertext", "tag"])
def test_one_byte_change_in_encrypted_field_is_rejected(field):
    msg = make_message()
    tampered = msg.model_copy(update={field: flip_first_byte(getattr(msg, field))})
    with pytest.raises(IntegrityError):
        check_content_hash(tampered)


@pytest.mark.parametrize(
    "field, value",
    [("sender", "mallory"), ("recipient", "eve"), ("timestamp", NOW + 1), ("message_id", "x")],
)
def test_header_change_is_rejected(field, value):
    tampered = make_message().model_copy(update={field: value})
    with pytest.raises(IntegrityError):
        check_content_hash(tampered)


def test_tampered_content_hash_is_rejected():
    msg = make_message()
    bad_hash = ("0" if msg.content_hash[0] != "0" else "1") + msg.content_hash[1:]
    with pytest.raises(IntegrityError):
        check_content_hash(msg.model_copy(update={"content_hash": bad_hash}))


def test_signature_is_not_part_of_the_hash():
    # The signature covers the same payload, so it cannot be inside it.
    msg = make_message()
    check_content_hash(msg.model_copy(update={"signature": b64encode(b"\x05" * 256)}))


def test_integrity_error_is_a_crypto_error():
    assert issubclass(IntegrityError, CryptoError)


# --------------------------------------------------------------------------
# ReplayGuard
# --------------------------------------------------------------------------

def test_first_message_is_accepted():
    guard = ReplayGuard(clock=FakeClock())
    guard.check_and_record("m1", NOW)
    assert guard.seen_count() == 1


def test_replayed_message_is_rejected():
    guard = ReplayGuard(clock=FakeClock())
    guard.check_and_record("m1", NOW)
    with pytest.raises(ReplayError):
        guard.check_and_record("m1", NOW)


def test_different_ids_are_independent():
    guard = ReplayGuard(clock=FakeClock())
    guard.check_and_record("m1", NOW)
    guard.check_and_record("m2", NOW)


@pytest.mark.parametrize("offset", [-301, 301, -10_000])
def test_timestamp_outside_window_is_rejected(offset):
    guard = ReplayGuard(window_seconds=300, clock=FakeClock())
    with pytest.raises(ExpiredMessageError):
        guard.check_and_record("m1", NOW + offset)
    assert guard.seen_count() == 0  # rejected messages are not recorded


@pytest.mark.parametrize("offset", [-300, 300, 0])
def test_timestamp_at_window_edge_is_accepted(offset):
    guard = ReplayGuard(window_seconds=300, clock=FakeClock())
    guard.check_and_record("m1", NOW + offset)


def test_expired_error_is_a_replay_error():
    # Callers that catch ReplayError also catch expired messages.
    assert issubclass(ExpiredMessageError, ReplayError)


def test_replay_after_window_is_still_rejected_and_id_is_forgotten():
    clock = FakeClock()
    guard = ReplayGuard(window_seconds=300, clock=clock)
    guard.check_and_record("old", NOW)

    clock.now = NOW + 301
    with pytest.raises(ExpiredMessageError):
        guard.check_and_record("old", NOW)  # blocked by the timestamp rule

    guard.check_and_record("new", NOW + 301)  # triggers cleanup
    assert guard.seen_count() == 1  # "old" was forgotten, memory stays bounded


def test_invalid_window_is_rejected():
    with pytest.raises(ValueError):
        ReplayGuard(window_seconds=0)


def test_default_clock_accepts_current_time():
    import time

    ReplayGuard().check_and_record("live", int(time.time()))


def test_concurrent_replays_accept_exactly_one():
    guard = ReplayGuard(clock=FakeClock())
    accepted, rejected = [], []
    barrier = threading.Barrier(20)

    def attempt():
        barrier.wait()
        try:
            guard.check_and_record("same-id", NOW)
            accepted.append(1)
        except ReplayError:
            rejected.append(1)

    threads = [threading.Thread(target=attempt) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(accepted) == 1
    assert len(rejected) == 19
