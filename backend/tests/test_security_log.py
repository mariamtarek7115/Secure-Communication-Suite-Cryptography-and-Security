"""Tests for the security event log."""

import threading

import pytest

from app.exceptions import (
    CryptoError,
    DecryptionError,
    ExpiredMessageError,
    IntegrityError,
    InvalidSignatureError,
    ReplayError,
)
from app.security_log import (
    MAX_DETAIL_LENGTH,
    EventType,
    SecurityLog,
    event_type_for,
)


@pytest.fixture
def log() -> SecurityLog:
    return SecurityLog(max_events=5)


def test_record_returns_event_with_increasing_ids(log):
    first = log.record(EventType.LOGIN_SUCCESS, username="alice")
    second = log.record(EventType.LOGIN_FAILED, username="bob")
    assert second.id > first.id
    assert first.event_type is EventType.LOGIN_SUCCESS
    assert first.username == "alice"
    assert first.timestamp > 0


def test_recent_is_newest_first_and_limited(log):
    for i in range(4):
        log.record(EventType.MESSAGE_VERIFIED, message_id=f"m{i}")
    recent = log.recent(limit=2)
    assert [e.message_id for e in recent] == ["m3", "m2"]


def test_recent_filters_by_username(log):
    log.record(EventType.LOGIN_FAILED, username="alice")
    log.record(EventType.LOGIN_FAILED, username="bob")
    assert [e.username for e in log.recent(username="alice")] == ["alice"]


def test_log_is_bounded_but_counts_are_not(log):
    for _ in range(8):
        log.record(EventType.REPLAY_BLOCKED)
    assert len(log.recent(limit=100)) == 5
    assert log.counts()["replay_blocked"] == 8


def test_counts_include_every_event_type(log):
    counts = log.counts()
    assert set(counts) == {t.value for t in EventType}
    assert all(v == 0 for v in counts.values())


def test_detail_is_truncated(log):
    event = log.record(EventType.TAMPER_DEMO, detail="x" * 1000)
    assert len(event.detail) == MAX_DETAIL_LENGTH


def test_clear(log):
    log.record(EventType.KEY_ROTATED)
    log.clear()
    assert log.recent() == []
    assert log.counts()["key_rotated"] == 0


def test_invalid_size_rejected():
    with pytest.raises(ValueError):
        SecurityLog(max_events=0)


@pytest.mark.parametrize(
    "exc, expected",
    [
        (IntegrityError(), EventType.INTEGRITY_FAILED),
        (InvalidSignatureError(), EventType.SIGNATURE_FAILED),
        (ExpiredMessageError(), EventType.EXPIRED_BLOCKED),   # subclass of ReplayError
        (ReplayError(), EventType.REPLAY_BLOCKED),
        (DecryptionError(), EventType.DECRYPTION_FAILED),
        (CryptoError(), EventType.CRYPTO_ERROR),
    ],
)
def test_crypto_failures_map_to_event_types(exc, expected):
    assert event_type_for(exc) is expected


def test_record_crypto_failure(log):
    event = log.record_crypto_failure(InvalidSignatureError(), username="bob", message_id="m1")
    assert event.event_type is EventType.SIGNATURE_FAILED
    assert event.detail == "InvalidSignatureError"
    assert event.message_id == "m1"


def test_concurrent_records_are_all_counted():
    log = SecurityLog(max_events=10_000)

    def worker():
        for _ in range(200):
            log.record(EventType.MESSAGE_VERIFIED)

    threads = [threading.Thread(target=worker) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert log.counts()["message_verified"] == 2000
    ids = [e.id for e in log.recent(limit=10_000)]
    assert len(set(ids)) == 2000   # no duplicate ids
