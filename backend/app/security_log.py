"""Security event log: what the security dashboard shows.

Owner: Lujy. Contract: docs/interface_contract.md, section 4.7.

Other modules record security-relevant events here (a message verified or
rejected, a failed login, a key rotation...). The dashboard reads the counts
and the most recent events.

Usage from any module:

    from app.security_log import security_log, EventType

    security_log.record(EventType.LOGIN_FAILED, username=username)

    try:
        decrypted = hybrid_crypto.decrypt_message(...)
        security_log.record(EventType.MESSAGE_VERIFIED, username=user, message_id=mid)
    except CryptoError as exc:
        security_log.record_crypto_failure(exc, username=user, message_id=mid)
        raise

Rules:
- NEVER put secrets in an event: no keys, passwords, tokens or plaintext.
  `detail` is a short, fixed description written by the developer, never user data.
- The log is kept in memory (newest MAX_EVENTS events); restarting the server clears it.
- An event that must not name anyone (e.g. a login attempt for an unknown username)
  uses `security_log.count(event_type)`: it is counted, but no event is stored.
"""

import itertools
import threading
import time
from collections import Counter, deque
from enum import Enum

from pydantic import BaseModel

from app.exceptions import (
    CryptoError,
    DecryptionError,
    ExpiredMessageError,
    IntegrityError,
    InvalidSignatureError,
    ReplayError,
)

MAX_EVENTS = 500
MAX_DETAIL_LENGTH = 200


class EventType(str, Enum):
    """Kinds of security events. The value is what the frontend receives."""

    MESSAGE_VERIFIED = "message_verified"       # passed every check
    INTEGRITY_FAILED = "integrity_failed"       # IntegrityError
    SIGNATURE_FAILED = "signature_failed"       # InvalidSignatureError
    REPLAY_BLOCKED = "replay_blocked"           # ReplayError
    EXPIRED_BLOCKED = "expired_blocked"         # ExpiredMessageError
    DECRYPTION_FAILED = "decryption_failed"     # DecryptionError
    CRYPTO_ERROR = "crypto_error"               # any other CryptoError (e.g. unsupported version)
    LOGIN_SUCCESS = "login_success"
    LOGIN_FAILED = "login_failed"
    KEY_ROTATED = "key_rotated"
    TAMPER_DEMO = "tamper_demo"                 # an attack run from the dashboard


# Most specific class first: ExpiredMessageError is a subclass of ReplayError.
_FAILURE_EVENTS: tuple[tuple[type[CryptoError], EventType], ...] = (
    (IntegrityError, EventType.INTEGRITY_FAILED),
    (InvalidSignatureError, EventType.SIGNATURE_FAILED),
    (ExpiredMessageError, EventType.EXPIRED_BLOCKED),
    (ReplayError, EventType.REPLAY_BLOCKED),
    (DecryptionError, EventType.DECRYPTION_FAILED),
)


def event_type_for(exc: CryptoError) -> EventType:
    """Map a cryptographic exception to the event type that records it."""
    for exc_class, event_type in _FAILURE_EVENTS:
        if isinstance(exc, exc_class):
            return event_type
    return EventType.CRYPTO_ERROR


class SecurityEvent(BaseModel):
    """One entry in the log, as returned to the dashboard."""

    id: int                         # increasing; lets the frontend tell new events apart
    timestamp: int                  # Unix seconds (UTC)
    event_type: EventType
    username: str | None = None     # user the event concerns, if any
    message_id: str | None = None
    detail: str = ""


class SecurityLog:
    """Thread-safe, bounded, in-memory log of security events."""

    def __init__(self, max_events: int = MAX_EVENTS) -> None:
        if max_events <= 0:
            raise ValueError("max_events must be positive")
        self._events: deque[SecurityEvent] = deque(maxlen=max_events)
        self._counts: Counter[EventType] = Counter()   # totals since start, not capped
        self._ids = itertools.count(1)
        self._lock = threading.Lock()

    def record(
        self,
        event_type: EventType,
        *,
        username: str | None = None,
        message_id: str | None = None,
        detail: str = "",
    ) -> SecurityEvent:
        """Add an event and return it. detail is truncated to MAX_DETAIL_LENGTH."""
        with self._lock:
            event = SecurityEvent(
                id=next(self._ids),
                timestamp=int(time.time()),
                event_type=EventType(event_type),
                username=username,
                message_id=message_id,
                detail=detail[:MAX_DETAIL_LENGTH],
            )
            self._events.append(event)
            self._counts[event.event_type] += 1
        return event

    def count(self, event_type: EventType) -> None:
        """Add one to the total for event_type WITHOUT storing an event.

        For anonymous events, e.g. a failed login for a username that does not
        exist: the dashboard total goes up, but no username is kept anywhere.
        """
        with self._lock:
            self._counts[EventType(event_type)] += 1

    def record_crypto_failure(
        self,
        exc: CryptoError,
        *,
        username: str | None = None,
        message_id: str | None = None,
    ) -> SecurityEvent:
        """Record a rejected message, choosing the event type from the exception."""
        return self.record(
            event_type_for(exc),
            username=username,
            message_id=message_id,
            detail=type(exc).__name__,
        )

    def recent(self, limit: int = 20, username: str | None = None) -> list[SecurityEvent]:
        """Newest events first. If username is given, only that user's events."""
        with self._lock:
            events = list(self._events)
        if username is not None:
            events = [e for e in events if e.username == username]
        return events[::-1][: max(limit, 0)]

    def counts(self) -> dict[str, int]:
        """Total number of events of every type since the server started."""
        with self._lock:
            return {t.value: self._counts.get(t, 0) for t in EventType}

    def clear(self) -> None:
        """Forget all events (used by tests)."""
        with self._lock:
            self._events.clear()
            self._counts.clear()


# The one log shared by the whole application.
security_log = SecurityLog()
