"""Message integrity verification and replay protection.

See section 4.4 of docs/interface_contract.md.

- check_content_hash(): recomputes the SHA-256 hash of a message's signed
  fields and rejects the message if anything was changed.
- ReplayGuard: rejects a message that was already received (same message_id)
  or whose timestamp is too old / too far in the future.

In the receive pipeline (hybrid_crypto.decrypt_message) the replay check runs
AFTER the signature check, so a forged message cannot "use up" the ID of a
real one.
"""

import threading
import time
from typing import Callable

from app.crypto.hashing_module import verify_hash
from app.exceptions import ExpiredMessageError, IntegrityError, ReplayError
from app.schemas import EncryptedMessage

DEFAULT_WINDOW_SECONDS = 300  # 5 minutes


def check_content_hash(message: EncryptedMessage) -> None:
    """Verify that message.content_hash matches its signed fields.

    Recomputes sha256_hex(message.signing_payload()) and compares it with
    message.content_hash in constant time.
    Raises IntegrityError on mismatch. Returns None if the hash is correct.
    """
    if not verify_hash(message.signing_payload(), message.content_hash):
        raise IntegrityError()


class ReplayGuard:
    """Remembers recently seen message IDs to block replayed messages.

    A message is accepted only if:
    1. its timestamp is within window_seconds of the current time, and
    2. its message_id has not been seen before.

    Seen IDs are kept only while their timestamp is still inside the window:
    after that, rule 1 already rejects the message, so the ID can be forgotten.
    This keeps memory bounded.

    Thread-safe: one guard can be shared by every request handler.
    The cache lives in memory, so restarting the server clears it (the
    timestamp window still blocks old replays).
    """

    def __init__(
        self,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        """Create a guard.

        window_seconds: maximum allowed difference between a message's
            timestamp and the current time, in either direction.
        clock: returns the current Unix time; override it only in tests.
        """
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self.window_seconds = window_seconds
        self._clock = clock
        self._seen: dict[str, int] = {}  # message_id -> message timestamp
        self._lock = threading.Lock()

    def check_and_record(self, message_id: str, timestamp: int) -> None:
        """Accept a message once, or raise.

        Raises ExpiredMessageError if |now - timestamp| > window_seconds.
        Raises ReplayError if message_id was already recorded.
        Otherwise records message_id and returns None.
        """
        now = self._clock()
        if abs(now - timestamp) > self.window_seconds:
            raise ExpiredMessageError()

        with self._lock:
            self._forget_expired(now)
            if message_id in self._seen:
                raise ReplayError()
            self._seen[message_id] = timestamp

    def seen_count(self) -> int:
        """Number of message IDs currently remembered (for the dashboard)."""
        with self._lock:
            return len(self._seen)

    def _forget_expired(self, now: float) -> None:
        """Drop IDs whose timestamp has left the window. Caller holds the lock."""
        cutoff = now - self.window_seconds
        expired = [mid for mid, ts in self._seen.items() if ts < cutoff]
        for mid in expired:
            del self._seen[mid]
