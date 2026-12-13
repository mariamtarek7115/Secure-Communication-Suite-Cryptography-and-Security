"""FastAPI routes: security dashboard.

Owner: Lujy. Contract: docs/interface_contract.md, section 9.

    GET  /api/dashboard/stats          -> real-traffic counts, the demo tally, the user's recent events
    GET  /api/dashboard/attacks        -> the attacks the tampering demo can run
    POST /api/dashboard/tamper-demo    {attack} -> what happened and which check caught it

All routes need `Authorization: Bearer <token>` (checked by Habiba's get_current_username).

The tampering demo encrypts a real message between two throwaway demo users with
hybrid_crypto, applies one attack, then runs the real receive pipeline and reports
which check rejected it. It never touches real users' keys or messages.

Real traffic and the demo are counted SEPARATELY, so the statistics stay honest:
`messages_verified`, `messages_rejected` and the per-check `events` come only from
real messages and logins; demo runs go to the `demo` tally. Everything is kept in
memory and resets when the server restarts.

Other modules are imported as modules (e.g. hybrid_crypto.encrypt_message), not as
names, so this file loads even while teammates' modules are still stubs.
"""

import logging
import threading
import time
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from typing import Callable

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import func, select

from app.authentication.dependencies import get_current_username
from app.crypto import hashing_module, hybrid_crypto, rsa_module
from app.crypto.integrity_module import ReplayGuard
from app.database import models
from app.database import session as db_session
from app.exceptions import CryptoError
from app.schemas import EncryptedMessage, b64decode, b64encode
from app.security_log import EventType, SecurityEvent, security_log

logger = logging.getLogger("secure_suite")

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])

DEMO_SENDER = "demo-alice"
DEMO_RECIPIENT = "demo-bob"
DEMO_PLAINTEXT = "Meet me at 10:00. This is a tampering demo message."
PREVIEW_LENGTH = 24   # characters of each field shown before/after tampering

# Which check each error comes from, in the order the receive pipeline runs them.
CHECK_NAMES = {
    "CryptoError": "Protocol version and algorithm check",
    "IntegrityError": "SHA-256 content hash",
    "InvalidSignatureError": "RSA-PSS signature",
    "ReplayError": "Replay guard: message ID already seen",
    "ExpiredMessageError": "Replay guard: timestamp outside window",
    "DecryptionError": "RSA-OAEP / AES-GCM decryption",
}


# ---------------------------------------------------------------------------
# Response bodies
# ---------------------------------------------------------------------------

class DatabaseCounts(BaseModel):
    users: int | None = None          # None when the database is not available
    active_keys: int | None = None
    messages: int | None = None


class DemoTally(BaseModel):
    """Tampering-demo runs since the server started (never part of the real counts)."""
    runs: int
    rejected: int
    accepted: int                     # the control message, or an attack that got through
    unexpected: int                   # runs whose outcome differed from the expected one
    by_check: dict[str, int]          # rejections per error name, e.g. {"IntegrityError": 6}


class StatsResponse(BaseModel):
    database: DatabaseCounts
    events: dict[str, int]            # REAL traffic: total per EventType since the server started
    messages_verified: int            # real verifications (one per message and viewer)
    messages_rejected: int            # real rejections (one per message, viewer and failed check)
    demo: DemoTally                   # tampering demo only
    recent_events: list[SecurityEvent]   # the current user's newest events


class AttackInfo(BaseModel):
    attack: str
    title: str
    description: str
    expected_error: str | None        # None: the message should be accepted
    expected_check: str | None


class TamperDemoRequest(BaseModel):
    attack: str


class TamperDemoResponse(BaseModel):
    attack: str
    title: str
    description: str
    tampered_field: str | None
    original_value: str | None        # first PREVIEW_LENGTH characters
    tampered_value: str | None
    accepted: bool                    # True if the receiver accepted the message
    error: str | None                 # exception class name if rejected
    detected_by: str | None           # human-readable name of the check that caught it
    expected_error: str | None
    behaved_as_expected: bool
    decrypted_plaintext: str | None   # only when accepted (demo text, never user data)


# ---------------------------------------------------------------------------
# Tampering demo
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DemoKeys:
    sender_private: bytes
    sender_public: bytes
    recipient_private: bytes
    recipient_public: bytes


@lru_cache(maxsize=1)
def _demo_keys() -> DemoKeys:
    """Two throwaway key pairs, generated once per server process."""
    sender_private, sender_public = rsa_module.generate_rsa_keypair()
    recipient_private, recipient_public = rsa_module.generate_rsa_keypair()
    return DemoKeys(sender_private, sender_public, recipient_private, recipient_public)


def _flip_first_byte(b64_value: str) -> str:
    raw = bytearray(b64decode(b64_value))
    raw[0] ^= 0x01
    return b64encode(bytes(raw))


def _rehash(message: EncryptedMessage) -> EncryptedMessage:
    """What an attacker can always do: recompute the (unkeyed) content hash."""
    return message.model_copy(
        update={"content_hash": hashing_module.sha256_hex(message.signing_payload())}
    )


def _resign(message: EncryptedMessage, private_key_pem: bytes) -> EncryptedMessage:
    """Recompute hash AND signature: only possible with the sender's private key."""
    message = _rehash(message)
    signature = rsa_module.rsa_sign(private_key_pem, message.signing_payload())
    return message.model_copy(update={"signature": b64encode(signature)})


def _flip(field: str, rehash: bool = False) -> Callable[[EncryptedMessage, DemoKeys], EncryptedMessage]:
    def tamper(m: EncryptedMessage, _keys: DemoKeys) -> EncryptedMessage:
        m = m.model_copy(update={field: _flip_first_byte(getattr(m, field))})
        return _rehash(m) if rehash else m
    return tamper


def _impersonate(m: EncryptedMessage, _keys: DemoKeys) -> EncryptedMessage:
    return _rehash(m.model_copy(update={"sender": "mallory"}))


def _forge_with_stolen_key(m: EncryptedMessage, keys: DemoKeys) -> EncryptedMessage:
    m = m.model_copy(update={"ciphertext": _flip_first_byte(m.ciphertext)})
    return _resign(m, keys.sender_private)


def _change_content_hash(m: EncryptedMessage, _keys: DemoKeys) -> EncryptedMessage:
    first = "0" if m.content_hash[0] != "0" else "1"
    return m.model_copy(update={"content_hash": first + m.content_hash[1:]})


@dataclass(frozen=True)
class Attack:
    title: str
    description: str
    field: str | None
    tamper: Callable[[EncryptedMessage, DemoKeys], EncryptedMessage] | None
    expected_error: str | None
    deliver_twice: bool = False       # replay: the same message is received twice
    clock_offset: int = 0             # expired: the receiver's clock is this far ahead


ATTACKS: dict[str, Attack] = {
    "none": Attack(
        "No attack (control)",
        "The message is delivered unchanged and must be accepted.",
        None, None, None,
    ),
    "ciphertext": Attack(
        "Modify the ciphertext",
        "One bit of the encrypted message body is flipped in transit.",
        "ciphertext", _flip("ciphertext"), "IntegrityError",
    ),
    "ciphertext_rehashed": Attack(
        "Modify the ciphertext and recompute the hash",
        "The attacker flips one bit and recomputes the SHA-256 content hash, which needs "
        "no key. The signature check must catch it.",
        "ciphertext", _flip("ciphertext", rehash=True), "InvalidSignatureError",
    ),
    "tag": Attack(
        "Modify the AES-GCM tag",
        "One bit of the authentication tag is flipped.",
        "tag", _flip("tag"), "IntegrityError",
    ),
    "nonce": Attack(
        "Modify the nonce",
        "One bit of the AES-GCM nonce is flipped.",
        "nonce", _flip("nonce"), "IntegrityError",
    ),
    "encrypted_key": Attack(
        "Modify the encrypted session key",
        "One bit of the RSA-encrypted AES key is flipped.",
        "encrypted_key", _flip("encrypted_key"), "IntegrityError",
    ),
    "encrypted_key_sender": Attack(
        "Modify the sender's key copy",
        "One bit of the session key copy wrapped for the sender (encrypt to self) is "
        "flipped. It is covered by the content hash and the signature like every other field.",
        "encrypted_key_sender", _flip("encrypted_key_sender"), "IntegrityError",
    ),
    "signature": Attack(
        "Modify the signature",
        "One bit of the RSA-PSS signature is flipped.",
        "signature", _flip("signature"), "InvalidSignatureError",
    ),
    "content_hash": Attack(
        "Modify the content hash",
        "One character of the SHA-256 content hash is changed.",
        "content_hash", _change_content_hash, "IntegrityError",
    ),
    "impersonation": Attack(
        "Impersonate the sender",
        "Mallory changes the sender name to her own and recomputes the hash. The "
        "signature was made with Alice's key, so it does not verify.",
        "sender", _impersonate, "InvalidSignatureError",
    ),
    "stolen_signing_key": Attack(
        "Forge with a stolen signing key",
        "Worst case: the attacker has Alice's private key, flips one bit of the ciphertext "
        "and re-signs. Hash and signature pass, but the AES-GCM tag still fails.",
        "ciphertext", _forge_with_stolen_key, "DecryptionError",
    ),
    "replay": Attack(
        "Replay a captured message",
        "A valid message is recorded and delivered a second time.",
        None, None, "ReplayError", deliver_twice=True,
    ),
    "expired": Attack(
        "Deliver an old message",
        "A valid message captured 10 minutes ago is delivered now (window: 5 minutes).",
        None, None, "ExpiredMessageError", clock_offset=600,
    ),
}


def _preview(value) -> str | None:
    return None if value is None else str(value)[:PREVIEW_LENGTH]


def run_tamper_demo(attack_name: str) -> TamperDemoResponse:
    """Encrypt a demo message, apply one attack and run the real receive pipeline.

    Raises ValueError for an unknown attack name.
    """
    attack = ATTACKS.get(attack_name)
    if attack is None:
        raise ValueError(f"Unknown attack. Choose one of: {', '.join(ATTACKS)}")

    keys = _demo_keys()
    original = hybrid_crypto.encrypt_message(
        DEMO_PLAINTEXT, DEMO_SENDER, DEMO_RECIPIENT, keys.sender_private, keys.recipient_public
    )
    received = attack.tamper(original, keys) if attack.tamper else original

    offset = attack.clock_offset
    guard = ReplayGuard(clock=lambda: time.time() + offset)

    def deliver():
        return hybrid_crypto.decrypt_message(
            received, keys.recipient_private, keys.sender_public, guard
        )

    decrypted, error = None, None
    try:
        if attack.deliver_twice:
            deliver()   # the genuine first delivery is accepted
        decrypted = deliver()
    except CryptoError as exc:
        error = type(exc).__name__

    return TamperDemoResponse(
        attack=attack_name,
        title=attack.title,
        description=attack.description,
        tampered_field=attack.field,
        original_value=_preview(getattr(original, attack.field)) if attack.field else None,
        tampered_value=_preview(getattr(received, attack.field)) if attack.field else None,
        accepted=error is None,
        error=error,
        detected_by=CHECK_NAMES.get(error) if error else None,
        expected_error=attack.expected_error,
        behaved_as_expected=error == attack.expected_error,
        decrypted_plaintext=decrypted.plaintext if decrypted else None,
    )


# ---------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------

_REJECTED_EVENTS = (
    EventType.INTEGRITY_FAILED,
    EventType.SIGNATURE_FAILED,
    EventType.REPLAY_BLOCKED,
    EventType.EXPIRED_BLOCKED,
    EventType.DECRYPTION_FAILED,
    EventType.CRYPTO_ERROR,
)


_demo_counts: Counter[str] = Counter()   # in memory, like the security log
_demo_by_check: Counter[str] = Counter()
_demo_lock = threading.Lock()


def _record_demo(result: TamperDemoResponse) -> None:
    """Add one demo run to the demo tally (the real counters are not touched)."""
    with _demo_lock:
        _demo_counts["runs"] += 1
        _demo_counts["accepted" if result.accepted else "rejected"] += 1
        if not result.behaved_as_expected:
            _demo_counts["unexpected"] += 1
        if result.error:
            _demo_by_check[result.error] += 1


def demo_tally() -> DemoTally:
    with _demo_lock:
        return DemoTally(
            runs=_demo_counts["runs"],
            rejected=_demo_counts["rejected"],
            accepted=_demo_counts["accepted"],
            unexpected=_demo_counts["unexpected"],
            by_check=dict(_demo_by_check),
        )


def reset_demo_tally() -> None:
    """Forget all demo runs (used by tests)."""
    with _demo_lock:
        _demo_counts.clear()
        _demo_by_check.clear()


def _database_counts() -> DatabaseCounts:
    """Row counts. Returns empty counts if the database is not set up yet."""
    try:
        with db_session.SessionLocal() as db:
            return DatabaseCounts(
                users=db.scalar(select(func.count()).select_from(models.User)),
                active_keys=db.scalar(
                    select(func.count()).select_from(models.Key).where(models.Key.is_active)
                ),
                messages=db.scalar(select(func.count()).select_from(models.Message)),
            )
    except Exception as exc:  # stub modules, missing tables, database down...
        logger.warning("Dashboard database counts unavailable: %s", type(exc).__name__)
        return DatabaseCounts()


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@router.get("/stats", response_model=StatsResponse)
def stats(username: str = Depends(get_current_username)) -> StatsResponse:
    """Real-traffic counts, the demo tally, and the caller's most recent security events."""
    counts = security_log.counts()
    return StatsResponse(
        database=_database_counts(),
        events=counts,
        messages_verified=counts[EventType.MESSAGE_VERIFIED.value],
        messages_rejected=sum(counts[e.value] for e in _REJECTED_EVENTS),
        demo=demo_tally(),
        recent_events=security_log.recent(limit=20, username=username),
    )


@router.get("/attacks", response_model=list[AttackInfo])
def list_attacks(_username: str = Depends(get_current_username)) -> list[AttackInfo]:
    """The attacks the tampering demo can simulate, for the dashboard's menu."""
    return [
        AttackInfo(
            attack=name,
            title=a.title,
            description=a.description,
            expected_error=a.expected_error,
            expected_check=CHECK_NAMES.get(a.expected_error) if a.expected_error else None,
        )
        for name, a in ATTACKS.items()
    ]


@router.post("/tamper-demo", response_model=TamperDemoResponse)
def tamper_demo(
    body: TamperDemoRequest,
    username: str = Depends(get_current_username),
) -> TamperDemoResponse:
    """Run one simulated attack and report which check rejected it.

    Unknown attack names return 400 (via CryptoError's status) with the valid names.
    """
    try:
        result = run_tamper_demo(body.attack)
    except ValueError as exc:
        raise CryptoError(str(exc)) from exc
    outcome = f"rejected by {result.error}" if result.error else "accepted"
    _record_demo(result)
    # A TAMPER_DEMO event only: never a rejection event, so the real counters stay honest.
    security_log.record(
        EventType.TAMPER_DEMO, username=username, detail=f"{result.title}: {outcome}"
    )
    return result
