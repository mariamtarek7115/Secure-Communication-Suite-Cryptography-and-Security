# Interface Contract

**Status:** v1, agreed Dec 7, 2026 · **Maintainer:** Mariam Tarek (architecture & integration)

This document defines what every module **must provide**: function names, inputs,
outputs and errors. Build your module against it, and you can develop and test it
without waiting for anyone else.

**Changing the contract:** open a PR that edits this file and tag Mariam Tarek. Do not
change a signature in code without updating this file in the same PR.

## Who owns what

| Member | Code owned | Team-wide role | React page |
|---|---|---|---|
| Mariam Tarek | `rsa_module.py`, `hybrid_crypto.py`, `schemas.py`, `exceptions.py` | Architecture, integration, presentation | Message details |
| Mariam Ibrahim | `aes_module.py`, `encryption_worker.py` | Test lead / CI | Crypto playground |
| Lujy | `hashing_module.py`, `integrity_module.py`, `security_log.py` | Report editor, literature survey | Security dashboard |
| Jana | `key_management/`, `database/` | Database owner | My Keys |
| Habiba | `authentication/`, `frontend/src/components/`, `services/api.js` | Frontend lead | Login / Register |
| Nada | `communication/`, HTTPS setup | Deployment, traffic capture | Chat |

API routes (`app/api/`) belong to the owner of the module they expose:
`auth_routes` (Habiba), `key_routes` (Jana), `message_routes` (Nada),
`dashboard_routes` (Lujy). Each owner writes the tests for their own module;
Mariam Ibrahim owns `test_end_to_end.py` and CI.

---

## 1. Global conventions

| Topic | Rule |
|---|---|
| Binary data in Python | Always `bytes`. |
| Binary data in JSON / DB / frontend | Base64 strings. Use `b64encode` / `b64decode` from `app/schemas.py`. |
| Keys | PEM-encoded `bytes` (`-----BEGIN PUBLIC KEY-----...`). Never pass library key objects between modules. |
| Text | Encode with UTF-8 before encrypting; decode with UTF-8 after decrypting. |
| Timestamps | Unix seconds (UTC), `int`. |
| Randomness | Only `Crypto.Random.get_random_bytes` or `secrets`. Never `random`. |
| Comparing secrets / hashes | `hmac.compare_digest`, never `==`. |
| Failures | Raise the exceptions in section 2. Never return `None` or `False` to signal a security failure (exception: `rsa_verify`, `verify_hash`, `verify_password` return `bool`). |
| Secrets in logs | Never print or log keys, passwords, plaintext or session keys. |
| Style | Type hints and a docstring on every public function. |

**Algorithms (fixed for v1):**

| Purpose | Algorithm | Parameters |
|---|---|---|
| Message encryption | AES-256-GCM | 32-byte key, 12-byte nonce, 16-byte tag |
| Session key transport | RSA-OAEP | 2048-bit key, SHA-256, MGF1-SHA-256 |
| Signatures | RSA-PSS | 2048-bit key, SHA-256, MGF1-SHA-256, 32-byte salt (= digest size, RFC 8017) |
| Hashing | SHA-256 | |
| Key derivation | HKDF-SHA-256 | |
| Password hashing | Argon2id | argon2-cffi defaults (RFC 9106 low-memory profile); legacy bcrypt hashes verified and upgraded at login |

---

## 2. Shared exceptions: `app/exceptions.py`

All modules raise these, so callers (API routes, tests) can handle failures in one place.

```
SecureSuiteError                 base class for everything below
├── CryptoError
│   ├── DecryptionError          wrong key, corrupted ciphertext, bad GCM tag
│   ├── InvalidSignatureError    RSA-PSS signature does not match
│   ├── IntegrityError           recomputed hash != content_hash
│   └── ReplayError              message_id already seen
│       └── ExpiredMessageError  timestamp outside the allowed window
├── KeyNotFoundError             no key stored for this user / key is locked
├── AuthenticationError          wrong username or password at login, bad / expired token (401)
├── CurrentPasswordError         wrong current password / locked out, while logged in (403)
├── KeyRotationError             rotation failed for a reason that is not the user's fault (500)
├── UserExistsError              username already registered
└── WeakPasswordError            password fails the policy
```

---

## 3. Shared data models: `app/schemas.py`

Already implemented. Summary:

- **`EncryptedMessage`**: the wire format. Header (`version`, `message_id`, `sender`,
  `recipient`, `timestamp`, `algorithms`), encrypted content (`encrypted_key`,
  `encrypted_key_sender`, `nonce`, `ciphertext`, `tag`, base64) and integrity fields
  (`content_hash` hex, `signature` base64).
  - `signing_payload() -> bytes`: canonical bytes covering every field except
    `content_hash` and `signature`. **This is what gets hashed and signed.** When
    `encrypted_key_sender` is `None` (version 1) it is left out, so a version-1 payload is
    byte-identical to what version 1 signed.
- **Protocol versions.** `PROTOCOL_VERSION = 2` is what the server sends;
  `SUPPORTED_VERSIONS = (1, 2)` is what it accepts.
  - **v1**: the session key is wrapped for the recipient only (`encrypted_key`).
  - **v2 (encrypt to self)**: it is also wrapped for the sender (`encrypted_key_sender`,
    RSA-OAEP under the sender's public key). The body is still encrypted once.
- **`DecryptedMessage`**: returned only when every check passed. `key_copy` is
  `"recipient"` or `"sender"`: which wrapped session key was opened.
- **`Algorithms`**: algorithm names, sent with each message.
- **`b64encode(bytes) -> str`**, **`b64decode(str) -> bytes`**.

---

## 4. Crypto modules: `app/crypto/`

### 4.1 `aes_module.py`: block cipher *(Mariam Ibrahim)*

```python
def generate_aes_key() -> bytes
    """Random 32-byte AES-256 key."""

def aes_encrypt(key: bytes, plaintext: bytes) -> tuple[bytes, bytes, bytes]
    """AES-256-GCM. Returns (nonce, ciphertext, tag). Fresh random 12-byte nonce per call."""

def aes_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes
    """Returns plaintext. Raises DecryptionError if the tag does not verify."""

def derive_key(input_key: bytes, info: bytes, salt: bytes | None = None, length: int = 32) -> bytes
    """HKDF-SHA-256. Derives a sub-key from high-entropy key material
    (NOT from passwords: use key_storage for that)."""
```

### 4.2 `rsa_module.py`: public key cryptosystem *(Mariam Tarek)*

```python
def generate_rsa_keypair(bits: int = 2048) -> tuple[bytes, bytes]
    """Returns (private_key_pem, public_key_pem). Private PEM is unencrypted:
    key_storage is responsible for protecting it at rest."""

def rsa_encrypt(public_key_pem: bytes, data: bytes) -> bytes
    """RSA-OAEP-SHA256. Max input: 190 bytes for a 2048-bit key (enough for an AES key).
    Raises ValueError if data is too long."""

def rsa_decrypt(private_key_pem: bytes, ciphertext: bytes) -> bytes
    """Raises DecryptionError on failure."""

def rsa_sign(private_key_pem: bytes, data: bytes) -> bytes
    """RSA-PSS over SHA-256(data). Pass the raw data; hashing is done inside."""

def rsa_verify(public_key_pem: bytes, data: bytes, signature: bytes) -> bool
    """True if the signature is valid for data, False otherwise. Never raises on a bad signature."""

def public_key_from_private(private_key_pem: bytes) -> bytes
    """The public key PEM of a private key. Used to wrap the sender's key copy."""
```

### 4.3 `hashing_module.py`: hashing + HMAC *(Lujy)*

```python
def sha256(data: bytes) -> bytes
    """Raw 32-byte digest."""

def sha256_hex(data: bytes) -> str
    """Lowercase hex digest (64 chars)."""

def verify_hash(data: bytes, expected_hex: str) -> bool
    """Constant-time comparison of sha256_hex(data) with expected_hex."""

def fingerprint(public_key_pem: bytes) -> str
    """SHA-256 of the key's DER (SubjectPublicKeyInfo) encoding, formatted as
    uppercase hex pairs joined by colons, e.g. "3A:F1:...:9C" (32 pairs).
    Users compare fingerprints to confirm they have the right public key."""

def hmac_sha256(key: bytes, data: bytes) -> bytes
    """HMAC-SHA-256 tag (32 bytes). Proves data was produced by someone holding key."""

def verify_hmac(key: bytes, data: bytes, tag: bytes) -> bool
    """Constant-time check of an HMAC tag."""
```

**Hash vs HMAC vs signature:** a plain hash detects *accidental* changes but anyone can
recompute it. An HMAC needs a shared secret key, so only key holders can produce it
(used for login tokens, section 6). A signature uses a private key, so *anyone* can
verify it but only the sender could have made it (used for messages, section 4.5).

### 4.4 `integrity_module.py`: integrity + replay protection *(Lujy)*

```python
def check_content_hash(message: EncryptedMessage) -> None
    """Recomputes sha256_hex(message.signing_payload()) and compares it with
    message.content_hash. Raises IntegrityError on mismatch."""

class ReplayGuard:
    def __init__(self, window_seconds: int = 300) -> None
    def check_and_record(self, message_id: str, timestamp: int) -> None
        """Raises ExpiredMessageError if |now - timestamp| > window_seconds.
        Raises ReplayError if message_id was already recorded.
        Otherwise records message_id. IDs older than the window may be forgotten.
        Must be thread-safe."""
```

### 4.5 `hybrid_crypto.py`: send/receive pipeline *(Mariam Tarek)*

```python
def encrypt_message(
    plaintext: str,
    sender: str,
    recipient: str,
    sender_private_key_pem: bytes,
    recipient_public_key_pem: bytes,
) -> EncryptedMessage

def decrypt_message(
    message: EncryptedMessage,
    private_key_pem: bytes,            # the reader's own private key
    sender_public_key_pem: bytes,
    replay_guard: ReplayGuard,
    *,
    key_copy: Literal["recipient", "sender"] = "recipient",
) -> DecryptedMessage
    """Opens encrypted_key (recipient) or encrypted_key_sender (sender).
    Raises CryptoError (unsupported version/algorithms, or a sender copy missing
    or not allowed for the version), IntegrityError, InvalidSignatureError,
    ReplayError, ExpiredMessageError or DecryptionError. Raises KeyNotFoundError,
    before any check, if key_copy="sender" and the message is version 1."""

def verify_message(
    message: EncryptedMessage,
    sender_public_key_pem: bytes,
    replay_guard: ReplayGuard,
) -> None
    """Receive steps 0-3 only (protocol, hash, signature, freshness). Needs no
    private key and decrypts nothing. decrypt_message() calls it first."""

RECEIVE_STEPS = ("protocol", "content_hash", "signature", "freshness", "session_key", "body")
SENDER_COPY_VERSION = 2    # first version with encrypted_key_sender
```

Every `CryptoError` raised by the receive pipeline has `exc.step` set to the name of the
step that raised it. The error type and message are unchanged, so callers see the same
generic errors; the message details panel uses `step` to show which check failed.

**Send pipeline** (order matters):

1. `session_key = generate_aes_key()`
2. `nonce, ciphertext, tag = aes_encrypt(session_key, plaintext.encode())`
3. `encrypted_key = rsa_encrypt(recipient_public_key_pem, session_key)`
   and `encrypted_key_sender = rsa_encrypt(public_key_from_private(sender_private_key_pem), session_key)`
4. Build the `EncryptedMessage` header and encrypted content (base64), `version = 2`.
5. `content_hash = sha256_hex(message.signing_payload())`
6. `signature = rsa_sign(sender_private_key_pem, message.signing_payload())`

**Receive pipeline** (verify *before* decrypt; cheapest checks first):

0. `version` in `SUPPORTED_VERSIONS` and `algorithms` equal to what is supported; a sender
   copy present if and only if `version >= 2` → `CryptoError` (blocks downgrades, and a v2
   message whose sender copy was removed)
1. `check_content_hash(message)` → `IntegrityError`
2. `rsa_verify(sender_public_key_pem, payload, signature)` → `InvalidSignatureError`
3. `replay_guard.check_and_record(message_id, timestamp)` → `ReplayError` / `ExpiredMessageError`
   (done after the signature check, so forged messages cannot "use up" a real message's ID)
4. `session_key = rsa_decrypt(private_key_pem, encrypted_key)` (recipient) or
   `rsa_decrypt(private_key_pem, encrypted_key_sender)` (sender) → `DecryptionError`
5. `plaintext = aes_decrypt(session_key, nonce, ciphertext, tag)` → `DecryptionError`
6. Return `DecryptedMessage` with `sender_fingerprint = fingerprint(sender_public_key_pem)`.

### 4.6 `encryption_worker.py`: threaded encryption *(Mariam Ibrahim)*

Based on the project skeleton. Lets the API encrypt many messages without blocking.

```python
class EncryptionWorker(threading.Thread):
    def __init__(self, job_queue: queue.Queue, result_queue: queue.Queue) -> None
    def run(self) -> None
        """Takes dicts of encrypt_message() keyword arguments from job_queue,
        puts (job_id, EncryptedMessage) or (job_id, Exception) into result_queue.
        Each job dict also carries "job_id". Stops when it receives None."""
```

Unlike the skeleton, the worker does **not** keep one AES key and cipher object for all
messages: every message gets a fresh session key and nonce via `encrypt_message()`.

### 4.7 `app/security_log.py`: security event log *(Lujy)*

Feeds the security dashboard. Not a crypto module, but every module that verifies
something should report the outcome here. One shared instance: `security_log`.

```python
class EventType(str, Enum):
    MESSAGE_VERIFIED, INTEGRITY_FAILED, SIGNATURE_FAILED, REPLAY_BLOCKED,
    EXPIRED_BLOCKED, DECRYPTION_FAILED, CRYPTO_ERROR,
    LOGIN_SUCCESS, LOGIN_FAILED, KEY_ROTATED, TAMPER_DEMO

security_log.record(event_type, *, username=None, message_id=None, detail="") -> SecurityEvent
security_log.record_crypto_failure(exc, *, username=None, message_id=None) -> SecurityEvent
    """Picks the event type from the CryptoError subclass."""
security_log.recent(limit=20, username=None) -> list[SecurityEvent]   # newest first
security_log.counts() -> dict[str, int]
security_log.count(event_type) -> None
    """Adds to the total WITHOUT storing an event: for events that must name nobody."""
```

**Who records what:**

| Owner | Where | Events |
|---|---|---|
| Nada | `communication.open_message()` | `MESSAGE_VERIFIED` on success; `record_crypto_failure(exc)` on any `CryptoError` (then re-raise). Once per message, viewer and outcome per server run |
| Habiba | `authenticate_user()` | `LOGIN_FAILED` for every failure: an event for an existing user ("Wrong password", "Attempt during lockout"); for an unknown username only `count()`, so the name is stored nowhere. `LOGIN_SUCCESS` is not recorded yet |
| Habiba | `verify_current_password()` | `LOGIN_FAILED` "Wrong password (key rotation)" / "Attempt during lockout (key rotation)" |
| Jana | `rotate_keys()` | `KEY_ROTATED` |
| Lujy | `dashboard_routes` | `TAMPER_DEMO` only. Demo runs never record rejection events: they go to a separate demo tally |

**Never** put keys, passwords, tokens or plaintext in an event. `detail` is a short
fixed text written by the developer. The log is in memory (newest 500 events).

---

## 5. Key management: `app/key_management/` *(Jana)*

### 5.1 `key_storage.py`: keys at rest

```python
def encrypt_private_key(private_key_pem: bytes, password: str) -> bytes
    """Derives a key from the password with a slow KDF (scrypt or PBKDF2-HMAC-SHA256,
    ≥ 600,000 iterations) and a random salt, then encrypts with AES-256-GCM.
    Returns one self-contained blob (salt + nonce + tag + ciphertext)."""

def decrypt_private_key(blob: bytes, password: str) -> bytes
    """Raises AuthenticationError if the password is wrong (GCM tag fails)."""
```

### 5.2 `key_manager.py`: generation, distribution, lifecycle

```python
def create_user_keys(db: Session, username: str, password: str) -> bytes
    """Generates an RSA key pair, stores the public key and the encrypted
    private key in the DB. Returns the public key PEM."""

def get_public_key(db: Session, username: str) -> bytes
    """Raises KeyNotFoundError."""

def get_fingerprint(db: Session, username: str) -> str

def unlock_private_key(db: Session, username: str, password: str) -> None
    """Called at login: decrypts the private key and keeps it in memory for the session."""

def get_private_key(username: str) -> bytes
    """Returns the unlocked private key. Raises KeyNotFoundError if not unlocked."""

def lock_private_key(username: str) -> None
    """Called at logout: removes the private key from memory."""

def rotate_keys(db: Session, username: str, password: str) -> bytes
    """New key pair; old public key is marked inactive (kept so old messages still verify).
    Returns the new public key PEM."""
```

**Opening messages sent before a rotation.** Each stored message records the ids of the
keys used (`messages.sender_key_id`, `messages.recipient_key_id`, section 7). Use these
functions to store and fetch them:

```python
def get_active_key_id(db: Session, username: str) -> int
    """Id of the user's active key. Store it with each message when sending.
    Raises KeyNotFoundError."""

def get_public_key_by_id(db: Session, key_id: int) -> bytes
    """Public key PEM of any key, active or not (verifies old signatures).
    Raises KeyNotFoundError."""

def get_private_key_by_id(username: str, key_id: int) -> bytes
    """One of the user's unlocked private keys, active or not (decrypts old messages).
    Raises KeyNotFoundError if not unlocked or the key is not the user's."""
```

---

## 6. Authentication: `app/authentication/auth_module.py` *(Habiba)*

```python
def hash_password(password: str) -> str            # Argon2id ("$argon2id$...")
def verify_password(password: str, password_hash: str) -> bool
    """Accepts Argon2id and legacy bcrypt ("$2b$...") hashes. Never raises."""
def validate_password_strength(password: str) -> None
    """Raises WeakPasswordError. Policy: 8-256 chars, at least one letter and one digit."""

def register_user(db: Session, username: str, password: str) -> User
    """Validates, hashes, saves, then calls key_manager.create_user_keys().
    Raises UserExistsError, WeakPasswordError."""

def authenticate_user(db: Session, username: str, password: str) -> User
    """Raises AuthenticationError (same error for unknown user and wrong password)."""

def verify_current_password(db: Session, username: str, password: str, *, action: str) -> None
    """For a LOGGED-IN user confirming a sensitive action (key rotation). Same lockout
    and "Failed logins" counting as login; event "Wrong password (<action>)".
    Raises CurrentPasswordError (403, never 401, so the user stays logged in)."""

def create_access_token(username: str) -> str
    """Token = base64(username + expiry) + "." + base64(HMAC tag).
    Tag = hashing_module.hmac_sha256(SECRET_KEY from config, payload). Expires after 1 hour."""

def get_username_from_token(token: str) -> str
    """Verifies the HMAC tag with verify_hmac() and checks expiry.
    Raises AuthenticationError if the token is invalid, expired or revoked."""

def revoke_token(token: str) -> None
    """Logout: the token is rejected from now on, even before it expires (in-memory list)."""
```

**Token payload** (JSON, base64url): `{"sub", "iat", "exp", "jti"}`. `jti` is a random id so a
single token can be revoked. **Login lockout:** 5 failed logins for a username within 15
minutes lock it for 5 minutes (`AuthenticationError`, same for unknown usernames).

**Protecting a route** (`app/authentication/dependencies.py`): every protected route takes
the username from this dependency. It raises `AuthenticationError` (401) for a missing,
invalid, expired or revoked token.

```python
from app.authentication.dependencies import get_current_username

@router.get("/inbox")
def inbox(username: str = Depends(get_current_username)): ...
```

Nada's WebSocket checks `?token=` with `get_username_from_token()` directly.

---

## 7. Database: `app/database/` *(Jana)*

`session.py` provides `engine`, `SessionLocal` and a FastAPI dependency `get_db()`.

Minimum tables in `models.py`:

| Table | Columns |
|---|---|
| `users` | `id`, `username` (unique), `password_hash`, `created_at` |
| `keys` | `id`, `user_id`, `public_key_pem`, `encrypted_private_key`, `fingerprint`, `is_active`, `created_at` |
| `messages` | `id`, `message_id` (unique), `sender`, `recipient`, `timestamp`, `payload_json` (the full `EncryptedMessage`), `sender_key_id`, `recipient_key_id` (the `keys.id` used, see section 5.2), `created_at` |

---

## 8. Communication: `app/communication/` *(Nada)*

```python
# communication.py
def send_message(db: Session, sender: str, recipient: str, plaintext: str) -> EncryptedMessage
    """Fetches keys, calls encrypt_message(), stores it, pushes it over WebSocket."""

def get_inbox(db: Session, username: str) -> list[EncryptedMessage]

def open_message(db: Session, username: str, message_id: str) -> DecryptedMessage
    """Calls decrypt_message() with the user's unlocked private key: the recipient's
    key with key_copy="recipient", or the sender's signing key with key_copy="sender"."""

# websocket_manager.py
class WebSocketManager:
    async def connect(self, username: str, websocket: WebSocket) -> None
    def disconnect(self, username: str) -> None
    async def send_to_user(self, username: str, message: EncryptedMessage) -> None
```

Additions (Nada), used by the chat page:

```python
# communication.py
def get_conversation_rows(db, username, other, limit=200) -> list[Message]   # both directions, oldest first
def list_contacts(db, username) -> list[dict]          # {username, fingerprint, online, last_message_at}
def view_message(db, username, row) -> dict             # {encrypted, decrypted, error}; never raises on a failed check

# websocket_manager.py
WebSocketManager.disconnect(username, websocket=None)  # one connection (a tab), or all if None
WebSocketManager.notify(username, message) -> None      # thread-safe push from sync code (routes)
WebSocketManager.is_online(username) -> bool
```

**Replay checks for stored messages.** A chat re-opens the same stored message each time a
conversation is shown, so `open_message()` does not use one shared `ReplayGuard` (it would reject
every message on its second viewing). Uniqueness comes from the database (`messages.message_id`
is UNIQUE: a message is stored, hence delivered, once; a duplicate insert raises `ReplayError`).
Freshness is checked by a guard whose clock is the time the server stored the message
(`messages.created_at`), so a signed timestamp more than `REPLAY_WINDOW_SECONDS` from its arrival
raises `ExpiredMessageError`. Hash, signature and GCM tag are re-verified on every opening. Each
message's outcome is recorded in the security log once per server run.

**Encrypt to self: both ends can read a message.** A version-2 message carries the session key
twice. The recipient opens `encrypted_key` with the key the message was sent to
(`recipient_key_id`); the sender opens `encrypted_key_sender` with the key that signed it
(`sender_key_id`). Both use the same `created_at` freshness guard, so an old stored message
opens for either side. Anyone else gets 404. A **version-1** message has no sender copy: the
recipient still opens it, and `view_message()` returns `error: "NoSenderCopy"` to the sender
(not a failed check; the chat shows "Sent before sender copies were added").

---

## 9. HTTP API: `app/api/`

All routes are under `/api`, served over **HTTPS** only. Protected routes need
`Authorization: Bearer <token>`. Errors return `{"detail": "<message>"}`.

| Method | Path | Body | Response | Auth |
|---|---|---|---|---|
| POST | `/api/auth/register` | `{username, password}` | `{username, fingerprint}` | no |
| POST | `/api/auth/login` | `{username, password}` | `{access_token, token_type, expires_in, username}` | no |
| POST | `/api/auth/logout` | none | `{ok}` (revokes the token, locks the private key) | yes |
| GET | `/api/auth/me` | none | `{username, fingerprint}` | yes |
| GET | `/api/keys/{username}` | none | `{username, public_key_pem, fingerprint}` | yes |
| POST | `/api/keys/rotate` | `{password}` | `{public_key_pem, fingerprint}`; 403 wrong current password or locked out; 500 stored key unreadable | yes |
| POST | `/api/messages/send` | `{recipient, plaintext}` | `EncryptedMessage` | yes |
| GET | `/api/messages/inbox` | none | `list[EncryptedMessage]` | yes |
| GET | `/api/messages/contacts` | none | `list[{username, fingerprint, online, last_message_at}]` (every other user with an active key) | yes |
| GET | `/api/messages/conversation/{username}` | none | `list[{encrypted, decrypted, error}]` exchanged with that user, oldest first | yes |
| GET | `/api/messages/{message_id}` | none | `{encrypted: EncryptedMessage, decrypted: DecryptedMessage \| null, error: str \| null}` | yes |
| GET | `/api/dashboard/stats` | none | `{database: {users, active_keys, messages}, events: {type: count}, messages_verified, messages_rejected, demo: {runs, rejected, accepted, unexpected, by_check}, recent_events: list[SecurityEvent]}` (`events` and `messages_*` are real traffic only; `demo` is the tampering demo; all in memory since the server started; only the caller's events) | yes |
| GET | `/api/dashboard/attacks` | none | `list[{attack, title, description, expected_error, expected_check}]` | yes |
| POST | `/api/dashboard/tamper-demo` | `{attack}` | `{attack, title, description, tampered_field, original_value, tampered_value, accepted, error, detected_by, expected_error, behaved_as_expected, decrypted_plaintext}` | yes |
| GET | `/api/messages/{message_id}/details` | none | `MessageDetails`: envelope, fingerprints, per-step verification results, raw stored JSON | yes |
| POST | `/api/playground/aes/keygen` | none | `{algorithm, key, key_bytes, execution_time_ms}` | yes |
| POST | `/api/playground/aes/encrypt` | `{plaintext, key?}` | `{key, nonce, ciphertext, tag, plaintext_bytes, ciphertext_bytes, key_was_generated, execution_time_ms}` | yes |
| POST | `/api/playground/aes/decrypt` | `{key, nonce, ciphertext, tag}` | `{plaintext, plaintext_b64, tag_verified, execution_time_ms}`; 400 `DecryptionError` if the tag fails | yes |
| POST | `/api/playground/hkdf` | `{secret?, salt?, labels, length}` | `{secret, secret_was_generated, salt, key_bytes, keys: [{label, key}], execution_time_ms}` | yes |
| POST | `/api/playground/sha256` | `{text}` | `{algorithm, digest_hex, digest_bytes, input_bytes, execution_time_ms}` | yes |
| POST | `/api/playground/hmac` | `{message, key?}` | `{algorithm, key, key_bytes, key_was_generated, tag, tag_bytes, execution_time_ms}` | yes |
| POST | `/api/playground/hmac/verify` | `{message, key, tag}` | `{algorithm, valid, execution_time_ms}` | yes |
| GET | `/api/playground/rsa/public-key` | none | `{algorithm, key_bits, public_key_pem, fingerprint, max_plaintext_bytes}` (demo key) | yes |
| POST | `/api/playground/rsa/encrypt` | `{plaintext}` (max 190 UTF-8 bytes) | `{algorithm, ciphertext, plaintext_bytes, ciphertext_bytes, max_plaintext_bytes, execution_time_ms}` | yes |
| POST | `/api/playground/rsa/decrypt` | `{ciphertext}` | `{algorithm, plaintext, plaintext_b64, execution_time_ms}`; 400 `DecryptionError` if rejected | yes |
| POST | `/api/playground/rsa/sign` | `{message}` | `{algorithm, signature, signature_bytes, execution_time_ms}` | yes |
| POST | `/api/playground/rsa/verify` | `{message, signature}` | `{algorithm, valid, execution_time_ms}` | yes |
| POST | `/api/playground/benchmark` | none (fixed workload) | `{note, results: [{operation, algorithm, data_bytes, runs, median_ms}], comparisons: [{label, aes_ms, rsa_ms, ratio}], execution_time_ms}` | yes |
| WS | `/ws?token=<token>` | none | pushes `EncryptedMessage` JSON | yes |

`GET /api/messages/{message_id}/details` (Mariam Tarek) feeds the **message details panel**.
It returns each of the six receive steps as `passed`, `failed`, `not_run` or
`recipient_only`, plus `key_copy` (`"recipient"`, `"sender"`, or `null`). For a version-2
message both ends run all six steps with their own key copy. For a version-1 message the
sender runs steps 0-3 with public keys only and sees steps 4-5 as `recipient_only`
(`key_copy: null`). The envelope includes `encrypted_key_sender` (`null` for version 1).
It never returns the plaintext, private keys, session keys or server secrets;
non-participants get 404.

**Crypto playground** (`/api/playground/...`; AES and HKDF by Mariam Ibrahim, the rest by
Mariam Tarek): every route needs a login token, and every response has `Cache-Control: no-store`.
Validation errors never echo the input. Inputs are size-limited (text up to 10,000 characters,
RSA plaintext up to 190 bytes, HMAC keys 16-64 bytes); there is no rate limit. All keys are throwaway
demo keys. The RSA demo key pair is generated once per server run, in memory only: it is separate
from users' keys and from the dashboard's tampering-demo keys, is never stored in the database, and
its private key is never returned. Benchmark timings are indicative (they depend on the machine).

`GET /api/messages/{message_id}` returns the message itself: when a check
fails, `decrypted` is `null` and `error` names the failed check (e.g. `"InvalidSignatureError"`).
For the sender of a version-1 message, `error` is `"NoSenderCopy"` (section 8). Message responses carry
`Cache-Control: no-store`. `POST /api/messages/send` returns 201, and 422 for an unknown recipient,
yourself or an empty message. The WebSocket closes with code 4401 for a missing, invalid, expired
or revoked token (re-checked every 15 s while open) and 4403 for a foreign `Origin`.

**Error → HTTP status mapping** (done once, in `main.py`):

| Exception | Status |
|---|---|
| `AuthenticationError` | 401 (only for login failures and a missing / invalid / expired token: the frontend logs out on 401) |
| `CurrentPasswordError` | 403 (wrong current password while logged in: the user stays logged in) |
| `KeyNotFoundError` | 404 |
| `KeyRotationError` | 500 (generic message; logged server-side without secrets; not a failed login) |
| `UserExistsError` | 409 |
| `WeakPasswordError` | 422 |
| `CryptoError` (all subclasses) | 400 |

---

## 10. Design decisions and known limitations

- **Server-side keys.** Private keys live on the server, encrypted with the user's
  password, and are unlocked only in memory during a login session. This keeps all
  cryptography in Python, as the project requires. The trade-off: a compromised running
  server could read unlocked keys. A real messenger would keep keys on the client.
- **Metadata is visible.** The server can see the header (who, to whom, when), but not
  the content.
- **Messages use signatures, not HMAC.** An HMAC key is shared, so the recipient
  could forge a message "from" the sender. A signature proves the sender alone made it
  (non-repudiation).
- **Encrypt to self.** Version-2 messages wrap the session key for the sender too, so the
  sender can reread her messages. AES-GCM is not key-committing ("invisible salamanders"):
  two different key copies could in theory open one ciphertext to two texts. Not exploitable
  here, because the server builds each message from one plaintext and one key; see
  [architecture.md, section 4.2](architecture.md#42-sending-a-message-hybrid-encryption).
- **Replay cache is in memory.** Restarting the server clears it. Acceptable for this
  project; the timestamp window still blocks old replays.
