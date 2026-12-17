# System Architecture

**Owner:** Mariam Tarek · **Related:** [interface_contract.md](interface_contract.md) (exact function signatures)

This document explains *how the Secure Communication Suite is put together*: its layers,
how data flows through them, and which threat each design choice defends against.
The interface contract says *what* each function does; this document says *why* and *where*.

---

## 1. Security objectives

| Objective | Meaning | Provided by |
|---|---|---|
| **Confidentiality** | Nobody outside the trusted server can read a message: not a network eavesdropper, not someone with a copy of the database | AES-256-GCM (content) + RSA-OAEP (session key) + TLS (transport); see the trust model in section 5 |
| **Integrity** | Any change to a message is detected | SHA-256 `content_hash` + AES-GCM tag |
| **Authenticity** | The receiver knows who sent the message | RSA-PSS signature + public key fingerprints |
| **Non-repudiation** | The sender cannot deny sending it | RSA-PSS (only the sender holds the private key) |
| **Freshness** | Old messages cannot be re-sent | `message_id` + `timestamp` checked by `ReplayGuard` |
| **Access control** | Only registered, logged-in users can act | Argon2id passwords + HMAC-signed tokens |
| **Protection at rest** | A stolen database does not reveal keys | Private keys encrypted with a password-derived key (scrypt/PBKDF2 + AES-GCM) |

---

## 2. Layered architecture

The backend is split into layers. **Each layer may only call the layers below it**, never
above. This keeps crypto code independent of the web framework, so it can be unit-tested
on its own and reused (e.g. by the encryption worker).

```mermaid
flowchart TB
    subgraph Client["Frontend (React)"]
        UI["Pages: Login · Chat · Message details · My Keys · Dashboard · Crypto playground"]
        APIJS["services/api.js"]
    end

    subgraph L1["1. API layer: app/api/"]
        R["auth_routes · key_routes · message_routes · dashboard_routes · /ws"]
    end

    subgraph L2["2. Service layer"]
        AUTH["authentication/<br/>auth_module"]
        COMM["communication/<br/>communication · websocket_manager"]
        KM["key_management/<br/>key_manager · key_storage"]
    end

    subgraph L3["3. Crypto layer: app/crypto/"]
        HY["hybrid_crypto"]
        AES["aes_module"]
        RSA["rsa_module"]
        HASH["hashing_module"]
        INT["integrity_module"]
        W["encryption_worker"]
    end

    subgraph L4["4. Data layer: app/database/"]
        DB[("SQLite<br/>users · keys · messages")]
    end

    SH["Shared by all layers: schemas.py · exceptions.py · config.py"]

    UI --> APIJS -->|"HTTPS / WSS"| R
    R --> AUTH & COMM & KM
    AUTH --> KM
    COMM --> HY & KM
    KM --> RSA & AES & HASH
    W --> HY
    HY --> AES & RSA & HASH & INT
    INT --> HASH
    AUTH & COMM & KM --> DB
```

| Layer | Responsibility | Must NOT |
|---|---|---|
| **API** | Parse HTTP requests, check the token, call one service function, return JSON | Contain crypto or SQL |
| **Service** | Business logic: who may do what, fetching keys, storing messages | Implement crypto algorithms itself |
| **Crypto** | Pure functions: bytes in, bytes out | Touch the database, HTTP or global state (except `ReplayGuard`) |
| **Data** | Tables and DB sessions | Contain business logic |

`schemas.py`, `exceptions.py` and `config.py` are shared by every layer and import nothing
from the rest of the app, which prevents circular imports.

---

## 3. Components

| Component | Owner | Role |
|---|---|---|
| `aes_module` | Mariam Ibrahim | Encrypts message content (AES-256-GCM); derives sub-keys (HKDF) |
| `rsa_module` | Mariam Tarek | Key pairs; encrypts the session key (OAEP); signs and verifies (PSS) |
| `hashing_module` | Lujy | SHA-256 digests, HMAC, public key fingerprints |
| `integrity_module` | Lujy | Checks `content_hash`; blocks replayed and expired messages |
| `hybrid_crypto` | Mariam Tarek | Runs the full send / receive pipelines in the correct order |
| `encryption_worker` | Mariam Ibrahim | Encrypts messages on background threads (queue-based) |
| `key_storage` | Jana | Encrypts private keys at rest with a password-derived key |
| `key_manager` | Jana | Key generation, distribution (public keys), unlock/lock, rotation |
| `auth_module` | Habiba | Registration, Argon2id password checks (legacy bcrypt upgraded at login), HMAC-signed tokens |
| `communication` | Nada | Send, inbox and open-message logic; connects services to crypto |
| `websocket_manager` | Nada | Real-time delivery of new messages |
| `database` | Jana | SQLAlchemy models and sessions |
| Frontend | Habiba (lead) + one page per member | User interface |

---

## 4. Main flows

### 4.1 Registration and login

```mermaid
sequenceDiagram
    actor U as User
    participant API as auth_routes
    participant A as auth_module
    participant K as key_manager
    participant DB as Database

    U->>API: POST /register {username, password}
    API->>A: register_user()
    A->>A: validate_password_strength(), hash_password() (Argon2id)
    A->>DB: save user
    A->>K: create_user_keys(password)
    K->>K: generate_rsa_keypair()
    K->>K: encrypt_private_key(private, password)
    K->>DB: store public key, encrypted private key, fingerprint
    API-->>U: {username, fingerprint}

    U->>API: POST /login {username, password}
    API->>A: authenticate_user()
    A->>K: unlock_private_key(password) (kept in memory only)
    A->>A: create_access_token() (HMAC-signed)
    API-->>U: {access_token}
```

The password is used twice and stored zero times: Argon2id checks the login, and a separate
slow KDF turns it into the key that unlocks the private key.

### 4.2 Sending a message (hybrid encryption)

```mermaid
sequenceDiagram
    actor A as Alice (sender)
    participant C as communication
    participant H as hybrid_crypto
    participant DB as Database
    participant WS as websocket_manager
    actor B as Bob (recipient)

    A->>C: POST /messages/send {recipient: bob, plaintext}
    C->>C: get Alice's unlocked private key, Bob's public key
    C->>H: encrypt_message()
    Note over H: 1. random AES-256 session key<br/>2. AES-GCM encrypt plaintext → nonce, ciphertext, tag<br/>3. RSA-OAEP encrypt session key with Bob's public key → encrypted_key<br/>   and with Alice's public key → encrypted_key_sender<br/>4. build EncryptedMessage (version 2)<br/>5. content_hash = SHA-256(signing_payload)<br/>6. signature = RSA-PSS(Alice's private key)
    H-->>C: EncryptedMessage
    C->>DB: store (encrypted only) + sender_key_id, recipient_key_id
    C->>WS: push to Bob and to Alice's other tabs
    WS-->>B: EncryptedMessage
```

**Encrypt to self.** The body is encrypted once, but the session key is wrapped twice: once
for the recipient and once for the sender, so both can open the message later (for example
after a page reload). Nobody else holds either private key. Alice's public key is derived
from the private key she signs with (`rsa_module.public_key_from_private`), so the key copy
always matches the `sender_key_id` stored with the message, even after a key rotation.

**Envelope fields** (`EncryptedMessage`, protocol version 2):

| Field | Content | Encoding |
|---|---|---|
| `version` | Protocol version: 2 (1 is still accepted) | integer |
| `message_id`, `sender`, `recipient`, `timestamp` | Header: who, to whom, when (Unix seconds), unique ID | text / integer |
| `algorithms` | Names of the algorithms used (checked at step 0) | object |
| `ciphertext`, `nonce`, `tag` | The body, AES-256-GCM encrypted with the session key | base64 |
| `encrypted_key` | Session key, RSA-OAEP under the **recipient's** public key | base64 |
| `encrypted_key_sender` | Session key, RSA-OAEP under the **sender's** public key; absent (null) in version 1 | base64 |
| `content_hash` | SHA-256 of the signing payload: every field above | hex |
| `signature` | RSA-PSS by the sender over the same signing payload | base64 |

`encrypted_key_sender` is part of the signing payload, so swapping, altering or removing it is
detected (content hash, signature, or step 0 for a version-2 message without it). In version 1
the field is left out of the payload entirely, so old messages verify exactly as before.

**Known limitation: AES-GCM is not key-committing** ("invisible salamanders"). Someone who
creates a message could, in principle, wrap a *different* session key in each copy and craft
one ciphertext that decrypts to two different texts under the two keys, so the sender and the
recipient would read different messages. This cannot happen here: the server builds every
message itself from one plaintext and one session key, and the signature covers both copies.
A client-side (end-to-end) design would need a key-committing scheme, e.g. a hash of the
session key inside the signed payload.

### 4.3 Receiving a message

```mermaid
sequenceDiagram
    actor B as Bob (or Alice)
    participant C as communication
    participant H as hybrid_crypto

    B->>C: GET /messages/{id}
    C->>H: decrypt_message(reader's private key, Alice's public key, key_copy)
    Note over H: 0. version + algorithms supported, sender copy present iff version 2 → CryptoError<br/>1. recompute content_hash → IntegrityError<br/>2. verify RSA-PSS signature → InvalidSignatureError<br/>3. ReplayGuard → ReplayError / ExpiredMessageError<br/>4. RSA-OAEP decrypt the reader's key copy → DecryptionError<br/>5. AES-GCM decrypt + check tag → DecryptionError
    H-->>C: DecryptedMessage (all checks passed)
    C-->>B: {encrypted, decrypted, error: null}
```

**Who opens which copy.** The recipient opens `encrypted_key` with the key the message was
sent to; the sender opens `encrypted_key_sender` with the key that signed it. Anyone else gets
404. Stored messages are re-opened on every view, so freshness is judged against the time the
server stored the message (`created_at`), not the current time: an old message still opens for
both sides. A version-1 message has no sender copy: the recipient opens it, and the sender sees
it locked ("Sent before sender copies were added").

**Verify before decrypt:** the cheap checks (hash, signature, replay) run first, so a forged
or replayed message is rejected before any private-key decryption happens.
If any step fails, the details panel shows which one.

**Why hybrid?** RSA can only encrypt ~190 bytes and is orders of magnitude slower than AES
(our benchmarks in `test_results.md` will measure the exact difference).
AES is fast but needs both sides to share a key. Hybrid encryption uses each for what it
is good at: AES encrypts the data, RSA delivers the AES key.

---

## 5. Data protection: in transit and at rest

### Trust model: a trusted server

The suite protects messages **in transit and at rest**. It is **not end-to-end encrypted**:
the server is trusted, and it performs all encryption and decryption.

- **The server does the cryptography.** When a user sends a message, the server encrypts and
  signs it (`hybrid_crypto.encrypt_message`). When the recipient opens it, the server
  verifies and decrypts it (`hybrid_crypto.decrypt_message`) and returns the plaintext over
  HTTPS. The browser never handles keys.
- **The server holds unlocked private keys during a session.** Private keys are stored
  encrypted with a key derived from the user's password. At login the server decrypts them
  into memory and keeps them there until logout or token expiry, so it can sign and decrypt
  on the user's behalf.
- **Plaintext exists only in server memory.** It is present while a message is encrypted or
  opened, and is never written to the database or to logs.

What this design protects against, and what it does not:

| Protected | Not protected |
|---|---|
| Network eavesdropping and tampering (TLS + message encryption and signatures) | A compromised or malicious running server, which can read the messages of logged-in users |
| Theft of the database or a backup: only ciphertext, Argon2id hashes and encrypted private keys | Someone with access to server memory while users are logged in |
| Tampering with stored messages (hash, signature and GCM tag are re-checked on every opening) | |
| Forged, replayed or downgraded messages | |

This trade-off keeps all cryptography in Python, as the project specification requires.
True end-to-end encryption would move key storage, encryption and decryption into the
users' browsers (e.g. with the WebCrypto API), so the server would only ever see ciphertext.
This is listed as future work.

### Encryption in transit and at rest

**Two independent layers of encryption in transit (defence in depth):**

```
┌────────────────── TLS (HTTPS / WSS) ───────────────────┐
│  ┌──────────── Application-level hybrid ────────────┐  │
│  │ AES-GCM ciphertext + RSA-encrypted key + signature│  │
│  └──────────────────────────────────────────────────┘  │
└────────────────────────────────────────────────────────┘
```

- **TLS** protects everything on the network, including passwords and tokens. It ends at
  the server.
- **Hybrid encryption** protects each message on its own, independently of TLS: the server
  encrypts it for the recipient as soon as it arrives and stores only that ciphertext. The
  server decrypts it again only when the logged-in recipient opens it.
- Traffic captures (Wireshark) should show only TLS records. Messages stored in the
  database should show only ciphertext.

**At rest:**

| Data | Stored as |
|---|---|
| Passwords | Argon2id hash (salted, slow, memory-hard) |
| Private keys | AES-256-GCM ciphertext under a scrypt/PBKDF2-derived key |
| Public keys, fingerprints | Plain (they are public by design) |
| Messages | Full `EncryptedMessage`: ciphertext only |
| Secrets (`SECRET_KEY`) | `.env` file, never committed (see `.env.example`) |
| TLS certificates | `certs/`, never committed |

---

## 6. Threat model

| Threat | Attack | Defence | Detected by |
|---|---|---|---|
| Eavesdropping | Attacker sniffs network traffic | TLS + AES-GCM content encryption | Not readable |
| Tampering | Attacker modifies ciphertext or header | SHA-256 hash, RSA-PSS signature, GCM tag | `IntegrityError`, `InvalidSignatureError`, `DecryptionError` |
| Key copy swap | Attacker alters, swaps or removes `encrypted_key_sender` | Both key copies are hashed and signed; version 2 requires the sender copy | `IntegrityError`, `InvalidSignatureError`, `CryptoError` |
| Impersonation | Attacker sends a message "from" Alice | RSA-PSS signature with Alice's private key | `InvalidSignatureError` |
| Replay | Attacker re-sends a captured valid message | Unique `message_id` + timestamp window | `ReplayError`, `ExpiredMessageError` |
| Key substitution | Attacker swaps in their own public key | Fingerprint comparison between users | User sees a different fingerprint |
| Database theft | Attacker copies the database | Argon2id hashes, encrypted private keys, ciphertext-only messages | Nothing useful exposed |
| Password guessing | Brute-force login | Argon2id (slow, memory-hard) + password policy + lockout | `AuthenticationError` |
| User enumeration | Probe which usernames exist | Identical error for unknown user and wrong password | Not distinguishable |
| Token forgery | Craft or extend a login token | HMAC-SHA-256 with server secret + expiry | `AuthenticationError` |
| Nonce reuse | Same AES key + nonce used twice | Fresh session key and nonce per message | Prevented by design |
| Compromised server | Attacker controls the running server | Out of scope: the server is trusted (section 5) | Not defended |

Out of scope and known limitations are listed in section 10 of the
[interface contract](interface_contract.md#10-design-decisions-and-known-limitations).

---

## 7. Technology stack

| Concern | Choice | Why |
|---|---|---|
| Language | Python 3.12 | Required by the project |
| Crypto library | PyCryptodome | Used by the project skeleton; provides AES-GCM, RSA-OAEP/PSS, SHA-256, HMAC, HKDF, scrypt |
| Password hashing | Argon2id (RFC 9106, argon2-cffi defaults) | Salted, deliberately slow and memory-hard; old bcrypt hashes are upgraded at login |
| Web framework | FastAPI + Uvicorn | Async (WebSockets), automatic request validation with Pydantic, built-in API docs at `/docs` |
| Data models | Pydantic v2 | One definition of the message format, shared by API and crypto |
| Database | SQLite + SQLAlchemy | No server to install; enough for a demo |
| Frontend | React | Component-based; one page per team member |
| Testing | pytest + FastAPI TestClient | Unit tests per module + end-to-end tests |

---

## 8. Deployment (demo setup)

```
Browser (React dev server) ──HTTPS/WSS──▶ Uvicorn + FastAPI ──▶ SQLite file
                                          (certs/cert.pem, key.pem)
```

- The backend runs with `uvicorn app.main:app --ssl-certfile certs/cert.pem --ssl-keyfile certs/key.pem`.
- Local certificates are self-signed (or created with `mkcert`) and stay in `certs/`.
- Settings come from `.env`, loaded by `config.py`.

---

## 9. Limitations and future work

Each item below describes what the code does today, why, and how it could be improved.
They were checked against the code on 2026-12-14.

### 9.1 Design limitations

- **Trusted server, not end-to-end encrypted.** The server encrypts, signs, verifies and
  decrypts every message, and it holds each logged-in user's unlocked private key in memory
  (section 5). A compromised running server can read the messages of logged-in users.
  *Why:* the project requires all cryptography in Python. *Mitigation:* move key storage,
  encryption and decryption into the browser (WebCrypto), so the server sees only
  ciphertext.
- **Metadata is visible.** Sender, recipient, timestamps and message identifiers are stored
  in plain database columns and in the signed message header, and the server sees who is
  online and who talks to whom. Only the message body is encrypted. *Mitigation:* this is
  hard to avoid with a central server; sealed-sender techniques or padding the traffic
  would reduce it.
- **Message length leaks.** AES-GCM is a stream mode, so the ciphertext is exactly as long
  as the UTF-8 plaintext. Anyone who sees a stored or transmitted envelope learns the
  message length (TLS does not hide lengths either). *Mitigation:* pad plaintexts to
  fixed buckets (for example, multiples of 256 bytes) before encryption.
- **No forward secrecy.** Session keys are wrapped with long-term RSA keys (RSA-OAEP key
  transport). Anyone who later obtains a user's private key and the stored ciphertexts can
  read all of that user's past messages. Key rotation limits this only for messages
  encrypted after the rotation. *Mitigation:* ephemeral key agreement (for example
  X25519) or a ratchet, as in the Signal protocol.
- **Fingerprints are checked by hand.** Public keys are distributed by the server, and users
  are asked to compare SHA-256 fingerprints in person or by phone. There is no PKI and no
  automatic key-change warning. *Mitigation:* warn when a contact's fingerprint changes,
  and let users mark a contact as verified.
- **AES-GCM is not key-committing ("invisible salamanders").** This cannot be exploited
  today, because the server builds every message from one plaintext and one session key
  (section 4.2). It would matter in a client-side design. *Mitigation:* a key-committing
  scheme, or a hash of the session key inside the signed payload.

### 9.2 Implementation limitations

<!-- PASSWORD HASHING ITEM: self-contained so it can be replaced if the algorithm changes.
     Also update docs/report/07_discussion_and_conclusion.md. -->
- **Password hashing: Argon2id, with a bcrypt migration.** Passwords are hashed with
  Argon2id using argon2-cffi's defaults, RFC 9106's recommended low-memory profile
  (time cost 3, 64 MiB, parallelism 4; `_password_hasher` in `auth_module.py`). There is
  no 72-byte limit any more; passwords are capped at 256 characters
  (`MAX_PASSWORD_LENGTH`) to bound the work per request. Accounts created earlier still
  hold a bcrypt hash: `_verify_and_upgrade()` (used by login and by the key-rotation
  password check) accepts it and replaces it with an Argon2id hash at the next correct
  password. Remaining limitations: (1) an account that never logs in again keeps its
  bcrypt hash; (2) checking a legacy bcrypt hash takes a different time than an Argon2id
  check, which can reveal that an account is old (not whether a username exists: unknown
  names are checked against an Argon2id dummy hash); (3) each check uses 64 MiB, so many
  simultaneous logins cost memory. *Mitigation:* expire or force a reset of bcrypt
  hashes after a deadline; rate-limit logins per client.
- **Login token in the WebSocket URL.** Browsers cannot set headers on a WebSocket, so the
  chat connects to `wss://…/ws?token=…`. The suite's own logs are protected:
  `TokenRedactingFilter` removes the token from Uvicorn's log lines. However, any other
  proxy or server in front of the app could log the full URL. *Mitigation:* a short-lived,
  single-use ticket in the URL, or send the token as the first WebSocket message.
- **Token kept in sessionStorage.** The login token is readable by JavaScript in the tab, so
  a cross-site scripting bug could steal it. It expires after 60 minutes. *Mitigation:* an
  `HttpOnly`, `Secure`, `SameSite=Strict` cookie, plus a strict Content Security Policy.
- **"Live · WSS" label is fixed text.** The chat's connection badge says "Live · WSS"
  whenever the socket is open. The same applies to the sentence under the chat that
  mentions HTTPS and WSS. It is still shown when the app runs without certificates over
  plain `ws://`. *Mitigation:* derive the label from `window.location.protocol`.
- **State kept in memory, lost on restart.** The following are held in process memory:
  - the security log (newest 500 events);
  - the dashboard counters and the demo tally;
  - the login lockout table;
  - the list of logged-out (revoked) tokens;
  - the unlocked private keys.

  A restart clears the dashboard statistics and resets lockouts. It also forces everyone to
  log in again, because the keys are locked. A token that was logged out before the restart
  becomes usable again until it expires (at most 60 minutes), although its user's keys stay
  locked until the next login. Replay protection does not depend on memory: message IDs are
  UNIQUE in the database. *Mitigation:* store the log, the counters, the lockouts and the
  revocations in the database or in Redis.
- **Single process, SQLite.** Because of the in-memory state above and the WebSocket
  connection registry, the suite runs as one process. *Mitigation:* a shared store
  (Redis), a message broker for WebSocket fan-out, and PostgreSQL.
- **No rate limiting.** Apart from the login lockout and request size limits (4,000
  characters per message, playground input limits), nothing limits how often an
  authenticated user can call the API. The lockout also lets anyone lock an account by
  guessing its password five times. *Mitigation:* per-IP and per-user rate limits (for
  example `slowapi` or a reverse proxy), and CAPTCHA or exponential backoff instead of a
  hard lockout.
- **Spaces-only messages.** The chat form refuses a blank message, but the API accepts a
  message made only of spaces (it checks only 1 to 4,000 characters). *Mitigation:* reject
  `plaintext.strip() == ""` on the server.
- **Demo deployment.** Certificates come from a local CA (mkcert) and the frontend is served
  by the Vite dev server. *Mitigation:* a production build behind a web server with a
  public CA certificate and HSTS.

### 9.3 Testing limitations

- The backend has 638 automated tests (see `docs/test_results.md`). The frontend has no
  automated unit tests. `backend/tests/test_end_to_end.py` is still a placeholder.
  Browser behaviour was checked by the Playwright script `scripts/take_screenshots.py` and
  by hand.
- Benchmark figures (playground and `docs/benchmark_results.md`) depend on the machine and
  its load. They are indicative only.
