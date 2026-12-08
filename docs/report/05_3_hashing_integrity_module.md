## Hashing and Integrity Module

<!--
OWNER: Lujy
PHASE QUESTION ANSWERED: Phase 2 Q3: How does the hashing module ensure data integrity?
SOURCE: backend/app/crypto/hashing_module.py, integrity_module.py, app/security_log.py,
        app/api/dashboard_routes.py, frontend/src/pages/DashboardPage.jsx,
        tests/test_hashing.py, test_integrity.py, test_security_log.py, test_dashboard.py
TODO before submission: re-check the test counts (93 module tests, 407 in the integrated
suite on Dec 8) against the final CI run on main, and update them if tests were added.
-->

### Overview

The hashing and integrity module ensures that a message is received exactly as it was
sent, that each public key can be identified reliably, and that a captured message
cannot be delivered a second time. It also makes these checks visible to users through a
security dashboard. It consists of two cryptographic files and two supporting files:

- `hashing_module.py` provides the primitives: SHA-256 digests [4], HMAC-SHA-256 [5] and
  public key fingerprints.
- `integrity_module.py` applies them to messages: it checks each message's content hash
  and rejects replayed or expired messages.
- `security_log.py` records security events, such as rejected messages and failed logins.
- `dashboard_routes.py` and the *Security dashboard* page present the events and run a
  live tampering demonstration.

The module is used by three other modules. The hybrid encryption pipeline (Section 5.2)
calls it to compute and verify content hashes, to block replays and to report the
sender's fingerprint. The key management module (Section 5.4) stores a fingerprint with
every public key. The authentication module (Section 5.5) signs login tokens with HMAC.

**How the module ensures data integrity (Phase 2, Question 3).** A cryptographic hash
function maps data of any length to a fixed-size digest, such that changing even one bit
of the input changes about half of the output bits, and it is computationally infeasible
to find two inputs with the same digest. The sender therefore computes the SHA-256 digest
of every message and sends it with the message. The receiver recomputes the digest from
the message it received and compares the two: if any byte was altered in transit or in
storage, the digests differ and the message is rejected with an `IntegrityError` before
any decryption takes place. Because an attacker could alter a message *and* recompute its
digest, the hash is not used alone: it is one of three layered integrity checks, together
with the RSA-PSS signature and the AES-GCM authentication tag, as described below.

Table 5.3.1 lists the public functions; their exact signatures are defined in the
interface contract (`docs/interface_contract.md`, Sections 4.3 and 4.4).

| Function | Purpose |
|------------------------------|------------------------------------------|
| `sha256(data)`, `sha256_hex(data)` | SHA-256 digest as 32 raw bytes or 64 hexadecimal characters |
| `verify_hash(data, expected_hex)` | Recompute and compare a digest in constant time |
| `hmac_sha256(key, data)`, `verify_hmac(key, data, tag)` | Create and check a keyed message authentication code |
| `fingerprint(public_key_pem)` | Short, human-comparable identifier of a public key |
| `check_content_hash(message)` | Verify a received message's content hash |
| `ReplayGuard.check_and_record(message_id, timestamp)` | Accept each message only once, within a time window |

: Table 5.3.1: Public functions of the hashing and integrity module

### SHA-256 Content Hash

Every message carries a `content_hash` field: the SHA-256 digest, in hexadecimal, of the
message's **signing payload**. The signing payload is the canonical encoding of every
field except the hash and the signature (Section 5.2), so the hash covers the header
(sender, recipient, timestamp, message identifier, algorithms) as well as the encrypted
content (encrypted session key, nonce, ciphertext and tag).

On receipt, `check_content_hash()` recomputes the digest from the received fields and
compares it with the transmitted value. The comparison uses `hmac.compare_digest`, which
takes the same time whether the values differ in the first character or the last. An
ordinary string comparison stops at the first difference, and Kocher [31] showed that
such timing differences can leak secret values to an attacker who measures response
times. The same constant-time comparison is used for every hash and tag in the suite.

The project specification allows either SHA-256 or MD5. MD5 was rejected: practical
collision attacks have been known since 2005 [28], and SHA-1 has also been broken [29].
SHA-256, part of the SHA-2 family standardized in FIPS 180-4 [4], has no known practical
attack and offers 128-bit collision resistance.

**What the content hash does and does not protect against.** A plain hash requires no
secret, so an attacker who modifies a message can simply recompute its hash. The content
hash alone therefore detects accidental corruption, not deliberate tampering. Deliberate
tampering is detected by the next check in the pipeline: the RSA-PSS signature is
computed over the same signing payload with the sender's private key, which the attacker
does not have. The suite therefore provides integrity in three layers:

| Layer | Check | Detects | Who can forge it |
|------|------------------------|------------------------|------------------------|
| 1 | SHA-256 content hash | Any change, including accidental corruption | Anyone (no key needed) |
| 2 | RSA-PSS signature over the same payload | Any deliberate change to any field | Only the holder of the sender's private key |
| 3 | AES-GCM authentication tag | Any change to the ciphertext | Only a holder of the session key |

: Table 5.3.2: Layered integrity checks

The content hash remains useful as the cheapest check: it is computed before the
signature, so a corrupted message is rejected without any RSA operation, and the specific
`IntegrityError` lets the security dashboard distinguish corruption from forgery.

### HMAC

A hash-based message authentication code (HMAC) [5], [30] combines a hash function with
a secret key:

$$\text{HMAC}(K, m) = H\big((K \oplus \text{opad}) \,\|\, H((K \oplus \text{ipad}) \,\|\, m)\big)$$

Only a party holding $K$ can produce a valid tag. The nested construction is used instead
of the simpler $H(K \,\|\, m)$, because SHA-256 is vulnerable to length-extension attacks:
given $H(K \,\|\, m)$, an attacker can compute a valid hash for $m$ followed by extra data
without knowing $K$.

In the suite, HMAC-SHA-256 protects **login tokens**. The authentication module signs each
token with a server-side secret key, and every protected request verifies the tag before
trusting the username inside the token. `hmac_sha256()` rejects an empty key, and
`verify_hmac()` returns `False`, without raising an exception, for a wrong, truncated or
malformed tag.

HMAC is not used to protect messages. An HMAC key must be shared by sender and receiver,
so the receiver could create a message and claim it came from the sender. A digital
signature can only be produced by the sender, which provides non-repudiation.

### Public Key Fingerprints

A public key is several hundred characters long, which is impractical for people to
compare. A fingerprint is a short digest of the key that two users can compare, for
example by reading it aloud, to confirm that the key the server gave them really belongs
to their contact. This defends against **key substitution**, where an attacker replaces a
user's public key with their own in order to read messages intended for that user.

`fingerprint()` computes SHA-256 over the key's DER-encoded SubjectPublicKeyInfo
structure and formats the result as 32 uppercase hexadecimal pairs separated by colons,
for example `3A:F1:…:9C`. Two design decisions make the fingerprint reliable:

- **Hashing the DER encoding, not the PEM text.** PEM is base64 text whose line endings
  and line breaks may change when the key is copied or stored. The DER encoding is the
  unique binary form of the key, so the same key always produces the same fingerprint.
- **Only public keys are fingerprinted.** If a private key is passed by mistake, the
  function computes the fingerprint of its public half, so the private key never enters
  a value that is displayed or stored.

Fingerprints are stored with each key in the database (Section 5.4), returned by the
public key directory, shown on the *My Keys* page and attached to every decrypted message.

### Replay Protection

A **replay attack** occurs when an attacker records a valid message and delivers it again
later [38]. The replayed message is genuine, so its hash, signature and GCM tag are all
valid, and none of the previous checks detects it. The `ReplayGuard` class adds a
freshness check based on two fields that every message carries and that are covered by
the signature, so they cannot be changed: a unique `message_id` (a random UUID) and a
`timestamp`.

`check_and_record()` applies two rules, in order:

1. **Time window.** If the timestamp differs from the server's current time by more than
   the window (300 seconds by default, configurable), the message is rejected with
   `ExpiredMessageError`. The window also allows for small differences between clocks.
2. **Seen identifiers.** If the `message_id` has already been recorded, the message is
   rejected with `ReplayError`. Otherwise the identifier is recorded and the message is
   accepted.

The two rules complement each other. Rule 2 alone would require remembering every
identifier forever, and rule 1 alone would allow replays within the window. Combined, an
identifier needs to be remembered only while its timestamp is inside the window: after
that, rule 1 already rejects the message. The guard therefore removes expired
identifiers, so its memory use stays bounded by the number of messages received in one
window.

The guard is shared by all request handlers, which run in parallel. A lock makes the
check and the recording a single **atomic** operation. Without it, two copies of the same
message arriving at the same moment could both find the identifier unrecorded and both be
accepted.

In the receive pipeline (Table 5.2.3), the replay check runs **after** the signature
check. If it ran first, an attacker could send a forged message that reuses the
identifier of a genuine message still in transit. The forgery would be rejected by the
signature check, but its identifier would already be recorded, so the genuine message
would then be rejected as a replay.

### Security Dashboard and Event Log

Integrity checks normally work invisibly: a rejected message simply never appears. The
security dashboard makes them observable, which serves both users and the demonstration
of the project.

**Security event log.** `security_log.py` keeps a record of security-relevant events. The
modules that perform checks report their outcomes: a message that passes every check, a
message rejected by a specific check, a failed or successful login, and a key rotation.
Rejections are classified automatically from the exception raised, so the log shows not
only *that* a message was rejected but *which* check stopped it. The log follows the
suite's rule that secrets are never logged: an event holds only its type, time, username,
message identifier and a short fixed description, never keys, tokens or message content.
It is thread-safe and keeps the 500 most recent events in memory, while totals per event
type are kept since the server started.

**Dashboard.** The *Security dashboard* page shows:

- totals of messages verified and rejected, and the numbers of users, active keys and
  stored messages;
- the number of messages blocked by each check: content hash, signature, replay guard,
  time window and decryption;
- the logged-in user's most recent security events. Each user sees only their own events,
  so the log does not reveal who else is communicating.

**Live tampering demonstration.** The dashboard can run twelve attacks against a real
message. For each run, the server encrypts, hashes and signs a fresh message between two
throwaway demonstration users, applies the chosen attack, and passes the result through
the unmodified receive pipeline. The page then shows the field that was changed, its
original and received values, whether the message was accepted, and which check rejected
it. A *Run all attacks* button runs the whole set and confirms that each attack was stopped
by the intended check. The attacks and their results are analysed in Section 6.4. The
demonstration never uses real users' keys or messages, and every run is itself recorded in
the security log.

### Design Decisions

| Decision | Alternative rejected | Rationale |
|------------------------|------------------------|------------------------------------|
| SHA-256 | MD5 (allowed by the specification) | MD5 has practical collision attacks [28] |
| Constant-time comparison of every hash and tag | `==` comparison | Prevents timing attacks [31] |
| Hash covers header and encrypted content | Hash of the ciphertext only | Changes to the sender, recipient or timestamp are also detected |
| Signatures for messages, HMAC only for tokens | HMAC for messages | A shared HMAC key would let the receiver forge messages |
| HMAC construction | $H(K \,\|\, m)$ | SHA-256 is vulnerable to length extension |
| Fingerprint of the DER encoding | Fingerprint of the PEM text | Independent of formatting and line endings |
| Message identifier plus time window | Identifier only, or timestamp only | Bounded memory and no replays inside the window |
| Atomic check-and-record under a lock | Separate check and record steps | Concurrent copies of a message cannot both be accepted |
| Verification functions return `False` for malformed input | Raising an exception | Callers handle "invalid" in one place; untrusted input cannot crash the check |
| Event log records outcomes only, never content | Logging full requests | Logs are a common source of leaked secrets |
| Each user sees only their own events | A global event list | Would reveal who communicates with whom |
| Tampering demo uses throwaway demo keys | Tampering with real messages | The demonstration cannot affect real users |

: Table 5.3.3: Design decisions

### Testing

The module is covered by 93 automated tests written with pytest: 27 for
`hashing_module.py`, 26 for `integrity_module.py`, 16 for `security_log.py` and 24 for the
dashboard routes. All tests pass. Table 5.3.4 groups them by purpose.

| Group | Tests | What is verified |
|------------------|------|------------------------------------------------------|
| SHA-256 | 3 | Known-answer vectors from FIPS 180 [4], output format, one-bit input change |
| Hash verification | 8 | Correct hash accepted (case-insensitive); wrong, truncated, empty, non-hexadecimal and missing values rejected; modified data rejected |
| HMAC | 10 | Known-answer vector from RFC 4231; round trip; wrong key, modified data, modified tag, malformed tags and empty key rejected |
| Fingerprints | 6 | Format; equal to SHA-256 of the DER key decoded independently; unaffected by line endings; private key gives the public key's fingerprint; different keys differ; invalid keys rejected |
| Tampering | 12 | One-byte change to the encrypted key, nonce, ciphertext or tag; change to the sender, recipient, timestamp or identifier; modified hash: all rejected with `IntegrityError` |
| Replay protection | 14 | First delivery accepted; replay rejected; timestamps outside the window rejected and not recorded; window boundaries; expired identifiers forgotten; concurrent replays |
| Security event log | 16 | Ordering, per-user filtering, bounded size, truncation, mapping of each exception to its event type, 2,000 concurrent records counted exactly |
| Dashboard | 24 | Login required on every route; statistics; behaviour when the database is unavailable; each of the 12 attacks rejected by the intended check; the unmodified message accepted and decrypted |

: Table 5.3.4: Hashing and integrity module tests

Three techniques strengthen these results:

- **Known-answer tests.** SHA-256 and HMAC outputs are compared with the published test
  vectors of FIPS 180 and RFC 4231, which confirms that the functions compute the
  standard algorithms and not merely something consistent with themselves.
- **A controllable clock.** `ReplayGuard` accepts an optional clock function. The tests
  replace it with a clock they control, so window boundaries (exactly 300 seconds) and
  expiry can be tested precisely and without waiting.
- **A concurrency test.** Twenty threads, released at the same moment, submit the same
  message. Exactly one is accepted and nineteen are rejected, which confirms that the
  check and the recording are atomic.

**Integration.** With all modules integrated, the complete backend test suite (407
tests) passes. The attack simulations of Section 5.2 then run against this module's real
functions: tampering with any field of a real encrypted message is detected, and replayed
and expired messages are rejected. An end-to-end run through the HTTP interface (register,
log in, run a tampering demonstration, read the statistics, log out) confirmed that the
dashboard works with real accounts and is refused after logout.

### Limitations

- **The content hash is not authentication.** As explained above, it detects corruption
  only; protection against deliberate tampering depends on the signature check.
- **The event log is held in memory.** Like the replay cache, it is cleared when the
  server restarts, so it supports monitoring and demonstration rather than a permanent
  audit trail.
- **The replay cache is held in memory.** Restarting the server clears it, so a message
  received shortly before a restart could be accepted once more within its time window.
  Storing seen identifiers in the database would remove this gap.
- **Clock dependence.** The time window assumes that the sender's and server's clocks
  agree to within five minutes. A badly set clock causes genuine messages to be rejected.
- **Fingerprints must be compared by people.** The suite displays fingerprints but cannot
  force users to compare them through a separate channel. A user who never checks a
  contact's fingerprint is not protected against key substitution by a malicious server.
- **Quantum computing.** Grover's algorithm would reduce the preimage resistance of
  SHA-256 from 256 to 128 bits, which is still considered secure. The RSA signatures that
  the integrity design relies on are the weaker point (Section 5.2).
