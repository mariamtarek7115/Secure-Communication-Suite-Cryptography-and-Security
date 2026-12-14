# Discussion and Conclusion

<!--
OWNER: TBD
MARKING: "Analysis of results and conclusions" (25%). Top grade: excellent analysis and
complete, relevant conclusions.
TARGET: 2 to 3 pages.
-->

## Achievement of Research Objectives

<!-- Table: each objective from chapter 1 → met / partly met → evidence (section, test). -->

## Analysis and Comparison with Existing Systems

## Limitations

<!-- AUTHOR: Mariam Tarek. Checked against the code on 2026-12-14; the full list with
     mitigations is in docs/architecture.md, section 9. -->

The evaluation in chapter 6 showed that the suite met its security objectives against the
attacks in its threat model. The design nevertheless had limits, which are stated here so
that the results are read in the right scope.

**Trust model.** The suite protected messages in transit and at rest; it was not
end-to-end encrypted. The server performed every encryption, signature, verification and
decryption, and it held each logged-in user's unlocked private key in memory. A
compromised running server could therefore read the messages of logged-in users. This
trade-off followed from the requirement to implement all cryptography in Python on the
server.

**Information not hidden.** Only message bodies were encrypted. Sender, recipient,
timestamps and message identifiers were stored in plain database columns and in the
signed header, so the server and anyone with the database could see who communicated with
whom and when. AES-GCM also preserved length: the ciphertext was exactly as long as the
UTF-8 plaintext, so message lengths were visible to anyone who saw an envelope.

**Key management.** Session keys were transported with long-term RSA keys, so the design
had no forward secrecy: a private key obtained later, together with stored ciphertexts,
would expose all earlier messages for that key. Public keys were distributed by the
server, and their authenticity relied on users comparing fingerprints by hand; there was
no PKI and no warning when a contact's key changed. AES-GCM is not key-committing, which
was harmless only because the server built every message from a single plaintext and
session key.

<!-- PASSWORD HASHING PARAGRAPH: self-contained so it can be replaced if the algorithm
     changes. Also update docs/architecture.md, section 9.2. -->
**Password hashing.** Passwords were hashed with Argon2id [35] using the RFC 9106
low-memory parameters, replacing the bcrypt hashes of the first version. Accounts created
before the change kept working: their bcrypt hash was accepted and replaced by an Argon2id
hash at the next login. An account that never logged in again, however, kept its bcrypt
hash, and checking such a hash took a different time from an Argon2id check, which could
reveal that an account was old. Each check also used 64 MiB of memory, so many
simultaneous logins were costly for the server.

**Implementation.** The login token was passed in the WebSocket URL, because browsers
cannot set headers on a WebSocket. The suite's own log lines redacted it, but any other
proxy in front of the application could have recorded it. The token was also held in
sessionStorage, where a cross-site scripting flaw could read it. The security log, the
dashboard counters, the login lockout table, the list of revoked tokens and the unlocked
private keys were kept in process memory. A restart therefore cleared the statistics and
lockouts, required every user to log in again, and allowed a logged-out token to be
accepted again until it expired (at most 60 minutes). For the same reason the suite ran
as a single process with SQLite. Apart from the login lockout and size limits, the API had
no rate limiting, and the lockout itself allowed anyone to lock an account by entering
five wrong passwords. The chat's "Live · WSS" label was fixed text, shown even when the
application ran without certificates.

**Evaluation.** The backend was covered by 638 automated tests, but the frontend had no
automated unit tests; browser behaviour was verified with a Playwright script and by hand.
Performance figures were measured on a single laptop and are indicative only. The
deployment used locally issued certificates and the Vite development server rather than a
production configuration.

## Future Work

<!-- e.g. client-side key storage, forward secrecy (ephemeral keys), ECC,
     certificate-based authentication, persistent replay cache. -->

Several extensions would address the limitations above:

1. **End-to-end encryption.** Key generation, storage, encryption and decryption could be
   moved into the browser with the WebCrypto API, so the server would store and relay only
   ciphertext. This would also require a key-committing construction.
2. **Forward secrecy and modern curves.** Ephemeral X25519 key agreement, or a ratchet as
   in the Signal protocol, would protect past messages if a long-term key were exposed;
   Ed25519 signatures would shorten keys and signatures.
3. **Key authenticity.** Warnings when a contact's fingerprint changes, a "verified
   contact" state, or certificate-based identities would reduce reliance on manual
   fingerprint comparison.
4. **Password hashing.** A deadline after which remaining bcrypt hashes are expired and
   their users asked to reset the password, and per-client rate limiting of logins to bound
   the memory used by Argon2id.
5. **Session handling.** An `HttpOnly`, `SameSite` cookie or a short-lived single-use ticket
   for the WebSocket would keep the token out of URLs and out of JavaScript.
6. **Persistence and scale.** The security log, counters, lockouts and token revocations
   could be stored in a database or Redis, so they survive restarts and allow several
   server processes. Replay protection already relied on a UNIQUE message identifier in
   the database, so it did not need this change.
7. **Abuse resistance.** Per-user and per-address rate limits, and exponential backoff in
   place of a fixed lockout.
8. **Privacy.** Padding messages to fixed sizes would hide their exact length; reducing
   stored metadata would limit what a database thief could learn.
9. **Testing and deployment.** Automated frontend and browser tests in continuous
   integration, a production build served behind a hardened web server, and certificates
   from a public certificate authority with HSTS.

## Conclusion
