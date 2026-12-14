# Testing and Results

<!--
OWNER: Mariam Ibrahim (suggested, test lead)
MARKING: "Analysis of results" (shared with chapter 7, 25%).
PHASE QUESTIONS ANSWERED HERE:
  - Phase 4 Q2: What types of tests were conducted on the suite?
SOURCE: docs/test_results.md, pytest output, benchmark scripts.
Present results in tables and charts, and INTERPRET them: what does each result show?
TARGET: 3 to 4 pages.
-->

## Test Strategy

## Unit Test Results

## Integration and End-to-End Test Results

## Security Test Results: Attack Simulations

<!--
AUTHOR: Lujy (security test analysis, per the work plan). Mariam Ibrahim (chapter owner) to review.
SOURCE: test_hybrid.py, test_rsa.py, test_aes.py, test_hashing.py, test_integrity.py,
        test_key_management.py, test_auth.py, test_dashboard.py.
TODO before submission: re-run the full suite on main after the final merge and confirm
every row still passes; add Nada's traffic capture result to the "Eavesdropping" row.
-->

Functional tests show that the suite works for honest users. Security tests show that it
also *fails safely* for dishonest ones: each test plays the role of an attacker, performs
one attack from the threat model (Section 3), and asserts that the attack is rejected
**by the intended check**, not merely rejected. A test that expects an `IntegrityError`
fails if the message is instead rejected by a later check, so the tests verify the order
of the receive pipeline as well as its outcome.

The attacks were simulated at two levels. Unit tests attack each module in isolation, and
end-to-end tests attack complete messages produced by the real hybrid encryption pipeline.
Twelve message attacks, plus an unmodified control message, are also available interactively
in the security dashboard, which runs them against a freshly encrypted message during the demonstration. All tests
below passed with every module integrated.

### Message Attacks

Table 6.4.1 lists the attacks on messages. "Naive" attackers change a field and leave the
content hash unchanged. "Informed" attackers also recompute the content hash, which needs
no key.

| # | Attack | Simulation | Expected result | Actual result | Detecting check |
|------------|------------------------|------------------------------------------|------------------------|------------------------|------------------------------------|
| 1 | Naive tampering | Flip one bit of the ciphertext, nonce, tag, encrypted key or sender's key copy; or change the sender, recipient, timestamp or message identifier (9 fields) | Rejected | Rejected (9/9) | SHA-256 content hash (`IntegrityError`) |
| 2 | Informed tampering | As 1, then recompute the content hash (9 fields) | Rejected | Rejected (9/9) | RSA-PSS signature (`InvalidSignatureError`) |
| 3 | Hash or signature modified | Change the content hash; flip one bit of the signature | Rejected | Rejected | Content hash; signature |
| 4 | Impersonation | Mallory signs a message as "alice" with her own key; or changes the sender name and recomputes the hash | Rejected | Rejected | RSA-PSS signature |
| 5 | Wrong sender key | The receiver verifies with a key that is not the sender's | Rejected | Rejected | RSA-PSS signature |
| 6 | Interception | Mallory receives Bob's message and decrypts with her private key | No plaintext | Rejected | RSA-OAEP (`DecryptionError`) |
| 7 | Stolen signing key | Attacker with Alice's private key flips a ciphertext bit and re-signs | Rejected | Rejected | AES-GCM tag (`DecryptionError`) |
| 8 | Replay | Deliver a valid message twice | Second copy rejected | Rejected | Replay guard (`ReplayError`) |
| 9 | Old or future message | Validly signed message timestamped 10 minutes in the past or future | Rejected | Rejected | Replay guard (`ExpiredMessageError`) |
| 10 | Identifier burning | Forgery reusing a genuine message's identifier arrives first | Forgery rejected; genuine message still accepted | As expected | Signature check runs before the replay guard |
| 11 | Concurrent replay | 20 copies of one message submitted at the same moment | Exactly one accepted | 1 accepted, 19 rejected | Atomic replay guard |
| 12 | Downgrade | Message re-signed claiming DES-CBC, or protocol version 3 | Rejected | Rejected | Version and algorithm check (`CryptoError`) |
| 13 | Forged message decrypted early | Forged message submitted while decryption functions are replaced by a spy | Rejected without any decryption | Spy never called | Verify-before-decrypt order |

: Table 6.4.1: Attack simulations on messages

### Attacks on Keys, Accounts and Primitives

| # | Attack | Simulation | Expected result | Actual result | Detecting check |
|------------|------------------------|------------------------------------------|------------------------|------------------------|------------------------------------|
| 14 | Database theft (keys) | Inspect the stored key records | No usable private key | Only encrypted blobs stored | Password-based key encryption |
| 15 | Stored key tampering | Modify or truncate an encrypted private key blob; unlock with a wrong password | Rejected | Rejected | AES-GCM tag on the key blob |
| 16 | Key left in memory | Log out, or let the session expire | Private key removed | Removed | Key manager session handling |
| 17 | Password guessing | Repeated failed logins for one username | Account locked | Locked after 5 failures in 15 minutes, for 5 minutes | Login lockout |
| 18 | User enumeration | Compare responses for an unknown user and a wrong password | Indistinguishable | Identical error; unknown users are locked out too | Uniform `AuthenticationError` |
| 19 | Token forgery | Modify the token payload or tag; sign with another key; malformed tokens | Rejected | Rejected | HMAC-SHA-256 (`verify_hmac`) |
| 20 | Stolen token after logout | Reuse an expired or revoked token | Rejected | Rejected (HTTP 401) | Expiry and revocation list |
| 21 | Weak password | Register with passwords that break the policy | Rejected, nothing created | Rejected | Password policy |
| 22 | Padding or decryption oracle | Compare the errors for every kind of RSA and AES decryption failure | Identical, revealing nothing | Identical | Uniform `DecryptionError` |
| 23 | Nonce reuse | Encrypt many messages under one key | All nonces distinct | Distinct | Fresh random nonce per call |
| 24 | Hash or MAC implementation error | Compare SHA-256 and HMAC outputs with published test vectors | Exact match | Match | FIPS 180 and RFC 4231 vectors |

: Table 6.4.2: Attack simulations on keys, accounts and primitives

### Analysis

**Every attack in the threat model was rejected.** All 24 attack scenarios produced the
expected result. Each threat listed in the architecture's threat model (Section 3) is
covered by at least one simulation, except eavesdropping on the network, which is
verified by traffic capture (Section 5.6), and key substitution, which depends on users
comparing fingerprints and cannot be tested automatically.

**The integrity checks form layers, and each layer is necessary.** Table 6.4.3 shows which
check stops each class of attacker. The content hash alone is defeated by an informed
attacker, since recomputing it needs no key; the signature then catches every change. The
signature alone is defeated by an attacker who has stolen the sender's private key; the
AES-GCM tag still detects the modified ciphertext, because the attacker does not hold the
one-time session key. No single check would have rejected every attack in Table 6.4.1.

| Attacker | Content hash | Signature | GCM tag | Outcome |
|------------------------------|------------------|------------------|------------------|------------------------|
| Naive (changes data only) | Fails | (not reached) | (not reached) | Rejected by hash |
| Informed (recomputes hash) | Passes | Fails | (not reached) | Rejected by signature |
| Holds sender's private key (re-signs) | Passes | Passes | Fails | Rejected by GCM tag |

: Table 6.4.3: Which check stops which attacker

**The order of the checks is itself a security property, and it was verified.** Attack 13
showed that a forged message never reaches decryption, so an attacker cannot use the
server's private key operations to learn anything. Attack 10 showed why the replay guard
must run *after* the signature check: otherwise a forgery could "use up" a genuine
message's identifier and cause the genuine message to be rejected, a denial-of-service
attack on a single message.

**Uniform failures remove side channels.** Attacks 18 and 22 confirmed that the suite
gives an attacker one answer, "rejected", regardless of *why*. This defeats user
enumeration at login and the padding-oracle attacks discussed in Chapter 2, which depend
entirely on distinguishing failure reasons.

**Limitations of the security testing.** The simulations test the logic of each defence,
not every way it could be attacked in practice:

- **Timing side channels** were prevented by design (constant-time comparisons), but
  response times were not measured statistically.
- **Server compromise** was not simulated. Private keys are unlocked in server memory
  during a session (Section 3), so an attacker controlling the running server could read
  them; this is a design limitation rather than a test gap.
- **Denial of service** was tested only for login guessing (lockout); flooding the
  messaging endpoints was out of scope.
- **The replay cache lives in memory,** so the tests cover replays within one server run;
  a replay across a restart would be accepted once within the time window (Section 5.3).

## Performance Results

<!-- e.g. RSA vs AES timings, key generation time, message encryption throughput. -->

## Summary of Results
