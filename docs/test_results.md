# Test Results

Evidence for chapter 6 of the report (Testing and Results). Four parts: the automated test
suite, the manual end-to-end tests, the defects found and fixed during testing, and a
requirements traceability table. Screenshots are in `docs/report/figures/` and the
log of the run that produced them is `docs/report/figures/screenshot_run.md`.

## 1. Automated tests

- **Run date:** 2026-12-14
- **Branch:** `Habiba2` (main plus the switch to Argon2id password hashing)
- **Command:** `python -m pytest` from `backend/`, with `.\venv` activated
- **Environment:** Windows 11, Python 3.13.9, pytest 9.2.0, argon2-cffi 25.1.0
- **Result:** **638 passed**, 0 failed, 0 skipped, 0 errors, in 31.9 s (2 warnings: a
  deprecation notice from Starlette's test client, and the random temporary SECRET_KEY
  used when no .env is present; neither comes from a failing test)

| Test file | Module under test | Tests | Passed |
|-----------|-------------------|------:|-------:|
| `test_aes.py` | AES-256-GCM (block cipher) | 89 | 89 |
| `test_auth.py` | Authentication: Argon2id, bcrypt migration, tokens, lockout | 51 | 51 |
| `test_communication.py` | Sending, reading, WebSocket, log redaction | 46 | 46 |
| `test_dashboard.py` | Security dashboard and tampering demo | 25 | 25 |
| `test_dashboard_counters.py` | Real-traffic counters and demo tally | 18 | 18 |
| `test_encryption_worker.py` | Background encryption worker | 15 | 15 |
| `test_hashing.py` | SHA-256 and HMAC | 27 | 27 |
| `test_hybrid.py` | Hybrid encryption and the attack simulations | 72 | 72 |
| `test_integrity.py` | Content hash and replay guard | 26 | 26 |
| `test_key_management.py` | Key storage, key manager, key routes | 28 | 28 |
| `test_key_rotation_password.py` | Key-rotation password check (new and legacy hashes) | 18 | 18 |
| `test_message_details.py` | Message details panel (sender and recipient) | 38 | 38 |
| `test_playground_crypto_routes.py` | Playground: SHA-256, HMAC, RSA, benchmark | 68 | 68 |
| `test_playground_routes.py` | Playground: AES and HKDF | 60 | 60 |
| `test_rsa.py` | RSA-2048 OAEP and PSS (public key) | 41 | 41 |
| `test_security_log.py` | Security event log | 16 | 16 |
| `test_end_to_end.py` | Placeholder (docstring only, no tests yet) | 0 | 0 |
| **Total** | | **638** | **638** |

The browser-level end-to-end behaviour is covered by the manual and scripted tests in
section 2, so `test_end_to_end.py` is still empty.

The frontend has no automated unit tests. It was checked with `npm run build` (passes) and
through the scenarios in section 2.

## 2. Manual and scripted end-to-end tests

### How they were run

Most rows were run by `scripts/take_screenshots.py`, which drives Chromium with Playwright.
The script starts its own backend on port 8766, over HTTPS with `certs/`, using a temporary
SQLite database and a random `SECRET_KEY`. It also starts its own Vite dev server on port
5174 and registers throwaway users (alice, bob, carol, dave) with random passwords. Each
check in the script fails if the expected result does not appear. The real database
(`backend/scs.db`) and `.env` were not used. The rows were last run on 2026-12-14, and
30 of 30 checks passed.

**Playwright install.** Playwright is used only by this script, so it is not in
`requirements.txt`. To install it once into the project's venv:

```
venv\Scripts\python -m pip install playwright
venv\Scripts\python -m playwright install chromium
```

To run the script from the repository root (it needs `certs/` and `frontend/node_modules`):

```
venv\Scripts\python scripts\take_screenshots.py
```

**Method column:** *Script* means run and checked automatically by `take_screenshots.py`.
*pytest* means covered by the automated suite (section 1). *Capture* means Nada's traffic
capture (`scripts/capture_traffic.py`).

### Results

| ID | Area | Steps | Expected | Actual | Result | Method | Evidence |
|----|------|-------|----------|--------|--------|--------|----------|
| E-01a | Registration | Type the username `al!` | Rule shown, "Create account" disabled | Rule "3-32 characters: letters, digits, "_", "." or "-"." shown; button disabled | Pass | Script | `register_invalid_username.png` |
| E-01b | Registration | Register `alice` with a valid password | "Account created" with the key fingerprint | Shown, with the RSA-2048 fingerprint | Pass | Script | `register_account_created.png` |
| E-01c | Registration | Password rules: under 8 characters, no letter, no digit, over 256 characters; duplicate username | Rejected | Rejected by the form and by the API | Pass | pytest (`test_auth.py`) | `register_invalid_username.png` (rules list) |
| E-02a | Login | Wrong password for `alice`; then log in as an unknown user | The same message for both | Both: "Invalid credentials." | Pass | Script | `login_wrong_password.png` |
| E-02b | Login | After a failed login | Password field cleared | Cleared | Pass | Script | `login_wrong_password.png` |
| E-02c | Lockout | Wrong password for `dave` repeatedly | Locked after 5 failures in 15 minutes, for 5 minutes | "Too many failed login attempts. Try again in 300 seconds." | Pass | Script | `login_lockout.png` |
| E-03 | Protected routes | Open `/chat` while logged out | Redirected to `/login` | Redirected | Pass | Script | Run log |
| E-04a | Messaging | alice sends to bob, both pages open | Appears on bob's screen without a reload | Appeared over the WebSocket | Pass | Script | `chat_bob_after_reload.png` |
| E-04b | Messaging | bob replies | Appears on alice's screen without a reload | Appeared | Pass | Script | `chat_alice_after_reload.png` |
| E-05 | Messaging | Send Arabic text with emoji | Arrives unchanged | "مرحبا يا بوب، الرسالة مشفرة 🔐👋" shown unchanged on both sides | Pass | Script | `chat_alice_after_reload.png` |
| E-06 | Messaging | Type only spaces | Send disabled | Disabled in the form. The API itself rejects an empty message (1 to 4,000 characters) but not a message of spaces only | Pass | Script | Run log |
| E-07 | Messaging | Reload both pages | The sender still reads her own sent messages | All three messages readable on both sides (sender copy, protocol v2) | Pass | Script | `chat_alice_after_reload.png`, `chat_bob_after_reload.png` |
| E-08 | Access control | carol opens the details of an alice-to-bob message | 404, nothing revealed | HTTP 404, "Message not found." | Pass | Script, pytest | `details_third_user_404.png` |
| E-09a | Details panel | bob opens alice's message | All six checks passed | 6 of 6 passed | Pass | Script | `details_recipient_all_passed.png` |
| E-09b | Details panel | alice opens her own message | All checks passed using her sender copy | "decrypted with your sender key copy"; 6 of 6 passed | Pass | Script | `details_sender_copy.png` |
| E-09c | Details panel | Flip one bit of the stored ciphertext in the temporary database; bob opens it | Rejected at the content hash step, nothing decrypted | Step "Content hash matches" failed; later steps "Not run" | Pass | Script | `details_tampered_rejected.png` |
| E-10 | Fingerprints | alice opens "verify key fingerprint" for bob; compare with bob's My keys page | Identical | Identical | Pass | Script | `chat_verify_fingerprint.png` |
| E-11a | Key rotation | alice rotates with the correct password | New fingerprint | Fingerprint changed | Pass | Script | `keys_before_rotation.png`, `keys_after_rotation.png` |
| E-11b | Key rotation | After rotating, reopen the chat | Old messages still readable | All earlier messages readable | Pass | Script, pytest | Run log |
| E-12 | Key rotation | Rotate with a wrong current password | Inline error, user stays logged in, counted as a failed login | "Wrong password." shown inline; still on My keys; counted on the dashboard | Pass | Script, pytest (`test_key_rotation_password.py`) | `keys_rotate_wrong_password.png` |
| E-13a | Dashboard | Refresh after the steps above | Failed logins and real rejections counted | Integrity check failed: 2 (the tampered message, opened once by each party), Failed logins: 9 | Pass | Script, pytest (`test_dashboard_counters.py`) | `dashboard_blocked_real_traffic.png`, `dashboard_recent_events.png` |
| E-13b | Dashboard | Run all attacks | Demo tally shown apart from real traffic | "12 rejected / 1 accepted (control). Not included in the real-traffic statistics." | Pass | Script | `dashboard_demo_tally.png` |
| E-14 | Attacks | "Run all attacks": all 12 attacks plus the unmodified control | Every attack rejected by the intended check; control accepted | "Every attack handled as expected" | Pass | Script, pytest (`test_dashboard.py`, `test_hybrid.py`) | `dashboard_all_attacks.png` |
| E-15a | Playground | AES: encrypt, decrypt, re-encrypt, wrong key, tampered ciphertext, tampered tag | Re-encryption differs; the three attacks rejected | As expected | Pass | Script | `playground_aes.png` |
| E-15b | Playground | SHA-256 of two texts differing in one character | Unrelated hashes (avalanche) | As expected | Pass | Script | `playground_sha256_avalanche.png` |
| E-15c | Playground | HMAC: genuine, wrong key, modified message, modified tag | Genuine accepted; three rejected | As expected | Pass | Script | `playground_hmac_verify.png` |
| E-15d | Playground | HKDF: derive, then derive again with the same secret | Identical keys; the three keys differ from each other | As expected | Pass | Script | `playground_hkdf_deterministic.png` |
| E-15e | Playground | RSA: OAEP encrypt/decrypt, tampered ciphertext, PSS sign/verify, tampered signature, modified message | Genuine accepted; tampering rejected | As expected | Pass | Script | `playground_rsa.png` |
| E-15f | Playground | Run the benchmark | AES and RSA timings with the ratio, marked indicative | Shown (RSA decrypt about 600 times slower than AES on this machine) | Pass | Script | `playground_benchmark.png` |
| E-16a | HTTPS | Open the app | Served over TLS | TLS 1.3, certificate from the local mkcert CA | Pass | Script | Run log |
| E-16b | WSS | Watch the chat WebSocket | `wss://` | `wss://localhost:5174/ws` (token not recorded) | Pass | Script | Run log |
| E-17 | Traffic capture | Capture HTTP and HTTPS traffic of the same session | HTTP exposes everything; HTTPS exposes no secrets | HTTPS: TLS 1.3, `TLS_AES_256_GCM_SHA384`, no secrets found | Pass | Capture (Nada) | `docs/traffic_capture/results.md` |

**Padlock.** The browser's padlock icon was not captured. Playwright's page screenshots
include only the page, never the browser's own interface, so the padlock and the address
bar are never in the picture. Rows E-16a and E-16b record the evidence instead: the TLS
protocol that the browser negotiated, and the `wss://` scheme of the chat socket. Nada's
Wireshark capture (E-17) shows the encrypted traffic itself.

## 3. Defects found during testing and fixed

| # | Defect | How it was found | Cause | Fix | Commits |
|---|--------|------------------|-------|-----|---------|
| D-1 | After a reload, the sender could not read her own sent messages | Manual chat test (reload) | The session key was wrapped only for the recipient, so the sender had no way to open her copy | Encrypt to self: protocol version 2 adds `encrypted_key_sender`, the session key wrapped with the sender's public key, covered by the hash and the signature. Version-1 messages still open for the recipient | `6333742`, `57a7aab`, `c893d0f`, `a3cfacd`, `058bf24`, `bcbfb62` |
| D-2 | Failed logins and real message rejections were never counted on the dashboard | Manual dashboard test | Login failures were never reported to the security log. Message outcomes were logged once per message per server run, shared by every viewer, so a message verified once and tampered with later was never counted | Failed logins are logged with no password stored, and no username for unknown accounts. Outcomes are logged per message, viewer and outcome (a message rejected for both people counts as two rejections). The demo tally is kept apart from real traffic | `8419332`, `0b4cd5e`, `ba923a6`, `d541cf4` |
| D-3 | A wrong password on "Rotate keys" logged the user out and bypassed the lockout | Manual My keys test | The wrong password returned 401, which the frontend treats as an expired session, and it was not counted as a failed login | 403 with "Wrong password." shown inline, counted toward the shared lockout. A corrupted stored key now returns 500 ("Key rotation failed") and is not counted | `82872d9`, `6546833` (PR #13) |
| D-4 | The frontend crashed over HTTPS on Node.js 22.21.0 (`server.shouldUpgradeCallback is not a function`) | Opening the app over HTTPS | A bug in that Node.js release | Upgrade Node.js (now 22.24.0). Documented in the README troubleshooting table | `8124d61` (PR #15) |

## 4. Requirements traceability

`docs/SRS.md` contains only its title, and the repository holds no written user stories.
This table therefore traces the six modules of the project specification, and the
research objectives listed in chapter 1 of the report, to the tests and screenshots
above.

| Requirement | What the code does | Automated tests | End-to-end rows | Screenshots |
|-------------|--------------------|-----------------|-----------------|-------------|
| **Block cipher**: confidentiality of messages | AES-256-GCM with a fresh 96-bit nonce and 128-bit tag; a random 32-byte session key per message | `test_aes.py`, `test_encryption_worker.py`, `test_hybrid.py`, `test_playground_routes.py` | E-04, E-09, E-15a | `playground_aes.png`, `details_recipient_all_passed.png` |
| **Public key**: key exchange and digital signatures | RSA-2048: OAEP-SHA256 wraps the session key (for the recipient and the sender), PSS-SHA256 signs the message | `test_rsa.py`, `test_hybrid.py`, `test_playground_crypto_routes.py` | E-07, E-09b, E-14, E-15e | `playground_rsa.png`, `details_sender_copy.png` |
| **Hashing**: integrity | A SHA-256 content hash, checked first; HMAC-SHA-256 for tokens; HKDF in the playground | `test_hashing.py`, `test_integrity.py`, `test_playground_crypto_routes.py` | E-09c, E-15b, E-15c, E-15d | `details_tampered_rejected.png`, `playground_sha256_avalanche.png`, `playground_hmac_verify.png`, `playground_hkdf_deterministic.png` |
| **Key management**: generation, storage, rotation | Key pair made at registration; private key encrypted with scrypt plus AES-GCM; unlocked in memory at login; rotation keeps old keys for old messages | `test_key_management.py`, `test_key_rotation_password.py` | E-01b, E-10, E-11, E-12 | `register_account_created.png`, `keys_before_rotation.png`, `keys_after_rotation.png`, `keys_rotate_wrong_password.png`, `chat_verify_fingerprint.png` |
| **Authentication**: users and sessions | Argon2id passwords (old bcrypt hashes upgraded at login); HMAC-signed tokens with expiry and revocation; lockout; the same error for an unknown user and a wrong password; protected routes | `test_auth.py`, `test_key_rotation_password.py`, `test_dashboard_counters.py` | E-01, E-02, E-03, E-08 | `register_invalid_username.png`, `login_wrong_password.png`, `login_lockout.png`, `details_third_user_404.png` |
| **Internet services**: secure transport | HTTPS and WSS with local certificates; WebSocket origin check; token redacted from logs | `test_communication.py` (WebSocket, origin, log redaction) | E-04, E-16, E-17 | `chat_alice_after_reload.png`; `docs/traffic_capture/results.md` |
| Objective: prevent replay | Timestamp window of 5 minutes; unique message ID (UNIQUE in the database) | `test_integrity.py`, `test_hybrid.py` (replay, concurrent replay) | E-14 | `dashboard_all_attacks.png` |
| Objective: reject downgrades | Only protocol versions 1 and 2 and the listed algorithms are accepted | `test_hybrid.py` (TestDowngrade) | E-09 (version step) | `details_recipient_all_passed.png` |
| Objective: security monitoring | Security log, real-traffic counters, separate demo tally | `test_security_log.py`, `test_dashboard.py`, `test_dashboard_counters.py` | E-13, E-14 | `dashboard_blocked_real_traffic.png`, `dashboard_demo_tally.png`, `dashboard_recent_events.png` |
| Objective: verify through tests and attack simulations | 622 automated tests; 12 dashboard attacks plus a control; 13 message attack types in Table 6.4.1 | All | E-14 | `dashboard_all_attacks.png` |

Limitations of the tested design (for example, it is not end-to-end encrypted) are listed in
`docs/architecture.md`, section 9, and in chapter 7 of the report.
