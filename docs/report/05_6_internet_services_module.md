## Internet Services Security Module

<!--
OWNER: Nada
PHASE QUESTION ANSWERED: Phase 4 Q3: How does the suite secure internet services?
SOURCE: backend/app/communication/, backend/app/api/message_routes.py, frontend/src/pages/ChatPage.jsx,
        scripts/setup_certs.ps1, scripts/capture_traffic.py, docs/traffic_capture/, tests/test_communication.py
TODO before submission:
  - Add the Wireshark screenshots (steps in docs/traffic_capture/README.md) to figures/ and
    uncomment the figure lines in "Traffic Capture Analysis".
  - Ask Lujy for reference numbers for RFC 6455 (WebSocket) and RFC 9110 (HTTP semantics),
    then replace the "RFC 6455" / "RFC 9110" mentions with [n].
  - Re-run scripts/capture_traffic.py on the demo machine with the mkcert certificate and
    update Table 5.6.3 if the numbers change.
-->

### Overview

The internet services module turns the cryptographic building blocks of Sections 5.1 to 5.5
into a working networked service: a messaging application that users reach through a web
browser. It answers Phase 4 Q3, *how does the suite secure internet services?*, with two
independent layers of protection:

1. **Transport security.** Every connection between the browser and the server, both the
   HTTP API and the real-time WebSocket channel, runs over TLS 1.3 [8] (HTTPS and WSS).
   This protects everything a request carries, including passwords at login and session
   tokens, against eavesdropping and modification on the network.
2. **Message security.** Independently of TLS, each message is protected at the message level
   by the hybrid pipeline of Section 5.2: AES-256-GCM encryption under a fresh session key,
   RSA-OAEP key transport and an RSA-PSS signature. The server stores and forwards only this
   encrypted form.

The two layers protect against different adversaries. TLS stops a network attacker but ends
at the server; the message layer still protects content stored in the database and makes
tampering detectable even by an attacker who controls storage. The module consists of
`communication.py` (send, store, open), `websocket_manager.py` (live delivery),
`message_routes.py` (the HTTP and WebSocket endpoints) and the React chat page.

### HTTPS and TLS Configuration

The server is a FastAPI application served by Uvicorn. When a certificate is present in
`certs/`, both the API server and the Vite development server that delivers the React
interface switch to HTTPS automatically; without one, they start in plain HTTP and print a
warning, which is permitted only for development.

Certificates were created with mkcert, which generates a local certificate authority (CA),
installs it in the operating system's trust store, and issues a certificate for
`localhost`, `127.0.0.1` and `::1`. The browser therefore validates the certificate through
an ordinary X.509 chain [32] and shows no warning, unlike a self-signed certificate that
users must click through, a habit that would make them vulnerable to man-in-the-middle
attacks. The CA's private key never leaves the machine. Table 5.6.1 summarises the
configuration observed in the capture.

| Property | Value |
|---|---|
| Protocol | TLS 1.3 (TLS 1.2 is the minimum accepted by Python's default context) |
| Cipher suite negotiated | `TLS_AES_256_GCM_SHA384` |
| Key exchange | Ephemeral (EC)DHE, giving forward secrecy |
| Certificate | mkcert, RSA-2048, SAN: localhost, 127.0.0.1, ::1 |
| Services covered | REST API (HTTPS), WebSocket (WSS), React dev server (HTTPS) |

*Table 5.6.1: TLS configuration.*

Two further measures protect data at the HTTP layer (RFC 9110). Message responses carry
`Cache-Control: no-store`, so decrypted messages are never written to a browser or proxy
cache. HTTP Strict Transport Security was deliberately not enabled: on `localhost` it would
force HTTPS on every other development service running on the same machine; it should be
enabled in a real deployment with a public domain.

### Secure Messaging API

Table 5.6.2 lists the messaging endpoints (contract, Section 9). Each requires a valid
bearer token (Section 5.5).

| Endpoint | Purpose |
|---|---|
| `POST /api/messages/send` | Encrypt, sign and store a message; push it to the recipient |
| `GET /api/messages/inbox` | Messages received, still encrypted |
| `GET /api/messages/contacts` | Other users, their key fingerprints and online status |
| `GET /api/messages/conversation/{user}` | Messages exchanged with one user, each verified and opened |
| `GET /api/messages/{id}` | One message: encrypted form, decrypted form, or the failed check |
| `WS /ws?token=...` | Live delivery of new encrypted messages |

*Table 5.6.2: Messaging endpoints.*

**Sending.** `send_message()` looks up the recipient's active public key, takes the sender's
private key (unlocked in memory at login, Section 5.4) and calls
`hybrid_crypto.encrypt_message()`. The resulting `EncryptedMessage` is stored together with
the identifiers of both keys, so that messages remain readable after a key rotation. The
plaintext exists only in memory during this call; the `messages` table holds the ciphertext,
encrypted session key, content hash and signature, and nothing else.

**Opening.** `open_message()` runs the receive pipeline, which verifies the content hash,
signature and freshness *before* any decryption. If a check fails, the API returns the
encrypted message, `decrypted: null` and the name of the failed check (for example
`InvalidSignatureError`); the chat page displays the message as rejected instead of hiding
it. Every outcome is reported to the security log of Section 5.3 for the dashboard.

**Replay protection for stored messages.** A chat displays the same stored message many
times, so a single shared replay cache would reject every message on its second viewing.
The module therefore splits the two replay rules [38]. *Uniqueness* is enforced by the
database: `message_id` is a unique column, so a message can be stored, and therefore
delivered, only once, and a duplicate insertion is rejected as a replay. *Freshness* is
checked against the moment the server received the message rather than the moment it is
read:

```python
guard = ReplayGuard(window_seconds=settings.replay_window_seconds,
                    clock=lambda: row.created_at)   # time of arrival at the server
decrypted = hybrid_crypto.decrypt_message(message, private_key, sender_public_key, guard)
```

A captured message re-inserted into the database later, even by an attacker with write
access, fails with `ExpiredMessageError`, while legitimate history stays readable. The
module also checks that the routing columns used for access control (sender, recipient)
match the signed message header, so a message cannot be redirected by editing the database.

**A design consequence.** The session key is encrypted only for the recipient, so even the
sender's own session cannot decrypt a sent message. The chat page keeps what the user typed
in browser memory to display it; after a page reload, sent messages are shown as
"encrypted for *recipient*". This shows that each message is encrypted for its recipient
alone: the sender's own session holds no key that can open it. The server itself is trusted:
it decrypts a message when the logged-in recipient opens it (Section 3).

### Real-Time Delivery over Secure WebSockets

The WebSocket protocol (RFC 6455) keeps one connection open per browser tab, so the server
can push new messages without polling. The design keeps the WebSocket channel minimal:

- **Only ciphertext is pushed.** The server sends the `EncryptedMessage` JSON. The
  recipient's page then requests `GET /api/messages/{id}` over HTTPS, which verifies and
  decrypts it. Decryption and verification always go through the same audited path.
- **Authentication.** Browsers cannot attach an `Authorization` header to a WebSocket, so
  the token is passed as `?token=` and checked with `get_username_from_token()` before the
  connection is registered. The token is re-checked every 15 seconds, so logging out or
  token expiry closes the socket (close code 4401). Inside WSS the URL is encrypted on the
  wire; to keep the token out of log files too, a logging filter redacts `token=` from
  every server log line.
- **Origin check.** Connections from browsers whose `Origin` is not the application's own
  frontend are refused (code 4403), preventing cross-site WebSocket hijacking.
- **Threading.** API routes run in worker threads so that RSA operations never block the
  event loop. `WebSocketManager.notify()` safely hands a message from a worker thread to
  the event loop, and every open tab of the recipient receives it.

### Traffic Capture Analysis

To verify that no plaintext travels on the network, the script `scripts/capture_traffic.py`
reproduced the same user session twice: once over plain HTTP and WS as a control, and once
over HTTPS and WSS. Wireshark's `tshark` captured the loopback interface during each run.
In each session, two users registered and logged in, the recipient opened the WebSocket,
the sender sent a message containing a unique random marker, and the recipient received
the push and opened the message. Every byte of each capture was then searched for the
session's secrets. Table 5.6.3 shows the result.

| Secret searched for | HTTP (control) | HTTPS / WSS |
|---|---|---|
| Message text | **visible** | not found |
| Password of user 1 | **visible** | not found |
| Password of user 2 | **visible** | not found |
| Login token of user 1 | **visible** | not found |
| Login token of user 2 | **visible** | not found |
| Protocols seen | HTTP/1.1, JSON, WebSocket | TLS 1.3 only (36 application data records, 0 HTTP) |

*Table 5.6.3: Secrets visible on the wire (docs/traffic_capture/results.md).*

In the control run, Wireshark decoded every request: the login request showed the password
in its JSON body, the WebSocket upgrade request showed the token in its URL, and the
message text was readable. In the HTTPS run, after the handshake (Client Hello, Server
Hello) every packet was an opaque TLS *Application Data* record:

```text
 4  127.0.0.1 → 127.0.0.1  TLSv1.2  561  Client Hello
 6  127.0.0.1 → 127.0.0.1  TLSv1.3 1381  Server Hello, Change Cipher Spec, Application Data, ...
 8  127.0.0.1 → 127.0.0.1  TLSv1.3  124  Change Cipher Spec, Application Data
10  127.0.0.1 → 127.0.0.1  TLSv1.3  554  Application Data, Application Data
12  127.0.0.1 → 127.0.0.1  TLSv1.3  278  Application Data
```

(The Client Hello is labelled TLSv1.2 because TLS 1.3 keeps the older version number in the
record header for compatibility and negotiates 1.3 in an extension [8].)

<!-- Uncomment when the screenshots are in figures/:
![Wireshark, HTTP control run: the login password is readable in the request body](figures/capture_http_login.png)

![Wireshark, HTTPS run: only TLS 1.3 Application Data records after the handshake](figures/capture_https_tls.png)
-->

The capture also confirms what TLS *cannot* hide: the IP addresses and ports, the timing
and the approximate size of each request. The message layer does not hide metadata from the
server either (contract, Section 10). Both are discussed under limitations.

### Testing

The module is covered by 46 automated tests in `tests/test_communication.py`, run with the
real crypto, key management and token code (only RSA key generation is pre-computed and the
password KDF cost reduced to keep the suite fast). They verify that:

- the database never contains the plaintext, and identical messages produce different
  ciphertexts, nonces and encrypted keys;
- the recipient can open a message repeatedly and an hour later, while a message stored
  long after it was signed is rejected (`ExpiredMessageError`) and a duplicate message ID is
  rejected (`ReplayError`);
- tampering with the stored ciphertext, the signature or the routing columns is detected,
  and the API reports the name of the failed check;
- the sender cannot decrypt, a third party receives *not found*, and a locked private key
  asks the user to log in again;
- the WebSocket rejects missing or invalid tokens and foreign origins, delivers the
  encrypted message live, and closes after logout;
- tokens are redacted from server logs and the security log contains no plaintext.

The full backend suite (453 tests) passed. The traffic capture script doubles as an
end-to-end test: it fails if any secret appears in the HTTPS capture.

### Limitations

- **Local certificate authority.** mkcert's CA is trusted only on the machine where it was
  installed; a public deployment would use a certificate from a public CA.
- **Server-side keys.** TLS ends at the server and, by design (contract, Section 10),
  private keys are unlocked there during a session, so a compromised running server could
  read messages. A client-side key design would remove this.
- **Metadata.** TLS hides content but not who talks to whom, when, or message sizes; the
  server also sees the message header.
- **Single process.** Connections and the replay window rely on in-memory state, so the
  service runs as one server process. Scaling out would need a shared message broker.
- **Development server.** The React interface is served by Vite's development server; a
  production build would be served by a hardened web server with HSTS enabled.
