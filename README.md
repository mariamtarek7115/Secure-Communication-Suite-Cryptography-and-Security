# Secure Communication Suite

CSE461 Cryptography and Security project (Ain Shams University, Fall 2026).
A Python application that combines AES, RSA and SHA-256 to secure communication:
hybrid encryption, digital signatures, key management and authentication.

## Structure

- `backend/app/crypto/`: AES, RSA, hashing, integrity and the hybrid encryption pipeline
- `backend/app/key_management/`: key generation, distribution and storage
- `backend/app/authentication/`: user authentication
- `backend/app/communication/`: secure messaging and WebSockets
- `backend/app/api/`: FastAPI routes
- `backend/app/database/`: database models and session
- `backend/tests/`: unit and end-to-end tests
- `frontend/`: React UI
- `scripts/`: HTTPS certificate setup and traffic capture
- `docs/`: interface contract, SRS, architecture, test results, traffic capture evidence and report

## Quick start

You need **Python 3.12**, **Node.js 20+** and, for HTTPS, **mkcert**. All commands run from the
repository root unless stated otherwise. Windows PowerShell is shown; Linux/macOS differences are
in the right-hand comments.

### 1. Install (once)

```powershell
py -3.12 -m venv .venv                 # python3.12 -m venv .venv
.venv\Scripts\Activate.ps1             # source .venv/bin/activate
pip install -r requirements.txt
Copy-Item .env.example .env            # cp .env.example .env
cd frontend; npm install; cd ..
```

If PowerShell refuses to run `Activate.ps1`: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.
Set your own `SECRET_KEY` in `.env`:
`python -c "import secrets; print(secrets.token_hex(32))"`.

### 2. Create the local HTTPS certificate (once per machine)

```powershell
winget install FiloSottile.mkcert      # brew install mkcert / apt install mkcert
# open a NEW terminal so mkcert is on the PATH, then:
powershell -ExecutionPolicy Bypass -File scripts\setup_certs.ps1
#   Linux/macOS: mkcert -install && mkcert -cert-file certs/cert.pem -key-file certs/key.pem localhost 127.0.0.1 ::1
```

`mkcert -install` adds a local certificate authority to your machine's trust store (Windows asks
once), so the browser trusts the certificate without warnings. The script writes
`certs/cert.pem` and `certs/key.pem`; they are gitignored and must never be committed.

### 3. Run (two terminals)

```powershell
# terminal 1: backend   -> https://localhost:8000  (API docs: /docs)
cd backend; python -m app.main

# terminal 2: frontend  -> https://localhost:5173
cd frontend; npm run dev
```

Open <https://localhost:5173>, register two users (use a private window for the second one),
and chat. Both servers switch to HTTPS/WSS automatically when `certs/` has the certificate;
without it they fall back to plain HTTP with a warning (development only, never for the demo).

### 4. Test

```powershell
cd backend; python -m pytest           # all backend tests
```

```powershell
.venv\Scripts\python scripts\capture_traffic.py   # Wireshark proof: no plaintext on the wire
```

The capture needs Wireshark (Npcap with loopback support on Windows). It records the same session
over HTTP and HTTPS and writes the evidence to `docs/traffic_capture/` (see its README).

## How the connection is secured

| Layer | Protection |
|---|---|
| Transport | HTTPS and WSS (TLS 1.3) with a local mkcert certificate: passwords, tokens and messages are never readable on the wire. |
| Message content | AES-256-GCM with a fresh key per message; the key is wrapped with the recipient's RSA-OAEP public key. |
| Integrity and origin | SHA-256 content hash and RSA-PSS signature on every message, checked before decryption. |
| Replay | Unique message IDs and a signed timestamp checked against a 5-minute window. |
| Storage | The database holds only encrypted messages; private keys are encrypted with the user's password. |
| Live delivery | `wss://.../ws?token=<token>` pushes the encrypted message; the recipient's session verifies and decrypts it over HTTPS. |
| Trust model | The server performs encryption and decryption and holds a user's unlocked private keys while they are logged in. Messages are encrypted in transit and at rest, not end-to-end (see `docs/architecture.md`, section 5). |

## Troubleshooting

| Problem | Fix |
|---|---|
| `Your private key is locked. Please log in again.` | The backend restarted, so unlocked keys were wiped from memory. Log out and in. |
| Browser warns about the certificate | Run `mkcert -install` (step 2) and restart the browser. |
| Chat shows "Offline" | The backend is not running, or `frontend/.env` points to the wrong `VITE_BACKEND_URL`. |
| `Port 8000 is already in use` | Another backend is still running; close it, or set `PORT` in `.env` and `VITE_BACKEND_URL` in `frontend/.env`. |
| Frontend crashes with `server.shouldUpgradeCallback is not a function` when the page opens over HTTPS | Your Node.js is too old (22.21.0 has this bug). Update it: `winget upgrade OpenJS.NodeJS.22`, then restart VS Code. |