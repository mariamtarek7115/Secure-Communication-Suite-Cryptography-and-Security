# Traffic capture evidence

Owner: Nada. Shows that no plaintext travels on the wire when the suite runs over HTTPS/WSS.

| File | What |
|---|---|
| `results.md` | Summary of the last run: which secrets were visible in each capture, TLS version and cipher |
| `https.pcapng` | Capture of a full session over HTTPS + WSS (the real setup) |
| `http.pcapng` | The same session over plain HTTP + WS (control experiment, for comparison only) |
| `https_packets.txt`, `http_packets.txt` | Wireshark's packet list for each capture, as text |

The captures use throwaway accounts on a temporary database and a random server secret,
so the passwords and tokens visible in `http.pcapng` are worthless outside that run.

## Reproduce

Needs Wireshark (with Npcap on Windows, "loopback support" ticked during install).
From the repository root:

```powershell
.venv\Scripts\python scripts\capture_traffic.py
```

The script starts its own backend on port 8765, captures with `tshark` on the loopback
interface, plays a session (register, log in, open the WebSocket, send and open a
message), then searches every captured byte for the message text, the passwords and
the login tokens. It exits with an error if any of them is found in the HTTPS capture.
With `certs/cert.pem` present it uses the mkcert certificate; otherwise a temporary
self-signed one (the wire looks the same either way).

## Screenshots for the report

Open each file in Wireshark. The server runs on a non-standard port, so first tell
Wireshark how to decode it: **Analyze → Decode As… → TCP port 8765 → TLS** (for
`https.pcapng`) or **→ HTTP** (for `http.pcapng`).

1. **HTTP, credentials exposed:** in `http.pcapng`, filter `http.request.method == "POST"`,
   select `POST /api/auth/login`, expand *JavaScript Object Notation* in the middle pane:
   the password is readable.
2. **HTTP, message exposed:** right-click `POST /api/messages/send` → *Follow → HTTP Stream*:
   the message text is readable.
3. **HTTPS, only TLS:** in `https.pcapng`, filter `tls`. The *Protocol* column shows only
   TLSv1.3 and the *Info* column only *Application Data* after the handshake.
4. **HTTPS, handshake:** filter `tls.handshake.type == 2` (Server Hello): expand it to show
   TLS 1.3 and cipher suite `TLS_AES_256_GCM_SHA384`.
5. **HTTPS, payload is noise:** right-click any *Application Data* packet → *Follow → TLS
   Stream*: random bytes only. Edit → Find Packet (Ctrl+F) → *String* → search for `MARKER`
   or `password`: no match (search the same in `http.pcapng`: match).

Save the screenshots in `docs/report/figures/` (e.g. `capture_http_login.png`,
`capture_https_tls.png`) and reference them from section 05_6 of the report.
