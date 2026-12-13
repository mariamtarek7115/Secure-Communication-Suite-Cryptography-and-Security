"""Capture the suite's network traffic and prove that nothing secret travels in clear text.

Owner: Nada (traffic capture). Requires Wireshark's `tshark` (with Npcap on Windows).

    .venv\\Scripts\\python scripts\\capture_traffic.py            # both runs, results in docs/traffic_capture/
    python scripts/capture_traffic.py --modes https                # only the HTTPS run

What it does, once per mode (http = control experiment, https = the real setup):
  1. Starts the backend on its own temporary database (your scs.db is never touched).
  2. Starts tshark on the loopback interface, filtered to the server's port.
  3. Plays a full user session: register alice and bob, log in, bob opens the live
     WebSocket, alice sends a message containing a unique marker, bob receives the
     push and opens (verifies + decrypts) the message.
  4. Stops the capture and searches every captured byte for the secrets of that
     session: the message text, both passwords and both login tokens.
  5. Uses tshark to summarise the protocols seen (TLS version, cipher suite, or the
     HTTP requests and WebSocket frames for the control run).

Expected result: in the http run every secret is visible on the wire; in the https
run none is, and only TLS records are seen. The pcapng files can be opened in
Wireshark for screenshots (see docs/traffic_capture/README.md).

The test client skips certificate verification (it talks to its own server on
127.0.0.1 and may use a temporary self-signed certificate). This affects only this
script, never the application.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import websockets

REPO = Path(__file__).resolve().parents[1]
BACKEND = REPO / "backend"
OUT_DIR = REPO / "docs" / "traffic_capture"

TSHARK_CANDIDATES = [
    "tshark",
    r"C:\Program Files\Wireshark\tshark.exe",
    "/usr/bin/tshark",
    "/Applications/Wireshark.app/Contents/MacOS/tshark",
]
OPENSSL_CANDIDATES = ["openssl", r"C:\Program Files\Git\usr\bin\openssl.exe"]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def find_tool(candidates: list[str], name: str) -> str:
    for candidate in candidates:
        found = shutil.which(candidate) or (candidate if Path(candidate).is_file() else None)
        if found:
            return found
    sys.exit(f"{name} not found. Install it or pass its path (see --help).")


def default_interface() -> str:
    if sys.platform == "win32":
        return r"\Device\NPF_Loopback"
    return "lo0" if sys.platform == "darwin" else "lo"


def certificate(tmp: Path, openssl: str | None) -> tuple[Path, Path, str]:
    """Use certs/ (mkcert) if present, else make a throwaway self-signed certificate."""
    cert, key = REPO / "certs" / "cert.pem", REPO / "certs" / "key.pem"
    if cert.is_file() and key.is_file():
        return cert, key, "mkcert certificate from certs/"
    openssl = openssl or find_tool(OPENSSL_CANDIDATES, "openssl")
    cert, key = tmp / "cert.pem", tmp / "key.pem"
    subprocess.run(
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
        check=True, capture_output=True,
    )
    return cert, key, "temporary self-signed certificate (certs/ has no mkcert certificate)"


@dataclass
class Session:
    """The secrets of one run: none of them may appear on the wire under HTTPS."""
    marker: str
    passwords: dict[str, str]
    tokens: dict[str, str] = field(default_factory=dict)
    message_id: str = ""
    decrypted_ok: bool = False
    pushed_over_ws: bool = False

    def secrets(self) -> dict[str, str]:
        found = {"message text": self.marker}
        found.update({f"password of {u}": p for u, p in self.passwords.items()})
        found.update({f"login token of {u}": t for u, t in self.tokens.items()})
        return found


# ---------------------------------------------------------------------------
# Server and capture
# ---------------------------------------------------------------------------

def start_server(mode: str, port: int, tmp: Path, cert: Path, key: Path) -> subprocess.Popen:
    env = dict(os.environ)
    env.update({
        "APP_ENV": "development",
        "SECRET_KEY": secrets.token_hex(32),
        "DATABASE_URL": f"sqlite:///{(tmp / f'capture_{mode}.db').as_posix()}",
        "PYTHONWARNINGS": "ignore",
    })
    cmd = [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
           "--port", str(port), "--log-level", "warning"]
    if mode == "https":
        cmd += ["--ssl-certfile", str(cert), "--ssl-keyfile", str(key)]
    return subprocess.Popen(cmd, cwd=BACKEND, env=env)


def wait_for_server(base: str, timeout: float = 30) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if httpx.get(f"{base}/api/health", verify=False, timeout=2).status_code == 200:
                return
        except httpx.HTTPError:
            time.sleep(0.3)
    raise RuntimeError("backend did not start")


def start_capture(tshark: str, interface: str, port: int, pcap: Path, seconds: int) -> subprocess.Popen:
    proc = subprocess.Popen(
        [tshark, "-i", interface, "-f", f"tcp port {port}", "-a", f"duration:{seconds}",
         "-w", str(pcap)],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    )
    # tshark prints "Capturing on ..." once it is ready.
    deadline = time.time() + 20
    while time.time() < deadline:
        line = proc.stderr.readline()
        if "Capturing on" in line:
            time.sleep(1.5)   # the driver needs a moment: otherwise the first packets are lost
            return proc
        if proc.poll() is not None:
            break
    raise RuntimeError("tshark did not start capturing (run as a user allowed to capture?)")


# ---------------------------------------------------------------------------
# The user session that is captured
# ---------------------------------------------------------------------------

async def play_session(base: str, session: Session) -> None:
    alice, bob = list(session.passwords)
    insecure = ssl.create_default_context()
    insecure.check_hostname = False
    insecure.verify_mode = ssl.CERT_NONE

    async with httpx.AsyncClient(base_url=base, verify=False, timeout=30) as client:
        for user, password in session.passwords.items():
            (await client.post("/api/auth/register", json={"username": user, "password": password})).raise_for_status()
            login = await client.post("/api/auth/login", json={"username": user, "password": password})
            login.raise_for_status()
            session.tokens[user] = login.json()["access_token"]

        ws_url = base.replace("http", "ws", 1) + f"/ws?token={session.tokens[bob]}"
        async with websockets.connect(ws_url, ssl=insecure if base.startswith("https") else None) as ws:
            sent = await client.post(
                "/api/messages/send",
                json={"recipient": bob, "plaintext": session.marker},
                headers={"Authorization": f"Bearer {session.tokens[alice]}"},
            )
            sent.raise_for_status()
            session.message_id = sent.json()["message_id"]
            pushed = json.loads(await asyncio.wait_for(ws.recv(), timeout=10))
            session.pushed_over_ws = pushed["message_id"] == session.message_id

        opened = await client.get(
            f"/api/messages/{session.message_id}",
            headers={"Authorization": f"Bearer {session.tokens[bob]}"},
        )
        opened.raise_for_status()
        session.decrypted_ok = (opened.json().get("decrypted") or {}).get("plaintext") == session.marker


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

def tshark_lines(tshark: str, pcap: Path, port: int, mode: str, *args: str) -> list[str]:
    decode = "tls" if mode == "https" else "http"
    out = subprocess.run(
        [tshark, "-r", str(pcap), "-d", f"tcp.port=={port},{decode}", *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    ).stdout
    return [line.rstrip() for line in out.splitlines() if line.strip()]


def analyse(tshark: str, pcap: Path, port: int, mode: str, session: Session) -> dict:
    raw = pcap.read_bytes()
    exposure = {}
    for label, secret in session.secrets().items():
        utf8 = secret.encode("utf-8")
        exposure[label] = utf8 in raw or json.dumps(secret).encode("utf-8") in raw

    count = lambda flt: len(tshark_lines(tshark, pcap, port, mode, "-Y", flt, "-T", "fields", "-e", "frame.number"))
    summary = {"packets": count("frame"), "tcp_payload_packets": count("tcp.len > 0")}
    if mode == "https":
        summary["tls_records"] = count("tls.record")
        summary["tls_application_data"] = count("tls.record.content_type == 23 or tls.record.opaque_type == 23")
        summary["http_cleartext"] = count("http")
        hello = tshark_lines(
            tshark, pcap, port, mode, "-Y", "tls.handshake.type == 2", "-T", "fields",
            "-e", "tls.handshake.extensions.supported_version", "-e", "tls.handshake.ciphersuite",
        )
        summary["server_hello"] = sorted(set(hello))
    else:
        summary["http_requests"] = tshark_lines(
            tshark, pcap, port, mode, "-Y", "http.request", "-T", "fields",
            "-e", "http.request.method", "-e", "http.request.uri",
        )
        summary["websocket_frames"] = count("websocket")
    return {"exposure": exposure, "summary": summary}


def tls_version_name(code: str) -> str:
    names = {"0x0304": "TLS 1.3", "0x0303": "TLS 1.2"}
    return ", ".join(names.get(c.strip(), c.strip()) for c in code.split(",") if c.strip())


def cipher_name(code: str) -> str:
    names = {"0x1301": "TLS_AES_128_GCM_SHA256", "0x1302": "TLS_AES_256_GCM_SHA384",
             "0x1303": "TLS_CHACHA20_POLY1305_SHA256", "0xc02f": "ECDHE-RSA-AES128-GCM-SHA256",
             "0xc030": "ECDHE-RSA-AES256-GCM-SHA384"}
    return names.get(code.strip().lower(), code.strip())


def write_report(results: dict, cert_note: str, interface: str) -> Path:
    lines = [
        "# Traffic capture results",
        "",
        f"Generated by `scripts/capture_traffic.py` on {time.strftime('%Y-%m-%d %H:%M')} "
        f"with tshark on `{interface}`. HTTPS run used: {cert_note}.",
        "",
        "Each run plays the same session: register and log in alice and bob, bob opens the",
        "WebSocket, alice sends a message containing a unique marker, bob receives the push",
        "and opens the message. Then every captured byte is searched for that session's secrets.",
        "",
        "## Are the secrets visible on the wire?",
        "",
        "| Secret | " + " | ".join(f"{m.upper()} run" for m in results) + " |",
        "|---|" + "---|" * len(results),
    ]
    labels = list(next(iter(results.values()))["exposure"])
    generic = [re.sub(r"_[0-9a-f]{6}$", "", lbl) for lbl in labels]   # alice_1a2b3c -> alice
    for i, label in enumerate(labels):
        cells = []
        for r in results.values():
            key = list(r["exposure"])[i]
            cells.append("**visible**" if r["exposure"][key] else "not found")
        lines.append(f"| {generic[i]} | " + " | ".join(cells) + " |")

    for mode, r in results.items():
        s = r["summary"]
        lines += ["", f"## {mode.upper()} run", "",
                  f"- File: `{mode}.pcapng` ({s['packets']} packets, {s['tcp_payload_packets']} carrying data)",
                  f"- Message delivered over the WebSocket: {'yes' if r['pushed'] else 'no'}; "
                  f"recipient verified and decrypted it: {'yes' if r['decrypted'] else 'no'}"]
        if mode == "https":
            for entry in s["server_hello"]:
                version, _, suite = entry.partition("\t")
                lines.append(f"- Negotiated: {tls_version_name(version)}, cipher suite {cipher_name(suite)}")
            lines += [f"- TLS records: {s['tls_records']} ({s['tls_application_data']} application data)",
                      f"- Packets dissected as clear-text HTTP: {s['http_cleartext']}"]
        else:
            lines.append(f"- WebSocket frames readable by Wireshark: {s['websocket_frames']}")
            lines.append("- HTTP requests readable by Wireshark:")
            lines += [f"  - `{req.replace(chr(9), ' ')}`" for req in s["http_requests"]
                      if "token=" not in req] + ["  - `GET /ws?token=…` (token hidden here; visible in the capture)"]
    path = OUT_DIR / "results.md"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def run(mode: str, args, tshark: str, tmp: Path, cert: Path, key: Path) -> dict:
    port = args.port
    base = f"{mode}://127.0.0.1:{port}"
    pcap = OUT_DIR / f"{mode}.pcapng"
    pcap.unlink(missing_ok=True)

    suffix = secrets.token_hex(3)
    session = Session(
        marker=f"MARKER-{secrets.token_hex(8)} meet at the north gate at 21:00",
        passwords={f"alice_{suffix}": f"Alice-pass-{secrets.token_hex(4)}1",
                   f"bob_{suffix}": f"Bob-pass-{secrets.token_hex(4)}2"},
    )

    print(f"[{mode}] starting backend on {base}")
    server = start_server(mode, port, tmp, cert, key)
    try:
        wait_for_server(base)
        print(f"[{mode}] capturing on {args.interface} for {args.seconds}s")
        capture = start_capture(tshark, args.interface, port, pcap, args.seconds)
        started = time.time()
        asyncio.run(play_session(base, session))
        print(f"[{mode}] session done in {time.time() - started:.1f}s; waiting for the capture to end")
        capture.wait(timeout=args.seconds + 30)
    finally:
        server.terminate()
        server.wait(timeout=15)

    # Wireshark's packet list (data-carrying packets only), as text evidence for the report.
    listing = tshark_lines(tshark, pcap, port, mode, "-Y", "tcp.len > 0")
    (OUT_DIR / f"{mode}_packets.txt").write_text("\n".join(listing) + "\n", encoding="utf-8")

    result = analyse(tshark, pcap, port, mode, session)
    result["pushed"], result["decrypted"] = session.pushed_over_ws, session.decrypted_ok
    leaked = [label for label, seen in result["exposure"].items() if seen]
    print(f"[{mode}] secrets visible on the wire: {', '.join(leaked) if leaked else 'none'}")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--modes", nargs="+", choices=["http", "https"], default=["http", "https"])
    parser.add_argument("--port", type=int, default=8765, help="port for the temporary backend")
    parser.add_argument("--interface", default=default_interface(), help="capture interface (tshark -D)")
    parser.add_argument("--seconds", type=int, default=20, help="capture duration per run")
    parser.add_argument("--tshark", help="path to tshark")
    parser.add_argument("--openssl", help="path to openssl (only if certs/ has no certificate)")
    args = parser.parse_args()

    tshark = args.tshark or find_tool(TSHARK_CANDIDATES, "tshark")
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="scs-capture-") as tmp_name:
        tmp = Path(tmp_name)
        cert, key, cert_note = certificate(tmp, args.openssl) if "https" in args.modes else (None, None, "n/a")
        results = {mode: run(mode, args, tshark, tmp, cert, key) for mode in args.modes}

    report = write_report(results, cert_note, args.interface)
    print(f"\nReport: {report.relative_to(REPO)}")
    if "https" in results and any(results["https"]["exposure"].values()):
        sys.exit("FAIL: a secret was visible in the HTTPS capture")


if __name__ == "__main__":
    main()
