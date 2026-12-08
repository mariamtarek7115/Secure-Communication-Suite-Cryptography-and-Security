"""WebSocket connection management for real-time message delivery.

Owner: Nada. Contract: docs/interface_contract.md, section 8.

The browser keeps one WebSocket open per tab (`wss://.../ws?token=...`). When a
message is sent, the server pushes the stored EncryptedMessage (ciphertext
only) to the recipient's open connections, so it appears without polling. The
recipient's browser then asks the HTTPS API to verify and open it.

- A user may have several tabs open: every connection receives the message.
- Message routes are plain `def` functions running in worker threads, while
  WebSockets live on the server's event loop. `notify()` bridges the two: it
  is safe to call from any thread.
- Login tokens travel in the WebSocket URL (`?token=`, contract section 6).
  `TokenRedactingFilter` removes them from the server's log lines, so a token
  never ends up in a log file (contract section 1: no secrets in logs).
"""

import asyncio
import logging
import re
import threading

from fastapi import WebSocket

from app.schemas import EncryptedMessage

logger = logging.getLogger("secure_suite")


class WebSocketManager:
    """Keeps track of who is connected and pushes messages to them."""

    def __init__(self) -> None:
        self._connections: dict[str, set[WebSocket]] = {}
        self._lock = threading.Lock()      # accessed from the event loop and worker threads
        self._loop: asyncio.AbstractEventLoop | None = None

    async def connect(self, username: str, websocket: WebSocket) -> None:
        """Accept the connection and register it under the (already authenticated) username."""
        await websocket.accept()
        self._loop = asyncio.get_running_loop()
        with self._lock:
            self._connections.setdefault(username, set()).add(websocket)

    def disconnect(self, username: str, websocket: WebSocket | None = None) -> None:
        """Forget one connection of the user, or all of them if websocket is None."""
        with self._lock:
            if websocket is None:
                self._connections.pop(username, None)
                return
            sockets = self._connections.get(username)
            if sockets is not None:
                sockets.discard(websocket)
                if not sockets:
                    del self._connections[username]

    def is_online(self, username: str) -> bool:
        """True if the user has at least one open connection."""
        with self._lock:
            return bool(self._connections.get(username))

    def online_users(self) -> set[str]:
        """Usernames with at least one open connection."""
        with self._lock:
            return {name for name, sockets in self._connections.items() if sockets}

    async def send_to_user(self, username: str, message: EncryptedMessage) -> None:
        """Push the encrypted message, as JSON, to every open connection of the user.

        Connections that fail (closed tab, network gone) are dropped silently.
        """
        with self._lock:
            sockets = list(self._connections.get(username, ()))
        if not sockets:
            return
        data = message.model_dump_json()
        for websocket in sockets:
            try:
                await websocket.send_text(data)
            except Exception:  # connection already closed: forget it
                self.disconnect(username, websocket)

    def notify(self, username: str, message: EncryptedMessage) -> None:
        """Schedule send_to_user() from synchronous code; never blocks.

        Safe to call from a worker thread (a sync route) or from the event loop.
        Does nothing if the user has no open connection.
        """
        loop = self._loop
        if loop is None or loop.is_closed() or not self.is_online(username):
            return
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            loop.create_task(self.send_to_user(username, message))
        else:
            asyncio.run_coroutine_threadsafe(self.send_to_user(username, message), loop)


# The one manager shared by the whole application.
manager = WebSocketManager()


# ---------------------------------------------------------------------------
# Keep login tokens out of the logs
# ---------------------------------------------------------------------------

_TOKEN_IN_URL = re.compile(r"(token=)[^&\s\"']+")


def redact_tokens(text: str) -> str:
    """Replace the value of every `token=` query parameter with ***."""
    return _TOKEN_IN_URL.sub(r"\1***", text)


class TokenRedactingFilter(logging.Filter):
    """Logging filter that hides `?token=...` in log messages and their arguments.

    Uvicorn logs each WebSocket handshake with its full path, query string
    included (e.g. `"WebSocket /ws?token=eyJ..." [accepted]`).
    """

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_tokens(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(redact_tokens(a) if isinstance(a, str) else a for a in record.args)
        return True


def install_log_redaction() -> None:
    """Attach the filter to uvicorn's loggers (idempotent)."""
    for name in ("uvicorn.error", "uvicorn.access"):
        target = logging.getLogger(name)
        if not any(isinstance(f, TokenRedactingFilter) for f in target.filters):
            target.addFilter(TokenRedactingFilter())


install_log_redaction()
