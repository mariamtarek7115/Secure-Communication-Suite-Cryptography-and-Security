"""FastAPI routes: send, receive and inspect encrypted messages, plus the live WebSocket.

Owner: Nada. Contract: docs/interface_contract.md, sections 8 and 9.

    POST /api/messages/send                 {recipient, plaintext} -> EncryptedMessage
    GET  /api/messages/inbox                -> list[EncryptedMessage]
    GET  /api/messages/contacts             -> list[{username, fingerprint, online, last_message_at}]
    GET  /api/messages/conversation/{user}  -> list[{encrypted, decrypted, error}]
    GET  /api/messages/{message_id}         -> {encrypted, decrypted, error}
    WS   /ws?token=<token>                  pushes EncryptedMessage JSON

Every HTTP route needs `Authorization: Bearer <token>`. Responses carry
`Cache-Control: no-store`, so decrypted messages are never kept in a browser
or proxy cache.

The routes are plain `def`: FastAPI runs them in worker threads, so RSA and
AES work never blocks the event loop that serves the WebSockets.
"""

import asyncio

from fastapi import APIRouter, Depends, Query, Response, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.authentication import auth_module
from app.authentication.dependencies import get_current_username
from app.communication import communication
from app.communication.websocket_manager import manager
from app.config import get_settings
from app.database.session import get_db
from app.exceptions import AuthenticationError
from app.schemas import DecryptedMessage, EncryptedMessage

# WebSocket close codes (4000-4999 are free for applications).
WS_UNAUTHORIZED = 4401        # frontend's openSocket() treats this as "log in again"
WS_FORBIDDEN_ORIGIN = 4403
TOKEN_RECHECK_SECONDS = 15    # how often an open WebSocket re-validates its token


def no_store(response: Response) -> None:
    """Never cache API responses: they can contain decrypted messages."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"


http = APIRouter(prefix="/api/messages", tags=["messages"], dependencies=[Depends(no_store)])


# ---------------------------------------------------------------------------
# Request / response bodies
# ---------------------------------------------------------------------------

class SendRequest(BaseModel):
    recipient: str = Field(min_length=1, max_length=64)
    plaintext: str = Field(min_length=1, max_length=communication.MAX_PLAINTEXT_LENGTH)


class MessageView(BaseModel):
    """One stored message as the user sees it (message details panel, chat)."""
    encrypted: EncryptedMessage
    decrypted: DecryptedMessage | None   # None when a check failed or the user is the sender
    error: str | None                    # name of the failed check, or "NotRecipient"


class Contact(BaseModel):
    username: str
    fingerprint: str
    online: bool
    last_message_at: int | None


# ---------------------------------------------------------------------------
# HTTP routes
# ---------------------------------------------------------------------------

@http.post("/send", response_model=EncryptedMessage, status_code=201)
def send(
    body: SendRequest,
    db: Session = Depends(get_db),
    username: str = Depends(get_current_username),
) -> EncryptedMessage:
    """Encrypt and sign the message for the recipient, store it, push it live.

    The response is what was stored: ciphertext only.
    """
    return communication.send_message(db, username, body.recipient, body.plaintext)


@http.get("/inbox", response_model=list[EncryptedMessage])
def inbox(
    limit: int = Query(communication.DEFAULT_LIMIT, ge=1, le=500),
    db: Session = Depends(get_db),
    username: str = Depends(get_current_username),
) -> list[EncryptedMessage]:
    """Messages received by the logged-in user, oldest first, still encrypted."""
    return communication.get_inbox(db, username, limit)


@http.get("/contacts", response_model=list[Contact])
def contacts(
    db: Session = Depends(get_db),
    username: str = Depends(get_current_username),
) -> list[dict]:
    """Everyone the user can write to, with their key fingerprint and online status."""
    return communication.list_contacts(db, username)


@http.get("/conversation/{other}", response_model=list[MessageView])
def conversation(
    other: str,
    limit: int = Query(communication.DEFAULT_LIMIT, ge=1, le=500),
    db: Session = Depends(get_db),
    username: str = Depends(get_current_username),
) -> list[dict]:
    """The messages exchanged with `other`, oldest first, each verified and opened.

    Received messages are verified and decrypted; a message that fails a check
    comes back with decrypted = null and the failed check in `error`.
    """
    rows = communication.get_conversation_rows(db, username, other, limit)
    return [communication.view_message(db, username, row) for row in rows]


@http.get("/{message_id}", response_model=MessageView)
def message_details(
    message_id: str,
    db: Session = Depends(get_db),
    username: str = Depends(get_current_username),
) -> dict:
    """One message, encrypted and (if every check passed) decrypted."""
    row = communication.get_message_row(db, username, message_id)
    return communication.view_message(db, username, row)


# ---------------------------------------------------------------------------
# WebSocket
# ---------------------------------------------------------------------------

def _origin_allowed(websocket: WebSocket) -> bool:
    """Browsers always send Origin: only our own frontend may open the socket.

    Non-browser clients (tests, scripts) send no Origin and are allowed; they
    still need a valid token.
    """
    origin = websocket.headers.get("origin")
    return origin is None or origin in get_settings().cors_origins


def _token_valid(token: str) -> str | None:
    try:
        return auth_module.get_username_from_token(token)
    except AuthenticationError:
        return None


ws = APIRouter(tags=["messages"])


@ws.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket, token: str = Query("")) -> None:
    """Live delivery: the server pushes each new EncryptedMessage for this user.

    The token is checked when the socket opens and again every
    TOKEN_RECHECK_SECONDS, so logging out (token revoked) or token expiry
    also closes the socket (code 4401). Anything the client sends is ignored:
    messages are sent with POST /api/messages/send.
    """
    if not _origin_allowed(websocket):
        await websocket.accept()
        await websocket.close(code=WS_FORBIDDEN_ORIGIN)
        return
    username = _token_valid(token)
    if username is None:
        # Accept first so the browser receives our close code instead of a bare 403.
        await websocket.accept()
        await websocket.close(code=WS_UNAUTHORIZED)
        return

    await manager.connect(username, websocket)
    try:
        while True:
            try:
                frame = await asyncio.wait_for(websocket.receive(), timeout=TOKEN_RECHECK_SECONDS)
                if frame["type"] == "websocket.disconnect":
                    break
            except asyncio.TimeoutError:
                pass
            if _token_valid(token) != username:
                await websocket.close(code=WS_UNAUTHORIZED)
                break
    except WebSocketDisconnect:
        pass
    finally:
        manager.disconnect(username, websocket)


# main.py registers `router`; it carries both the HTTP routes and the WebSocket.
router = APIRouter()
router.include_router(http)
router.include_router(ws)
