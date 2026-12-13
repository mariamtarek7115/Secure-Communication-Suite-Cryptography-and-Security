"""FastAPI route: security details of one message (message details panel).

Owner: Mariam Tarek.

    GET /api/messages/{message_id}/details  -> MessageDetails

Needs `Authorization: Bearer <token>`. Only the message's sender or recipient
may view it; anyone else gets 404, the same as a message that does not exist,
so other users' message IDs cannot be probed. Responses are never cached.

The response contains only public and encrypted data plus verification
results: never the plaintext, private keys, the session key or server secrets.
"""

from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.message_routes import no_store
from app.authentication.dependencies import get_current_username
from app.communication import message_details
from app.database.session import get_db
from app.schemas import Algorithms

router = APIRouter(prefix="/api/messages", tags=["messages"], dependencies=[Depends(no_store)])


class VerificationStep(BaseModel):
    id: str              # one of hybrid_crypto.RECEIVE_STEPS
    label: str
    algorithm: str
    status: Literal["passed", "failed", "not_run", "recipient_only"]
    detail: str | None   # why a step failed or was skipped
    error: str | None    # exception name of a failed step, e.g. "InvalidSignatureError"


class Verification(BaseModel):
    outcome: Literal["verified", "rejected", "sender_checked"]
    error: str | None
    steps: list[VerificationStep]


class Envelope(BaseModel):
    ciphertext: str
    encrypted_key: str
    encrypted_key_sender: str | None     # None for version-1 messages
    nonce: str
    tag: str
    content_hash: str
    signature: str


class MessageDetails(BaseModel):
    message_id: str
    sender: str
    recipient: str
    timestamp: int                       # signed by the sender
    received_at: int                     # when the server stored it
    viewer_role: Literal["sender", "recipient"]
    key_copy: Literal["sender", "recipient"] | None   # None: sender of a version-1 message
    algorithms: Algorithms
    sender_fingerprint: str | None
    recipient_fingerprint: str | None
    envelope: Envelope
    sizes: dict[str, int]                # decoded size in bytes of each envelope field present
    verification: Verification
    raw_envelope: dict                   # the stored EncryptedMessage JSON


@router.get("/{message_id}/details", response_model=MessageDetails)
def get_details(
    message_id: str,
    db: Session = Depends(get_db),
    username: str = Depends(get_current_username),
) -> dict:
    """Envelope fields and the result of every receive-pipeline step for one message."""
    return message_details.get_message_details(db, username, message_id)
