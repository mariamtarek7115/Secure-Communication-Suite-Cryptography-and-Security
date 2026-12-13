"""FastAPI routes: public key lookup, fingerprints and key rotation.

Owner: Jana. Contract: docs/interface_contract.md, section 9.

    GET  /api/keys/{username}   -> {username, public_key_pem, fingerprint}
    POST /api/keys/rotate       {password} -> {public_key_pem, fingerprint}

Both routes need `Authorization: Bearer <token>`. Errors are raised as
SecureSuiteError subclasses; main.py turns them into JSON responses.

Rotation status codes: 401 only for a missing/invalid/expired token (the
frontend then logs out); 403 for a wrong current password or a locked-out
account (the user stays logged in); 500 if the verified password still cannot
decrypt the stored key (a corrupted key or a bug, not counted as a failed login).
"""

import logging

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.authentication import auth_module
from app.authentication.dependencies import get_current_username
from app.database.session import get_db
from app.exceptions import AuthenticationError, DecryptionError, KeyRotationError
from app.key_management import key_manager

logger = logging.getLogger("secure_suite")

router = APIRouter(prefix="/api/keys", tags=["keys"])


# ---------------------------------------------------------------------------
# Request / response bodies
# ---------------------------------------------------------------------------

class PublicKeyResponse(BaseModel):
    username: str
    public_key_pem: str
    fingerprint: str


class RotateRequest(BaseModel):
    password: str = Field(max_length=256)   # same limit as login


class RotateResponse(BaseModel):
    public_key_pem: str
    fingerprint: str


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@router.get("/{username}", response_model=PublicKeyResponse)
def read_public_key(
    username: str,
    db: Session = Depends(get_db),
    _current_user: str = Depends(get_current_username),
) -> PublicKeyResponse:
    """Public key directory: any logged-in user can look up anyone's active public key."""
    return PublicKeyResponse(
        username=username,
        public_key_pem=key_manager.get_public_key(db, username).decode("ascii"),
        fingerprint=key_manager.get_fingerprint(db, username),
    )


@router.post("/rotate", response_model=RotateResponse)
def rotate(
    body: RotateRequest,
    db: Session = Depends(get_db),
    username: str = Depends(get_current_username),
) -> RotateResponse:
    """Rotate the logged-in user's key pair. The current password is required.

    The password is checked like a login (same lockout, counted on the security
    dashboard); a wrong one returns 403, so the user stays logged in.
    """
    auth_module.verify_current_password(db, username, body.password, action="key rotation")
    try:
        public_key_pem = key_manager.rotate_keys(db, username, body.password)
    except (AuthenticationError, DecryptionError) as exc:
        # The password was just verified, so this is a corrupted stored key or a bug,
        # not a wrong password: not a failed login, and never a 401 (no logout).
        logger.error(
            "Key rotation failed after the password check: %s (user %s)",
            type(exc).__name__, username,
        )
        raise KeyRotationError() from None
    return RotateResponse(
        public_key_pem=public_key_pem.decode("ascii"),
        fingerprint=key_manager.get_fingerprint(db, username),
    )
