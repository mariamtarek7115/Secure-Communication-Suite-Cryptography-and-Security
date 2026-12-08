"""FastAPI routes: public key lookup, fingerprints and key rotation.

Owner: Jana. Contract: docs/interface_contract.md, section 9.

    GET  /api/keys/{username}   -> {username, public_key_pem, fingerprint}
    POST /api/keys/rotate       {password} -> {public_key_pem, fingerprint}

Both routes need `Authorization: Bearer <token>`. Errors are raised as
SecureSuiteError subclasses; main.py turns them into JSON responses.
"""

from fastapi import APIRouter, Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.authentication import auth_module
from app.database.session import get_db
from app.exceptions import AuthenticationError
from app.key_management import key_manager

router = APIRouter(prefix="/api/keys", tags=["keys"])

_bearer = HTTPBearer(auto_error=False)   # missing header -> our own 401, not FastAPI's 403


# ---------------------------------------------------------------------------
# Request / response bodies
# ---------------------------------------------------------------------------

class PublicKeyResponse(BaseModel):
    username: str
    public_key_pem: str
    fingerprint: str


class RotateRequest(BaseModel):
    password: str


class RotateResponse(BaseModel):
    public_key_pem: str
    fingerprint: str


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

def get_current_username(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> str:
    """Return the logged-in user's name from the Bearer token.

    The token itself is checked by the authentication module (contract section 6).
    Raises AuthenticationError if the header is missing or the token is invalid.
    """
    if credentials is None:
        raise AuthenticationError()
    return auth_module.get_username_from_token(credentials.credentials)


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
    """Rotate the logged-in user's key pair. The current password is required."""
    public_key_pem = key_manager.rotate_keys(db, username, body.password)
    return RotateResponse(
        public_key_pem=public_key_pem.decode("ascii"),
        fingerprint=key_manager.get_fingerprint(db, username),
    )
