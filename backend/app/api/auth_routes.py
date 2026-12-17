"""FastAPI routes: register, login, logout, current user.

Owner: Habiba. Contract: docs/interface_contract.md, section 9.

    POST /api/auth/register  {username, password} -> {username, fingerprint}
    POST /api/auth/login     {username, password} -> {access_token, token_type, expires_in, username}
    POST /api/auth/logout    (Bearer token)       -> {ok}
    GET  /api/auth/me        (Bearer token)       -> {username, fingerprint}

Errors are raised as SecureSuiteError subclasses; main.py turns them into JSON
({"detail": ..., "error": ...}) with the right HTTP status.
"""

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.authentication import auth_module
from app.authentication.dependencies import get_current_token, get_current_username
from app.config import get_settings
from app.database.session import get_db
from app.key_management import key_manager

router = APIRouter(prefix="/api/auth", tags=["auth"])


# ---------------------------------------------------------------------------
# Request / response bodies
# ---------------------------------------------------------------------------

class RegisterRequest(BaseModel):
    username: str = Field(pattern=auth_module.USERNAME_PATTERN.pattern, examples=["mariam"])
    password: str = Field(max_length=256, examples=["s3cret-pass"])


class LoginRequest(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


class UserResponse(BaseModel):
    username: str
    fingerprint: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int          # seconds
    username: str


class OkResponse(BaseModel):
    ok: bool = True


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
# The routes are plain `def` (not async): FastAPI runs them in a worker thread,
# so slow Argon2id hashing and RSA key generation never block the event loop.

@router.post("/register", response_model=UserResponse, status_code=201)
def register(body: RegisterRequest, db: Session = Depends(get_db)) -> UserResponse:
    """Create an account and its RSA key pair. Returns the new public key's fingerprint."""
    user = auth_module.register_user(db, body.username, body.password)
    return UserResponse(
        username=user.username,
        fingerprint=key_manager.get_fingerprint(db, user.username),
    )


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    """Check the password, unlock the user's private key in memory, issue a token.

    The password is handed to key management once, here, to decrypt the private key.
    It is never stored or logged.
    """
    user = auth_module.authenticate_user(db, body.username, body.password)
    key_manager.unlock_private_key(db, user.username, body.password)
    settings = get_settings()
    return TokenResponse(
        access_token=auth_module.create_access_token(user.username),
        expires_in=settings.access_token_expire_minutes * 60,
        username=user.username,
    )


@router.post("/logout", response_model=OkResponse)
def logout(
    token: str = Depends(get_current_token),
    username: str = Depends(get_current_username),
) -> OkResponse:
    """Revoke the token and wipe the user's private key from server memory."""
    auth_module.revoke_token(token)
    key_manager.lock_private_key(username)
    return OkResponse()


@router.get("/me", response_model=UserResponse)
def me(
    db: Session = Depends(get_db),
    username: str = Depends(get_current_username),
) -> UserResponse:
    """Who am I? Lets the frontend check that a stored token is still valid."""
    return UserResponse(username=username, fingerprint=key_manager.get_fingerprint(db, username))
