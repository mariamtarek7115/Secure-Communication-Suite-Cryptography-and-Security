"""FastAPI dependencies for protected endpoints.

Owner: Habiba. Contract: docs/interface_contract.md, section 6.

Protect any route by adding the logged-in username as a parameter:

    from app.authentication.dependencies import get_current_username

    @router.get("/something")
    def something(username: str = Depends(get_current_username)):
        ...

A missing, malformed, tampered, expired or logged-out token gives HTTP 401
(AuthenticationError, handled once in main.py).
"""

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.authentication import auth_module
from app.exceptions import AuthenticationError

# auto_error=False: a missing header raises our own 401 instead of FastAPI's 403.
bearer_scheme = HTTPBearer(auto_error=False)


def get_current_token(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> str:
    """Return the raw Bearer token from the Authorization header, after checking it."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AuthenticationError("Not authenticated.")
    auth_module.get_username_from_token(credentials.credentials)   # raises if invalid
    return credentials.credentials


def get_current_username(token: str = Depends(get_current_token)) -> str:
    """Return the username of the logged-in user. Raises AuthenticationError (401)."""
    return auth_module.get_username_from_token(token)
