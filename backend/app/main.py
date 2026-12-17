"""FastAPI application entry point.

Owner: Mariam Tarek (integration).

Run from the backend/ folder:

    python -m app.main                  # HTTPS if certs/ has cert.pem + key.pem, else HTTP
    uvicorn app.main:app --reload       # development, auto-reload, HTTP

API docs (development only): /docs

Adding your routes (route owners):
    In your file in app/api/, create a router with its full prefix, e.g.

        router = APIRouter(prefix="/api/auth", tags=["auth"])

    That is all: main.py finds `router` automatically. You never need to edit
    this file, so four people adding routes cannot cause merge conflicts here.
"""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api import (
    auth_routes,
    dashboard_routes,
    key_routes,
    message_details_routes,
    message_routes,
    playground_crypto_routes,
    playground_routes,
)
from app.config import Settings, get_settings
from app.database.session import init_db
from app.exceptions import AuthenticationError, SecureSuiteError

logger = logging.getLogger("secure_suite")

ROUTE_MODULES = (
    auth_routes, key_routes, message_routes, message_details_routes,
    dashboard_routes, playground_routes, playground_crypto_routes,
)

API_VERSION = "1.0.0"


def _include_routers(app: FastAPI) -> list[str]:
    """Register the `router` of every route module that defines one.

    Modules whose owner has not added a router yet are skipped, so the app
    always starts. Returns the names of the modules that were registered.
    """
    included = []
    for module in ROUTE_MODULES:
        router = getattr(module, "router", None)
        if router is not None:
            app.include_router(router)
            included.append(module.__name__.rsplit(".", 1)[-1])
    return included


def _register_exception_handlers(app: FastAPI) -> None:
    """Turn every SecureSuiteError into a JSON error response.

    One handler for the whole app: each exception class already knows its
    HTTP status (see app/exceptions.py), so routes just raise and never build
    error responses themselves.
    """

    @app.exception_handler(SecureSuiteError)
    async def handle_secure_suite_error(request: Request, exc: SecureSuiteError) -> JSONResponse:
        # Log the error type only: messages could still contain user data.
        logger.info("%s on %s %s", type(exc).__name__, request.method, request.url.path)
        headers = {"WWW-Authenticate": "Bearer"} if isinstance(exc, AuthenticationError) else {}
        if exc.retry_after:
            headers["Retry-After"] = str(exc.retry_after)   # lockout: seconds until it ends
        return JSONResponse(
            status_code=exc.http_status,
            content={"detail": exc.message, "error": type(exc).__name__},
            headers=headers,
        )


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Runs once at server startup: create the database tables if they don't exist."""
    init_db()
    yield


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build and configure the FastAPI application.

    Tests can pass their own Settings; normally they come from .env.
    """
    settings = settings or get_settings()
    is_production = settings.app_env == "production"

    app = FastAPI(
        title=settings.app_name,
        version=API_VERSION,
        description="Hybrid AES/RSA encrypted messaging with signatures, key management and authentication.",
        docs_url=None if is_production else "/docs",   # don't advertise the API in production
        redoc_url=None,
        openapi_url=None if is_production else "/openapi.json",
        lifespan=lifespan,
    )

    # Let the React frontend (a different origin) call the API from the browser.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
    )

    _register_exception_handlers(app)
    included = _include_routers(app)

    @app.get("/api/health", tags=["system"])
    def health() -> dict:
        """Quick check that the server is up, and which route modules are live."""
        return {
            "status": "ok",
            "version": API_VERSION,
            "environment": settings.app_env,
            "routes": included,
        }

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    settings = get_settings()
    ssl = {}
    if settings.https_enabled:
        ssl = {"ssl_certfile": str(settings.ssl_certfile), "ssl_keyfile": str(settings.ssl_keyfile)}
    else:
        logger.warning("No certificates in certs/: starting with plain HTTP (development only).")

    uvicorn.run("app.main:app", host=settings.host, port=settings.port, **ssl)
