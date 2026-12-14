
"""FastAPI routes for the Crypto Playground.

Owner: Mariam Ibrahim.

Phase 1:
    POST /api/playground/aes/keygen
    POST /api/playground/aes/encrypt
    POST /api/playground/aes/decrypt
    POST /api/playground/hkdf

SHA-256, HMAC, RSA and the AES vs RSA benchmark are in
playground_crypto_routes.py (same prefix and route class).

Every route needs `Authorization: Bearer <token>`, like the rest of the API.

Security:
- For demonstration keys and sample messages only.
- Never accesses real user keys or stored messages.
- Strict Base64 validation and bounded input fields.
- Sensitive responses must not be cached.
- Cryptographic operations run entirely in Python.
- Public deployment requires additional rate limiting
  and HTTP request-body limits.
"""

from __future__ import annotations

import base64
import binascii
import time

from fastapi import APIRouter, Depends, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
)

from app.authentication.dependencies import get_current_username
from app.crypto.aes_module import (
    KEY_SIZE,
    aes_decrypt,
    aes_encrypt,
    derive_key,
    generate_aes_key,
)

from app.exceptions import DecryptionError
from app.schemas import b64encode


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

MAX_PLAINTEXT_CHARS = 10_000
MAX_CIPHERTEXT_BYTES = 4 * MAX_PLAINTEXT_CHARS

MAX_LABELS = 5
MAX_LABEL_CHARS = 64

MAX_SECRET_BYTES = 1024
MAX_SALT_BYTES = 1024

MAX_DERIVED_KEY_BYTES = 64

ALGORITHM = "AES-256-GCM"
KDF_ALGORITHM = "HKDF-SHA-256"


def _base64_max_length(byte_length: int) -> int:
    """Calculate the Base64 length for a given byte length."""
    return 4 * ((byte_length + 2) // 3)


# ---------------------------------------------------------------------------
# Playground-specific response protection
# ---------------------------------------------------------------------------

class PlaygroundRoute(APIRoute):
    """Prevent caching and sensitive validation-error disclosure."""

    def get_route_handler(self):
        original_handler = super().get_route_handler()

        async def protected_handler(request: Request) -> Response:

            try:
                response = await original_handler(request)

            except RequestValidationError as exc:

                # Do not return the original input or validation context.
                # These may contain plaintext or demonstration keys.
                errors = [
                    {
                        "loc": error["loc"],
                        "msg": error["msg"],
                        "type": error["type"],
                    }
                    for error in exc.errors()
                ]

                response = JSONResponse(
                    status_code=422,
                    content={"detail": errors},
                )

            except DecryptionError as exc:

                # Preserve the team's error response format.
                response = JSONResponse(
                    status_code=exc.http_status,
                    content={
                        "detail": exc.message,
                        "error": "DecryptionError",
                    },
                )

            response.headers["Cache-Control"] = "no-store"

            return response

        return protected_handler


router = APIRouter(
    prefix="/api/playground",
    tags=["playground"],
    route_class=PlaygroundRoute,
    dependencies=[Depends(get_current_username)],   # logged-in users only (401 otherwise)
)


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

def _decode_b64(
    value: str,
    field: str,
    size: int | None = None,
    max_size: int | None = None,
) -> bytes:
    """Strictly decode Base64 and validate the decoded byte length."""

    try:
        data = base64.b64decode(value, validate=True)

    except (ValueError, binascii.Error):
        raise ValueError(
            f"{field} must be valid base64"
        ) from None

    if size is not None and len(data) != size:
        raise ValueError(
            f"{field} must decode to exactly {size} bytes"
        )

    if max_size is not None and len(data) > max_size:
        raise ValueError(
            f"{field} exceeds the maximum of {max_size} bytes"
        )

    return data


def _utf8_bytes(value: str) -> bytes:
    """Reject strings that cannot be encoded as valid UTF-8."""

    try:
        return value.encode("utf-8")

    except UnicodeEncodeError:
        raise ValueError("Input must be valid UTF-8 text") from None


def _elapsed_ms(start_ns: int) -> float:
    """Return elapsed execution time in milliseconds."""

    return (time.perf_counter_ns() - start_ns) / 1_000_000


# ---------------------------------------------------------------------------
# Shared request model
# ---------------------------------------------------------------------------

class PlaygroundRequest(BaseModel):
    """Reject unexpected request fields."""

    model_config = ConfigDict(extra="forbid")


# ---------------------------------------------------------------------------
# AES key generation models
# ---------------------------------------------------------------------------

class KeygenResponse(BaseModel):
    algorithm: str
    key: str
    key_bytes: int
    execution_time_ms: float


# ---------------------------------------------------------------------------
# AES encryption models
# ---------------------------------------------------------------------------

class EncryptRequest(PlaygroundRequest):

    plaintext: str = Field(
        max_length=MAX_PLAINTEXT_CHARS,
    )

    key: str | None = Field(
        default=None,
        max_length=_base64_max_length(KEY_SIZE),
        description=(
            "Optional Base64-encoded 32-byte demonstration key. "
            "Omit it to generate a fresh random key."
        ),
    )

    @field_validator("plaintext")
    @classmethod
    def _validate_plaintext(cls, value: str) -> str:

        _utf8_bytes(value)

        return value

    @field_validator("key")
    @classmethod
    def _validate_key(
        cls,
        value: str | None,
    ) -> str | None:

        if value is not None:
            _decode_b64(
                value,
                "key",
                size=KEY_SIZE,
            )

        return value


class EncryptResponse(BaseModel):
    algorithm: str
    key: str
    nonce: str
    ciphertext: str
    tag: str

    plaintext_bytes: int
    ciphertext_bytes: int

    key_was_generated: bool
    execution_time_ms: float


# ---------------------------------------------------------------------------
# AES decryption models
# ---------------------------------------------------------------------------

class DecryptRequest(PlaygroundRequest):

    # Small additional allowance lets users demonstrate incorrect
    # key, nonce and tag lengths without allowing huge inputs.
    key: str = Field(max_length=128)
    nonce: str = Field(max_length=128)
    tag: str = Field(max_length=128)

    ciphertext: str = Field(
        max_length=_base64_max_length(MAX_CIPHERTEXT_BYTES),
    )

    @field_validator("key", "nonce", "tag")
    @classmethod
    def _validate_base64(cls, value: str, info) -> str:

        _decode_b64(
            value,
            info.field_name,
        )

        return value

    @field_validator("ciphertext")
    @classmethod
    def _validate_ciphertext(cls, value: str) -> str:

        _decode_b64(
            value,
            "ciphertext",
            max_size=MAX_CIPHERTEXT_BYTES,
        )

        return value


class DecryptResponse(BaseModel):
    algorithm: str

    # None when the decrypted bytes are not valid UTF-8.
    plaintext: str | None

    plaintext_b64: str
    tag_verified: bool
    execution_time_ms: float


# ---------------------------------------------------------------------------
# HKDF models
# ---------------------------------------------------------------------------

class HkdfRequest(PlaygroundRequest):

    secret: str | None = Field(
        default=None,
        max_length=_base64_max_length(MAX_SECRET_BYTES),
        description=(
            "Optional Base64-encoded demonstration secret. "
            "Must contain at least 16 bytes."
        ),
    )

    labels: list[str] = Field(
        default_factory=lambda: [
            "securesuite/v1/aes",
            "securesuite/v1/hmac",
        ],
        min_length=1,
        max_length=MAX_LABELS,
    )

    salt: str | None = Field(
        default=None,
        max_length=_base64_max_length(MAX_SALT_BYTES),
    )

    length: int = Field(
        default=32,
        ge=1,
        le=MAX_DERIVED_KEY_BYTES,
        strict=True,
    )

    @field_validator("secret")
    @classmethod
    def _validate_secret(
        cls,
        value: str | None,
    ) -> str | None:

        if value is not None:

            secret = _decode_b64(
                value,
                "secret",
                max_size=MAX_SECRET_BYTES,
            )

            if len(secret) < 16:
                raise ValueError(
                    "secret must decode to at least 16 bytes"
                )

        return value

    @field_validator("salt")
    @classmethod
    def _validate_salt(
        cls,
        value: str | None,
    ) -> str | None:

        if value is not None:

            _decode_b64(
                value,
                "salt",
                max_size=MAX_SALT_BYTES,
            )

        return value

    @field_validator("labels")
    @classmethod
    def _validate_labels(cls, labels: list[str]) -> list[str]:

        for label in labels:

            if not label.strip():
                raise ValueError(
                    "labels must not be empty"
                )

            if len(label) > MAX_LABEL_CHARS:
                raise ValueError(
                    f"each label must contain at most "
                    f"{MAX_LABEL_CHARS} characters"
                )

            _utf8_bytes(label)

        if len(set(labels)) != len(labels):
            raise ValueError(
                "labels must be different from each other"
            )

        return labels


class DerivedKey(BaseModel):
    label: str
    key: str


class HkdfResponse(BaseModel):
    algorithm: str

    secret: str
    secret_was_generated: bool

    salt: str | None
    key_bytes: int

    keys: list[DerivedKey]

    execution_time_ms: float


# ---------------------------------------------------------------------------
# Endpoint 1: AES key generation
# ---------------------------------------------------------------------------

@router.post(
    "/aes/keygen",
    response_model=KeygenResponse,
)
def playground_aes_keygen() -> KeygenResponse:
    """Generate a fresh random AES-256 demonstration key."""

    start = time.perf_counter_ns()

    key = generate_aes_key()

    elapsed = _elapsed_ms(start)

    return KeygenResponse(
        algorithm=ALGORITHM,
        key=b64encode(key),
        key_bytes=len(key),
        execution_time_ms=elapsed,
    )


# ---------------------------------------------------------------------------
# Endpoint 2: AES encryption
# ---------------------------------------------------------------------------

@router.post(
    "/aes/encrypt",
    response_model=EncryptResponse,
)
def playground_aes_encrypt(
    body: EncryptRequest,
) -> EncryptResponse:
    """Encrypt UTF-8 text using AES-256-GCM."""

    generated = body.key is None

    key = (
        generate_aes_key()
        if generated
        else _decode_b64(body.key, "key", size=KEY_SIZE)
    )

    data = body.plaintext.encode("utf-8")

    start = time.perf_counter_ns()

    nonce, ciphertext, tag = aes_encrypt(
        key,
        data,
    )

    elapsed = _elapsed_ms(start)

    return EncryptResponse(
        algorithm=ALGORITHM,

        key=b64encode(key),
        nonce=b64encode(nonce),
        ciphertext=b64encode(ciphertext),
        tag=b64encode(tag),

        plaintext_bytes=len(data),
        ciphertext_bytes=len(ciphertext),

        key_was_generated=generated,
        execution_time_ms=elapsed,
    )


# ---------------------------------------------------------------------------
# Endpoint 3: AES authenticated decryption
# ---------------------------------------------------------------------------

@router.post(
    "/aes/decrypt",
    response_model=DecryptResponse,
)
def playground_aes_decrypt(
    body: DecryptRequest,
) -> DecryptResponse:
    """Verify the authentication tag and decrypt the message."""

    key = _decode_b64(body.key, "key")
    nonce = _decode_b64(body.nonce, "nonce")
    ciphertext = _decode_b64(body.ciphertext, "ciphertext")
    tag = _decode_b64(body.tag, "tag")

    start = time.perf_counter_ns()

    # Wrong keys, invalid lengths or modified ciphertext
    # are rejected by the existing AES module.
    data = aes_decrypt(
        key,
        nonce,
        ciphertext,
        tag,
    )

    elapsed = _elapsed_ms(start)

    try:
        plaintext = data.decode("utf-8")

    except UnicodeDecodeError:
        plaintext = None

    return DecryptResponse(
        algorithm=ALGORITHM,

        plaintext=plaintext,
        plaintext_b64=b64encode(data),

        tag_verified=True,
        execution_time_ms=elapsed,
    )


# ---------------------------------------------------------------------------
# Endpoint 4: HKDF-SHA256 key derivation
# ---------------------------------------------------------------------------

@router.post(
    "/hkdf",
    response_model=HkdfResponse,
)
def playground_hkdf(
    body: HkdfRequest,
) -> HkdfResponse:
    """Derive independent demonstration keys using context labels."""

    generated = body.secret is None

    secret = (
        generate_aes_key()
        if generated
        else _decode_b64(body.secret, "secret")
    )

    salt = (
        _decode_b64(body.salt, "salt")
        if body.salt is not None
        else None
    )

    start = time.perf_counter_ns()

    derived_keys = [
        (
            label,
            derive_key(
                secret,
                label.encode("utf-8"),
                salt=salt,
                length=body.length,
            ),
        )
        for label in body.labels
    ]

    elapsed = _elapsed_ms(start)

    keys = [
        DerivedKey(
            label=label,
            key=b64encode(key),
        )
        for label, key in derived_keys
    ]

    return HkdfResponse(
        algorithm=KDF_ALGORITHM,

        secret=b64encode(secret),
        secret_was_generated=generated,

        salt=b64encode(salt) if salt is not None else None,
        key_bytes=body.length,

        keys=keys,

        execution_time_ms=elapsed,
    )
