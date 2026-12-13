"""FastAPI routes for the Crypto playground, part 2: SHA-256, HMAC, RSA, benchmark.

Owner: Mariam Tarek. Part 1 (AES-256-GCM, HKDF) is playground_routes.py
(Mariam Ibrahim); both share the /api/playground prefix and its route class
(no caching, validation errors never echo the input).

    POST /api/playground/sha256          {text} -> digest
    POST /api/playground/hmac            {message, key?} -> key, tag
    POST /api/playground/hmac/verify     {message, key, tag} -> valid
    GET  /api/playground/rsa/public-key  -> the demo public key and its fingerprint
    POST /api/playground/rsa/encrypt     {plaintext} -> RSA-OAEP ciphertext
    POST /api/playground/rsa/decrypt     {ciphertext} -> plaintext (400 if rejected)
    POST /api/playground/rsa/sign        {message} -> RSA-PSS signature
    POST /api/playground/rsa/verify      {message, signature} -> valid
    POST /api/playground/benchmark       -> AES vs RSA timings (fixed workload)

Every route needs `Authorization: Bearer <token>`.

The RSA demo key pair
---------------------
One throwaway RSA-2048 key pair, generated in memory the first time it is
needed and kept until the server stops. It is used ONLY by these routes:
- it is not a user key and is never written to the database;
- it is separate from the dashboard's tampering-demo keys (generated
  independently, in a different module);
- its private key is never returned: the browser only sees the public key,
  ciphertexts and signatures.
A decryption/signing "oracle" for this key is harmless: it protects nothing.

No crypto is implemented here: every operation calls the team's modules.
"""

from __future__ import annotations

import statistics
import time
from functools import lru_cache

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field, field_validator

from app.api.playground_routes import (
    MAX_PLAINTEXT_CHARS,
    PlaygroundRequest,
    PlaygroundRoute,
    _base64_max_length,
    _decode_b64,
    _elapsed_ms,
    _utf8_bytes,
)
from app.authentication.dependencies import get_current_username
from app.crypto import aes_module, hashing_module, rsa_module
from app.schemas import b64encode

router = APIRouter(
    prefix="/api/playground",
    tags=["playground"],
    route_class=PlaygroundRoute,
    dependencies=[Depends(get_current_username)],
)

RSA_BITS = 2048
RSA_BYTES = RSA_BITS // 8                     # ciphertext and signature size: 256 bytes
RSA_OAEP_MAX_BYTES = RSA_BYTES - 2 * 32 - 2   # 190 bytes with SHA-256
HMAC_KEY_MIN_BYTES = 16
HMAC_KEY_MAX_BYTES = 64
HMAC_KEY_DEFAULT_BYTES = 32

# Benchmark workload: fixed, so a client cannot make it heavier (well under a second).
BENCH_SMALL_BYTES = RSA_OAEP_MAX_BYTES        # the largest input RSA-OAEP can take
BENCH_LARGE_BYTES = 1024
BENCH_AES_RUNS = 200
BENCH_RSA_RUNS = 20


@lru_cache(maxsize=1)
def _demo_rsa_keys() -> tuple[bytes, bytes]:
    """(private PEM, public PEM): the playground's own demo key pair, in memory only."""
    return rsa_module.generate_rsa_keypair(RSA_BITS)


def _demo_public_key() -> bytes:
    return _demo_rsa_keys()[1]


def _demo_private_key() -> bytes:
    return _demo_rsa_keys()[0]


# ---------------------------------------------------------------------------
# Request / response bodies
# ---------------------------------------------------------------------------

class TextRequest(PlaygroundRequest):
    text: str = Field(max_length=MAX_PLAINTEXT_CHARS)

    @field_validator("text")
    @classmethod
    def _valid_utf8(cls, value: str) -> str:
        _utf8_bytes(value)
        return value


class Sha256Response(BaseModel):
    algorithm: str
    digest_hex: str
    digest_bytes: int
    input_bytes: int
    execution_time_ms: float


class HmacRequest(PlaygroundRequest):
    message: str = Field(max_length=MAX_PLAINTEXT_CHARS)
    key: str | None = Field(
        default=None,
        max_length=_base64_max_length(HMAC_KEY_MAX_BYTES),
        description="Optional Base64 demo key (16-64 bytes). Omit it to generate one.",
    )

    @field_validator("message")
    @classmethod
    def _valid_utf8(cls, value: str) -> str:
        _utf8_bytes(value)
        return value

    @field_validator("key")
    @classmethod
    def _valid_key(cls, value: str | None) -> str | None:
        if value is not None:
            key = _decode_b64(value, "key", max_size=HMAC_KEY_MAX_BYTES)
            if len(key) < HMAC_KEY_MIN_BYTES:
                raise ValueError(f"key must decode to at least {HMAC_KEY_MIN_BYTES} bytes")
        return value


class HmacResponse(BaseModel):
    algorithm: str
    key: str
    key_bytes: int
    key_was_generated: bool
    tag: str
    tag_bytes: int
    execution_time_ms: float


class HmacVerifyRequest(HmacRequest):
    key: str = Field(max_length=_base64_max_length(HMAC_KEY_MAX_BYTES))
    tag: str = Field(max_length=128)

    @field_validator("tag")
    @classmethod
    def _valid_tag(cls, value: str) -> str:
        _decode_b64(value, "tag", max_size=64)
        return value


class VerifyResponse(BaseModel):
    algorithm: str
    valid: bool
    execution_time_ms: float


class RsaPublicKeyResponse(BaseModel):
    algorithm: str
    key_bits: int
    public_key_pem: str
    fingerprint: str
    max_plaintext_bytes: int


class RsaEncryptRequest(PlaygroundRequest):
    plaintext: str = Field(max_length=RSA_OAEP_MAX_BYTES)

    @field_validator("plaintext")
    @classmethod
    def _fits_oaep(cls, value: str) -> str:
        size = len(_utf8_bytes(value))
        if size > RSA_OAEP_MAX_BYTES:
            raise ValueError(
                f"plaintext is {size} bytes; RSA-OAEP-SHA256 with a 2048-bit key "
                f"takes at most {RSA_OAEP_MAX_BYTES} bytes"
            )
        return value


class RsaEncryptResponse(BaseModel):
    algorithm: str
    ciphertext: str
    plaintext_bytes: int
    ciphertext_bytes: int
    max_plaintext_bytes: int
    execution_time_ms: float


class RsaDecryptRequest(PlaygroundRequest):
    ciphertext: str = Field(max_length=_base64_max_length(2 * RSA_BYTES))

    @field_validator("ciphertext")
    @classmethod
    def _valid_b64(cls, value: str) -> str:
        _decode_b64(value, "ciphertext", max_size=2 * RSA_BYTES)
        return value


class RsaDecryptResponse(BaseModel):
    algorithm: str
    plaintext: str | None        # None when the bytes are not valid UTF-8
    plaintext_b64: str
    execution_time_ms: float


class RsaSignRequest(PlaygroundRequest):
    message: str = Field(max_length=MAX_PLAINTEXT_CHARS)

    @field_validator("message")
    @classmethod
    def _valid_utf8(cls, value: str) -> str:
        _utf8_bytes(value)
        return value


class RsaSignResponse(BaseModel):
    algorithm: str
    signature: str
    signature_bytes: int
    execution_time_ms: float


class RsaVerifyRequest(RsaSignRequest):
    signature: str = Field(max_length=_base64_max_length(2 * RSA_BYTES))

    @field_validator("signature")
    @classmethod
    def _valid_b64(cls, value: str) -> str:
        _decode_b64(value, "signature", max_size=2 * RSA_BYTES)
        return value


class BenchmarkRow(BaseModel):
    operation: str
    algorithm: str
    data_bytes: int
    runs: int
    median_ms: float


class BenchmarkComparison(BaseModel):
    label: str
    aes_ms: float
    rsa_ms: float
    ratio: float                 # rsa_ms / aes_ms: how many times slower RSA is


class BenchmarkResponse(BaseModel):
    note: str
    results: list[BenchmarkRow]
    comparisons: list[BenchmarkComparison]
    execution_time_ms: float


# ---------------------------------------------------------------------------
# SHA-256 and HMAC
# ---------------------------------------------------------------------------

@router.post("/sha256", response_model=Sha256Response)
def playground_sha256(body: TextRequest) -> Sha256Response:
    """SHA-256 digest of UTF-8 text."""
    data = body.text.encode("utf-8")
    start = time.perf_counter_ns()
    digest = hashing_module.sha256_hex(data)
    elapsed = _elapsed_ms(start)
    return Sha256Response(
        algorithm="SHA-256",
        digest_hex=digest,
        digest_bytes=len(digest) // 2,
        input_bytes=len(data),
        execution_time_ms=elapsed,
    )


@router.post("/hmac", response_model=HmacResponse)
def playground_hmac(body: HmacRequest) -> HmacResponse:
    """HMAC-SHA-256 tag of a message, with a given or freshly generated demo key."""
    generated = body.key is None
    key = (
        aes_module.generate_aes_key()      # 32 random bytes
        if generated
        else _decode_b64(body.key, "key")
    )
    start = time.perf_counter_ns()
    tag = hashing_module.hmac_sha256(key, body.message.encode("utf-8"))
    elapsed = _elapsed_ms(start)
    return HmacResponse(
        algorithm="HMAC-SHA-256",
        key=b64encode(key),
        key_bytes=len(key),
        key_was_generated=generated,
        tag=b64encode(tag),
        tag_bytes=len(tag),
        execution_time_ms=elapsed,
    )


@router.post("/hmac/verify", response_model=VerifyResponse)
def playground_hmac_verify(body: HmacVerifyRequest) -> VerifyResponse:
    """Check a tag in constant time. A wrong key, message or tag gives valid=false."""
    key = _decode_b64(body.key, "key")
    tag = _decode_b64(body.tag, "tag")
    start = time.perf_counter_ns()
    valid = hashing_module.verify_hmac(key, body.message.encode("utf-8"), tag)
    elapsed = _elapsed_ms(start)
    return VerifyResponse(algorithm="HMAC-SHA-256", valid=valid, execution_time_ms=elapsed)


# ---------------------------------------------------------------------------
# RSA with the playground demo key pair
# ---------------------------------------------------------------------------

@router.get("/rsa/public-key", response_model=RsaPublicKeyResponse)
def playground_rsa_public_key() -> RsaPublicKeyResponse:
    """The playground's demo public key. Its private key never leaves the server."""
    public_pem = _demo_public_key()
    return RsaPublicKeyResponse(
        algorithm=f"RSA-{RSA_BITS}",
        key_bits=RSA_BITS,
        public_key_pem=public_pem.decode("ascii"),
        fingerprint=hashing_module.fingerprint(public_pem),
        max_plaintext_bytes=RSA_OAEP_MAX_BYTES,
    )


@router.post("/rsa/encrypt", response_model=RsaEncryptResponse)
def playground_rsa_encrypt(body: RsaEncryptRequest) -> RsaEncryptResponse:
    """RSA-OAEP-SHA256 encryption with the demo public key (at most 190 bytes)."""
    data = body.plaintext.encode("utf-8")
    public_pem = _demo_public_key()
    start = time.perf_counter_ns()
    ciphertext = rsa_module.rsa_encrypt(public_pem, data)
    elapsed = _elapsed_ms(start)
    return RsaEncryptResponse(
        algorithm="RSA-OAEP-SHA256",
        ciphertext=b64encode(ciphertext),
        plaintext_bytes=len(data),
        ciphertext_bytes=len(ciphertext),
        max_plaintext_bytes=RSA_OAEP_MAX_BYTES,
        execution_time_ms=elapsed,
    )


@router.post("/rsa/decrypt", response_model=RsaDecryptResponse)
def playground_rsa_decrypt(body: RsaDecryptRequest) -> RsaDecryptResponse:
    """Decrypt with the demo private key. A modified ciphertext gives 400 DecryptionError."""
    ciphertext = _decode_b64(body.ciphertext, "ciphertext")
    private_pem = _demo_private_key()
    start = time.perf_counter_ns()
    data = rsa_module.rsa_decrypt(private_pem, ciphertext)   # DecryptionError -> 400
    elapsed = _elapsed_ms(start)
    try:
        plaintext = data.decode("utf-8")
    except UnicodeDecodeError:
        plaintext = None
    return RsaDecryptResponse(
        algorithm="RSA-OAEP-SHA256",
        plaintext=plaintext,
        plaintext_b64=b64encode(data),
        execution_time_ms=elapsed,
    )


@router.post("/rsa/sign", response_model=RsaSignResponse)
def playground_rsa_sign(body: RsaSignRequest) -> RsaSignResponse:
    """RSA-PSS-SHA256 signature with the demo private key."""
    private_pem = _demo_private_key()
    start = time.perf_counter_ns()
    signature = rsa_module.rsa_sign(private_pem, body.message.encode("utf-8"))
    elapsed = _elapsed_ms(start)
    return RsaSignResponse(
        algorithm="RSA-PSS-SHA256",
        signature=b64encode(signature),
        signature_bytes=len(signature),
        execution_time_ms=elapsed,
    )


@router.post("/rsa/verify", response_model=VerifyResponse)
def playground_rsa_verify(body: RsaVerifyRequest) -> VerifyResponse:
    """Verify a signature with the demo public key. Tampering gives valid=false."""
    signature = _decode_b64(body.signature, "signature")
    public_pem = _demo_public_key()
    start = time.perf_counter_ns()
    valid = rsa_module.rsa_verify(public_pem, body.message.encode("utf-8"), signature)
    elapsed = _elapsed_ms(start)
    return VerifyResponse(algorithm="RSA-PSS-SHA256", valid=valid, execution_time_ms=elapsed)


# ---------------------------------------------------------------------------
# AES vs RSA benchmark (fixed workload)
# ---------------------------------------------------------------------------

def _median_ms(operation, runs: int) -> float:
    times = []
    for _ in range(runs):
        start = time.perf_counter_ns()
        operation()
        times.append(_elapsed_ms(start))
    return statistics.median(times)


@router.post("/benchmark", response_model=BenchmarkResponse)
def playground_benchmark() -> BenchmarkResponse:
    """Median times of AES-256-GCM and RSA-2048 operations on this server.

    Takes no input: the sizes and run counts are fixed. Results are indicative
    only; they depend on the machine and its current load.
    """
    start = time.perf_counter_ns()
    private_pem, public_pem = _demo_rsa_keys()
    aes_key = aes_module.generate_aes_key()
    small = bytes(BENCH_SMALL_BYTES)
    large = bytes(BENCH_LARGE_BYTES)
    nonce, ct_small, tag = aes_module.aes_encrypt(aes_key, small)
    rsa_ct = rsa_module.rsa_encrypt(public_pem, small)
    signature = rsa_module.rsa_sign(private_pem, small)

    rows = [
        ("Encrypt", "AES-256-GCM", BENCH_SMALL_BYTES, BENCH_AES_RUNS,
         lambda: aes_module.aes_encrypt(aes_key, small)),
        ("Decrypt", "AES-256-GCM", BENCH_SMALL_BYTES, BENCH_AES_RUNS,
         lambda: aes_module.aes_decrypt(aes_key, nonce, ct_small, tag)),
        ("Encrypt", "AES-256-GCM", BENCH_LARGE_BYTES, BENCH_AES_RUNS,
         lambda: aes_module.aes_encrypt(aes_key, large)),
        ("Encrypt", "RSA-2048-OAEP", BENCH_SMALL_BYTES, BENCH_RSA_RUNS,
         lambda: rsa_module.rsa_encrypt(public_pem, small)),
        ("Decrypt", "RSA-2048-OAEP", BENCH_SMALL_BYTES, BENCH_RSA_RUNS,
         lambda: rsa_module.rsa_decrypt(private_pem, rsa_ct)),
        ("Sign", "RSA-2048-PSS", BENCH_SMALL_BYTES, BENCH_RSA_RUNS,
         lambda: rsa_module.rsa_sign(private_pem, small)),
        ("Verify", "RSA-2048-PSS", BENCH_SMALL_BYTES, BENCH_RSA_RUNS,
         lambda: rsa_module.rsa_verify(public_pem, small, signature)),
    ]
    results = [
        BenchmarkRow(operation=op, algorithm=alg, data_bytes=size, runs=runs,
                     median_ms=_median_ms(fn, runs))
        for op, alg, size, runs, fn in rows
    ]
    by_key = {(r.operation, r.algorithm, r.data_bytes): r.median_ms for r in results}

    def compare(label: str, aes_key_: tuple, rsa_key_: tuple) -> BenchmarkComparison:
        aes_ms, rsa_ms = by_key[aes_key_], by_key[rsa_key_]
        return BenchmarkComparison(
            label=label, aes_ms=aes_ms, rsa_ms=rsa_ms,
            ratio=rsa_ms / aes_ms if aes_ms > 0 else 0.0,
        )

    comparisons = [
        compare(f"Encrypt {BENCH_SMALL_BYTES} bytes",
                ("Encrypt", "AES-256-GCM", BENCH_SMALL_BYTES),
                ("Encrypt", "RSA-2048-OAEP", BENCH_SMALL_BYTES)),
        compare(f"Decrypt {BENCH_SMALL_BYTES} bytes",
                ("Decrypt", "AES-256-GCM", BENCH_SMALL_BYTES),
                ("Decrypt", "RSA-2048-OAEP", BENCH_SMALL_BYTES)),
    ]
    return BenchmarkResponse(
        note="Indicative only: timings depend on the server machine and its current load.",
        results=results,
        comparisons=comparisons,
        execution_time_ms=_elapsed_ms(start),
    )
