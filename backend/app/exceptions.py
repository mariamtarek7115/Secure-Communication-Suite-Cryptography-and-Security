"""Shared exceptions raised by every module.

See section 2 of docs/interface_contract.md.

Rules:
- Raise these instead of returning None/False for security failures.
- Never put secrets (keys, passwords, plaintext) in an exception message:
  messages may end up in logs or in HTTP responses.
- Each class carries the HTTP status the API returns for it, so main.py
  needs only ONE exception handler for the whole application.
"""


class SecureSuiteError(Exception):
    """Base class for every error raised by the Secure Communication Suite."""

    http_status: int = 500
    default_message: str = "An internal error occurred."
    retry_after: int | None = None   # seconds; sent as the Retry-After header (lockout)

    def __init__(self, message: str | None = None) -> None:
        super().__init__(message or self.default_message)

    @property
    def message(self) -> str:
        return str(self)


# ---------------------------------------------------------------------------
# Cryptographic failures: the message cannot be trusted (HTTP 400)
# ---------------------------------------------------------------------------

class CryptoError(SecureSuiteError):
    """Base class for all cryptographic failures.

    `step` names the receive-pipeline step that raised the error (see
    hybrid_crypto.RECEIVE_STEPS), or None if it was raised outside the pipeline.
    It is set by hybrid_crypto and never changes the type or the message, so it
    adds no information an attacker could use.
    """

    http_status = 400
    default_message = "Cryptographic operation failed."
    step: str | None = None


class DecryptionError(CryptoError):
    """Wrong key, corrupted ciphertext, or the AES-GCM tag did not verify."""

    default_message = "Decryption failed."


class InvalidSignatureError(CryptoError):
    """The RSA-PSS signature does not match the message and sender's public key."""

    default_message = "Signature verification failed."


class IntegrityError(CryptoError):
    """The recomputed SHA-256 hash does not match the message's content_hash."""

    default_message = "Message integrity check failed."


class ReplayError(CryptoError):
    """This message_id was already received."""

    default_message = "Message rejected: possible replay attack."


class ExpiredMessageError(ReplayError):
    """The message timestamp is outside the allowed time window."""

    default_message = "Message rejected: timestamp outside the allowed window."


# ---------------------------------------------------------------------------
# Keys, users and authentication
# ---------------------------------------------------------------------------

class KeyNotFoundError(SecureSuiteError):
    """No key is stored for this user, or the private key is not unlocked."""

    http_status = 404
    default_message = "Key not found."


class AuthenticationError(SecureSuiteError):
    """Wrong username or password, or an invalid / expired token.

    Always use the default message for login failures, so attackers cannot
    tell whether the username exists.
    """

    http_status = 401
    default_message = "Invalid credentials."


class CurrentPasswordError(SecureSuiteError):
    """The current password confirming a sensitive action (e.g. key rotation) was
    wrong, or the account is locked out after too many failed attempts.

    403, NOT 401: the login token is still valid, so the frontend must not log
    the user out. 401 is reserved for a missing, invalid or expired token.
    """

    http_status = 403
    default_message = "Wrong password."


class KeyRotationError(SecureSuiteError):
    """Key rotation failed for a reason that is not the user's fault (e.g. a stored
    private key that cannot be decrypted with the verified password)."""

    http_status = 500
    default_message = "Key rotation failed. Please try again later."


class UserExistsError(SecureSuiteError):
    """The username is already registered."""

    http_status = 409
    default_message = "Username already exists."


class WeakPasswordError(SecureSuiteError):
    """The password does not meet the password policy."""

    http_status = 422
    default_message = (
        "Password must be at least 8 characters and contain a letter and a digit."
    )
