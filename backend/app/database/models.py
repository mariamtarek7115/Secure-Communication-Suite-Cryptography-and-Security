"""Database tables (SQLAlchemy models): users, keys, messages.

Owner: Jana. Contract: docs/interface_contract.md, section 7.

Security rules for every table: no plaintext passwords, no plaintext
messages, no unencrypted private keys.
"""

import time

from sqlalchemy import ForeignKey, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _now() -> int:
    """Current time as Unix seconds (contract section 1: timestamps are int)."""
    return int(time.time())


class Base(DeclarativeBase):
    """Parent class of every table."""


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(128))   # Argon2id hash (legacy: bcrypt), never the password
    created_at: Mapped[int] = mapped_column(default=_now)

    keys: Mapped[list["Key"]] = relationship(back_populates="user")


class Key(Base):
    __tablename__ = "keys"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    public_key_pem: Mapped[str] = mapped_column(Text)
    encrypted_private_key: Mapped[str] = mapped_column(Text)  # base64 blob from key_storage
    fingerprint: Mapped[str] = mapped_column(String(95))      # "3A:F1:...:9C" (32 pairs)
    is_active: Mapped[bool] = mapped_column(default=True)     # False after rotation; row is kept
    created_at: Mapped[int] = mapped_column(default=_now)

    user: Mapped[User] = relationship(back_populates="keys")


class Message(Base):
    __tablename__ = "messages"

    id: Mapped[int] = mapped_column(primary_key=True)
    message_id: Mapped[str] = mapped_column(String(36), unique=True, index=True)  # UUID
    sender: Mapped[str] = mapped_column(String(64), index=True)
    recipient: Mapped[str] = mapped_column(String(64), index=True)
    timestamp: Mapped[int]
    payload_json: Mapped[str] = mapped_column(Text)  # the full EncryptedMessage (ciphertext only)
    created_at: Mapped[int] = mapped_column(default=_now)

    # Which key pair was used, so old messages still open after rotation.
    sender_key_id: Mapped[int] = mapped_column(ForeignKey("keys.id"))
    recipient_key_id: Mapped[int] = mapped_column(ForeignKey("keys.id"))
