from __future__ import annotations

import hashlib
import re
import secrets
import threading
from functools import lru_cache

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError

_PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)
_PASSWORD_WORK_SLOTS = threading.BoundedSemaphore(4)
_SESSION_TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}\Z")


class PasswordCapacityError(RuntimeError):
    pass


def hash_password(password: str) -> str:
    if not _PASSWORD_WORK_SLOTS.acquire(blocking=False):
        raise PasswordCapacityError
    try:
        return _PASSWORD_HASHER.hash(password)
    finally:
        _PASSWORD_WORK_SLOTS.release()


def verify_password(password: str, password_hash: str) -> bool:
    if not _PASSWORD_WORK_SLOTS.acquire(blocking=False):
        raise PasswordCapacityError
    try:
        try:
            return _PASSWORD_HASHER.verify(password_hash, password)
        except (InvalidHashError, VerificationError):
            return False
    finally:
        _PASSWORD_WORK_SLOTS.release()


def password_hash_needs_rehash(password_hash: str) -> bool:
    try:
        return _PASSWORD_HASHER.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


@lru_cache(maxsize=1)
def dummy_password_hash() -> str:
    return hash_password(secrets.token_urlsafe(32))


def create_session_token() -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    return token, token_hash


def hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def is_valid_session_token(token: str) -> bool:
    return _SESSION_TOKEN_PATTERN.fullmatch(token) is not None
