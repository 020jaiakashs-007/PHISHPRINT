from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from typing import NoReturn

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.api.v1.schemas.auth import LoginRequest, RegistrationRequest, UserResponse
from app.db import get_db
from app.models.auth import AuthSession, User
from app.security.passwords import (
    PasswordCapacityError,
    create_session_token,
    dummy_password_hash,
    hash_password,
    hash_session_token,
    is_valid_session_token,
    password_hash_needs_rehash,
    verify_password,
)
from app.security.rate_limit import BoundedRateLimiter

router = APIRouter(prefix="/auth", tags=["authentication"])
SESSION_COOKIE_NAME = "__Host-phishprint_session"
rate_limiter = BoundedRateLimiter()
_DUMMY_PASSWORD_HASH = dummy_password_hash()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _user_response(user: User) -> UserResponse:
    return UserResponse(
        id=user.id,
        username=user.username,
        created_at=_as_utc(user.created_at),
        disabled=user.disabled,
    )


def _rate_limit(
    request: Request,
    *,
    action: str,
    identity: str,
    identity_limit: int,
    identity_window: int,
) -> None:
    client_host = request.client.host if request.client else "unknown"
    identity_key = rate_limiter.fingerprint(action, client_host, identity)
    retry_after = rate_limiter.consume(
        ((identity_key, identity_limit, identity_window),)
    )
    if retry_after is not None:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "code": "rate_limited",
                "message": "Too many attempts. Try again shortly.",
                "errors": [],
            },
            headers={"Retry-After": str(retry_after)},
        )


def _raise_password_capacity_error() -> NoReturn:
    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail={
            "code": "authentication_busy",
            "message": "Authentication is temporarily busy. Try again shortly.",
            "errors": [],
        },
        headers={"Retry-After": "1"},
    )


def _set_session_cookie(response: Response, token: str, max_age: int) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=max_age,
        path="/",
        secure=True,
        httponly=True,
        samesite="lax",
    )
    response.headers["Cache-Control"] = "no-store"


def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
) -> User:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token or not is_valid_session_token(token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "authentication_required",
                "message": "Authentication required.",
            },
        )

    now = _utc_now()
    session = db.scalar(
        select(AuthSession).where(
            AuthSession.token_hash == hash_session_token(token),
            AuthSession.expires_at > now,
            AuthSession.revoked_at.is_(None),
        )
    )
    user = db.get(User, session.user_id) if session else None
    if session is None or user is None or user.disabled:
        if session is not None:
            session.revoked_at = now
            db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "authentication_required",
                "message": "Authentication required.",
            },
        )
    return user


def get_optional_current_user(
    request: Request,
    db: Session = Depends(get_db),
) -> Optional[User]:
    """Return the active session owner, or None for anonymous requests."""
    try:
        return get_current_user(request, db)
    except HTTPException as error:
        if error.status_code != status.HTTP_401_UNAUTHORIZED:
            raise
        return None


@router.get("/csrf", status_code=status.HTTP_204_NO_CONTENT)
def initialize_csrf_cookie() -> Response:
    """Cause the CSRF middleware to issue its signed, non-authentication cookie."""
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
def register(
    payload: RegistrationRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> UserResponse:
    _rate_limit(
        request,
        action="register",
        identity=request.client.host if request.client else "unknown",
        identity_limit=8,
        identity_window=900,
    )
    try:
        password_hash = hash_password(payload.password.get_secret_value())
    except PasswordCapacityError:
        _raise_password_capacity_error()
    user = User(username=payload.username, password_hash=password_hash)
    db.add(user)
    try:
        db.commit()
        db.refresh(user)
    except IntegrityError as error:
        db.rollback()
        if (
            isinstance(error.orig, sqlite3.IntegrityError)
            and str(error.orig) == "UNIQUE constraint failed: users.username"
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "code": "username_unavailable",
                    "message": "That username is unavailable.",
                    "errors": [],
                },
            ) from None
        raise
    return _user_response(user)


@router.post("/login", response_model=UserResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> UserResponse:
    _rate_limit(
        request,
        action="login",
        identity=payload.username,
        identity_limit=10,
        identity_window=900,
    )
    user = db.scalar(select(User).where(User.username == payload.username))
    password = payload.password.get_secret_value()
    stored_hash = user.password_hash if user is not None else _DUMMY_PASSWORD_HASH
    try:
        password_matches = verify_password(password, stored_hash)
    except PasswordCapacityError:
        _raise_password_capacity_error()

    if user is None or user.disabled or not password_matches:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "invalid_credentials",
                "message": "Invalid username or password.",
                "errors": [],
            },
        )

    if password_hash_needs_rehash(user.password_hash):
        try:
            user.password_hash = hash_password(password)
        except PasswordCapacityError:
            _raise_password_capacity_error()

    previous_token = request.cookies.get(SESSION_COOKIE_NAME)
    if previous_token and is_valid_session_token(previous_token):
        previous_session = db.get(
            AuthSession, hash_session_token(previous_token)
        )
        if previous_session is not None and previous_session.revoked_at is None:
            previous_session.revoked_at = _utc_now()

    now = _utc_now()
    token, token_hash = create_session_token()
    max_age = get_settings().session_lifetime_seconds
    db.add(
        AuthSession(
            token_hash=token_hash,
            user_id=user.id,
            created_at=now,
            expires_at=now + timedelta(seconds=max_age),
        )
    )
    try:
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        raise

    _set_session_cookie(response, token, max_age)
    return _user_response(user)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> Response:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if token and is_valid_session_token(token):
        session = db.get(AuthSession, hash_session_token(token))
        if session is not None and session.revoked_at is None:
            session.revoked_at = _utc_now()
            db.commit()

    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        secure=True,
        httponly=True,
        samesite="lax",
    )
    response.status_code = status.HTTP_204_NO_CONTENT
    response.headers["Cache-Control"] = "no-store"
    return response


@router.get("/me", response_model=UserResponse)
def current_user(user: User = Depends(get_current_user)) -> UserResponse:
    return _user_response(user)
