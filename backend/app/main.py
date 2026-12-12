import logging
import re

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.exc import SQLAlchemyError
from starlette.requests import Request
from starlette.responses import JSONResponse

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.api.v1.routes.auth import SESSION_COOKIE_NAME
from app.security.csrf import JSONCSRFMiddleware

settings = get_settings()
logger = logging.getLogger(__name__)

if settings.csrf_secret is None:
    raise RuntimeError("PHISHPRINT_CSRF_SECRET must be configured before startup.")

app = FastAPI(title=settings.app_name)


@app.middleware("http")
async def disable_auth_response_caching(request: Request, call_next):
    auth_prefix = settings.api_v1_prefix.rstrip("/") + "/auth"
    history_prefix = settings.api_v1_prefix.rstrip("/") + "/analyses"
    auth_path = request.url.path.startswith(auth_prefix + "/")
    history_path = (
        request.url.path == history_prefix
        or request.url.path.startswith(history_prefix + "/")
    )
    protected_origin_path = auth_path or (
        history_path and SESSION_COOKIE_NAME in request.cookies
    )
    if (
        protected_origin_path
        and request.method in {"POST", "PUT", "PATCH", "DELETE"}
        and request.headers.get("origin") not in settings.cors_origins
    ):
        return JSONResponse(
            status_code=403,
            content={
                "detail": {
                    "code": "origin_not_allowed",
                    "message": "Request origin is not allowed.",
                    "errors": [],
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    response = await call_next(request)
    if (
        request.url.path.startswith(auth_prefix)
        or request.url.path == history_prefix
        or request.url.path.startswith(history_prefix + "/")
    ):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
    return response


@app.exception_handler(RequestValidationError)
async def request_validation_error_handler(
    _request: Request,
    _exception: RequestValidationError,
) -> JSONResponse:
    """Return validation errors without echoing potentially sensitive input."""
    return JSONResponse(
        status_code=422,
        content={
            "detail": {
                "code": "invalid_request",
                "message": "Request validation failed.",
                "errors": [],
            }
        },
    )


@app.exception_handler(SQLAlchemyError)
async def database_error_handler(
    _request: Request,
    exception: SQLAlchemyError,
) -> JSONResponse:
    """Return a generic database error without logging SQL or bound values."""
    logger.error("Database operation failed (%s)", type(exception).__name__)
    return JSONResponse(
        status_code=503,
        content={
            "detail": {
                "code": "database_unavailable",
                "message": "The requested operation is temporarily unavailable.",
                "errors": [],
            }
        },
        headers={"Cache-Control": "no-store"},
    )


app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
auth_path = re.escape(settings.api_v1_prefix.rstrip("/") + "/auth/")
app.add_middleware(
    JSONCSRFMiddleware,
    secret=settings.csrf_secret.get_secret_value(),
    required_urls=[
        re.compile(
            rf"^{auth_path}(?:register|login|logout)$"
        )
    ],
    sensitive_cookies={SESSION_COOKIE_NAME},
    cookie_name="__Host-phishprint_csrf",
    cookie_path="/",
    cookie_secure=True,
    cookie_httponly=False,
    cookie_samesite="lax",
    header_name="x-csrftoken",
)
app.include_router(api_router, prefix=settings.api_v1_prefix)
