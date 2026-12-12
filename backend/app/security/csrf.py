from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette_csrf import CSRFMiddleware


class JSONCSRFMiddleware(CSRFMiddleware):
    def _get_error_response(self, request: Request) -> Response:
        return JSONResponse(
            status_code=403,
            content={
                "detail": {
                    "code": "csrf_failed",
                    "message": "CSRF validation failed.",
                    "errors": [],
                }
            },
            headers={"Cache-Control": "no-store"},
        )
