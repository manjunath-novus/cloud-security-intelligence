"""Protect browser mutations against untrusted origins and redact validation inputs."""
from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.config import settings

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def is_auth_path(path: str) -> bool:
    return path.startswith(("/api/auth/", "/api/bootstrap/", "/api/workspace/"))


async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    # FastAPI's default validation response can echo the body, including credentials.
    if is_auth_path(request.url.path):
        detail = []
        for error in exc.errors():
            field = error["loc"][-1] if error["loc"] else None
            message = "Missing required field" if error["type"] == "missing" else "Invalid value"
            if field == "password":
                message = "Invalid password length or format (maximum 72 UTF-8 bytes)"
            detail.append({"loc": error["loc"], "type": error["type"], "msg": message})
        return JSONResponse({"detail": detail}, status_code=422)
    # Retain diagnostic messages for non-auth API contracts without reflecting raw input.
    detail = [{"loc": e["loc"], "type": e["type"], "msg": str(e["msg"])} for e in exc.errors()]
    return JSONResponse({"detail": detail}, status_code=422)


class BrowserSecurity:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request = Request(scope)
        path = scope["path"]
        async def secure_headers(message: Message):
            if message["type"] == "http.response.start" and is_auth_path(path):
                MutableHeaders(scope=message)["Cache-Control"] = "no-store"
            await send(message)

        if path.startswith("/api/") and request.method not in SAFE_METHODS:
            origins = request.headers.getlist("origin")
            # Same-origin requests from Swagger and the application itself are valid.
            same_origin = f"{request.url.scheme}://{request.url.netloc}"
            allowed = set(settings.cors_origins) | {same_origin}
            fetch_site = request.headers.get("sec-fetch-site")
            if (origins and (len(origins) != 1 or origins[0] not in allowed)) or (
                not origins and fetch_site in {"same-site", "cross-site"}
            ):
                await JSONResponse({"detail": "Request origin is not allowed."}, status_code=403)(
                    scope, receive, secure_headers
                )
                return
        await self.app(scope, receive, secure_headers)
