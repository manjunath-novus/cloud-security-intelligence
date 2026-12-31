"""Bound request bytes before parsing JSON, including chunked requests."""
from fastapi.responses import JSONResponse
from starlette.datastructures import Headers
from starlette.types import ASGIApp, Receive, Scope, Send

AUTH_BODY_LIMIT = 16 * 1024
SCAN_BODY_LIMIT = 1024 * 1024
MAX_SCAN_RESOURCES = 250


def _limit(path: str) -> int | None:
    path = path.rstrip("/")
    if path in {"/api/auth/login", "/api/bootstrap/initial-owner", "/api/auth/invitations/accept", "/api/workspace/invitations"}:
        return AUTH_BODY_LIMIT
    if path in {"/api/security/scan/evaluate", "/api/iam/risk/scan"} or path.startswith(
        ("/api/resources/discover/", "/api/security/scan/inventory/")
    ):
        return SCAN_BODY_LIMIT
    return None


class PayloadLimits:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        maximum = None
        if scope["type"] == "http":
            if scope["method"] == "POST":
                maximum = _limit(scope["path"])
            elif scope["method"] == "PATCH" and scope["path"].startswith("/api/workspace/members/"):
                maximum = AUTH_BODY_LIMIT
        if maximum is None:
            await self.app(scope, receive, send)
            return

        async def reject():
            await JSONResponse(
                {"detail": "Request body is too large."}, status_code=413,
                headers={"Cache-Control": "no-store"},
            )(scope, receive, send)

        length = Headers(scope=scope).get("content-length")
        if length and length.isascii() and length.isdigit():
            digits = length.lstrip("0") or "0"
            if len(digits) > len(str(maximum)) or int(digits) > maximum:
                await reject()
                return

        chunks = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            data = message.get("body", b"")
            if len(chunks) + len(data) > maximum:
                await reject()
                return
            chunks.extend(data)
            if not message.get("more_body", False):
                break

        sent = False
        async def replay():
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": bytes(chunks), "more_body": False}

        await self.app(scope, replay, send)
