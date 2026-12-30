"""Liveness stays independent of database availability."""
import json
import logging
from time import perf_counter
from typing import Annotated
from uuid import uuid4

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.database import get_db

router = APIRouter(tags=["System"])
logger = logging.getLogger("uvicorn.error.csi")


@router.get("/ready", responses={503: {"description": "Database unavailable"}})
def readiness(db: Annotated[Session, Depends(get_db)]) -> JSONResponse:
    try:
        ready = db.scalar(select(1)) == 1
    except SQLAlchemyError:
        ready = False
    return JSONResponse(
        {"status": "ready" if ready else "unavailable"},
        status_code=200 if ready else 503,
        headers={"Cache-Control": "no-store"},
    )


async def internal_error(request: Request, exc: Exception) -> JSONResponse:
    # The server's outer error handler sends its own response outside user middleware.
    return JSONResponse(
        {"detail": "Internal server error."}, status_code=500,
        headers={"X-Request-ID": request.state.request_id, "Cache-Control": "no-store"},
    )


class RequestDiagnostics:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        start = perf_counter()
        request_id = uuid4().hex
        scope.setdefault("state", {})["request_id"] = request_id
        status_code = 500

        async def send_with_id(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message["status"]
                MutableHeaders(scope=message)["X-Request-ID"] = request_id
            await send(message)

        try:
            await self.app(scope, receive, send_with_id)
        finally:
            # Never fall back to a raw URL, which may contain customer identifiers.
            logger.info(json.dumps({
                "event": "http_request",
                "request_id": request_id,
                "method": scope["method"],
                "route": getattr(scope.get("route"), "path", "unmatched"),
                "status": status_code,
                "duration_ms": round((perf_counter() - start) * 1000, 2),
            }))
