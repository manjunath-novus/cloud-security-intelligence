from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from app.core.browser_security import BrowserSecurity, validation_error
from app.core.payload_limits import PayloadLimits
from fastapi.middleware.cors import CORSMiddleware
from app.core.operations import RequestDiagnostics, internal_error, router as operations_router
from app.core.config import settings
from app.routers import activity, auth, cloud_accounts, iam_risk, resources, security_scanner, workspace_invitations, workspace_members

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(PayloadLimits)
app.add_middleware(BrowserSecurity)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-Request-ID", "Retry-After"],
)

app.add_middleware(RequestDiagnostics)
app.add_exception_handler(Exception, internal_error)
app.add_exception_handler(RequestValidationError, validation_error)
app.include_router(operations_router)
app.include_router(auth.router)
app.include_router(workspace_invitations.router)
app.include_router(workspace_members.router)
app.include_router(cloud_accounts.router)
app.include_router(security_scanner.router)
app.include_router(activity.router)
app.include_router(iam_risk.router)
app.include_router(resources.router)


@app.get("/health", tags=["System"])
def health_check() -> dict[str, str]:
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
    }
