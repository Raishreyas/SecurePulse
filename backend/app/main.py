"""FastAPI application factory."""
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import settings
from app.core.body_limit import RequestBodyLimitMiddleware
from app.core.security_headers import SecurityHeadersMiddleware
from app.db.database import Base, engine, init_sqlite_wal, SessionLocal
from app.db.migrations import (
    ensure_findings_fingerprint_column,
    ensure_scan_scanner_columns,
    ensure_scan_findings_count_column,
)
from app.models.repository import Repository  # Ensures ORM models are registered on Base
from app.models.scan import Scan
from app.models.user import User
from app.api.v1.health import router as health_router
from app.api.v1.auth import router as auth_router
from app.api.v1.repositories import router as repositories_router
from app.api.v1.scans import router as scans_router
from app.services.scan_service import recover_abandoned_scans
from app.services.scan_queue import scan_queue

# Initialize SQLite WAL mode for file-backed database on startup
init_sqlite_wal(engine, settings.database_url)

# Ensure tables are created on database startup
Base.metadata.create_all(bind=engine)
# Run lightweight schema migrations for existing SQLite databases
ensure_findings_fingerprint_column(engine)
ensure_scan_scanner_columns(engine)
ensure_scan_findings_count_column(engine)

# Recover any abandoned scans left in queued/running state from a prior crashed process
with SessionLocal() as db:
    recover_abandoned_scans(db)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application lifecycle manager.
    - Startup: Recovers abandoned scans (queued/running -> failed) from prior server crashes,
      then initializes the bounded background scan worker.
    - Shutdown: Rejects new submissions and cancels unstarted queue tasks. Note that
      wait=False does not forcefully terminate active worker threads or scanner subprocesses;
      any interrupted scan will be safely marked failed on the subsequent application startup.
    """
    factory = getattr(scan_queue, "_session_factory", SessionLocal)
    with factory() as db:
        recover_abandoned_scans(db)
    scan_queue.start()
    yield
    scan_queue.shutdown(wait=False)


# Determine environment-gated API documentation availability
# In production and staging environments, interactive API documentation is completely disabled.
docs_enabled = settings.app_env not in {"production", "prod", "staging"}

app = FastAPI(
    title="SecurePulse",
    description="Security vulnerability scanner for public GitHub repositories.",
    version="0.1.0",
    lifespan=lifespan,
    docs_url="/docs" if docs_enabled else None,
    redoc_url="/redoc" if docs_enabled else None,
    openapi_url="/openapi.json" if docs_enabled else None,
)

# Middleware ordering:
# Starlette processes user middleware in reverse insertion order (the last added is the outermost wrapper).
# Target execution order on request:
#   Client -> CORSMiddleware (outermost) -> SecurityHeadersMiddleware -> RequestBodyLimitMiddleware -> App
# Target execution order on response:
#   App -> RequestBodyLimitMiddleware -> SecurityHeadersMiddleware -> CORSMiddleware -> Client
app.add_middleware(
    RequestBodyLimitMiddleware,
    max_bytes=settings.max_request_body_bytes,
)
app.add_middleware(
    SecurityHeadersMiddleware,
    hsts_enabled=settings.hsts_enabled,
    hsts_max_age_seconds=settings.hsts_max_age_seconds,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Accept", "Authorization"],
)

app.include_router(health_router, prefix="/api/v1")
app.include_router(auth_router, prefix="/api/v1")
app.include_router(repositories_router, prefix="/api/v1")
app.include_router(scans_router, prefix="/api/v1")


