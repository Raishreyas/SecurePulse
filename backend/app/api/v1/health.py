"""GET /api/v1/health — liveness check."""
from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter()


class HealthResponse(BaseModel):
    status: str
    version: str


@router.get("/health", response_model=HealthResponse, tags=["meta"])
def health() -> HealthResponse:
    """Return service status. Used by frontend and monitoring."""
    return HealthResponse(status="ok", version="0.1.0")

