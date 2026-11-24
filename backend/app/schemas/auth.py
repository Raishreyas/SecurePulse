"""Pydantic schemas for authentication and tokens (Phase 10C-3B.1)."""
from datetime import datetime
from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    """Payload for administrator login."""
    username: str = Field(..., min_length=1, max_length=64, description="Administrator username")
    password: str = Field(..., min_length=1, max_length=256, description="Administrator password")


class TokenResponse(BaseModel):
    """JWT bearer token response."""
    access_token: str = Field(..., description="Signed JWT access token")
    token_type: str = Field(default="bearer", description="Token type")
    expires_in: int = Field(..., description="Token lifespan in seconds")


class UserRead(BaseModel):
    """Public representation of an authenticated user."""
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    is_active: bool
    created_at: datetime

