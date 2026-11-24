"""Pydantic schemas for repository registration and responses."""
from datetime import datetime
from typing import Optional
from pydantic import BaseModel, ConfigDict, model_validator


class RepositoryCreate(BaseModel):
    """Payload for registering a new repository. Accepts 'url' or 'github_url'."""
    url: Optional[str] = ""
    github_url: Optional[str] = ""

    @model_validator(mode="after")
    def validate_and_normalize_input(self) -> "RepositoryCreate":
        target = (self.github_url or self.url or "").strip()
        self.url = target
        self.github_url = target
        return self


class RepositoryRead(BaseModel):
    """Public representation of a registered repository."""
    model_config = ConfigDict(from_attributes=True)

    id: int
    owner: str
    name: str
    github_url: str
    created_at: Optional[datetime] = None
