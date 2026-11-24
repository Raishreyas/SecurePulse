"""Pydantic schemas for scans."""
from datetime import datetime
from typing import Optional
from enum import Enum
from pydantic import BaseModel, ConfigDict

from app.schemas.scan_scanner_run import ScanScannerRunRead


class ScanStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class ScanCreate(BaseModel):
    """Configuration options for requesting a scan."""
    trigger_immediately: Optional[bool] = True


class ScanRead(BaseModel):
    """Public representation of a scan."""
    model_config = ConfigDict(from_attributes=True)

    id: int
    repository_id: int
    status: ScanStatus
    scanner_name: Optional[str] = "semgrep"
    scanner_status: Optional[str] = None
    findings_count: int = 0
    commit_sha: Optional[str] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    sanitized_error: Optional[str] = None
    created_at: Optional[datetime] = None
    scanner_runs: Optional[list[ScanScannerRunRead]] = None

