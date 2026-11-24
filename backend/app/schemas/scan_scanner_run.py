"""Pydantic schemas for individual scanner execution runs."""
from datetime import datetime
from typing import Optional
from pydantic import BaseModel, ConfigDict


class ScanScannerRunBase(BaseModel):
    scanner_name: str
    status: str
    version: Optional[str] = None
    findings_count: int = 0
    execution_time_seconds: float = 0.0
    sanitized_error: Optional[str] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None


class ScanScannerRunCreate(ScanScannerRunBase):
    scan_id: int


class ScanScannerRunRead(ScanScannerRunBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_id: int
    created_at: Optional[datetime] = None

