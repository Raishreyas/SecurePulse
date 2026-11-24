"""Pydantic schema for scan summary endpoint."""
from datetime import datetime
from typing import Optional
from pydantic import BaseModel, ConfigDict, Field

from app.schemas.scan import ScanStatus
from app.schemas.scan_scanner_run import ScanScannerRunRead


class DeduplicationStats(BaseModel):
    """Statistics on finding deduplication across tools."""
    raw_findings_count: int
    unique_findings_count: int
    deduplication_ratio: float
    scanner_raw_counts: dict[str, int]
    scanner_unique_contributions: dict[str, int]


class ScanSummaryRead(BaseModel):
    """Detailed summary of a scan including deduplication, risk scoring, and scanner statuses."""
    model_config = ConfigDict(from_attributes=True)

    scan_id: int
    status: ScanStatus
    commit_sha: Optional[str] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None

    # Finding Counts
    raw_findings_count: int
    unique_findings_count: int

    # Risk Scoring (Deterministic Bounded 0-100)
    risk_score: int = Field(ge=0, le=100)
    severity_breakdown: dict[str, int]
    severity_contributions: dict[str, int]
    score_capped: bool
    risk_explanation: str

    # Deduplication and Scanner Statistics
    deduplication_stats: DeduplicationStats
    scanner_runs: list[ScanScannerRunRead] = Field(default_factory=list)

