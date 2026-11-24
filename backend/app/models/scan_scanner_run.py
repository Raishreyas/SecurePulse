"""ScanScannerRun ORM model for tracking individual scanner executions per scan."""
from sqlalchemy import Column, Integer, String, Text, Float, DateTime, ForeignKey, UniqueConstraint
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship

from app.db.database import Base


class ScanScannerRun(Base):
    """
    Tracks the execution status, metrics, and diagnostics of an individual security
    scanner (e.g. Semgrep, OSV-Scanner, Gitleaks) for a specific Scan.
    """
    __tablename__ = "scan_scanner_runs"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    scanner_name = Column(String(50), nullable=False, index=True)
    status = Column(String(20), nullable=False)
    version = Column(String(100), nullable=True)
    findings_count = Column(Integer, nullable=False, default=0)
    execution_time_seconds = Column(Float, nullable=False, default=0.0)
    sanitized_error = Column(Text, nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    scan = relationship("Scan", back_populates="scanner_runs")

    __table_args__ = (
        UniqueConstraint("scan_id", "scanner_name", name="uq_scan_scanner_run"),
    )

