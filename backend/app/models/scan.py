"""Scan ORM model."""
from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, Text
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship

from app.db.database import Base


class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    repository_id = Column(Integer, ForeignKey("repositories.id"), nullable=False, index=True)
    status = Column(String(20), nullable=False, default="queued", index=True)
    scanner_name = Column(String(50), nullable=True, default="semgrep")
    scanner_status = Column(String(20), nullable=True)
    findings_count = Column(Integer, nullable=False, default=0)
    commit_sha = Column(String(40), nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    sanitized_error = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    repository = relationship("Repository", back_populates="scans")
    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")
    scanner_runs = relationship("ScanScannerRun", back_populates="scan", cascade="all, delete-orphan")

