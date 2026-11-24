"""Finding ORM model."""
from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey, Index, JSON
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship

from app.db.database import Base


class Finding(Base):
    """
    Normalized security finding produced by a static analysis or secret scanner.
    Associated with a specific Scan record.
    """
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    scanner_name = Column(String(50), nullable=False, default="semgrep", index=True)
    rule_id = Column(String(255), nullable=False, index=True)
    message = Column(Text, nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(20), nullable=False, index=True)
    confidence = Column(String(20), nullable=True)
    file_path = Column(String(1024), nullable=False)
    start_line = Column(Integer, nullable=True)
    start_col = Column(Integer, nullable=True)
    end_line = Column(Integer, nullable=True)
    end_col = Column(Integer, nullable=True)
    code_snippet = Column(Text, nullable=True)
    cwe = Column(JSON, nullable=True)
    references = Column(JSON, nullable=True)
    fingerprint = Column(String(64), nullable=True, index=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    scan = relationship("Scan", back_populates="findings")

    __table_args__ = (
        Index("ix_findings_scan_severity", "scan_id", "severity"),
    )

