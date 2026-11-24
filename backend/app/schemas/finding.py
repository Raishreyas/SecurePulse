"""Pydantic schemas for normalized security findings."""
from datetime import datetime
from typing import Optional
from enum import Enum
from pydantic import BaseModel, ConfigDict, Field


class FindingSeverity(str, Enum):
    """Normalized finding severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


class FindingBase(BaseModel):
    scanner_name: str = Field(default="semgrep", max_length=50)
    rule_id: str = Field(..., max_length=255)
    message: str
    description: Optional[str] = None
    severity: FindingSeverity = FindingSeverity.UNKNOWN
    confidence: Optional[str] = None
    file_path: str = Field(..., max_length=1024)
    start_line: Optional[int] = None
    start_col: Optional[int] = None
    end_line: Optional[int] = None
    end_col: Optional[int] = None
    code_snippet: Optional[str] = None
    cwe: Optional[list[str]] = None
    references: Optional[list[str]] = None
    fingerprint: Optional[str] = Field(None, max_length=64)


class FindingCreate(FindingBase):
    """Schema used internally when ingesting parsed findings for a scan."""
    pass


class FindingRead(FindingBase):
    """Public representation of a normalized security finding."""
    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_id: int
    created_at: Optional[datetime] = None

