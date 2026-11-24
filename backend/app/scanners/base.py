"""Base scanner definitions and status types."""
from enum import Enum
from dataclasses import dataclass
from typing import Optional, Any


class ScannerExecutionStatus(str, Enum):
    """Execution status for security scanner adapters."""
    SUCCESS = "success"
    UNAVAILABLE = "unavailable"
    TIMEOUT = "timeout"
    FAILED = "failed"


@dataclass
class ScannerResult:
    """Standardized result returned by scanner execution adapters."""
    tool: str
    status: ScannerExecutionStatus
    version: Optional[str] = None
    findings_count: int = 0
    raw_output: Optional[dict[str, Any]] = None
    error_message: Optional[str] = None
    execution_time_seconds: float = 0.0

    @property
    def has_findings(self) -> bool:
        """Returns True if scanner succeeded and identified security findings."""
        return self.status == ScannerExecutionStatus.SUCCESS and self.findings_count > 0

    @property
    def is_clean(self) -> bool:
        """Returns True if scanner succeeded with zero findings."""
        return self.status == ScannerExecutionStatus.SUCCESS and self.findings_count == 0

