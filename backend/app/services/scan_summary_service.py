"""Service for compiling comprehensive scan summaries."""
import logging
from sqlalchemy.orm import Session

from app.models.scan import Scan
from app.models.finding import Finding
from app.schemas.scan import ScanStatus
from app.schemas.scan_summary import ScanSummaryRead, DeduplicationStats
from app.schemas.scan_scanner_run import ScanScannerRunRead
from app.services.deduplication_service import deduplicate_findings
from app.services.risk_scoring_service import calculate_risk_score

logger = logging.getLogger(__name__)


class ScanNotFoundError(Exception):
    """Raised when a scan cannot be found."""
    pass


def get_scan_summary(db: Session, scan_id: int) -> ScanSummaryRead:
    """
    Compile a full summary of a scan, including:
    - Status, timestamps, commit SHA.
    - Raw and deduplicated findings.
    - Deterministic explainable risk score (0-100).
    - Deduplication statistics.
    - Scanner execution runs and statuses.
    """
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise ScanNotFoundError(f"Scan with ID {scan_id} does not exist.")

    # Query all findings for this scan efficiently
    findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()

    # Deduplicate findings across tools
    dedup_res = deduplicate_findings(findings)

    # Calculate deterministic risk score on unique findings
    risk_res = calculate_risk_score(dedup_res.unique_findings)

    # Scanner runs
    scanner_runs_data = [
        ScanScannerRunRead.model_validate(run) for run in (scan.scanner_runs or [])
    ]

    dedup_stats = DeduplicationStats(
        raw_findings_count=dedup_res.raw_count,
        unique_findings_count=dedup_res.unique_count,
        deduplication_ratio=dedup_res.deduplication_ratio,
        scanner_raw_counts=dedup_res.scanner_raw_counts,
        scanner_unique_contributions=dedup_res.scanner_unique_contributions,
    )

    return ScanSummaryRead(
        scan_id=scan.id,
        status=ScanStatus(scan.status),
        commit_sha=scan.commit_sha,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        raw_findings_count=dedup_res.raw_count,
        unique_findings_count=dedup_res.unique_count,
        risk_score=risk_res.risk_score,
        severity_breakdown=risk_res.severity_breakdown,
        severity_contributions=risk_res.severity_contributions,
        score_capped=risk_res.score_capped,
        risk_explanation=risk_res.explanation,
        deduplication_stats=dedup_stats,
        scanner_runs=scanner_runs_data,
    )

