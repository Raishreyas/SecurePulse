"""Scan lifecycle orchestration service with multi-scanner support."""
from datetime import datetime, timezone
import logging
from typing import Optional
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from app.models.scan import Scan
from app.models.repository import Repository
from app.models.finding import Finding
from app.models.scan_scanner_run import ScanScannerRun
from app.schemas.scan import ScanStatus
from app.services.workspace import safe_scan_workspace
from app.services.snapshot import retrieve_repository_snapshot, SnapshotRetrievalError
from app.scanners.semgrep import SemgrepAdapter
from app.scanners.osv import OSVScannerAdapter
from app.scanners.gitleaks import GitleaksAdapter
from app.scanners.base import ScannerExecutionStatus
from app.services.finding_service import persist_scan_findings, FindingPersistenceError

logger = logging.getLogger(__name__)


def _upsert_scanner_run(
    db: Session,
    scan_id: int,
    scanner_name: str,
    started_at: datetime,
) -> ScanScannerRun:
    """
    Create or retrieve an existing ScanScannerRun for (scan_id, scanner_name).
    On retry, transitions the existing record to 'running' without deleting findings.
    """
    existing = (
        db.query(ScanScannerRun)
        .filter(
            ScanScannerRun.scan_id == scan_id,
            ScanScannerRun.scanner_name == scanner_name,
        )
        .first()
    )
    if existing:
        existing.started_at = started_at
        existing.status = "running"
        existing.findings_count = 0
        existing.sanitized_error = None
        existing.completed_at = None
        db.commit()
        db.refresh(existing)
        return existing

    run = ScanScannerRun(
        scan_id=scan_id,
        scanner_name=scanner_name,
        status="running",
        started_at=started_at,
    )
    db.add(run)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        existing = (
            db.query(ScanScannerRun)
            .filter(
                ScanScannerRun.scan_id == scan_id,
                ScanScannerRun.scanner_name == scanner_name,
            )
            .first()
        )
        if existing:
            existing.started_at = started_at
            existing.status = "running"
            existing.findings_count = 0
            existing.sanitized_error = None
            existing.completed_at = None
            db.commit()
            db.refresh(existing)
            return existing
        raise

    db.refresh(run)
    return run


def _complete_scanner_run(
    db: Session,
    run: ScanScannerRun,
    status: ScannerExecutionStatus,
    findings_count: int,
    version: Optional[str],
    execution_time_seconds: float,
    sanitized_error: Optional[str],
    commit: bool = True,
) -> None:
    """Update a ScanScannerRun with execution results and completed timestamp."""
    run.status = status.value
    run.findings_count = findings_count
    run.version = version
    run.execution_time_seconds = execution_time_seconds
    run.sanitized_error = sanitized_error
    run.completed_at = datetime.now(timezone.utc)
    if commit:
        db.commit()
        db.refresh(run)
    else:
        db.flush()


def _calculate_overall_status(
    runs: list[ScanScannerRun],
) -> tuple[str, str, Optional[str]]:
    """
    Calculate overall Scan.status, Scan.scanner_status, and Scan.sanitized_error
    from the current execution's scanner runs.

    Rules:
    - All succeeded -> COMPLETED / "success" / None
    - At least one succeeded, but some failed/unavailable/timeout -> COMPLETED / "partial_failure" / summary
    - All failed/unavailable/timeout -> FAILED / "failed" / summary
    """
    if not runs:
        return ScanStatus.FAILED.value, "failed", "No scanner runs recorded."

    successes = [r for r in runs if r.status == ScannerExecutionStatus.SUCCESS.value]
    failures = [r for r in runs if r.status != ScannerExecutionStatus.SUCCESS.value]

    if not failures:
        return ScanStatus.COMPLETED.value, "success", None

    if successes:
        error_parts = [
            f"{r.scanner_name}: {r.status} ({r.sanitized_error or 'no details'})"
            for r in failures
        ]
        err = "Partial scanner failure: " + "; ".join(error_parts)
        return ScanStatus.COMPLETED.value, "partial_failure", err

    error_parts = [
        f"{r.scanner_name}: {r.status} ({r.sanitized_error or 'no details'})"
        for r in failures
    ]
    err = "All scanners failed: " + "; ".join(error_parts)
    return ScanStatus.FAILED.value, "failed", err


def execute_scan_pipeline(
    scan_id: int,
    db: Session,
    semgrep_adapter: Optional[SemgrepAdapter] = None,
    osv_adapter: Optional[OSVScannerAdapter] = None,
    gitleaks_adapter: Optional[GitleaksAdapter] = None,
) -> Optional[Scan]:
    """
    Execute the multi-scanner scan lifecycle:
    1. Validates repository and scan existence.
    2. Transitions scan to RUNNING.
    3. Allocates safe temporary workspace (auto-cleaned on exit).
    4. Clones public GitHub snapshot & captures commit SHA.
    5. Runs all three scanners by default (Semgrep, OSV-Scanner, Gitleaks) independently:
       - Each scanner runs in an isolated transaction.
       - A crash or failure in one scanner does not abort the remaining scanners.
       - A failed retry preserves previously successful findings.
       - Successful findings are retained on partial failure.
       - Atomic findings replacement and run completion per scanner.
    6. Calculates overall scan status (completed, partial_failure, or failed).
    7. Exposes per-scanner statuses in scanner_runs.
    """
    # Atomic conditional state transition:
    # Only transitions from QUEUED to RUNNING if current DB state is strictly QUEUED.
    # This prevents TOCTOU races where two concurrent calls both read QUEUED and both proceed.
    now = datetime.now(timezone.utc)
    updated_rows = (
        db.query(Scan)
        .filter(Scan.id == scan_id, Scan.status == ScanStatus.QUEUED.value)
        .update(
            {
                Scan.status: ScanStatus.RUNNING.value,
                Scan.started_at: now,
                Scan.scanner_name: "multi",
                Scan.scanner_status: None,
                Scan.sanitized_error: None,
            },
            synchronize_session="auto",
        )
    )
    db.commit()

    if updated_rows == 0:
        # Either the scan does not exist, or it is already running, completed, or failed
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            logger.error("Scan with ID %s not found.", scan_id)
            return None
        logger.warning(
            "Scan %s cannot be executed: current database status is '%s'.",
            scan_id, scan.status
        )
        return scan

    scan = db.query(Scan).filter(Scan.id == scan_id).first()

    repo = db.query(Repository).filter(Repository.id == scan.repository_id).first()
    if not repo:
        scan.status = ScanStatus.FAILED.value
        scan.completed_at = datetime.now(timezone.utc)
        scan.sanitized_error = "Associated repository record was deleted or not found."
        db.commit()
        return scan

    # All three scanners run by default
    adapters: list[tuple[str, object]] = [
        ("semgrep", semgrep_adapter or SemgrepAdapter()),
        ("osv-scanner", osv_adapter or OSVScannerAdapter()),
        ("gitleaks", gitleaks_adapter or GitleaksAdapter()),
    ]

    current_runs: list[ScanScannerRun] = []

    try:
        with safe_scan_workspace() as workspace:
            commit_sha = retrieve_repository_snapshot(
                canonical_url=repo.github_url,
                target_workspace=workspace,
            )
            scan.commit_sha = commit_sha
            db.commit()

            # Execute each scanner independently
            for scanner_name, adapter in adapters:
                run_started = datetime.now(timezone.utc)
                run = _upsert_scanner_run(db, scan_id, scanner_name, run_started)
                current_runs.append(run)

                try:
                    # Check scanner availability
                    if not adapter.is_available():
                        _complete_scanner_run(
                            db, run,
                            status=ScannerExecutionStatus.UNAVAILABLE,
                            findings_count=0,
                            version=None,
                            execution_time_seconds=0.0,
                            sanitized_error=f"{scanner_name} CLI is unavailable or not found.",
                        )
                        logger.warning("Scanner '%s' unavailable for scan %s.", scanner_name, scan_id)
                        continue

                    # Execute scanner adapter using target_dir
                    scanner_result = adapter.scan(target_dir=workspace)

                    if scanner_result.status == ScannerExecutionStatus.TIMEOUT:
                        _complete_scanner_run(
                            db, run,
                            status=ScannerExecutionStatus.TIMEOUT,
                            findings_count=0,
                            version=scanner_result.version,
                            execution_time_seconds=scanner_result.execution_time_seconds,
                            sanitized_error=scanner_result.error_message or f"{scanner_name} scan timed out.",
                        )
                        continue

                    if scanner_result.status != ScannerExecutionStatus.SUCCESS:
                        _complete_scanner_run(
                            db, run,
                            status=ScannerExecutionStatus.FAILED,
                            findings_count=0,
                            version=scanner_result.version,
                            execution_time_seconds=scanner_result.execution_time_seconds,
                            sanitized_error=scanner_result.error_message or f"{scanner_name} scan failed.",
                        )
                        continue

                    # Atomic persistence: persist findings and complete scanner run together
                    try:
                        persisted = persist_scan_findings(
                            db=db,
                            scan_id=scan.id,
                            scanner_result=scanner_result,
                            scanner_name=scanner_name,
                            workspace_root=workspace,
                            commit=False,
                        )
                        _complete_scanner_run(
                            db, run,
                            status=ScannerExecutionStatus.SUCCESS,
                            findings_count=len(persisted),
                            version=scanner_result.version,
                            execution_time_seconds=scanner_result.execution_time_seconds,
                            sanitized_error=None,
                            commit=False,
                        )
                        db.commit()
                        db.refresh(run)

                    except FindingPersistenceError as p_err:
                        db.rollback()
                        _complete_scanner_run(
                            db, run,
                            status=ScannerExecutionStatus.FAILED,
                            findings_count=0,
                            version=scanner_result.version,
                            execution_time_seconds=scanner_result.execution_time_seconds,
                            sanitized_error=f"Findings persistence failed: {type(p_err).__name__}",
                            commit=True,
                        )

                except Exception as scan_exc:
                    # Unhandled adapter crash: must never abort remaining scanners!
                    db.rollback()
                    logger.error(
                        "Scanner '%s' raised unexpected exception during scan %s: %s",
                        scanner_name, scan_id, type(scan_exc).__name__
                    )
                    _complete_scanner_run(
                        db, run,
                        status=ScannerExecutionStatus.FAILED,
                        findings_count=0,
                        version=None,
                        execution_time_seconds=0.0,
                        sanitized_error=f"{scanner_name} unexpected failure: {type(scan_exc).__name__}",
                        commit=True,
                    )

    except SnapshotRetrievalError as snap_err:
        scan.status = ScanStatus.FAILED.value
        scan.completed_at = datetime.now(timezone.utc)
        scan.sanitized_error = "Repository snapshot retrieval failed."
        logger.error("Snapshot retrieval failed for scan %s: %s", scan_id, type(snap_err).__name__)
        db.commit()
        db.refresh(scan)
        return scan
    except Exception as exc:
        scan.status = ScanStatus.FAILED.value
        scan.completed_at = datetime.now(timezone.utc)
        scan.sanitized_error = f"Unexpected scan failure: {type(exc).__name__}"
        logger.error("Scan %s failed unexpectedly: %s", scan_id, type(exc).__name__)
        db.commit()
        db.refresh(scan)
        return scan

    # Fetch current execution's fresh runs for accurate status aggregation
    run_ids = [r.id for r in current_runs]
    fresh_runs = (
        db.query(ScanScannerRun)
        .filter(ScanScannerRun.id.in_(run_ids))
        .all()
    )

    overall_status, scanner_status, sanitized_error = _calculate_overall_status(fresh_runs)
    # The overall scan finding count reflects the findings actually retained in the database
    total_findings = db.query(Finding).filter(Finding.scan_id == scan_id).count()

    scan.status = overall_status
    scan.scanner_status = scanner_status
    scan.findings_count = total_findings
    scan.sanitized_error = sanitized_error
    scan.completed_at = datetime.now(timezone.utc)
    scan.scanner_name = "multi"

    db.commit()
    db.refresh(scan)
    return scan


def recover_abandoned_scans(db: Session) -> int:
    """
    Recover scans left in 'queued' or 'running' state by a previous application process.
    Transitions them to 'failed' with a sanitized error message and sets completed_at.
    Does not modify historical completed or failed scans.
    Returns the count of recovered scans.
    """
    now = datetime.now(timezone.utc)
    abandoned_scans = (
        db.query(Scan)
        .filter(Scan.status.in_([ScanStatus.QUEUED.value, ScanStatus.RUNNING.value]))
        .all()
    )
    if not abandoned_scans:
        return 0

    count = 0
    for scan in abandoned_scans:
        scan.status = ScanStatus.FAILED.value
        scan.completed_at = now
        scan.sanitized_error = "Scan interrupted by server restart."
        count += 1

    db.commit()
    logger.info("Startup recovery: transitioned %d abandoned scan(s) to FAILED.", count)
    return count

