"""Findings persistence service with per-scanner parser dispatch."""
import logging
from pathlib import Path
from typing import Optional, Union
from sqlalchemy.orm import Session

from app.models.scan import Scan
from app.models.finding import Finding
from app.scanners.base import ScannerResult, ScannerExecutionStatus
from app.scanners.semgrep_parser import parse_semgrep_output, SemgrepParserError
from app.scanners.osv_parser import parse_osv_output, OSVParserError
from app.scanners.gitleaks_parser import parse_gitleaks_output, GitleaksParserError
from app.services.fingerprint_service import generate_finding_fingerprint

logger = logging.getLogger(__name__)


class FindingPersistenceError(Exception):
    """Raised when scan findings cannot be persisted."""
    pass


def persist_scan_findings(
    db: Session,
    scan_id: int,
    scanner_result: ScannerResult,
    scanner_name: str = "semgrep",
    workspace_root: Optional[Union[str, Path]] = None,
    commit: bool = True,
) -> list[Finding]:
    """
    Persist parsed findings for a given scan ID.

    Guarantees:
    - Scan existence check: raises FindingPersistenceError if scan is not found.
    - Scanner status enforcement: ONLY persists when scanner_result.status == SUCCESS.
      Raises FindingPersistenceError for UNAVAILABLE, TIMEOUT, or FAILED.
    - Parser dispatch: routes to the correct scanner-specific parser based on scanner_name.
    - Transaction control: supports commit=False for atomic composition with scanner-run updates.
    - Idempotent replacement: existing findings for the (scan_id, scanner_name) pair
      are removed before adding new findings, preventing duplicate records.
    - Scanner isolation: failures never delete findings from other scanners.
    - Sanitized logging: raw exception details or payload strings are never logged.
    """
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise FindingPersistenceError(f"Scan with ID {scan_id} does not exist.")

    if scanner_result.status != ScannerExecutionStatus.SUCCESS:
        raise FindingPersistenceError(
            f"Cannot persist findings: scanner execution status is '{scanner_result.status}', not SUCCESS."
        )

    if scanner_result.raw_output is None:
        raise FindingPersistenceError("Scanner result raw_output is None.")

    tool = scanner_name.lower()
    try:
        if tool == "semgrep":
            parsed_items = parse_semgrep_output(scanner_result.raw_output, workspace_root=workspace_root)
        elif tool == "osv-scanner":
            parsed_items = parse_osv_output(scanner_result.raw_output, workspace_root=workspace_root)
        elif tool == "gitleaks":
            parsed_items = parse_gitleaks_output(scanner_result.raw_output, workspace_root=workspace_root)
        else:
            raise FindingPersistenceError(f"Unknown scanner_name '{scanner_name}': no parser registered.")
    except (SemgrepParserError, OSVParserError, GitleaksParserError) as err:
        logger.error(
            "Failed to parse scanner output for scanner '%s' (scan_id=%s): %s",
            scanner_name, scan_id, type(err).__name__
        )
        raise FindingPersistenceError(f"Failed to parse {scanner_name} output: {type(err).__name__}") from err

    try:
        # Atomic idempotent replacement scoped strictly to (scan_id, scanner_name).
        db.query(Finding).filter(
            Finding.scan_id == scan_id,
            Finding.scanner_name == scanner_name,
        ).delete(synchronize_session="auto")

        new_findings: list[Finding] = []
        for item in parsed_items:
            fp = getattr(item, "fingerprint", None)
            if not fp:
                fp = generate_finding_fingerprint(
                    file_path=item.file_path,
                    rule_id=item.rule_id,
                    start_line=item.start_line,
                    end_line=item.end_line,
                    code_snippet=item.code_snippet,
                    workspace_root=workspace_root,
                )

            db_finding = Finding(
                scan_id=scan_id,
                scanner_name=scanner_name,
                rule_id=item.rule_id,
                message=item.message,
                description=item.description,
                severity=item.severity.value,
                confidence=item.confidence,
                file_path=item.file_path,
                start_line=item.start_line,
                start_col=item.start_col,
                end_line=item.end_line,
                end_col=item.end_col,
                code_snippet=item.code_snippet,
                cwe=item.cwe,
                references=item.references,
                fingerprint=fp,
            )
            db.add(db_finding)
            new_findings.append(db_finding)

        if commit:
            db.commit()
            for f in new_findings:
                db.refresh(f)
        else:
            db.flush()

        logger.info(
            "Persisted %d findings for scan %s (scanner=%s).",
            len(new_findings), scan_id, scanner_name
        )
        return new_findings

    except Exception as exc:
        db.rollback()
        logger.error(
            "Database error persisting findings for scan %s (scanner=%s): %s",
            scan_id, scanner_name, type(exc).__name__
        )
        raise FindingPersistenceError(
            f"Database error during findings persistence: {type(exc).__name__}"
        ) from exc
