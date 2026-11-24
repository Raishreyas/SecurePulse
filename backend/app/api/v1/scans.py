"""Scan retrieval and monitoring router."""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.auth_deps import get_current_admin
from app.db.database import get_db
from app.models.scan import Scan
from app.models.finding import Finding
from app.models.user import User
from app.schemas.scan import ScanRead, ScanStatus
from app.schemas.finding import FindingRead, FindingSeverity
from app.schemas.scan_summary import ScanSummaryRead
from app.services.scan_summary_service import get_scan_summary, ScanNotFoundError

router = APIRouter(
    prefix="/scans",
    tags=["scans"],
    dependencies=[Depends(get_current_admin)],
)


@router.get("", response_model=list[ScanRead])
@router.get("/", response_model=list[ScanRead], include_in_schema=False)
def list_scans(
    repository_id: Optional[int] = Query(None, description="Filter by repository ID"),
    status: Optional[ScanStatus] = Query(None, description="Filter by scan status"),
    db: Session = Depends(get_db),
) -> list[Scan]:
    """Retrieve all scans with optional filtering by repository or status."""
    query = db.query(Scan)
    if repository_id is not None:
        query = query.filter(Scan.repository_id == repository_id)
    if status is not None:
        query = query.filter(Scan.status == status.value)
    return query.order_by(Scan.created_at.desc()).all()


@router.get("/{scan_id}", response_model=ScanRead)
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> Scan:
    """Retrieve scan status and metadata by scan ID."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan with ID {scan_id} not found.",
        )
    return scan


@router.get("/{scan_id}/findings", response_model=list[FindingRead])
def get_scan_findings(
    scan_id: int,
    severity: Optional[FindingSeverity] = Query(None, description="Filter findings by severity"),
    limit: int = Query(100, ge=1, le=500, description="Maximum number of findings to return"),
    offset: int = Query(0, ge=0, description="Number of findings to skip"),
    db: Session = Depends(get_db),
) -> list[Finding]:
    """
    Retrieve normalized findings for a specific scan.
    Returns 404 if scan ID does not exist.
    Supports optional severity filtering and pagination.
    """
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan with ID {scan_id} not found.",
        )

    query = db.query(Finding).filter(Finding.scan_id == scan_id)
    if severity is not None:
        query = query.filter(Finding.severity == severity.value)

    return query.order_by(Finding.id.asc()).offset(offset).limit(limit).all()


@router.get("/{scan_id}/summary", response_model=ScanSummaryRead)
def get_scan_summary_endpoint(scan_id: int, db: Session = Depends(get_db)) -> ScanSummaryRead:
    """
    Retrieve aggregated scan summary, including deduplication statistics,
    deterministic severity-based risk score (0-100), and per-scanner execution runs.
    """
    try:
        return get_scan_summary(db=db, scan_id=scan_id)
    except ScanNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan with ID {scan_id} not found.",
        )



