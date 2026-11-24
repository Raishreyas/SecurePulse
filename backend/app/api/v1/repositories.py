"""Repository registration and scan request router."""
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.auth_deps import get_current_admin
from app.core.url_validator import validate_github_url
from app.db.database import get_db
from app.models.repository import Repository
from app.models.scan import Scan
from app.models.user import User
from app.schemas.repository import RepositoryCreate, RepositoryRead
from app.schemas.scan import ScanCreate, ScanRead, ScanStatus
from app.services.scan_queue import (
    scan_queue,
    ScanQueueError,
    ScanQueueFullError,
    DuplicateScanError,
)

router = APIRouter(
    prefix="/repositories",
    tags=["repositories"],
    dependencies=[Depends(get_current_admin)],
)


@router.post("", response_model=RepositoryRead, status_code=status.HTTP_201_CREATED)
@router.post("/", response_model=RepositoryRead, status_code=status.HTTP_201_CREATED, include_in_schema=False)
def register_repository(
    payload: RepositoryCreate,
    db: Session = Depends(get_db),
) -> Repository:
    """
    Register a GitHub repository by URL.
    - Validates HTTPS GitHub repository URL format
    - Extracts owner and repository name
    - Rejects duplicates with 409 Conflict
    - Persists metadata and returns 201 Created
    """
    canonical_url, owner, repo = validate_github_url(payload.github_url or payload.url or "")

    existing = db.query(Repository).filter(Repository.github_url == canonical_url).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Repository '{canonical_url}' is already registered.",
        )

    db_repo = Repository(
        owner=owner,
        name=repo,
        github_url=canonical_url,
    )
    db.add(db_repo)
    db.commit()
    db.refresh(db_repo)
    return db_repo


@router.get("", response_model=list[RepositoryRead])
@router.get("/", response_model=list[RepositoryRead], include_in_schema=False)
def list_repositories(db: Session = Depends(get_db)) -> list[Repository]:
    """List all registered repositories."""
    return db.query(Repository).order_by(Repository.created_at.desc()).all()


@router.get("/{repository_id}", response_model=RepositoryRead)
def get_repository(repository_id: int, db: Session = Depends(get_db)) -> Repository:
    """Get details of a specific registered repository."""
    repo = db.query(Repository).filter(Repository.id == repository_id).first()
    if not repo:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Repository with ID {repository_id} not found.",
        )
    return repo


@router.post("/{repository_id}/scans", response_model=ScanRead, status_code=status.HTTP_201_CREATED)
def request_scan_for_repository(
    repository_id: int,
    payload: ScanCreate = ScanCreate(),
    db: Session = Depends(get_db),
) -> ScanRead:
    """
    Request a scan for an existing repository.
    - Validates repository exists (404 if not found)
    - Creates scan in QUEUED state
    - If trigger_immediately is True, submits scan ID to the bounded worker queue
    - Returns HTTP 201 with queued scan details immediately
    - Returns HTTP 503 if scan queue capacity is exhausted (without leaving an orphaned scan)
    """
    repo = db.query(Repository).filter(Repository.id == repository_id).first()
    if not repo:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Repository with ID {repository_id} not found.",
        )

    scan = Scan(
        repository_id=repo.id,
        status=ScanStatus.QUEUED.value,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    # Snapshot queued state for response serialization
    response_data = ScanRead.model_validate(scan)

    if payload.trigger_immediately:
        try:
            scan_queue.submit(scan.id)
        except ScanQueueFullError:
            # Clean up the queued scan so we don't leave an orphan that will never execute
            db.delete(scan)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Scan queue is currently full. Please retry after pending scans complete.",
            )
        except DuplicateScanError:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Scan {scan.id} is already queued or executing.",
            )
        except ScanQueueError as err:
            db.delete(scan)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Scan queue is unavailable.",
            )

    return response_data


@router.get("/{repository_id}/scans", response_model=list[ScanRead])
def list_scans_for_repository(
    repository_id: int,
    db: Session = Depends(get_db),
) -> list[Scan]:
    """List all scans for a specific repository."""
    repo = db.query(Repository).filter(Repository.id == repository_id).first()
    if not repo:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Repository with ID {repository_id} not found.",
        )
    return db.query(Scan).filter(Scan.repository_id == repository_id).order_by(Scan.created_at.desc()).all()
