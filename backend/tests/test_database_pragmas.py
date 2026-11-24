"""Tests for SQLite foreign keys, busy timeout, and WAL mode configuration (Phase 10B-1)."""
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.pool import StaticPool

from app.db.database import init_sqlite_wal
from app.models.repository import Repository
from app.models.scan import Scan
from app.models.finding import Finding
from app.models.scan_scanner_run import ScanScannerRun
from tests.conftest import TestingSessionLocal


def test_sqlite_foreign_keys_pragma_enabled():
    """1. Verify PRAGMA foreign_keys is enabled (returns 1) on configured SQLite connections."""
    db = TestingSessionLocal()
    try:
        result = db.execute(text("PRAGMA foreign_keys;")).scalar()
        assert result == 1
    finally:
        db.close()


def test_sqlite_busy_timeout_pragma_set():
    """2. Verify PRAGMA busy_timeout returns 5000 ms on configured SQLite connections."""
    db = TestingSessionLocal()
    try:
        result = db.execute(text("PRAGMA busy_timeout;")).scalar()
        assert result == 5000
    finally:
        db.close()


def test_finding_nonexistent_scan_raises_integrity_error():
    """3. Verify inserting a Finding referencing a nonexistent scan raises IntegrityError."""
    db = TestingSessionLocal()
    try:
        finding = Finding(
            scan_id=999999,  # Nonexistent scan ID
            scanner_name="semgrep",
            rule_id="test.rule.id",
            message="Test message",
            severity="high",
            file_path="app/test.py",
        )
        db.add(finding)
        with pytest.raises(IntegrityError):
            db.commit()
    finally:
        db.rollback()
        db.close()


def test_scan_nonexistent_repository_raises_integrity_error():
    """4. Verify inserting a Scan referencing a nonexistent repository raises IntegrityError."""
    db = TestingSessionLocal()
    try:
        scan = Scan(
            repository_id=999999,  # Nonexistent repository ID
            status="queued",
        )
        db.add(scan)
        with pytest.raises(IntegrityError):
            db.commit()
    finally:
        db.rollback()
        db.close()


def test_raw_sql_delete_scan_cascades_to_findings_and_scanner_runs():
    """
    5. Verify deleting a scan using raw SQL cascades to its associated findings
    and scanner runs, proving database-level ON DELETE CASCADE rather than ORM cascade.
    """
    db = TestingSessionLocal()
    try:
        # Create parent repository
        repo = Repository(
            owner="testowner",
            name="fk-cascade-test",
            github_url="https://github.com/testowner/fk-cascade-test",
        )
        db.add(repo)
        db.commit()
        db.refresh(repo)

        # Create scan
        scan = Scan(repository_id=repo.id, status="completed")
        db.add(scan)
        db.commit()
        db.refresh(scan)
        scan_id = scan.id

        # Create finding
        finding = Finding(
            scan_id=scan_id,
            scanner_name="semgrep",
            rule_id="python.lang.security.test",
            message="Test vulnerability",
            severity="medium",
            file_path="src/vulnerable.py",
        )
        db.add(finding)

        # Create scanner run
        scanner_run = ScanScannerRun(
            scan_id=scan_id,
            scanner_name="semgrep",
            status="success",
            findings_count=1,
            execution_time_seconds=0.75,
        )
        db.add(scanner_run)
        db.commit()

        # Confirm child records exist prior to deletion
        assert db.query(Finding).filter(Finding.scan_id == scan_id).count() == 1
        assert db.query(ScanScannerRun).filter(ScanScannerRun.scan_id == scan_id).count() == 1

        # Execute raw SQL DELETE directly on the scans table (bypassing SQLAlchemy ORM delete)
        db.execute(text("DELETE FROM scans WHERE id = :scan_id"), {"scan_id": scan_id})
        db.commit()

        # Confirm database-level ON DELETE CASCADE wiped child records
        assert db.query(Finding).filter(Finding.scan_id == scan_id).count() == 0
        assert db.query(ScanScannerRun).filter(ScanScannerRun.scan_id == scan_id).count() == 0
    finally:
        db.close()


def test_file_backed_sqlite_wal_initialization(tmp_path):
    """6. Verify a temporary file-backed SQLite database can be successfully initialized in WAL mode."""
    db_file = tmp_path / "test_wal.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    engine = create_engine(db_url)
    try:
        success = init_sqlite_wal(engine, db_url)
        assert success is True

        with engine.connect() as conn:
            mode = conn.execute(text("PRAGMA journal_mode;")).scalar()
            assert mode.lower() == "wal"
    finally:
        engine.dispose()


def test_in_memory_sqlite_skips_wal():
    """7. Verify an in-memory SQLite database remains in memory journal mode and skips WAL."""
    mem_url = "sqlite:///:memory:"
    engine = create_engine(mem_url, poolclass=StaticPool)
    try:
        success = init_sqlite_wal(engine, mem_url)
        assert success is False

        with engine.connect() as conn:
            mode = conn.execute(text("PRAGMA journal_mode;")).scalar()
            assert mode.lower() == "memory"
    finally:
        engine.dispose()

