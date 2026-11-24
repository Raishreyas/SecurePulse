"""Integration tests for the end-to-end multi-scanner pipeline (Phase 6C)."""
from unittest.mock import patch, MagicMock
from pathlib import Path
import pytest
from httpx import AsyncClient, ASGITransport

from app.main import app
from app.models.repository import Repository
from app.models.scan import Scan
from app.models.finding import Finding
from app.models.scan_scanner_run import ScanScannerRun
from app.schemas.scan import ScanStatus
from app.scanners.base import ScannerResult, ScannerExecutionStatus
from app.services.scan_service import execute_scan_pipeline
from app.services.scan_queue import scan_queue
from app.services.snapshot import SnapshotRetrievalError
from app.services.finding_service import FindingPersistenceError
from tests.conftest import TestingSessionLocal


@pytest.fixture
def test_repo(setup_test_database):
    """Seed a test repository in the test database."""
    db = TestingSessionLocal()
    repo = Repository(
        owner="octocat",
        name="Hello-World",
        github_url="https://github.com/octocat/Hello-World",
    )
    db.add(repo)
    db.commit()
    db.refresh(repo)
    repo_id = repo.id
    db.close()
    return repo_id


def test_pipeline_successful_scan_with_findings(test_repo):
    """1. Successful multi-scanner scan with findings properly parsed, counted, and persisted."""
    db = TestingSessionLocal()
    scan = Scan(repository_id=test_repo, status=ScanStatus.QUEUED.value)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scan_id = scan.id
    db.close()

    mock_semgrep_result = ScannerResult(
        tool="semgrep",
        status=ScannerExecutionStatus.SUCCESS,
        findings_count=1,
        raw_output={
            "results": [
                {
                    "check_id": "rules.security.command-injection",
                    "path": "app/runner.py",
                    "start": {"line": 10, "col": 1},
                    "end": {"line": 10, "col": 35},
                    "extra": {
                        "message": "Direct subprocess execution with unsanitized input",
                        "severity": "ERROR",
                        "metadata": {"cwe": ["CWE-78"], "confidence": "HIGH"},
                        "lines": "subprocess.run(user_cmd, shell=True)",
                    },
                }
            ]
        },
    )
    clean_osv = ScannerResult(tool="osv-scanner", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})
    clean_gitleaks = ScannerResult(tool="gitleaks", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="a" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=mock_semgrep_result), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=True), \
         patch("app.scanners.osv.OSVScannerAdapter.scan", return_value=clean_osv), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=True), \
         patch("app.scanners.gitleaks.GitleaksAdapter.scan", return_value=clean_gitleaks):
        db = TestingSessionLocal()
        try:
            completed_scan = execute_scan_pipeline(scan_id, db)
            assert completed_scan.status == ScanStatus.COMPLETED.value
            assert completed_scan.scanner_name == "multi"
            assert completed_scan.scanner_status == "success"
            assert completed_scan.findings_count == 1
            assert completed_scan.commit_sha == "a" * 40
            assert completed_scan.sanitized_error is None

            # Verify persisted in database
            findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()
            assert len(findings) == 1
            assert findings[0].rule_id == "rules.security.command-injection"
            assert findings[0].severity == "high"
            assert findings[0].cwe == ["CWE-78"]

            # Verify per-scanner runs recorded
            runs = db.query(ScanScannerRun).filter(ScanScannerRun.scan_id == scan_id).all()
            assert len(runs) == 3
            run_names = {r.scanner_name for r in runs}
            assert run_names == {"semgrep", "osv-scanner", "gitleaks"}
        finally:
            db.close()


def test_pipeline_successful_scan_zero_findings(test_repo):
    """2. Successful scan with zero findings across all scanners."""
    db = TestingSessionLocal()
    scan = Scan(repository_id=test_repo, status=ScanStatus.QUEUED.value)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scan_id = scan.id
    db.close()

    clean_semgrep = ScannerResult(tool="semgrep", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})
    clean_osv = ScannerResult(tool="osv-scanner", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})
    clean_gitleaks = ScannerResult(tool="gitleaks", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="b" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=clean_semgrep), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=True), \
         patch("app.scanners.osv.OSVScannerAdapter.scan", return_value=clean_osv), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=True), \
         patch("app.scanners.gitleaks.GitleaksAdapter.scan", return_value=clean_gitleaks):
        db = TestingSessionLocal()
        try:
            completed_scan = execute_scan_pipeline(scan_id, db)
            assert completed_scan.status == ScanStatus.COMPLETED.value
            assert completed_scan.findings_count == 0
            assert completed_scan.scanner_status == "success"
            assert completed_scan.sanitized_error is None

            findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()
            assert len(findings) == 0
        finally:
            db.close()


def test_pipeline_semgrep_unavailable(test_repo):
    """3. All scanners unavailable -> Scan marked FAILED, scanner_status FAILED."""
    db = TestingSessionLocal()
    scan = Scan(repository_id=test_repo, status=ScanStatus.QUEUED.value)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scan_id = scan.id
    db.close()

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="c" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=False), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=False), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=False):
        db = TestingSessionLocal()
        try:
            failed_scan = execute_scan_pipeline(scan_id, db)
            assert failed_scan.status == ScanStatus.FAILED.value
            assert failed_scan.scanner_status == "failed"
            assert failed_scan.findings_count == 0
            assert "unavailable" in failed_scan.sanitized_error.lower()

            findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()
            assert len(findings) == 0
        finally:
            db.close()


def test_pipeline_semgrep_timeout(test_repo):
    """4. Scanner timeout -> Recorded accurately without crash."""
    db = TestingSessionLocal()
    scan = Scan(repository_id=test_repo, status=ScanStatus.QUEUED.value)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scan_id = scan.id
    db.close()

    timeout_result = ScannerResult(
        tool="semgrep",
        status=ScannerExecutionStatus.TIMEOUT,
        error_message="Semgrep scan timed out after 300 seconds.",
    )

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="d" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=timeout_result), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=False), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=False):
        db = TestingSessionLocal()
        try:
            failed_scan = execute_scan_pipeline(scan_id, db)
            assert failed_scan.status == ScanStatus.FAILED.value
            assert failed_scan.scanner_status == "failed"
            assert "timed out" in failed_scan.sanitized_error.lower()
        finally:
            db.close()


def test_pipeline_semgrep_fatal_execution_failure(test_repo):
    """5. Scanner fatal failure -> Recorded accurately."""
    db = TestingSessionLocal()
    scan = Scan(repository_id=test_repo, status=ScanStatus.QUEUED.value)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scan_id = scan.id
    db.close()

    failed_result = ScannerResult(
        tool="semgrep",
        status=ScannerExecutionStatus.FAILED,
        error_message="Semgrep crashed with exit code 2: Syntax error in ruleset.",
    )

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="e" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=failed_result), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=False), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=False):
        db = TestingSessionLocal()
        try:
            failed_scan = execute_scan_pipeline(scan_id, db)
            assert failed_scan.status == ScanStatus.FAILED.value
            assert failed_scan.scanner_status == "failed"
            assert "exit code 2" in failed_scan.sanitized_error
        finally:
            db.close()


def test_pipeline_malformed_json_failure(test_repo):
    """6. Malformed JSON payload -> Findings persistence failed, scan marked FAILED."""
    db = TestingSessionLocal()
    scan = Scan(repository_id=test_repo, status=ScanStatus.QUEUED.value)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scan_id = scan.id
    db.close()

    malformed_result = ScannerResult(
        tool="semgrep",
        status=ScannerExecutionStatus.SUCCESS,
        raw_output={"not_results": "broken"},
    )

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="f" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=malformed_result), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=False), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=False):
        db = TestingSessionLocal()
        try:
            failed_scan = execute_scan_pipeline(scan_id, db)
            assert failed_scan.status == ScanStatus.FAILED.value
            assert "findings persistence failed" in failed_scan.sanitized_error.lower()
            assert failed_scan.findings_count == 0
        finally:
            db.close()


def test_pipeline_persistence_failure_rollback(test_repo):
    """7. Persistence failure -> Scan marked FAILED and transaction rolled back."""
    db = TestingSessionLocal()
    scan = Scan(repository_id=test_repo, status=ScanStatus.QUEUED.value)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scan_id = scan.id
    db.close()

    mock_result = ScannerResult(
        tool="semgrep",
        status=ScannerExecutionStatus.SUCCESS,
        raw_output={"results": []},
    )

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="0" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=mock_result), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=False), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=False), \
         patch("app.services.scan_service.persist_scan_findings", side_effect=FindingPersistenceError("Simulated DB error")):
        db = TestingSessionLocal()
        try:
            failed_scan = execute_scan_pipeline(scan_id, db)
            assert failed_scan.status == ScanStatus.FAILED.value
            assert "findings persistence failed" in failed_scan.sanitized_error.lower()
        finally:
            db.close()


def test_pipeline_repository_clone_failure(test_repo):
    """8. Repository clone failure -> Scan marked FAILED, scanners not executed."""
    db = TestingSessionLocal()
    scan = Scan(repository_id=test_repo, status=ScanStatus.QUEUED.value)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scan_id = scan.id
    db.close()

    adapter_mock = MagicMock()

    with patch(
        "app.services.scan_service.retrieve_repository_snapshot",
        side_effect=SnapshotRetrievalError("Git clone failed: Network unreachable"),
    ):
        db = TestingSessionLocal()
        try:
            failed_scan = execute_scan_pipeline(scan_id, db, semgrep_adapter=adapter_mock)
            assert failed_scan.status == ScanStatus.FAILED.value
            assert failed_scan.sanitized_error == "Repository snapshot retrieval failed."
            adapter_mock.scan.assert_not_called()
        finally:
            db.close()


def test_pipeline_workspace_cleanup_on_success_and_failure(test_repo):
    """9. Verify workspace cleanup in both success and failure outcomes."""
    db = TestingSessionLocal()
    scan1 = Scan(repository_id=test_repo, status=ScanStatus.QUEUED.value)
    scan2 = Scan(repository_id=test_repo, status=ScanStatus.QUEUED.value)
    db.add_all([scan1, scan2])
    db.commit()
    db.refresh(scan1)
    db.refresh(scan2)
    scan1_id, scan2_id = scan1.id, scan2.id
    db.close()

    recorded_workspaces = []

    def mock_retrieve_snapshot(canonical_url, target_workspace):
        recorded_workspaces.append(target_workspace)
        return "1" * 40

    clean_result = ScannerResult(tool="semgrep", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})
    clean_osv = ScannerResult(tool="osv-scanner", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})
    clean_gitleaks = ScannerResult(tool="gitleaks", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})

    # Success outcome
    with patch("app.services.scan_service.retrieve_repository_snapshot", side_effect=mock_retrieve_snapshot), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=clean_result), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=True), \
         patch("app.scanners.osv.OSVScannerAdapter.scan", return_value=clean_osv), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=True), \
         patch("app.scanners.gitleaks.GitleaksAdapter.scan", return_value=clean_gitleaks):
        db = TestingSessionLocal()
        try:
            execute_scan_pipeline(scan1_id, db)
        finally:
            db.close()

    assert len(recorded_workspaces) == 1
    assert not recorded_workspaces[0].exists()

    # Failure outcome
    with patch("app.services.scan_service.retrieve_repository_snapshot", side_effect=mock_retrieve_snapshot), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=False), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=False), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=False):
        db = TestingSessionLocal()
        try:
            execute_scan_pipeline(scan2_id, db)
        finally:
            db.close()

    assert len(recorded_workspaces) == 2
    assert not recorded_workspaces[1].exists()


def test_pipeline_state_transitions(test_repo):
    """10. Scan states transition QUEUED -> RUNNING -> COMPLETED."""
    db = TestingSessionLocal()
    scan = Scan(repository_id=test_repo, status=ScanStatus.QUEUED.value)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scan_id = scan.id

    assert scan.status == ScanStatus.QUEUED.value
    assert scan.started_at is None
    assert scan.completed_at is None

    observed_running_status = []

    def spy_snapshot(canonical_url, target_workspace):
        spy_db = TestingSessionLocal()
        running_scan = spy_db.query(Scan).filter(Scan.id == scan_id).first()
        observed_running_status.append((running_scan.status, running_scan.started_at is not None))
        spy_db.close()
        return "2" * 40

    clean_result = ScannerResult(tool="semgrep", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})
    clean_osv = ScannerResult(tool="osv-scanner", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})
    clean_gitleaks = ScannerResult(tool="gitleaks", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})

    with patch("app.services.scan_service.retrieve_repository_snapshot", side_effect=spy_snapshot), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=clean_result), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=True), \
         patch("app.scanners.osv.OSVScannerAdapter.scan", return_value=clean_osv), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=True), \
         patch("app.scanners.gitleaks.GitleaksAdapter.scan", return_value=clean_gitleaks):
        completed_scan = execute_scan_pipeline(scan_id, db)

    db.close()

    assert observed_running_status == [(ScanStatus.RUNNING.value, True)]
    assert completed_scan.status == ScanStatus.COMPLETED.value
    assert completed_scan.completed_at is not None


@pytest.mark.anyio
async def test_end_to_end_scan_request_and_findings_retrieval(test_repo):
    """11. Full end-to-end API: Trigger scan, verify response fields, retrieve findings."""
    transport = ASGITransport(app=app)
    fake_sha = "3" * 40
    mock_findings_result = ScannerResult(
        tool="semgrep",
        status=ScannerExecutionStatus.SUCCESS,
        findings_count=2,
        raw_output={
            "results": [
                {
                    "check_id": "rules.security.xss",
                    "path": "frontend/index.html",
                    "extra": {"message": "Reflected XSS", "severity": "WARNING"},
                },
                {
                    "check_id": "rules.security.sql_injection",
                    "path": "backend/db.py",
                    "extra": {"message": "SQL Injection", "severity": "ERROR"},
                },
            ]
        },
    )
    clean_osv = ScannerResult(tool="osv-scanner", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})
    clean_gitleaks = ScannerResult(tool="gitleaks", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value=fake_sha), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=mock_findings_result), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=True), \
         patch("app.scanners.osv.OSVScannerAdapter.scan", return_value=clean_osv), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=True), \
         patch("app.scanners.gitleaks.GitleaksAdapter.scan", return_value=clean_gitleaks):
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                f"/api/v1/repositories/{test_repo}/scans",
                json={"trigger_immediately": True},
            )
            assert resp.status_code == 201
            scan_data = resp.json()

            # Immediate response is queued
            assert scan_data["status"] == "queued"
            scan_id = scan_data["id"]

            # Wait deterministically for background worker to complete
            assert scan_queue.wait_for_scan(scan_id, timeout=5.0)

            detail_resp = await client.get(f"/api/v1/scans/{scan_id}")
            assert detail_resp.status_code == 200
            completed_data = detail_resp.json()
            assert completed_data["status"] == "completed"
            assert completed_data["scanner_name"] == "multi"
            assert completed_data["scanner_status"] == "success"
            assert completed_data["findings_count"] == 2
            assert completed_data["commit_sha"] == fake_sha
            assert completed_data["started_at"] is not None
            assert completed_data["completed_at"] is not None

            findings_resp = await client.get(f"/api/v1/scans/{scan_id}/findings")
            assert findings_resp.status_code == 200
            findings = findings_resp.json()
            assert len(findings) == 2
            rule_ids = {f["rule_id"] for f in findings}
            assert rule_ids == {"rules.security.xss", "rules.security.sql_injection"}


@pytest.mark.anyio
async def test_failed_scan_via_api_never_appears_clean(test_repo):
    """12. Failed scan never returns 0 findings as if it were a clean scan."""
    transport = ASGITransport(app=app)

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="4" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=False), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=False), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=False):
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                f"/api/v1/repositories/{test_repo}/scans",
                json={"trigger_immediately": True},
            )
            assert resp.status_code == 201
            scan_data = resp.json()

            # Immediate response is queued
            assert scan_data["status"] == "queued"
            scan_id = scan_data["id"]

            # Wait deterministically for background worker to complete
            assert scan_queue.wait_for_scan(scan_id, timeout=5.0)

            detail_resp = await client.get(f"/api/v1/scans/{scan_id}")
            assert detail_resp.status_code == 200
            final_data = detail_resp.json()
            assert final_data["status"] == "failed"
            assert final_data["scanner_status"] == "failed"
            assert "unavailable" in final_data["sanitized_error"].lower()

            findings_resp = await client.get(f"/api/v1/scans/{scan_id}/findings")
            assert findings_resp.status_code == 200
            assert findings_resp.json() == []
