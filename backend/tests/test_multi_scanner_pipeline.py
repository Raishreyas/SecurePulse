"""Comprehensive multi-scanner pipeline tests (Phase 6C)."""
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
from tests.conftest import TestingSessionLocal


@pytest.fixture
def repo_id(setup_test_database):
    db = TestingSessionLocal()
    repo = Repository(owner="securepulse", name="test-repo", github_url="https://github.com/securepulse/test-repo")
    db.add(repo)
    db.commit()
    db.refresh(repo)
    rid = repo.id
    db.close()
    return rid


def test_all_three_scanners_run_by_default(repo_id):
    """Verify that execute_scan_pipeline invokes all three scanners by default."""
    db = TestingSessionLocal()
    scan = Scan(repository_id=repo_id, status=ScanStatus.QUEUED.value)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scan_id = scan.id
    db.close()

    mock_semgrep = ScannerResult(tool="semgrep", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})
    mock_osv = ScannerResult(tool="osv-scanner", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})
    mock_gitleaks = ScannerResult(tool="gitleaks", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="f" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=mock_semgrep) as s_scan, \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=True), \
         patch("app.scanners.osv.OSVScannerAdapter.scan", return_value=mock_osv) as o_scan, \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=True), \
         patch("app.scanners.gitleaks.GitleaksAdapter.scan", return_value=mock_gitleaks) as g_scan:
        db = TestingSessionLocal()
        try:
            completed_scan = execute_scan_pipeline(scan_id, db)
            assert s_scan.called
            assert o_scan.called
            assert g_scan.called
            assert completed_scan.status == ScanStatus.COMPLETED.value
            assert completed_scan.scanner_status == "success"

            runs = db.query(ScanScannerRun).filter(ScanScannerRun.scan_id == scan_id).all()
            assert len(runs) == 3
            names = {r.scanner_name for r in runs}
            assert names == {"semgrep", "osv-scanner", "gitleaks"}
        finally:
            db.close()


def test_partial_success_status_and_findings_preservation(repo_id):
    """Semgrep succeeds (1 finding), OSV times out, Gitleaks succeeds (1 finding) -> COMPLETED, partial_failure."""
    db = TestingSessionLocal()
    scan = Scan(repository_id=repo_id, status=ScanStatus.QUEUED.value)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scan_id = scan.id
    db.close()

    semgrep_res = ScannerResult(
        tool="semgrep", status=ScannerExecutionStatus.SUCCESS, findings_count=1,
        raw_output={"results": [{"check_id": "rule.semgrep", "path": "app.py", "extra": {"message": "SQLi"}}]}
    )
    osv_res = ScannerResult(
        tool="osv-scanner", status=ScannerExecutionStatus.TIMEOUT, error_message="OSV timed out after 120s"
    )
    gitleaks_res = ScannerResult(
        tool="gitleaks", status=ScannerExecutionStatus.SUCCESS, findings_count=1,
        raw_output={"results": [{"RuleID": "generic-api-key", "File": "secret.env", "StartLine": 1, "EndLine": 1}]}
    )

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="a" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=semgrep_res), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=True), \
         patch("app.scanners.osv.OSVScannerAdapter.scan", return_value=osv_res), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=True), \
         patch("app.scanners.gitleaks.GitleaksAdapter.scan", return_value=gitleaks_res):
        db = TestingSessionLocal()
        try:
            completed_scan = execute_scan_pipeline(scan_id, db)
            assert completed_scan.status == ScanStatus.COMPLETED.value
            assert completed_scan.scanner_status == "partial_failure"
            assert completed_scan.findings_count == 2
            assert "osv-scanner: timeout" in completed_scan.sanitized_error

            # Verify findings from successful scanners are preserved
            findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()
            assert len(findings) == 2
            tools = {f.scanner_name for f in findings}
            assert tools == {"semgrep", "gitleaks"}

            # Verify runs
            runs = {r.scanner_name: r for r in db.query(ScanScannerRun).filter(ScanScannerRun.scan_id == scan_id).all()}
            assert runs["semgrep"].status == "success"
            assert runs["semgrep"].findings_count == 1
            assert runs["osv-scanner"].status == "timeout"
            assert runs["osv-scanner"].findings_count == 0
            assert runs["gitleaks"].status == "success"
            assert runs["gitleaks"].findings_count == 1
        finally:
            db.close()


def test_one_scanner_unexpected_exception_does_not_abort_others(repo_id):
    """If OSV-Scanner crashes with an unexpected unhandled exception, Semgrep and Gitleaks still run."""
    db = TestingSessionLocal()
    scan = Scan(repository_id=repo_id, status=ScanStatus.QUEUED.value)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scan_id = scan.id
    db.close()

    semgrep_res = ScannerResult(
        tool="semgrep", status=ScannerExecutionStatus.SUCCESS, findings_count=1,
        raw_output={"results": [{"check_id": "rule.one", "path": "main.py"}]}
    )
    gitleaks_res = ScannerResult(
        tool="gitleaks", status=ScannerExecutionStatus.SUCCESS, findings_count=1,
        raw_output={"results": [{"RuleID": "aws-access-token", "File": "keys.py"}]}
    )

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="b" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=semgrep_res), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", side_effect=RuntimeError("Subprocess boom!")), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=True), \
         patch("app.scanners.gitleaks.GitleaksAdapter.scan", return_value=gitleaks_res):
        db = TestingSessionLocal()
        try:
            scan_obj = execute_scan_pipeline(scan_id, db)
            assert scan_obj.status == ScanStatus.COMPLETED.value
            assert scan_obj.scanner_status == "partial_failure"
            assert scan_obj.findings_count == 2
            assert "osv-scanner: failed" in scan_obj.sanitized_error

            runs = {r.scanner_name: r for r in db.query(ScanScannerRun).filter(ScanScannerRun.scan_id == scan_id).all()}
            assert runs["semgrep"].status == "success"
            assert runs["osv-scanner"].status == "failed"
            assert "RuntimeError" in runs["osv-scanner"].sanitized_error
            assert runs["gitleaks"].status == "success"
        finally:
            db.close()


def test_retry_idempotency_clears_stale_findings_and_updates_runs(repo_id):
    """A completed scan cannot be rerun; a subsequent scan executes cleanly with updated findings."""
    db = TestingSessionLocal()
    scan = Scan(repository_id=repo_id, status=ScanStatus.QUEUED.value)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scan_id = scan.id
    db.close()

    # Run 1: Semgrep succeeds with 2 findings
    run1_semgrep = ScannerResult(
        tool="semgrep", status=ScannerExecutionStatus.SUCCESS, findings_count=2,
        raw_output={"results": [{"check_id": "r1", "path": "a.py"}, {"check_id": "r2", "path": "b.py"}]}
    )
    run1_clean = ScannerResult(tool="osv-scanner", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})
    run1_gitleaks = ScannerResult(tool="gitleaks", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="c" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=run1_semgrep), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=True), \
         patch("app.scanners.osv.OSVScannerAdapter.scan", return_value=run1_clean), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=True), \
         patch("app.scanners.gitleaks.GitleaksAdapter.scan", return_value=run1_gitleaks):
        db = TestingSessionLocal()
        completed1 = execute_scan_pipeline(scan_id, db)
        assert completed1.status == ScanStatus.COMPLETED.value
        db.close()

    db = TestingSessionLocal()
    assert db.query(Finding).filter(Finding.scan_id == scan_id).count() == 2
    assert db.query(ScanScannerRun).filter(ScanScannerRun.scan_id == scan_id).count() == 3
    db.close()

    # Guard check: Attempting to rerun the completed scan is rejected by terminal-state protection
    db = TestingSessionLocal()
    rerun_attempt = execute_scan_pipeline(scan_id, db)
    assert rerun_attempt.status == ScanStatus.COMPLETED.value
    assert db.query(Finding).filter(Finding.scan_id == scan_id).count() == 2
    db.close()

    # A new scan represents a new execution with updated findings
    db = TestingSessionLocal()
    scan2 = Scan(repository_id=repo_id, status=ScanStatus.QUEUED.value)
    db.add(scan2)
    db.commit()
    db.refresh(scan2)
    scan2_id = scan2.id
    db.close()

    # Run 2: Semgrep now returns 1 finding, Gitleaks fails
    run2_semgrep = ScannerResult(
        tool="semgrep", status=ScannerExecutionStatus.SUCCESS, findings_count=1,
        raw_output={"results": [{"check_id": "r1_updated", "path": "a.py"}]}
    )
    run2_gitleaks = ScannerResult(
        tool="gitleaks", status=ScannerExecutionStatus.FAILED, error_message="Fatal crash"
    )

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="d" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=run2_semgrep), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=True), \
         patch("app.scanners.osv.OSVScannerAdapter.scan", return_value=run1_clean), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=True), \
         patch("app.scanners.gitleaks.GitleaksAdapter.scan", return_value=run2_gitleaks):
        db = TestingSessionLocal()
        completed2 = execute_scan_pipeline(scan2_id, db)

        # 3 ScanScannerRun records for the new scan
        runs_count = db.query(ScanScannerRun).filter(ScanScannerRun.scan_id == scan2_id).count()
        assert runs_count == 3

        # Findings count is 1 for new scan
        findings = db.query(Finding).filter(Finding.scan_id == scan2_id).all()
        assert len(findings) == 1
        assert findings[0].rule_id == "r1_updated"
        assert completed2.findings_count == 1

        # Previous scan findings preserved
        assert db.query(Finding).filter(Finding.scan_id == scan_id).count() == 2
        db.close()


def test_gitleaks_dummy_secret_absent_across_db_and_scan_runs(repo_id):
    """End-to-end verification that dummy secrets never enter DB Finding records, ScanScannerRun or diagnostics."""
    db = TestingSessionLocal()
    scan = Scan(repository_id=repo_id, status=ScanStatus.QUEUED.value)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scan_id = scan.id
    db.close()

    dummy_secret = "ghp_PIPELINE_DUMMY_SECRET_XYZ_987654"
    gitleaks_res = ScannerResult(
        tool="gitleaks",
        status=ScannerExecutionStatus.SUCCESS,
        findings_count=1,
        raw_output={
            "results": [
                {
                    "RuleID": "github-pat",
                    "Description": f"Dummy secret description with {dummy_secret}",
                    "Secret": dummy_secret,
                    "Match": f"token = '{dummy_secret}'",
                    "File": "config/credentials.py",
                    "StartLine": 10,
                    "EndLine": 10,
                }
            ]
        },
    )
    clean = ScannerResult(tool="semgrep", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})
    clean_osv = ScannerResult(tool="osv-scanner", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="e" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=clean), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=True), \
         patch("app.scanners.osv.OSVScannerAdapter.scan", return_value=clean_osv), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=True), \
         patch("app.scanners.gitleaks.GitleaksAdapter.scan", return_value=gitleaks_res):
        db = TestingSessionLocal()
        completed = execute_scan_pipeline(scan_id, db)
        assert completed.status == ScanStatus.COMPLETED.value
        assert completed.findings_count == 1

        # Check Finding fields in DB
        finding = db.query(Finding).filter(Finding.scan_id == scan_id).first()
        assert dummy_secret not in finding.message
        assert dummy_secret not in finding.description
        assert dummy_secret not in finding.code_snippet
        assert dummy_secret not in finding.file_path

        # Check ScanScannerRun record in DB
        for run in db.query(ScanScannerRun).filter(ScanScannerRun.scan_id == scan_id).all():
            if run.sanitized_error:
                assert dummy_secret not in run.sanitized_error

        db.close()


@pytest.mark.anyio
async def test_api_scan_detail_exposes_scanner_runs(repo_id):
    """Verify that GET /api/v1/scans/{id} includes the scanner_runs array in its response."""
    transport = ASGITransport(app=app)
    clean_semgrep = ScannerResult(tool="semgrep", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})
    clean_osv = ScannerResult(tool="osv-scanner", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})
    clean_gitleaks = ScannerResult(tool="gitleaks", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="9" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=clean_semgrep), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=True), \
         patch("app.scanners.osv.OSVScannerAdapter.scan", return_value=clean_osv), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=True), \
         patch("app.scanners.gitleaks.GitleaksAdapter.scan", return_value=clean_gitleaks):
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(f"/api/v1/repositories/{repo_id}/scans", json={"trigger_immediately": True})
            assert resp.status_code == 201
            assert resp.json()["status"] == "queued"
            scan_id = resp.json()["id"]

            # Wait for asynchronous worker to complete pipeline execution
            assert scan_queue.wait_for_scan(scan_id, timeout=5.0)

            detail_resp = await client.get(f"/api/v1/scans/{scan_id}")
            assert detail_resp.status_code == 200
            data = detail_resp.json()
            assert data["status"] == "completed"
            assert data["scanner_name"] == "multi"
            assert data["scanner_status"] == "success"
            assert "scanner_runs" in data
            assert len(data["scanner_runs"]) == 3
            scanner_names = {r["scanner_name"] for r in data["scanner_runs"]}
            assert scanner_names == {"semgrep", "osv-scanner", "gitleaks"}


def test_retry_preserves_previous_successful_findings_on_failed_retry(repo_id):
    """A completed scan cannot be rerun, and subsequent failed scans do not erase previous successful scan findings."""
    db = TestingSessionLocal()
    scan1 = Scan(repository_id=repo_id, status=ScanStatus.QUEUED.value)
    db.add(scan1)
    db.commit()
    db.refresh(scan1)
    scan_id_1 = scan1.id
    db.close()

    # Run 1: Semgrep succeeds with 2 findings
    semgrep_success = ScannerResult(
        tool="semgrep",
        status=ScannerExecutionStatus.SUCCESS,
        findings_count=2,
        raw_output={"results": [{"check_id": "rule.one", "path": "file1.py"}, {"check_id": "rule.two", "path": "file2.py"}]}
    )
    clean = ScannerResult(tool="osv-scanner", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})
    clean_git = ScannerResult(tool="gitleaks", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="1" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=semgrep_success), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=True), \
         patch("app.scanners.osv.OSVScannerAdapter.scan", return_value=clean), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=True), \
         patch("app.scanners.gitleaks.GitleaksAdapter.scan", return_value=clean_git):
        db = TestingSessionLocal()
        completed1 = execute_scan_pipeline(scan_id_1, db)
        assert completed1.status == ScanStatus.COMPLETED.value
        assert completed1.findings_count == 2
        assert db.query(Finding).filter(Finding.scan_id == scan_id_1).count() == 2
        db.close()

    # Attempting to rerun the completed scan is rejected by terminal-state protection
    db = TestingSessionLocal()
    rerun_attempt = execute_scan_pipeline(scan_id_1, db)
    assert rerun_attempt.status == ScanStatus.COMPLETED.value
    assert db.query(Finding).filter(Finding.scan_id == scan_id_1).count() == 2
    db.close()

    # Run 2: New scan representing a new execution where Semgrep fails
    db = TestingSessionLocal()
    scan2 = Scan(repository_id=repo_id, status=ScanStatus.QUEUED.value)
    db.add(scan2)
    db.commit()
    db.refresh(scan2)
    scan_id_2 = scan2.id
    db.close()

    semgrep_failed = ScannerResult(
        tool="semgrep",
        status=ScannerExecutionStatus.FAILED,
        error_message="Semgrep failed on retry",
    )

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="2" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=semgrep_failed), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=True), \
         patch("app.scanners.osv.OSVScannerAdapter.scan", return_value=clean), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=True), \
         patch("app.scanners.gitleaks.GitleaksAdapter.scan", return_value=clean_git):
        db = TestingSessionLocal()
        completed2 = execute_scan_pipeline(scan_id_2, db)

        # Previous successful scan findings must NOT be erased!
        findings1 = db.query(Finding).filter(Finding.scan_id == scan_id_1).all()
        assert len(findings1) == 2
        assert {f.rule_id for f in findings1} == {"rule.one", "rule.two"}

        # Scan 2 reflects its own failure
        assert completed2.findings_count == 0
        run = db.query(ScanScannerRun).filter(
            ScanScannerRun.scan_id == scan_id_2,
            ScanScannerRun.scanner_name == "semgrep",
        ).first()
        assert run.status == "failed"
        assert run.findings_count == 0
        db.close()


def test_retry_replaces_findings_on_successful_retry_with_different_findings(repo_id):
    """A completed scan cannot be rerun; a subsequent scan isolates and records its own findings set."""
    db = TestingSessionLocal()
    scan1 = Scan(repository_id=repo_id, status=ScanStatus.QUEUED.value)
    db.add(scan1)
    db.commit()
    db.refresh(scan1)
    scan_id_1 = scan1.id
    db.close()

    clean = ScannerResult(tool="osv-scanner", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})
    clean_git = ScannerResult(tool="gitleaks", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})

    # Scan 1: findings A and B
    res1 = ScannerResult(
        tool="semgrep", status=ScannerExecutionStatus.SUCCESS, findings_count=2,
        raw_output={"results": [{"check_id": "rule.A", "path": "a.py"}, {"check_id": "rule.B", "path": "b.py"}]}
    )
    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="1" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=res1), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=True), \
         patch("app.scanners.osv.OSVScannerAdapter.scan", return_value=clean), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=True), \
         patch("app.scanners.gitleaks.GitleaksAdapter.scan", return_value=clean_git):
        db = TestingSessionLocal()
        completed1 = execute_scan_pipeline(scan_id_1, db)
        assert completed1.status == ScanStatus.COMPLETED.value
        assert completed1.findings_count == 2
        db.close()

    # Re-executing completed scan is rejected
    db = TestingSessionLocal()
    rerun_attempt = execute_scan_pipeline(scan_id_1, db)
    assert rerun_attempt.status == ScanStatus.COMPLETED.value
    assert rerun_attempt.findings_count == 2
    db.close()

    # Scan 2: finding C only
    db = TestingSessionLocal()
    scan2 = Scan(repository_id=repo_id, status=ScanStatus.QUEUED.value)
    db.add(scan2)
    db.commit()
    db.refresh(scan2)
    scan_id_2 = scan2.id
    db.close()

    res2 = ScannerResult(
        tool="semgrep", status=ScannerExecutionStatus.SUCCESS, findings_count=1,
        raw_output={"results": [{"check_id": "rule.C", "path": "c.py"}]}
    )
    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="2" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=res2), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=True), \
         patch("app.scanners.osv.OSVScannerAdapter.scan", return_value=clean), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=True), \
         patch("app.scanners.gitleaks.GitleaksAdapter.scan", return_value=clean_git):
        db = TestingSessionLocal()
        completed2 = execute_scan_pipeline(scan_id_2, db)
        findings2 = db.query(Finding).filter(Finding.scan_id == scan_id_2).all()
        assert len(findings2) == 1
        assert findings2[0].rule_id == "rule.C"
        assert completed2.findings_count == 1

        # Scan 1 findings remain intact
        findings1 = db.query(Finding).filter(Finding.scan_id == scan_id_1).all()
        assert len(findings1) == 2
        db.close()


def test_no_duplicate_findings_after_repeated_successful_retries(repo_id):
    """Re-running a completed scan does not execute again or accumulate duplicate rows."""
    db = TestingSessionLocal()
    scan = Scan(repository_id=repo_id, status=ScanStatus.QUEUED.value)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scan_id = scan.id
    db.close()

    clean = ScannerResult(tool="osv-scanner", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})
    clean_git = ScannerResult(tool="gitleaks", status=ScannerExecutionStatus.SUCCESS, findings_count=0, raw_output={"results": []})
    same_res = ScannerResult(
        tool="semgrep", status=ScannerExecutionStatus.SUCCESS, findings_count=1,
        raw_output={"results": [{"check_id": "rule.constant", "path": "app.py"}]}
    )

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value="0" * 40), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=same_res), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=True), \
         patch("app.scanners.osv.OSVScannerAdapter.scan", return_value=clean), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=True), \
         patch("app.scanners.gitleaks.GitleaksAdapter.scan", return_value=clean_git):
        db = TestingSessionLocal()
        completed = execute_scan_pipeline(scan_id, db)
        assert completed.findings_count == 1
        assert db.query(Finding).filter(Finding.scan_id == scan_id).count() == 1
        db.close()

    # Subsequent calls on the completed scan are rejected and findings remain exactly 1
    for _ in range(2):
        db = TestingSessionLocal()
        completed = execute_scan_pipeline(scan_id, db)
        assert completed.findings_count == 1
        assert db.query(Finding).filter(Finding.scan_id == scan_id).count() == 1
        db.close()


