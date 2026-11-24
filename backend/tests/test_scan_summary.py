"""Integration and API tests for scan summary endpoint (Phase 7E)."""
import pytest
from httpx import AsyncClient, ASGITransport

from app.main import app
from app.models.repository import Repository
from app.models.scan import Scan
from app.models.finding import Finding
from app.models.scan_scanner_run import ScanScannerRun
from app.schemas.scan import ScanStatus
from app.services.fingerprint_service import generate_finding_fingerprint
from tests.conftest import TestingSessionLocal


@pytest.fixture
def repo_id(setup_test_database):
    db = TestingSessionLocal()
    repo = Repository(owner="summary-test", name="repo", github_url="https://github.com/summary-test/repo")
    db.add(repo)
    db.commit()
    db.refresh(repo)
    rid = repo.id
    db.close()
    return rid


@pytest.mark.anyio
async def test_get_scan_summary_not_found(setup_test_database):
    """Unknown scan ID returns 404."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get("/api/v1/scans/999999/summary")
    assert resp.status_code == 404
    assert "not found" in resp.json()["detail"]


@pytest.mark.anyio
async def test_get_scan_summary_clean_scan(setup_test_database, repo_id):
    """Scan with zero findings returns risk score 0 and valid summary."""
    db = TestingSessionLocal()
    scan = Scan(repository_id=repo_id, status=ScanStatus.COMPLETED.value)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scan_id = scan.id

    # Add scanner runs
    run1 = ScanScannerRun(scan_id=scan_id, scanner_name="semgrep", status="success", findings_count=0)
    run2 = ScanScannerRun(scan_id=scan_id, scanner_name="osv-scanner", status="success", findings_count=0)
    db.add_all([run1, run2])
    db.commit()
    db.close()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get(f"/api/v1/scans/{scan_id}/summary")

    assert resp.status_code == 200
    data = resp.json()
    assert data["scan_id"] == scan_id
    assert data["status"] == "completed"
    assert data["raw_findings_count"] == 0
    assert data["unique_findings_count"] == 0
    assert data["risk_score"] == 0
    assert data["score_capped"] is False
    assert len(data["scanner_runs"]) == 2


@pytest.mark.anyio
async def test_get_scan_summary_with_deduplicated_findings(setup_test_database, repo_id):
    """Scan with duplicate cross-scanner findings correctly computes unique count and risk score."""
    db = TestingSessionLocal()
    scan = Scan(repository_id=repo_id, status=ScanStatus.COMPLETED.value)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    scan_id = scan.id

    fp_dup = generate_finding_fingerprint("src/secrets.py", "hardcoded-token", 12, 12)
    fp_unique = generate_finding_fingerprint("requirements.txt", "CVE-2022-1234", code_snippet="Dependency: urllib3@1.26.0 (pypi)")

    # 2 findings for the same secret from semgrep and gitleaks (Critical = 10)
    f1 = Finding(
        scan_id=scan_id,
        scanner_name="semgrep",
        rule_id="hardcoded-token",
        file_path="src/secrets.py",
        start_line=12,
        end_line=12,
        severity="critical",
        message="Hardcoded secret detected",
        fingerprint=fp_dup,
    )
    f2 = Finding(
        scan_id=scan_id,
        scanner_name="gitleaks",
        rule_id="hardcoded-token",
        file_path="src/secrets.py",
        start_line=12,
        end_line=12,
        severity="critical",
        message="Hardcoded secret detected",
        code_snippet="[REDACTED SECRET MATCH]",
        fingerprint=fp_dup,
    )
    # 1 distinct dependency finding (High = 7)
    f3 = Finding(
        scan_id=scan_id,
        scanner_name="osv-scanner",
        rule_id="CVE-2022-1234",
        file_path="requirements.txt",
        severity="high",
        message="Vulnerability in urllib3",
        code_snippet="Dependency: urllib3@1.26.0 (pypi)",
        fingerprint=fp_unique,
    )
    db.add_all([f1, f2, f3])
    db.commit()
    db.close()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get(f"/api/v1/scans/{scan_id}/summary")

    assert resp.status_code == 200
    data = resp.json()
    assert data["scan_id"] == scan_id
    assert data["raw_findings_count"] == 3
    assert data["unique_findings_count"] == 2
    # Critical (10) + High (7) = 17 (deduplicated secret counted once)
    assert data["risk_score"] == 17
    assert data["severity_breakdown"]["critical"] == 1
    assert data["severity_breakdown"]["high"] == 1
    assert data["severity_contributions"]["critical"] == 10
    assert data["severity_contributions"]["high"] == 7
    assert data["deduplication_stats"]["deduplication_ratio"] == pytest.approx(0.6667, rel=1e-3)
    assert data["deduplication_stats"]["scanner_raw_counts"] == {"semgrep": 1, "gitleaks": 1, "osv-scanner": 1}

