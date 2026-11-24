"""Unit and integration tests for findings persistence service."""
import pytest
from sqlalchemy.orm import Session

from app.models.repository import Repository
from app.models.scan import Scan
from app.models.finding import Finding
from app.scanners.base import ScannerResult, ScannerExecutionStatus
from app.services.finding_service import persist_scan_findings, FindingPersistenceError


@pytest.fixture
def sample_repo(setup_test_database):
    from tests.conftest import TestingSessionLocal
    db = TestingSessionLocal()
    repo = Repository(owner="octocat", name="Hello-World", github_url="https://github.com/octocat/Hello-World")
    db.add(repo)
    db.commit()
    db.refresh(repo)
    db.close()
    return repo


@pytest.fixture
def sample_scan(sample_repo):
    from tests.conftest import TestingSessionLocal
    db = TestingSessionLocal()
    scan = Scan(repository_id=sample_repo.id, status="completed")
    db.add(scan)
    db.commit()
    db.refresh(scan)
    db.close()
    return scan


def test_persist_scan_findings_success(sample_scan):
    from tests.conftest import TestingSessionLocal
    db = TestingSessionLocal()

    scanner_result = ScannerResult(
        tool="semgrep",
        status=ScannerExecutionStatus.SUCCESS,
        findings_count=1,
        raw_output={
            "results": [
                {
                    "check_id": "python.lang.security.deserialization",
                    "path": "app/worker.py",
                    "start": {"line": 10, "col": 1},
                    "end": {"line": 10, "col": 20},
                    "extra": {
                        "message": "Unsafe pickle load detected.",
                        "severity": "ERROR",
                        "metadata": {"cwe": ["CWE-502"]},
                        "lines": "pickle.loads(payload)",
                    },
                }
            ]
        },
    )

    findings = persist_scan_findings(db=db, scan_id=sample_scan.id, scanner_result=scanner_result)
    assert len(findings) == 1
    assert findings[0].id is not None
    assert findings[0].scan_id == sample_scan.id
    assert findings[0].severity == "high"
    assert findings[0].cwe == ["CWE-502"]

    # Verify query directly from database
    stored = db.query(Finding).filter(Finding.scan_id == sample_scan.id).all()
    assert len(stored) == 1
    assert stored[0].rule_id == "python.lang.security.deserialization"
    db.close()


def test_persist_scan_findings_nonexistent_scan():
    from tests.conftest import TestingSessionLocal
    db = TestingSessionLocal()

    scanner_result = ScannerResult(
        tool="semgrep",
        status=ScannerExecutionStatus.SUCCESS,
        raw_output={"results": []},
    )

    with pytest.raises(FindingPersistenceError, match="does not exist"):
        persist_scan_findings(db=db, scan_id=999999, scanner_result=scanner_result)
    db.close()


def test_persist_scan_findings_unsuccessful_scanner_status_rejected(sample_scan):
    from tests.conftest import TestingSessionLocal
    db = TestingSessionLocal()

    for invalid_status in [
        ScannerExecutionStatus.FAILED,
        ScannerExecutionStatus.UNAVAILABLE,
        ScannerExecutionStatus.TIMEOUT,
    ]:
        result = ScannerResult(
            tool="semgrep",
            status=invalid_status,
            raw_output={"results": []},
        )
        with pytest.raises(FindingPersistenceError, match="scanner execution status is"):
            persist_scan_findings(db=db, scan_id=sample_scan.id, scanner_result=result)

    # Verify no finding records were persisted
    count = db.query(Finding).filter(Finding.scan_id == sample_scan.id).count()
    assert count == 0
    db.close()


def test_persist_scan_findings_idempotent_duplicate_replacement(sample_scan):
    from tests.conftest import TestingSessionLocal
    db = TestingSessionLocal()

    result_run_1 = ScannerResult(
        tool="semgrep",
        status=ScannerExecutionStatus.SUCCESS,
        findings_count=1,
        raw_output={
            "results": [
                {
                    "check_id": "rule.first_run",
                    "path": "main.py",
                    "extra": {"message": "Finding 1", "severity": "WARNING"},
                }
            ]
        },
    )

    result_run_2 = ScannerResult(
        tool="semgrep",
        status=ScannerExecutionStatus.SUCCESS,
        findings_count=1,
        raw_output={
            "results": [
                {
                    "check_id": "rule.second_run",
                    "path": "main.py",
                    "extra": {"message": "Finding 2", "severity": "ERROR"},
                }
            ]
        },
    )

    # First run
    persist_scan_findings(db=db, scan_id=sample_scan.id, scanner_result=result_run_1)
    stored = db.query(Finding).filter(Finding.scan_id == sample_scan.id).all()
    assert len(stored) == 1
    assert stored[0].rule_id == "rule.first_run"

    # Second run on same scan replaces previous findings idempotently without duplicates
    persist_scan_findings(db=db, scan_id=sample_scan.id, scanner_result=result_run_2)
    stored_after = db.query(Finding).filter(Finding.scan_id == sample_scan.id).all()
    assert len(stored_after) == 1
    assert stored_after[0].rule_id == "rule.second_run"
    assert stored_after[0].severity == "high"
    db.close()


def test_persist_scan_findings_isolated_across_scans(sample_repo):
    from tests.conftest import TestingSessionLocal
    db = TestingSessionLocal()

    scan1 = Scan(repository_id=sample_repo.id, status="completed")
    scan2 = Scan(repository_id=sample_repo.id, status="completed")
    db.add_all([scan1, scan2])
    db.commit()
    db.refresh(scan1)
    db.refresh(scan2)

    result1 = ScannerResult(
        tool="semgrep",
        status=ScannerExecutionStatus.SUCCESS,
        raw_output={"results": [{"check_id": "scan1.rule", "path": "a.py"}]},
    )
    result2 = ScannerResult(
        tool="semgrep",
        status=ScannerExecutionStatus.SUCCESS,
        raw_output={"results": [{"check_id": "scan2.rule", "path": "b.py"}]},
    )

    persist_scan_findings(db=db, scan_id=scan1.id, scanner_result=result1)
    persist_scan_findings(db=db, scan_id=scan2.id, scanner_result=result2)

    scan1_findings = db.query(Finding).filter(Finding.scan_id == scan1.id).all()
    scan2_findings = db.query(Finding).filter(Finding.scan_id == scan2.id).all()

    assert len(scan1_findings) == 1
    assert scan1_findings[0].rule_id == "scan1.rule"
    assert len(scan2_findings) == 1
    assert scan2_findings[0].rule_id == "scan2.rule"
    db.close()


def test_persist_scan_findings_osv_success(sample_scan):
    from tests.conftest import TestingSessionLocal
    db = TestingSessionLocal()

    osv_result = ScannerResult(
        tool="osv-scanner",
        status=ScannerExecutionStatus.SUCCESS,
        findings_count=1,
        raw_output={
            "results": [
                {
                    "source": {"path": "package-lock.json"},
                    "packages": [
                        {
                            "package": {"name": "lodash", "version": "4.17.15"},
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-p6mc-m468-83gw",
                                    "summary": "Prototype Pollution",
                                    "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-1321"]},
                                }
                            ],
                        }
                    ],
                }
            ]
        },
    )

    findings = persist_scan_findings(
        db=db, scan_id=sample_scan.id, scanner_result=osv_result, scanner_name="osv-scanner"
    )
    assert len(findings) == 1
    assert findings[0].scanner_name == "osv-scanner"
    assert findings[0].rule_id == "GHSA-P6MC-M468-83GW"
    assert findings[0].cwe == ["CWE-1321"]
    db.close()


def test_persist_scan_findings_gitleaks_success_redacts_secrets(sample_scan):
    from tests.conftest import TestingSessionLocal
    db = TestingSessionLocal()

    dummy_secret = "ghp_PERSISTENCE_TEST_SECRET_99999"
    gitleaks_result = ScannerResult(
        tool="gitleaks",
        status=ScannerExecutionStatus.SUCCESS,
        findings_count=1,
        raw_output={
            "results": [
                {
                    "RuleID": "generic-api-key",
                    "Description": f"Secret key {dummy_secret}",
                    "Secret": dummy_secret,
                    "Match": f"api_key = '{dummy_secret}'",
                    "File": "config.py",
                    "StartLine": 5,
                    "EndLine": 5,
                }
            ]
        },
    )

    findings = persist_scan_findings(
        db=db, scan_id=sample_scan.id, scanner_result=gitleaks_result, scanner_name="gitleaks"
    )
    assert len(findings) == 1
    f = findings[0]
    assert f.scanner_name == "gitleaks"
    assert f.rule_id == "generic-api-key"
    assert dummy_secret not in f.message
    assert dummy_secret not in f.description
    assert dummy_secret not in f.code_snippet
    db.close()


def test_persist_scan_findings_multi_scanner_isolation(sample_scan):
    """Ensure persisting findings for one scanner does NOT remove findings from another scanner."""
    from tests.conftest import TestingSessionLocal
    db = TestingSessionLocal()

    semgrep_result = ScannerResult(
        tool="semgrep",
        status=ScannerExecutionStatus.SUCCESS,
        raw_output={"results": [{"check_id": "semgrep.rule", "path": "app.py"}]},
    )
    gitleaks_result = ScannerResult(
        tool="gitleaks",
        status=ScannerExecutionStatus.SUCCESS,
        raw_output={"results": [{"RuleID": "generic-api-key", "File": "secret.txt"}]},
    )

    persist_scan_findings(db=db, scan_id=sample_scan.id, scanner_result=semgrep_result, scanner_name="semgrep")
    persist_scan_findings(db=db, scan_id=sample_scan.id, scanner_result=gitleaks_result, scanner_name="gitleaks")

    all_findings = db.query(Finding).filter(Finding.scan_id == sample_scan.id).all()
    assert len(all_findings) == 2
    scanners = {f.scanner_name for f in all_findings}
    assert scanners == {"semgrep", "gitleaks"}
    db.close()


def test_persist_scan_findings_commit_false_rollback(sample_scan):
    """Verify that commit=False allows rollback without leaving partial writes."""
    from tests.conftest import TestingSessionLocal
    db = TestingSessionLocal()

    semgrep_result = ScannerResult(
        tool="semgrep",
        status=ScannerExecutionStatus.SUCCESS,
        raw_output={"results": [{"check_id": "test.rule", "path": "file.py"}]},
    )

    persist_scan_findings(
        db=db, scan_id=sample_scan.id, scanner_result=semgrep_result, scanner_name="semgrep", commit=False
    )
    # Rollback before committing
    db.rollback()

    count = db.query(Finding).filter(Finding.scan_id == sample_scan.id).count()
    assert count == 0
    db.close()


def test_persist_scan_findings_semgrep_workspace_normalization(sample_scan):
    """Verify Semgrep findings persist with normalized relative paths and sanitized snippets."""
    from tests.conftest import TestingSessionLocal
    db = TestingSessionLocal()

    workspace = "C:\\Users\\test\\AppData\\Local\\Temp\\securepulse_scans\\scan_abc"
    semgrep_result = ScannerResult(
        tool="semgrep",
        status=ScannerExecutionStatus.SUCCESS,
        raw_output={
            "results": [
                {
                    "check_id": "python.lang.security.eval",
                    "path": f"{workspace}\\vulnerable.py",
                    "extra": {
                        "message": "Eval detected.",
                        "severity": "WARNING",
                        "lines": "requires login",
                    },
                }
            ]
        },
    )

    findings = persist_scan_findings(
        db=db,
        scan_id=sample_scan.id,
        scanner_result=semgrep_result,
        scanner_name="semgrep",
        workspace_root=workspace,
    )

    assert len(findings) == 1
    f = findings[0]
    # Path must be strictly relative, without workspace prefix
    assert f.file_path == "vulnerable.py"
    # Placeholder snippet 'requires login' must be None
    assert f.code_snippet is None
    db.close()


