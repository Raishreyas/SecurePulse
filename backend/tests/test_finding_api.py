"""API endpoint tests for scan findings retrieval."""
import pytest
from httpx import AsyncClient, ASGITransport

from app.main import app
from app.models.repository import Repository
from app.models.scan import Scan
from app.models.finding import Finding


@pytest.fixture
def seed_scan_with_findings(setup_test_database):
    from tests.conftest import TestingSessionLocal
    db = TestingSessionLocal()

    repo = Repository(owner="octocat", name="Hello-World", github_url="https://github.com/octocat/Hello-World")
    db.add(repo)
    db.commit()
    db.refresh(repo)

    scan = Scan(repository_id=repo.id, status="completed")
    empty_scan = Scan(repository_id=repo.id, status="completed")
    db.add_all([scan, empty_scan])
    db.commit()
    db.refresh(scan)
    db.refresh(empty_scan)

    f1 = Finding(
        scan_id=scan.id,
        scanner_name="semgrep",
        rule_id="rules.sec.sql",
        message="SQL injection risk",
        severity="high",
        confidence="high",
        file_path="src/db.py",
        start_line=12,
        start_col=5,
        end_line=12,
        end_col=40,
        code_snippet="cursor.execute(...)",
        cwe=["CWE-89"],
        references=["https://example.com/sql"],
    )
    f2 = Finding(
        scan_id=scan.id,
        scanner_name="semgrep",
        rule_id="rules.sec.xss",
        message="Cross-site scripting risk",
        severity="medium",
        confidence="medium",
        file_path="src/templates.py",
        start_line=45,
        start_col=8,
        end_line=45,
        end_col=50,
        cwe=["CWE-79"],
    )
    db.add_all([f1, f2])
    db.commit()

    scan_id = scan.id
    empty_scan_id = empty_scan.id
    db.close()
    return scan_id, empty_scan_id


@pytest.mark.anyio
async def test_get_findings_for_valid_scan(seed_scan_with_findings):
    scan_id, _ = seed_scan_with_findings
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get(f"/api/v1/scans/{scan_id}/findings")
        assert response.status_code == 200
        findings = response.json()
        assert len(findings) == 2
        assert findings[0]["rule_id"] == "rules.sec.sql"
        assert findings[0]["severity"] == "high"
        assert findings[0]["cwe"] == ["CWE-89"]
        assert findings[1]["rule_id"] == "rules.sec.xss"
        assert findings[1]["severity"] == "medium"


@pytest.mark.anyio
async def test_get_findings_clean_scan_returns_empty_list(seed_scan_with_findings):
    _, empty_scan_id = seed_scan_with_findings
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get(f"/api/v1/scans/{empty_scan_id}/findings")
        assert response.status_code == 200
        findings = response.json()
        assert findings == []


@pytest.mark.anyio
async def test_get_findings_unknown_scan_returns_404():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/api/v1/scans/999999/findings")
        assert response.status_code == 404
        assert "not found" in response.json()["detail"].lower()


@pytest.mark.anyio
async def test_get_findings_filter_by_severity(seed_scan_with_findings):
    scan_id, _ = seed_scan_with_findings
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # High severity filter
        resp_high = await client.get(f"/api/v1/scans/{scan_id}/findings?severity=high")
        assert resp_high.status_code == 200
        high_items = resp_high.json()
        assert len(high_items) == 1
        assert high_items[0]["rule_id"] == "rules.sec.sql"

        # Low severity filter (none match)
        resp_low = await client.get(f"/api/v1/scans/{scan_id}/findings?severity=low")
        assert resp_low.status_code == 200
        assert resp_low.json() == []


@pytest.mark.anyio
async def test_get_findings_pagination(seed_scan_with_findings):
    scan_id, _ = seed_scan_with_findings
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Limit 1, offset 0 -> item 1
        page1 = await client.get(f"/api/v1/scans/{scan_id}/findings?limit=1&offset=0")
        assert page1.status_code == 200
        items1 = page1.json()
        assert len(items1) == 1
        assert items1[0]["rule_id"] == "rules.sec.sql"

        # Limit 1, offset 1 -> item 2
        page2 = await client.get(f"/api/v1/scans/{scan_id}/findings?limit=1&offset=1")
        assert page2.status_code == 200
        items2 = page2.json()
        assert len(items2) == 1
        assert items2[0]["rule_id"] == "rules.sec.xss"

