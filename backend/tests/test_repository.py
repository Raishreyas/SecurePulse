"""Tests for repository registration (Phase 3)."""
import pytest
import httpx

from app.main import app
from app.models.repository import Repository
from tests.conftest import TestingSessionLocal


@pytest.mark.anyio
async def test_register_repository_success():
    """Registering a valid public GitHub repository returns HTTP 201."""
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.post(
            "/api/v1/repositories",
            json={"url": "https://github.com/octocat/Hello-World"},
        )
    assert response.status_code == 201
    data = response.json()
    assert data["owner"] == "octocat"
    assert data["name"] == "Hello-World"
    assert data["github_url"] == "https://github.com/octocat/Hello-World"
    assert "id" in data
    assert "created_at" in data


@pytest.mark.anyio
async def test_register_repository_persistence():
    """Verify that a registered repository is persisted in the database."""
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.post(
            "/api/v1/repositories",
            json={"url": "https://github.com/fastapi/fastapi"},
        )
    assert response.status_code == 201

    db = TestingSessionLocal()
    try:
        repo = db.query(Repository).filter(Repository.github_url == "https://github.com/fastapi/fastapi").first()
        assert repo is not None
        assert repo.owner == "fastapi"
        assert repo.name == "fastapi"
    finally:
        db.close()


@pytest.mark.anyio
async def test_register_repository_duplicate_rejected():
    """Registering the same repository twice returns HTTP 409 Conflict."""
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        first = await client.post(
            "/api/v1/repositories",
            json={"url": "https://github.com/torvalds/linux"},
        )
        assert first.status_code == 201

        second = await client.post(
            "/api/v1/repositories",
            json={"url": "https://github.com/torvalds/linux"},
        )
        assert second.status_code == 409
        assert "already registered" in second.json()["detail"].lower()


@pytest.mark.anyio
@pytest.mark.parametrize(
    "invalid_url",
    [
        "http://github.com/octocat/Hello-World",              # Plain HTTP rejected
        "https://gitlab.com/octocat/Hello-World",             # Non-GitHub host rejected
        "https://bitbucket.org/octocat/Hello-World",          # Non-GitHub host rejected
        "https://user:password@github.com/octocat/repo",      # Embedded credentials rejected
        "https://github.com:8443/octocat/Hello-World",        # Custom port rejected
        "https://github.com/octocat/Hello-World?tab=readme",  # Query params rejected
        "https://github.com/octocat/Hello-World#fragment",    # Fragment rejected
        "https://github.com/octocat",                         # Missing repo path
        "https://github.com/octocat/Hello-World/tree/main",   # Sub-path rejected
        "https://github.com/-invalid_user/Hello-World",       # Invalid username pattern
        "not-a-valid-url",                                    # Malformed URL
        "",                                                   # Empty string
    ],
)
async def test_register_repository_invalid_urls(invalid_url):
    """Malformed or unsupported repository URLs are rejected with HTTP 400."""
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.post(
            "/api/v1/repositories",
            json={"url": invalid_url},
        )
    assert response.status_code == 400


@pytest.mark.anyio
async def test_register_repository_accepts_github_url_field():
    """Verify schema accepts 'github_url' key as well as 'url'."""
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.post(
            "/api/v1/repositories",
            json={"github_url": "https://github.com/psf/requests"},
        )
    assert response.status_code == 201
    assert response.json()["name"] == "requests"
