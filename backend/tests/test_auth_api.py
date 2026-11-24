"""Comprehensive tests for authentication API, route protection, and admin CLI (Phase 10C-3B.2)."""
import io
import pytest
import httpx
from datetime import timedelta

from app.main import app
from app.core.auth_deps import get_current_admin
from app.core.security import hash_password, create_access_token
from app.models.user import User
from app.models.repository import Repository
from app.models.scan import Scan
from app.cli.create_admin import create_admin_interactive, MIN_ADMIN_PASSWORD_LENGTH
from tests.conftest import TestingSessionLocal


@pytest.fixture
def disable_auth_override():
    """Fixture that removes the conftest get_current_admin override so real auth is tested."""
    original_override = app.dependency_overrides.pop(get_current_admin, None)
    yield
    if original_override is not None:
        app.dependency_overrides[get_current_admin] = original_override


@pytest.fixture
def seed_admin_user():
    """Seeds a known test admin in the isolated test database."""
    session = TestingSessionLocal()
    try:
        user = User(
            username="adminuser",
            hashed_password=hash_password("ValidPassword123!"),
            is_active=True,
        )
        session.add(user)
        session.commit()
        session.refresh(user)
        return user
    finally:
        session.close()


@pytest.fixture
def seed_inactive_user():
    """Seeds an inactive user in the isolated test database."""
    session = TestingSessionLocal()
    try:
        user = User(
            username="inactiveuser",
            hashed_password=hash_password("ValidPassword123!"),
            is_active=False,
        )
        session.add(user)
        session.commit()
        session.refresh(user)
        return user
    finally:
        session.close()


# ── Login Endpoint Tests ─────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_login_success(disable_auth_override, seed_admin_user):
    """Verify valid credentials return a signed JWT access token and token_type."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        res = await client.post(
            "/api/v1/auth/login",
            json={"username": "adminuser", "password": "ValidPassword123!"},
        )
        assert res.status_code == 200
        data = res.json()
        assert "access_token" in data
        assert data["token_type"] == "bearer"
        assert data["expires_in"] == 1800  # 30 minutes
        # Ensure no sensitive hash or password in response
        assert "password" not in data
        assert "hashed_password" not in data


@pytest.mark.asyncio
async def test_login_wrong_password_generic_401(disable_auth_override, seed_admin_user):
    """Verify wrong password returns generic 401 with WWW-Authenticate header."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        res = await client.post(
            "/api/v1/auth/login",
            json={"username": "adminuser", "password": "WrongPassword!"},
        )
        assert res.status_code == 401
        assert res.headers.get("www-authenticate") == "Bearer"
        assert res.json()["detail"] == "Invalid username or password"
        assert "access_token" not in res.json()


@pytest.mark.asyncio
async def test_login_unknown_username_generic_401(disable_auth_override):
    """Verify non-existent user returns the exact same generic 401 (preventing user enumeration)."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        res = await client.post(
            "/api/v1/auth/login",
            json={"username": "nonexistent_admin", "password": "ValidPassword123!"},
        )
        assert res.status_code == 401
        assert res.headers.get("www-authenticate") == "Bearer"
        assert res.json()["detail"] == "Invalid username or password"
        assert "access_token" not in res.json()


@pytest.mark.asyncio
async def test_login_unknown_username_invokes_dummy_argon2_verification(disable_auth_override):
    """Verify non-existent username triggers dummy Argon2id verification with precomputed hash."""
    from unittest.mock import patch
    from app.core.security import DUMMY_ARGON2ID_HASH, verify_password

    with patch("app.api.v1.auth.verify_password", wraps=verify_password) as mock_verify:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            res = await client.post(
                "/api/v1/auth/login",
                json={"username": "ghost_admin_user", "password": "SamplePassword123!"},
            )
            assert res.status_code == 401
            assert res.json()["detail"] == "Invalid username or password"
            assert "access_token" not in res.json()
            mock_verify.assert_called_once_with("SamplePassword123!", DUMMY_ARGON2ID_HASH)


@pytest.mark.asyncio
async def test_login_inactive_user_with_correct_password_returns_generic_401(disable_auth_override, seed_inactive_user):
    """Verify inactive user with correct password returns generic 401 and issues no JWT."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        res = await client.post(
            "/api/v1/auth/login",
            json={"username": "inactiveuser", "password": "ValidPassword123!"},
        )
        assert res.status_code == 401
        assert res.headers.get("www-authenticate") == "Bearer"
        assert res.json()["detail"] == "Invalid username or password"
        assert "access_token" not in res.json()


@pytest.mark.asyncio
async def test_login_inactive_user_with_wrong_password_returns_generic_401(disable_auth_override, seed_inactive_user):
    """Verify inactive user with incorrect password returns identical generic 401."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        res = await client.post(
            "/api/v1/auth/login",
            json={"username": "inactiveuser", "password": "WrongPassword!"},
        )
        assert res.status_code == 401
        assert res.headers.get("www-authenticate") == "Bearer"
        assert res.json()["detail"] == "Invalid username or password"
        assert "access_token" not in res.json()


@pytest.mark.asyncio
async def test_login_inactive_user_rejected(disable_auth_override, seed_inactive_user):
    """Verify inactive user cannot log in and receives the generic 401 error."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        res = await client.post(
            "/api/v1/auth/login",
            json={"username": "inactiveuser", "password": "ValidPassword123!"},
        )
        assert res.status_code == 401
        assert res.json()["detail"] == "Invalid username or password"
        assert "access_token" not in res.json()


@pytest.mark.asyncio
async def test_login_empty_credentials_rejected(disable_auth_override):
    """Verify empty username or password returns 422 or 401 safely."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        res1 = await client.post("/api/v1/auth/login", json={"username": "", "password": "pwd"})
        assert res1.status_code in (400, 401, 422)

        res2 = await client.post("/api/v1/auth/login", json={"username": "admin", "password": ""})
        assert res2.status_code in (400, 401, 422)


# ── Current User Profile (/auth/me) Tests ────────────────────────────────────

@pytest.mark.asyncio
async def test_get_current_user_profile_success(disable_auth_override, seed_admin_user):
    """Verify /auth/me returns the authenticated user's profile with valid token."""
    token = create_access_token(subject=str(seed_admin_user.id))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        res = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["id"] == seed_admin_user.id
        assert data["username"] == "adminuser"
        assert data["is_active"] is True
        assert "created_at" in data
        assert "hashed_password" not in data


@pytest.mark.asyncio
async def test_get_current_user_profile_missing_token(disable_auth_override):
    """Verify /auth/me returns 401 when Authorization header is missing."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        res = await client.get("/api/v1/auth/me")
        assert res.status_code == 401
        assert res.headers.get("www-authenticate") == "Bearer"


@pytest.mark.asyncio
async def test_get_current_user_profile_expired_token(disable_auth_override, seed_admin_user):
    """Verify /auth/me returns 401 when token has expired."""
    expired_token = create_access_token(subject=str(seed_admin_user.id), expires_delta=timedelta(seconds=-10))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        res = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {expired_token}"},
        )
        assert res.status_code == 401


@pytest.mark.asyncio
async def test_get_current_user_profile_nonexistent_user(disable_auth_override):
    """Verify /auth/me returns 401 if user ID in token does not exist in database."""
    token = create_access_token(subject="999999")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        res = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert res.status_code == 401


@pytest.mark.asyncio
async def test_get_current_user_profile_inactive_user(disable_auth_override, seed_inactive_user):
    """Verify /auth/me returns 401 if user is inactive."""
    token = create_access_token(subject=str(seed_inactive_user.id))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        res = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert res.status_code == 401
        assert res.json()["detail"] == "User account is inactive."


# ── Route Protection Audit Tests ─────────────────────────────────────────────

@pytest.mark.asyncio
async def test_unauthenticated_requests_rejected_on_all_sensitive_routes(disable_auth_override):
    """Verify all repository, scan, finding, and summary routes reject unauthenticated requests with 401."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Repositories
        r_repo_list = await client.get("/api/v1/repositories")
        assert r_repo_list.status_code == 401

        r_repo_create = await client.post("/api/v1/repositories", json={"url": "https://github.com/org/repo"})
        assert r_repo_create.status_code == 401

        r_repo_detail = await client.get("/api/v1/repositories/1")
        assert r_repo_detail.status_code == 401

        r_repo_scan_create = await client.post("/api/v1/repositories/1/scans")
        assert r_repo_scan_create.status_code == 401

        r_repo_scans = await client.get("/api/v1/repositories/1/scans")
        assert r_repo_scans.status_code == 401

        # Scans
        r_scans_list = await client.get("/api/v1/scans")
        assert r_scans_list.status_code == 401

        r_scan_detail = await client.get("/api/v1/scans/1")
        assert r_scan_detail.status_code == 401

        r_scan_findings = await client.get("/api/v1/scans/1/findings")
        assert r_scan_findings.status_code == 401

        r_scan_summary = await client.get("/api/v1/scans/1/summary")
        assert r_scan_summary.status_code == 401


@pytest.mark.asyncio
async def test_public_routes_remain_accessible_without_auth(disable_auth_override):
    """Verify /health and /auth/login remain accessible without an Authorization header."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_health = await client.get("/api/v1/health")
        assert r_health.status_code == 200

        # Login endpoint accepts unauthenticated requests (and validates credentials)
        r_login = await client.post("/api/v1/auth/login", json={"username": "any", "password": "any"})
        assert r_login.status_code == 401  # Rejected due to bad credentials, not missing auth token


@pytest.mark.asyncio
async def test_authenticated_requests_succeed_on_protected_routes(disable_auth_override, seed_admin_user):
    """Verify providing a valid Bearer token permits access to protected endpoints."""
    token = create_access_token(subject=str(seed_admin_user.id))
    headers = {"Authorization": f"Bearer {token}"}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Repositories listing succeeds
        r_repos = await client.get("/api/v1/repositories", headers=headers)
        assert r_repos.status_code == 200

        # Scans listing succeeds
        r_scans = await client.get("/api/v1/scans", headers=headers)
        assert r_scans.status_code == 200


# ── Administrator Provisioning CLI Tests ─────────────────────────────────────

def test_cli_admin_creation_success():
    """Verify CLI successfully creates an administrator with valid inputs."""
    inputs = iter(["clisuperadmin"])
    passwords = iter(["StrongPassword123!", "StrongPassword123!"])
    outputs = []

    res = create_admin_interactive(
        input_func=lambda _: next(inputs),
        getpass_func=lambda _: next(passwords),
        session_factory=TestingSessionLocal,
        out_func=lambda msg: outputs.append(msg),
    )
    assert res == 0
    assert any("created successfully" in m for m in outputs)
    # Ensure password or hash is not printed
    assert not any("StrongPassword123!" in m for m in outputs)

    # Verify user exists in database with Argon2id hash
    session = TestingSessionLocal()
    try:
        user = session.query(User).filter(User.username == "clisuperadmin").first()
        assert user is not None
        assert user.is_active is True
        assert user.hashed_password.startswith("$argon2id$")
        assert user.hashed_password != "StrongPassword123!"
    finally:
        session.close()


def test_cli_password_mismatch():
    """Verify CLI rejects mismatched password confirmations."""
    inputs = iter(["mismatchuser"])
    passwords = iter(["StrongPassword123!", "DifferentPassword123!"])
    outputs = []

    res = create_admin_interactive(
        input_func=lambda _: next(inputs),
        getpass_func=lambda _: next(passwords),
        session_factory=TestingSessionLocal,
        out_func=lambda msg: outputs.append(msg),
    )
    assert res == 1
    assert any("Passwords do not match" in m for m in outputs)


def test_cli_password_too_short():
    """Verify CLI enforces minimum 12 character password length."""
    inputs = iter(["shortpwduser"])
    passwords = iter(["Short1!", "Short1!"])
    outputs = []

    res = create_admin_interactive(
        input_func=lambda _: next(inputs),
        getpass_func=lambda _: next(passwords),
        session_factory=TestingSessionLocal,
        out_func=lambda msg: outputs.append(msg),
    )
    assert res == 1
    assert any("at least 12 characters" in m for m in outputs)


def test_cli_duplicate_username_rejected():
    """Verify CLI rejects creating an admin when the username is already registered."""
    # First creation
    create_admin_interactive(
        input_func=lambda _: "uniqueadmin",
        getpass_func=lambda _: "StrongPassword123!",
        session_factory=TestingSessionLocal,
        out_func=lambda _: None,
    )

    # Second creation with identical username
    outputs = []
    res = create_admin_interactive(
        input_func=lambda _: "uniqueadmin",
        getpass_func=lambda _: "StrongPassword123!",
        session_factory=TestingSessionLocal,
        out_func=lambda msg: outputs.append(msg),
    )
    assert res == 1
    assert any("already exists" in m for m in outputs)


def test_cli_empty_username_rejected():
    """Verify CLI rejects empty username."""
    outputs = []
    res = create_admin_interactive(
        input_func=lambda _: "   ",
        getpass_func=lambda _: "StrongPassword123!",
        session_factory=TestingSessionLocal,
        out_func=lambda msg: outputs.append(msg),
    )
    assert res == 1
    assert any("Username cannot be empty" in m for m in outputs)

