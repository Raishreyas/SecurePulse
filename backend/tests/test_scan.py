"""Tests for scan lifecycle and safe workspace (Phase 4)."""
import os
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest
import httpx

from app.main import app
from app.models.repository import Repository
from app.models.scan import Scan
from app.schemas.scan import ScanStatus
from app.services.workspace import (
    safe_scan_workspace,
    validate_safe_path,
    check_workspace_bounds,
    cleanup_directory,
    get_workspace_usage,
    kill_process_tree,
    purge_symlinks_from_workspace,
    strip_bom_from_workspace,
)
from app.services.snapshot import retrieve_repository_snapshot, SnapshotRetrievalError
from app.services.scan_service import execute_scan_pipeline
from tests.conftest import TestingSessionLocal


# Helper to insert a sample repository in the test DB
def create_sample_repo(name: str = "sample-repo") -> int:
    db = TestingSessionLocal()
    try:
        repo = Repository(
            owner="testowner",
            name=name,
            github_url=f"https://github.com/testowner/{name}",
        )
        db.add(repo)
        db.commit()
        db.refresh(repo)
        return repo.id
    finally:
        db.close()


# ==============================================================================
# Workspace Safety & Cleanup Tests
# ==============================================================================

def test_safe_scan_workspace_lifecycle_and_cleanup():
    """Verify safe workspace directory is created and reliably deleted on exit."""
    created_path = None
    with safe_scan_workspace() as ws:
        created_path = ws
        assert ws.exists()
        assert ws.is_dir()
        # Verify internal naming contains scan_ prefix and random hex
        assert ws.name.startswith("scan_")

    # Workspace must be deleted after exiting context
    assert not created_path.exists()


def test_safe_scan_workspace_cleanup_on_exception():
    """Verify safe workspace is cleaned up even when an exception is raised."""
    created_path = None
    try:
        with safe_scan_workspace() as ws:
            created_path = ws
            assert ws.exists()
            raise RuntimeError("Simulated failure inside workspace context")
    except RuntimeError:
        pass

    assert created_path is not None
    assert not created_path.exists()


def test_validate_safe_path_detects_traversal(tmp_path: Path):
    """Verify that path traversal attempts outside the workspace are blocked."""
    base = tmp_path / "workspace"
    base.mkdir()
    inside_file = base / "safe_file.txt"
    inside_file.write_text("safe")

    # Inside path must succeed
    validated = validate_safe_path(base, inside_file)
    assert validated == inside_file.resolve()

    # Outside traversal path must raise ValueError
    outside_file = tmp_path / "outside.txt"
    outside_file.write_text("evil")
    with pytest.raises(ValueError, match="Path traversal detected"):
        validate_safe_path(base, outside_file)


def test_check_workspace_bounds(tmp_path: Path):
    """Verify safety limits on total size and file count."""
    ws = tmp_path / "ws_bounds"
    ws.mkdir()

    # Create 3 small files
    for i in range(3):
        (ws / f"file_{i}.txt").write_text("hello")

    size, count = check_workspace_bounds(ws, max_bytes=1000, max_files=10)
    assert count == 3
    assert size == 15

    # Exceed file count limit
    with pytest.raises(ValueError, match="exceeds limit of 2 files"):
        check_workspace_bounds(ws, max_bytes=1000, max_files=2)

    # Exceed size limit
    with pytest.raises(ValueError, match="exceeds safety limit"):
        check_workspace_bounds(ws, max_bytes=10, max_files=10)


def test_get_workspace_usage_nonexistent():
    """Verify get_workspace_usage returns (0, 0) for nonexistent paths."""
    size, count = get_workspace_usage(Path("D:/nonexistent_workspace_path_12345"))
    assert size == 0
    assert count == 0


def test_kill_process_tree():
    """Verify kill_process_tree terminates a running subprocess cleanly."""
    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        shell=False,
    )
    assert proc.poll() is None  # Running
    kill_process_tree(proc)
    assert proc.poll() is not None  # Terminated


# ==============================================================================
# Active Resource Bounding During Git Retrieval Tests
# ==============================================================================

def test_retrieve_snapshot_timeout_enforced(tmp_path: Path):
    """Verify retrieval terminates and cleans up workspace when timeout expires."""
    target_ws = tmp_path / "timeout_ws"
    target_ws.mkdir()

    # Simulate a slow subprocess by running sleep
    dummy_proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(10)"],
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    with patch("app.services.snapshot.subprocess.Popen", return_value=dummy_proc):
        with pytest.raises(SnapshotRetrievalError, match="timed out after 0.05 seconds"):
            retrieve_repository_snapshot(
                canonical_url="https://github.com/octocat/Hello-World",
                target_workspace=target_ws,
                timeout_seconds=0.05,
                poll_interval=0.02,
            )

    # Dummy process must have been terminated
    assert dummy_proc.poll() is not None
    # Target workspace must be cleaned up after failure
    assert not target_ws.exists()


def test_retrieve_snapshot_size_limit_enforced_mid_clone(tmp_path: Path):
    """Verify retrieval terminates subprocess immediately if workspace size exceeds limit during clone."""
    target_ws = tmp_path / "size_limit_ws"
    target_ws.mkdir()

    dummy_proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(10)"],
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    # Mock get_workspace_usage to simulate disk consumption exceeding 100 bytes
    with patch("app.services.snapshot.subprocess.Popen", return_value=dummy_proc), \
         patch("app.services.snapshot.get_workspace_usage", return_value=(500, 5)):
        with pytest.raises(SnapshotRetrievalError, match="exceeded safety limit"):
            retrieve_repository_snapshot(
                canonical_url="https://github.com/octocat/Hello-World",
                target_workspace=target_ws,
                max_bytes=100,
                poll_interval=0.02,
            )

    # Subprocess must have been terminated
    assert dummy_proc.poll() is not None
    # Target workspace must be cleaned up after failure
    assert not target_ws.exists()


def test_retrieve_snapshot_file_count_limit_enforced_mid_clone(tmp_path: Path):
    """Verify retrieval terminates subprocess immediately if file count exceeds limit during clone."""
    target_ws = tmp_path / "file_limit_ws"
    target_ws.mkdir()

    dummy_proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(10)"],
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    # Mock get_workspace_usage to simulate file count exceeding 5 files
    with patch("app.services.snapshot.subprocess.Popen", return_value=dummy_proc), \
         patch("app.services.snapshot.get_workspace_usage", return_value=(100, 20)):
        with pytest.raises(SnapshotRetrievalError, match="exceeded limit of 5 files"):
            retrieve_repository_snapshot(
                canonical_url="https://github.com/octocat/Hello-World",
                target_workspace=target_ws,
                max_files=5,
                poll_interval=0.02,
            )

    # Subprocess must have been terminated
    assert dummy_proc.poll() is not None
    # Target workspace must be cleaned up after failure
    assert not target_ws.exists()


def test_retrieve_snapshot_clone_cmd_hardened_flags(tmp_path: Path):
    """Verify Git clone command contains symlink disabling, protocol restrictions, and no-submodules."""
    target_ws = tmp_path / "hardened_ws"
    target_ws.mkdir()

    captured_cmd = None
    captured_kwargs = None

    class MockGitCloneProc:
        def __init__(self, cmd, **kwargs):
            nonlocal captured_cmd, captured_kwargs
            captured_cmd = cmd
            captured_kwargs = kwargs
            self.returncode = 0
            self.pid = 12345

        def poll(self):
            return 0

        def communicate(self):
            return ("", "")

    mock_sha_res = MagicMock(returncode=0, stdout="0123456789abcdef0123456789abcdef01234567\n")

    with patch("app.services.snapshot.subprocess.Popen", side_effect=MockGitCloneProc), \
         patch("app.services.snapshot.subprocess.run", return_value=mock_sha_res):
        sha = retrieve_repository_snapshot(
            canonical_url="https://github.com/octocat/Hello-World",
            target_workspace=target_ws,
        )

    assert sha == "0123456789abcdef0123456789abcdef01234567"
    assert captured_cmd is not None
    assert captured_cmd[0] == "git"

    # Verify core.symlinks=false is passed as a Git config parameter
    assert "-c" in captured_cmd
    c_indices = [i for i, val in enumerate(captured_cmd) if val == "-c"]
    configs = [captured_cmd[i + 1] for i in c_indices]
    assert "core.symlinks=false" in configs
    assert "protocol.file.allow=never" in configs

    # Verify submodule recursion is explicitly disabled
    assert "--no-recurse-submodules" in captured_cmd

    # Verify subprocess safety guarantees
    assert captured_kwargs["shell"] is False
    assert captured_kwargs["env"]["GIT_TERMINAL_PROMPT"] == "0"


def test_purge_symlinks_from_workspace(tmp_path: Path):
    """Verify purge_symlinks_from_workspace unlinks symlinks and preserves regular files."""
    ws = tmp_path / "purge_ws"
    ws.mkdir()

    regular_file = ws / "normal.txt"
    regular_file.write_text("safe content")

    sub_dir = ws / "sub"
    sub_dir.mkdir()
    sub_file = sub_dir / "nested.txt"
    sub_file.write_text("nested content")

    symlink_created = False
    try:
        symlink_file = ws / "sym_link.txt"
        symlink_file.symlink_to(regular_file)
        symlink_created = True
    except (OSError, NotImplementedError):
        # Symlink creation may be restricted on some Windows environments without dev privileges
        pass

    purged = purge_symlinks_from_workspace(ws)

    assert regular_file.exists()
    assert regular_file.read_text() == "safe content"
    assert sub_file.exists()

    if symlink_created:
        assert purged >= 1
        assert not os.path.islink(symlink_file)


def test_cleanup_directory_does_not_follow_symlinks(tmp_path: Path):
    """Verify cleanup_directory deletes workspace symlinks without deleting or modifying external targets."""
    outside_file = tmp_path / "outside_data.txt"
    outside_file.write_text("critical external host file")

    ws = tmp_path / "ws_to_clean"
    ws.mkdir()
    internal_file = ws / "inside.txt"
    internal_file.write_text("delete me")

    try:
        link_to_outside = ws / "link_outside.txt"
        link_to_outside.symlink_to(outside_file)
    except (OSError, NotImplementedError):
        pass

    cleanup_directory(ws)

    # Workspace directory must be deleted
    assert not ws.exists()
    # External target must remain completely intact
    assert outside_file.exists()
    assert outside_file.read_text() == "critical external host file"


def test_strip_bom_from_workspace_ignores_symlinks(tmp_path: Path):
    """Verify strip_bom_from_workspace never writes to or alters symlink targets."""
    outside_file = tmp_path / "outside_bom.txt"
    outside_file.write_bytes(b"\xef\xbb\xbfheader")

    ws = tmp_path / "ws_bom"
    ws.mkdir()
    internal_bom = ws / "internal_bom.txt"
    internal_bom.write_bytes(b"\xef\xbb\xbfcontent")

    try:
        link = ws / "bom_link.txt"
        link.symlink_to(outside_file)
    except (OSError, NotImplementedError):
        pass

    modified_count = strip_bom_from_workspace(ws)

    # Internal file must have BOM stripped
    assert internal_bom.read_bytes() == b"content"
    assert modified_count >= 1

    # Outside file must NOT have been modified via symlink
    assert outside_file.read_bytes() == b"\xef\xbb\xbfheader"


# ==============================================================================
# Scan API & Lifecycle Tests
# ==============================================================================

@pytest.mark.anyio
async def test_create_scan_queued():
    """Requesting a scan with trigger_immediately=False creates it in QUEUED status."""
    repo_id = create_sample_repo("queued-repo")

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.post(
            f"/api/v1/repositories/{repo_id}/scans",
            json={"trigger_immediately": False},
        )

    assert response.status_code == 201
    data = response.json()
    assert data["repository_id"] == repo_id
    assert data["status"] == ScanStatus.QUEUED.value
    assert data["commit_sha"] is None
    assert "id" in data


@pytest.mark.anyio
async def test_create_scan_invalid_repository_404():
    """Requesting a scan for a non-existent repository returns 404 Not Found."""
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.post(
            "/api/v1/repositories/99999/scans",
            json={"trigger_immediately": False},
        )

    assert response.status_code == 404
    assert "not found" in response.json()["detail"].lower()


@pytest.mark.anyio
async def test_get_scan_by_id():
    """Retrieve scan status and metadata via GET /api/v1/scans/{id}."""
    repo_id = create_sample_repo("fetch-scan-repo")

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        # Create scan
        create_resp = await client.post(
            f"/api/v1/repositories/{repo_id}/scans",
            json={"trigger_immediately": False},
        )
        scan_id = create_resp.json()["id"]

        # Fetch scan
        get_resp = await client.get(f"/api/v1/scans/{scan_id}")
        assert get_resp.status_code == 200
        assert get_resp.json()["id"] == scan_id
        assert get_resp.json()["repository_id"] == repo_id

        # Fetch invalid scan
        not_found = await client.get("/api/v1/scans/99999")
        assert not_found.status_code == 404


@pytest.mark.anyio
async def test_list_scans_and_filter():
    """List scans globally and by repository."""
    repo_id = create_sample_repo("list-scan-repo")

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        # Create 2 scans for this repository
        await client.post(f"/api/v1/repositories/{repo_id}/scans", json={"trigger_immediately": False})
        await client.post(f"/api/v1/repositories/{repo_id}/scans", json={"trigger_immediately": False})

        # List scans for repo
        repo_scans = await client.get(f"/api/v1/repositories/{repo_id}/scans")
        assert repo_scans.status_code == 200
        assert len(repo_scans.json()) == 2

        # List all scans
        all_scans = await client.get("/api/v1/scans")
        assert all_scans.status_code == 200
        assert len(all_scans.json()) >= 2


@pytest.mark.anyio
async def test_scan_pipeline_success():
    """Verify scan pipeline execution lifecycle to COMPLETED status."""
    repo_id = create_sample_repo("success-pipeline-repo")
    fake_sha = "e4d909c290d0fb1ca068ffaddf22cbd0addf411e"

    db = TestingSessionLocal()
    try:
        scan = Scan(repository_id=repo_id, status=ScanStatus.QUEUED.value)
        db.add(scan)
        db.commit()
        db.refresh(scan)
        scan_id = scan.id
    finally:
        db.close()

    from app.scanners.base import ScannerResult, ScannerExecutionStatus

    clean_result = ScannerResult(
        tool="semgrep",
        status=ScannerExecutionStatus.SUCCESS,
        findings_count=0,
        raw_output={"results": []},
    )
    clean_osv = ScannerResult(
        tool="osv-scanner",
        status=ScannerExecutionStatus.SUCCESS,
        findings_count=0,
        raw_output={"results": []},
    )
    clean_gitleaks = ScannerResult(
        tool="gitleaks",
        status=ScannerExecutionStatus.SUCCESS,
        findings_count=0,
        raw_output={"results": []},
    )

    with patch("app.services.scan_service.retrieve_repository_snapshot", return_value=fake_sha), \
         patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=True), \
         patch("app.scanners.semgrep.SemgrepAdapter.scan", return_value=clean_result), \
         patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=True), \
         patch("app.scanners.osv.OSVScannerAdapter.scan", return_value=clean_osv), \
         patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=True), \
         patch("app.scanners.gitleaks.GitleaksAdapter.scan", return_value=clean_gitleaks):
        db = TestingSessionLocal()
        try:
            completed_scan = execute_scan_pipeline(scan_id, db)
            assert completed_scan.status == ScanStatus.COMPLETED.value
            assert completed_scan.commit_sha == fake_sha
            assert completed_scan.started_at is not None
            assert completed_scan.completed_at is not None
            assert completed_scan.sanitized_error is None
        finally:
            db.close()


def test_strip_bom_from_workspace_removes_bom(tmp_path: Path):
    """Verify strip_bom_from_workspace removes UTF-8 BOM from files and leaves others untouched."""
    # File with UTF-8 BOM (0xEF, 0xBB, 0xBF)
    bom_file = tmp_path / "requirements.txt"
    bom_file.write_bytes(b"\xef\xbb\xbfrequests==2.19.1\n")

    # File without BOM
    normal_file = tmp_path / "app.py"
    normal_file.write_bytes(b"import requests\n")

    # Subdirectory file with BOM
    sub = tmp_path / "subdir"
    sub.mkdir()
    sub_bom = sub / "sub_req.txt"
    sub_bom.write_bytes(b"\xef\xbb\xbfflask==2.0.0\n")

    modified = strip_bom_from_workspace(tmp_path)
    assert modified == 2

    # Verify BOM stripped
    assert bom_file.read_bytes() == b"requests==2.19.1\n"
    assert sub_bom.read_bytes() == b"flask==2.0.0\n"
    assert normal_file.read_bytes() == b"import requests\n"

    # Second pass modifies 0 files (idempotent)
    assert strip_bom_from_workspace(tmp_path) == 0


def test_strip_bom_from_workspace_nonexistent():
    """Verify strip_bom_from_workspace handles nonexistent path gracefully."""
    assert strip_bom_from_workspace(Path("/nonexistent/path/99999")) == 0
    assert strip_bom_from_workspace(None) == 0


@pytest.mark.anyio
async def test_scan_pipeline_failure_sanitized():
    """Verify scan pipeline execution lifecycle to FAILED status with sanitized error."""
    repo_id = create_sample_repo("failed-pipeline-repo")

    db = TestingSessionLocal()
    try:
        scan = Scan(repository_id=repo_id, status=ScanStatus.QUEUED.value)
        db.add(scan)
        db.commit()
        db.refresh(scan)
        scan_id = scan.id
    finally:
        db.close()

    simulated_error = "Git clone failed: Remote repository not found on GitHub."
    with patch(
        "app.services.scan_service.retrieve_repository_snapshot",
        side_effect=SnapshotRetrievalError(simulated_error),
    ):
        db = TestingSessionLocal()
        try:
            failed_scan = execute_scan_pipeline(scan_id, db)
            assert failed_scan.status == ScanStatus.FAILED.value
            assert failed_scan.commit_sha is None
            assert failed_scan.sanitized_error == "Repository snapshot retrieval failed."
            assert failed_scan.started_at is not None
            assert failed_scan.completed_at is not None
        finally:
            db.close()


def test_empty_repository_rev_parse_failure_rejection(tmp_path: Path):
    """
    Simulate successful shallow clone of an empty repository followed by git rev-parse HEAD
    exiting non-zero (unborn HEAD with 0 commits).
    Verify:
    1. SnapshotRetrievalError is raised.
    2. Temporary workspace directory is cleaned up.
    3. In execute_scan_pipeline, no scanner is invoked.
    4. Scan failure is sanitized to 'Repository snapshot retrieval failed.'.
    """
    target_ws = tmp_path / "empty_repo_workspace"
    target_ws.mkdir()

    class MockSuccessfulCloneProc:
        def __init__(self, *args, **kwargs):
            self.returncode = 0
            self.pid = 99999

        def poll(self):
            return 0

        def communicate(self, *args, **kwargs):
            return ("", "warning: You appear to have cloned an empty repository.\n")

    mock_rev_parse_failure = MagicMock(
        returncode=128,
        stdout="",
        stderr="fatal: ambiguous argument 'HEAD': unknown revision or path not in the working tree.\n",
    )

    # 1 & 2: Direct retrieval test verifies SnapshotRetrievalError and immediate workspace cleanup
    with patch("app.services.snapshot.subprocess.Popen", side_effect=MockSuccessfulCloneProc), \
         patch("app.services.snapshot.subprocess.run", return_value=mock_rev_parse_failure):
        with pytest.raises(SnapshotRetrievalError, match="Failed to extract commit SHA from cloned repository."):
            retrieve_repository_snapshot(
                canonical_url="https://github.com/octocat/empty-repo",
                target_workspace=target_ws,
            )

    assert not target_ws.exists()

    # 3 & 4: Pipeline integration verifies scanners are never invoked and sanitized error is recorded
    repo_id = create_sample_repo("empty-cloned-repo")
    db = TestingSessionLocal()
    try:
        scan = Scan(repository_id=repo_id, status=ScanStatus.QUEUED.value)
        db.add(scan)
        db.commit()
        db.refresh(scan)
        scan_id = scan.id
    finally:
        db.close()

    mock_semgrep = MagicMock()
    mock_osv = MagicMock()
    mock_gitleaks = MagicMock()

    with patch("app.services.snapshot.subprocess.Popen", side_effect=MockSuccessfulCloneProc), \
         patch("app.services.snapshot.subprocess.run", return_value=mock_rev_parse_failure):
        db = TestingSessionLocal()
        try:
            failed_scan = execute_scan_pipeline(
                scan_id=scan_id,
                db=db,
                semgrep_adapter=mock_semgrep,
                osv_adapter=mock_osv,
                gitleaks_adapter=mock_gitleaks,
            )
            # Verify no scanner was called
            mock_semgrep.scan.assert_not_called()
            mock_osv.scan.assert_not_called()
            mock_gitleaks.scan.assert_not_called()

            # Verify scan failure status and sanitization
            assert failed_scan.status == ScanStatus.FAILED.value
            assert failed_scan.commit_sha is None
            assert failed_scan.sanitized_error == "Repository snapshot retrieval failed."
            assert failed_scan.completed_at is not None
        finally:
            db.close()

