"""Unit tests for workspace-aware path normalization (Phase 6C)."""
from pathlib import Path
import pytest

from app.scanners.path_utils import normalize_finding_path, sanitize_relative_path, MAX_PATH_CHARS


def test_posix_clean_relative_path():
    assert normalize_finding_path("src/app/main.py") == "src/app/main.py"
    assert normalize_finding_path("./src/app/main.py") == "src/app/main.py"
    assert normalize_finding_path("package-lock.json") == "package-lock.json"


def test_windows_clean_relative_path():
    assert normalize_finding_path("src\\app\\main.py") == "src/app/main.py"
    assert normalize_finding_path(".\\src\\app\\main.py") == "src/app/main.py"


def test_posix_absolute_path_within_workspace():
    ws = "/tmp/securepulse/workspace_123"
    raw = "/tmp/securepulse/workspace_123/src/backend/app.py"
    assert normalize_finding_path(raw, workspace_root=ws) == "src/backend/app.py"


def test_windows_absolute_path_within_workspace():
    ws = "C:\\Users\\User\\AppData\\Local\\Temp\\workspace_abc"
    raw = "C:\\Users\\User\\AppData\\Local\\Temp\\workspace_abc\\package.json"
    assert normalize_finding_path(raw, workspace_root=ws) == "package.json"

    # Forward slash variant on Windows
    raw_forward = "C:/Users/User/AppData/Local/Temp/workspace_abc/package.json"
    assert normalize_finding_path(raw_forward, workspace_root=ws) == "package.json"


def test_sibling_prefix_path_rejected():
    """Ensure paths sharing prefix but belonging to sibling folder are rejected."""
    ws = "/var/workspace/repo"
    sibling = "/var/workspace/repo_sibling/secret.py"
    assert normalize_finding_path(sibling, workspace_root=ws) is None

    ws_win = "C:\\projects\\app"
    sibling_win = "C:\\projects\\app-other\\file.txt"
    assert normalize_finding_path(sibling_win, workspace_root=ws_win) is None


def test_absolute_path_outside_workspace_rejected():
    ws = "/var/workspace/repo"
    assert normalize_finding_path("/etc/passwd", workspace_root=ws) is None
    assert normalize_finding_path("/tmp/other_dir/file.txt", workspace_root=ws) is None

    ws_win = "D:\\securepulse\\workspace"
    assert normalize_finding_path("C:\\Windows\\System32\\cmd.exe", workspace_root=ws_win) is None


def test_directory_traversal_escaping_workspace_rejected():
    ws = "/var/workspace/repo"
    assert normalize_finding_path("../../etc/passwd", workspace_root=ws) is None
    assert normalize_finding_path("sub/../../outside.txt", workspace_root=ws) is None
    assert normalize_finding_path("..", workspace_root=ws) is None


def test_safe_internal_traversal_resolved():
    ws = "/var/workspace/repo"
    assert normalize_finding_path("src/foo/../bar/app.py", workspace_root=ws) == "src/bar/app.py"
    assert normalize_finding_path("./sub/../package.json", workspace_root=ws) == "package.json"


def test_overlong_path_rejected():
    overlong = "a" * (MAX_PATH_CHARS + 10)
    assert normalize_finding_path(overlong) is None
    assert normalize_finding_path("dir/" + ("b" * MAX_PATH_CHARS)) is None


def test_workspace_root_itself_rejected():
    """Target pointing to root itself rather than a file inside should return None."""
    ws = "/var/workspace/repo"
    assert normalize_finding_path("/var/workspace/repo", workspace_root=ws) is None
    assert normalize_finding_path("C:\\workspace", workspace_root="C:\\workspace") is None


def test_empty_and_invalid_inputs():
    assert normalize_finding_path("") is None
    assert normalize_finding_path("   ") is None
    assert normalize_finding_path(None) is None
    assert normalize_finding_path(12345) is None  # type: ignore


def test_backward_compatible_sanitize_relative_path():
    assert sanitize_relative_path("src/app/main.py") == "src/app/main.py"
    assert sanitize_relative_path("../../escape.txt") is None


def test_windows_path_case_insensitive_matching():
    """Windows-style paths with drive letters must match case-insensitively."""
    ws = "C:\\Projects\\MyApp"
    raw_lower = "c:\\projects\\myapp\\src\\Main.py"
    assert normalize_finding_path(raw_lower, workspace_root=ws) == "src/Main.py"

    raw_upper = "C:\\PROJECTS\\MYAPP\\sub\\file.txt"
    assert normalize_finding_path(raw_upper, workspace_root="c:\\projects\\myapp") == "sub/file.txt"


def test_posix_path_case_sensitive_matching():
    """POSIX absolute paths must preserve case sensitivity and reject case mismatches."""
    ws = "/var/workspace/repo"
    raw_mismatch = "/var/Workspace/repo/file.txt"
    assert normalize_finding_path(raw_mismatch, workspace_root=ws) is None

    raw_exact = "/var/workspace/repo/file.txt"
    assert normalize_finding_path(raw_exact, workspace_root=ws) == "file.txt"


def test_path_normalization_unicode_and_spaces():
    """Verify normalize_finding_path correctly handles Unicode characters, spaces, and Unicode traversal."""
    ws = "/tmp/workspace/my repo"

    # Relative paths with Unicode
    assert normalize_finding_path("src/модуль/тест.py", workspace_root=ws) == "src/модуль/тест.py"
    assert normalize_finding_path("docs/données/résumé.json", workspace_root=ws) == "docs/données/résumé.json"

    # Paths with spaces
    assert normalize_finding_path("nested folder/my service/app config.yaml", workspace_root=ws) == "nested folder/my service/app config.yaml"

    # Absolute path within workspace containing spaces and Unicode
    raw_abs = "/tmp/workspace/my repo/src/модуль/тест.py"
    assert normalize_finding_path(raw_abs, workspace_root=ws) == "src/модуль/тест.py"

    raw_space_abs = "/tmp/workspace/my repo/nested folder/my service/app config.yaml"
    assert normalize_finding_path(raw_space_abs, workspace_root=ws) == "nested folder/my service/app config.yaml"

    # Unicode traversal escaping workspace rejected
    assert normalize_finding_path("../../модуль/secret.py", workspace_root=ws) is None
    assert normalize_finding_path("src/../../outside/документ.txt", workspace_root=ws) is None



