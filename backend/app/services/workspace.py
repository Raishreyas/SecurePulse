"""Safe temporary workspace management for repository scans."""
import os
import shutil
import stat
import subprocess
import tempfile
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Generator

# Dedicated base directory for SecurePulse scan workspaces
BASE_SCAN_TMP = Path(tempfile.gettempdir()) / "securepulse_scans"

# Safety bounds
MAX_WORKSPACE_BYTES = 50 * 1024 * 1024  # 50 MB
MAX_WORKSPACE_FILES = 5000               # 5,000 files


def _remove_readonly(func, path, _excinfo):
    """Clear readonly flag on Windows files/directories and retry removal, avoiding following symlinks."""
    try:
        if os.path.islink(path):
            try:
                os.unlink(path)
            except Exception:
                pass
            return
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except Exception:
        pass


def cleanup_directory(target_path: Path) -> None:
    """Safely remove a workspace directory, clearing read-only attributes without following symlinks."""
    if not target_path or not target_path.exists():
        return
    # If the root target itself is a symlink, unlink it directly without traversing
    if os.path.islink(target_path):
        try:
            os.unlink(target_path)
        except Exception:
            pass
        return
    shutil.rmtree(target_path, onerror=_remove_readonly)


def kill_process_tree(proc: subprocess.Popen) -> None:
    """
    Terminates a process and any child processes it spawned.
    On Windows, uses taskkill to kill the full process tree (e.g. git.exe + git-remote-https.exe).
    Also calls proc.kill() and waits for the process to exit so file locks are released.
    """
    if proc.poll() is not None:
        return

    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                shell=False,
                capture_output=True,
                check=False,
            )
    except Exception:
        pass

    try:
        proc.kill()
    except Exception:
        pass

    try:
        proc.wait(timeout=2)
    except Exception:
        pass


def validate_safe_path(base_dir: Path, target_path: Path) -> Path:
    """
    Ensure target_path resolves strictly inside base_dir.
    Prevents path traversal vulnerabilities.
    """
    resolved_base = base_dir.resolve()
    resolved_target = target_path.resolve()
    try:
        resolved_target.relative_to(resolved_base)
    except ValueError:
        raise ValueError(f"Path traversal detected: '{target_path}' is outside '{base_dir}'.")
    return resolved_target


def get_workspace_usage(workspace_path: Path) -> tuple[int, int]:
    """
    Walks workspace_path and returns (total_size_bytes, total_file_count).
    Ignores transient OS/file-locking errors gracefully during active operations.
    """
    total_size = 0
    file_count = 0

    if not workspace_path.exists():
        return 0, 0

    for root, _, files in os.walk(workspace_path, followlinks=False):
        for f in files:
            file_count += 1
            fp = Path(root) / f
            try:
                # Do not follow symlinks when inspecting file size
                total_size += fp.stat(follow_symlinks=False).st_size
            except (OSError, ValueError):
                continue

    return total_size, file_count


def check_workspace_bounds(
    workspace_path: Path,
    max_bytes: int = MAX_WORKSPACE_BYTES,
    max_files: int = MAX_WORKSPACE_FILES,
) -> tuple[int, int]:
    """
    Inspect workspace to ensure total size and file count remain within safety limits.
    Raises ValueError if limits are breached.
    Returns (total_size_bytes, total_file_count).
    """
    total_size, file_count = get_workspace_usage(workspace_path)

    if file_count > max_files:
        raise ValueError(
            f"Repository file count ({file_count}) exceeds limit of {max_files} files."
        )

    if total_size > max_bytes:
        max_mb = max_bytes // (1024 * 1024)
        raise ValueError(
            f"Repository size exceeds safety limit of {max_mb} MB."
        )

    return total_size, file_count


@contextmanager
def safe_scan_workspace(prefix: str = "scan_") -> Generator[Path, None, None]:
    """
    Context manager that allocates an isolated temporary workspace directory.
    Guarantees cleanup on exit (both normal completion and exceptions).
    Generates names internally using UUID4 to prevent user-controlled paths.
    """
    BASE_SCAN_TMP.mkdir(parents=True, exist_ok=True)
    unique_id = uuid.uuid4().hex
    workspace_path = BASE_SCAN_TMP / f"{prefix}{unique_id}"
    workspace_path.mkdir(parents=True, exist_ok=False)

    try:
        yield workspace_path
    finally:
        cleanup_directory(workspace_path)


def strip_bom_from_workspace(workspace_path: Path) -> int:
    """
    Strips UTF-8 Byte Order Marks (BOM: 0xEF, 0xBB, 0xBF) from files in workspace_path.
    Ensures scanners like OSV-Scanner (SCALIBR) can parse manifest files created on Windows.
    Returns the count of files modified.
    """
    if not workspace_path or not workspace_path.exists():
        return 0

    stripped_count = 0
    for root, _, files in os.walk(workspace_path, followlinks=False):
        for f in files:
            fp = Path(root) / f
            try:
                # Never follow symlinks when modifying file contents
                if fp.is_symlink() or not fp.is_file():
                    continue
                with open(fp, "rb") as fh:
                    header = fh.read(3)
                if header == b"\xef\xbb\xbf":
                    content = fp.read_bytes()
                    fp.write_bytes(content[3:])
                    stripped_count += 1
            except (OSError, PermissionError):
                continue
    return stripped_count


def purge_symlinks_from_workspace(workspace_path: Path) -> int:
    """
    Scans workspace_path and unlinks any filesystem symbolic links.
    Defense-in-depth guarantee ensuring zero symlinks remain before scanner execution.
    Returns the count of purged symlinks.
    """
    if not workspace_path or not workspace_path.exists():
        return 0

    purged_count = 0
    for root, dirs, files in os.walk(workspace_path, followlinks=False):
        for f in files:
            fp = Path(root) / f
            if fp.is_symlink():
                try:
                    fp.unlink()
                    purged_count += 1
                except Exception:
                    pass
        for d in dirs:
            dp = Path(root) / d
            if dp.is_symlink():
                try:
                    dp.unlink()
                    purged_count += 1
                except Exception:
                    pass
    return purged_count
