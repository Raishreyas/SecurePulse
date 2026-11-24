"""Public GitHub repository retrieval service with active resource bounding."""
import os
import re
import subprocess
import time
from pathlib import Path

from app.core.url_validator import validate_github_url
from app.services.workspace import (
    MAX_WORKSPACE_BYTES,
    MAX_WORKSPACE_FILES,
    check_workspace_bounds,
    cleanup_directory,
    get_workspace_usage,
    kill_process_tree,
    purge_symlinks_from_workspace,
    strip_bom_from_workspace,
)


class SnapshotRetrievalError(Exception):
    """Raised when repository snapshot retrieval fails or breaches safety limits."""
    pass


def retrieve_repository_snapshot(
    canonical_url: str,
    target_workspace: Path,
    timeout_seconds: int = 45,
    max_bytes: int = MAX_WORKSPACE_BYTES,
    max_files: int = MAX_WORKSPACE_FILES,
    poll_interval: float = 0.5,
) -> str:
    """
    Safely retrieves a public GitHub repository snapshot into target_workspace with active bounds.
    - Validates HTTPS GitHub repository URL
    - Uses subprocess argument array, shell=False, timeout, controlled env
    - Actively monitors workspace disk consumption and file count DURING cloning
    - Terminates process tree and raises SnapshotRetrievalError if safety limits are exceeded
    - Extracts commit SHA
    - Deletes .git folder to strip git hooks and prevent arbitrary script execution
    - Enforces final workspace bounds check
    - Returns the 40-character commit SHA
    """
    # Validate URL strictly before invoking Git
    validated_url, _, _ = validate_github_url(canonical_url)

    # Isolated environment without credentials or interactive prompts
    env = {
        "GIT_TERMINAL_PROMPT": "0",
        "PATH": os.environ.get("PATH", ""),
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
    }

    clone_cmd = [
        "git",
        "-c",
        "core.symlinks=false",
        "-c",
        "protocol.file.allow=never",
        "clone",
        "--depth",
        "1",
        "--no-tags",
        "--single-branch",
        "--no-recurse-submodules",
        validated_url,
        str(target_workspace),
    ]

    try:
        proc = subprocess.Popen(
            clone_cmd,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
    except FileNotFoundError:
        raise SnapshotRetrievalError("Git CLI executable not found on host system.")
    except Exception as exc:
        raise SnapshotRetrievalError(f"Unexpected error launching Git clone: {type(exc).__name__}")

    start_time = time.monotonic()

    # Active monitoring loop while Git is running
    try:
        while True:
            retcode = proc.poll()
            if retcode is not None:
                # Subprocess finished
                break

            elapsed = time.monotonic() - start_time
            if elapsed > timeout_seconds:
                kill_process_tree(proc)
                cleanup_directory(target_workspace)
                raise SnapshotRetrievalError(
                    f"Repository retrieval timed out after {timeout_seconds} seconds."
                )

            # Monitor workspace disk consumption in real-time
            current_size, current_files = get_workspace_usage(target_workspace)

            if current_size > max_bytes:
                kill_process_tree(proc)
                cleanup_directory(target_workspace)
                max_mb = max_bytes // (1024 * 1024)
                raise SnapshotRetrievalError(
                    f"Repository size exceeded safety limit of {max_mb} MB during retrieval."
                )

            if current_files > max_files:
                kill_process_tree(proc)
                cleanup_directory(target_workspace)
                raise SnapshotRetrievalError(
                    f"Repository file count exceeded limit of {max_files} files during retrieval."
                )

            time.sleep(poll_interval)

        stdout, stderr = proc.communicate()

    except SnapshotRetrievalError:
        raise
    except Exception as exc:
        kill_process_tree(proc)
        cleanup_directory(target_workspace)
        raise SnapshotRetrievalError(f"Unexpected error during Git clone: {type(exc).__name__}")

    if proc.returncode != 0:
        raw_err = stderr.strip() if stderr else stdout.strip()
        clean_err = raw_err.replace(str(target_workspace), "<workspace>")
        if "Authentication failed" in clean_err or "could not read Username" in clean_err:
            clean_err = "Repository is private or requires authentication. Only public repositories are supported."
        elif "Repository not found" in clean_err:
            clean_err = "Remote repository not found on GitHub."
        cleanup_directory(target_workspace)
        raise SnapshotRetrievalError(f"Git clone failed: {clean_err}")

    # Capture commit SHA
    sha_cmd = ["git", "rev-parse", "HEAD"]
    try:
        sha_proc = subprocess.run(
            sha_cmd,
            shell=False,
            cwd=target_workspace,
            capture_output=True,
            text=True,
            timeout=10,
            env=env,
        )
    except Exception as exc:
        cleanup_directory(target_workspace)
        raise SnapshotRetrievalError(f"Failed to capture commit SHA: {type(exc).__name__}")

    if sha_proc.returncode != 0:
        cleanup_directory(target_workspace)
        raise SnapshotRetrievalError("Failed to extract commit SHA from cloned repository.")

    commit_sha = sha_proc.stdout.strip()
    if not re.fullmatch(r"[0-9a-fA-F]{40}", commit_sha):
        cleanup_directory(target_workspace)
        raise SnapshotRetrievalError("Invalid commit SHA format received from Git.")

    # Remove the .git folder so no hooks/scripts exist in workspace
    dot_git = target_workspace / ".git"
    cleanup_directory(dot_git)

    # Purge any filesystem symlinks that may have been created
    purge_symlinks_from_workspace(target_workspace)

    # Strip UTF-8 Byte Order Marks (BOM) to ensure scanner compatibility
    strip_bom_from_workspace(target_workspace)

    # Enforce final workspace safety bounds
    try:
        check_workspace_bounds(target_workspace, max_bytes=max_bytes, max_files=max_files)
    except ValueError as bound_err:
        cleanup_directory(target_workspace)
        raise SnapshotRetrievalError(str(bound_err))

    return commit_sha
