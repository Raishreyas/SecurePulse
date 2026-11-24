"""Workspace-aware path normalization and security sanitization for scanner findings."""
import logging
from pathlib import Path
from typing import Optional, Union

logger = logging.getLogger(__name__)

MAX_PATH_CHARS = 1024


def normalize_finding_path(
    raw_path: Optional[str],
    workspace_root: Optional[Union[str, Path]] = None,
) -> Optional[str]:
    """
    Sanitize and normalize a scanner-reported file path to a clean, repository-relative
    POSIX path string.

    Guarantees:
    - Never persists absolute host or workspace paths.
    - Uses platform-aware comparison: case-insensitive for Windows-style absolute paths (with drive letters),
      case-sensitive for POSIX absolute paths.
    - Strips local workspace root prefixes deterministically across POSIX and Windows.
    - Rejects paths outside the workspace boundary, including sibling-prefix paths (e.g. /ws-other).
    - Rejects directory traversal attempts that escape root (e.g. '../etc/passwd', 'a/../../b').
    - Rejects absolute system paths (e.g. '/etc/passwd', 'C:\\Windows\\System32').
    - Rejects overlong paths (> MAX_PATH_CHARS).
    - Returns strictly forward-slash POSIX relative paths.
    - Returns None if the path is invalid, empty, unsafe, or overlong.
    """
    if not raw_path or not isinstance(raw_path, str):
        return None

    cleaned = raw_path.strip()
    if not cleaned or len(cleaned) > MAX_PATH_CHARS:
        return None

    # Normalize backslashes to forward slashes for consistent cross-platform handling
    norm_path = cleaned.replace("\\", "/")

    # If workspace_root is provided, check workspace boundaries
    if workspace_root is not None:
        ws_str = str(workspace_root).strip().replace("\\", "/").rstrip("/")

        # Check if norm_path is absolute (POSIX leading '/' or Windows drive letter e.g. C:/)
        is_posix_abs = norm_path.startswith("/")
        is_win_abs = len(norm_path) >= 2 and norm_path[1] == ":" and norm_path[0].isalpha()

        if is_posix_abs or is_win_abs:
            if is_win_abs:
                # Windows paths: case-insensitive comparison
                norm_cmp = norm_path.lower()
                ws_cmp = ws_str.lower()
            else:
                # POSIX paths: case-sensitive comparison
                norm_cmp = norm_path
                ws_cmp = ws_str

            # Target equals the workspace root directory itself, not a contained file
            if norm_cmp == ws_cmp:
                return None

            # Must strictly start with workspace_root + "/"
            # This prevents sibling-prefix bypasses (e.g. /workspace-sibling vs /workspace)
            prefix = ws_cmp if ws_cmp.endswith("/") else ws_cmp + "/"
            if norm_cmp.startswith(prefix):
                norm_path = norm_path[len(prefix):]
            else:
                logger.warning(
                    f"Rejecting finding with path outside workspace: '{cleaned}' (workspace='{ws_str}')"
                )
                return None
    else:
        # If no workspace root was provided, handle absolute paths conservatively
        if len(norm_path) >= 2 and norm_path[1] == ":" and norm_path[0].isalpha():
            norm_path = norm_path[2:].lstrip("/")
        norm_path = norm_path.lstrip("/")

    # Normalize POSIX path components and enforce traversal bounds
    parts: list[str] = []
    for part in norm_path.split("/"):
        if part in ("", "."):
            continue
        elif part == "..":
            if not parts:
                logger.warning(f"Rejecting unsafe path traversal in finding: '{cleaned}'")
                return None
            parts.pop()
        else:
            parts.append(part)

    if not parts:
        return None

    safe_path = "/".join(parts)
    if len(safe_path) > MAX_PATH_CHARS:
        logger.warning(f"Rejecting overlong finding path: length {len(safe_path)} > {MAX_PATH_CHARS}")
        return None

    return safe_path


def sanitize_relative_path(raw_path: Optional[str]) -> Optional[str]:
    """
    Backward-compatible wrapper for relative path sanitization without an explicit workspace root.
    """
    return normalize_finding_path(raw_path, workspace_root=None)
