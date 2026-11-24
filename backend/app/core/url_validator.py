"""Strict GitHub URL validation utility."""
import re
from urllib.parse import urlparse
from fastapi import HTTPException, status


def validate_github_url(raw_url: str) -> tuple[str, str, str]:
    """
    Validate that raw_url is a legitimate GitHub HTTPS repository URL.
    Returns (canonical_url, owner, repo).
    Raises HTTPException(400) if invalid.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Repository URL cannot be empty.",
        )

    url = raw_url.strip()
    try:
        parsed = urlparse(url)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed repository URL.",
        )

    if parsed.scheme != "https":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only HTTPS repository URLs are supported.",
        )

    # Ensure strictly github.com without custom port, credentials, or other hosts
    if parsed.netloc != "github.com":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported host. Only public repositories hosted on 'github.com' are supported.",
        )

    if parsed.username or parsed.password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Credentials in repository URLs are forbidden.",
        )

    if parsed.port is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Custom ports are not allowed in GitHub URLs.",
        )

    if parsed.query or parsed.fragment or parsed.params:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Query strings, URL parameters, and fragments are not allowed.",
        )

    path = parsed.path.rstrip("/")
    if path.endswith(".git"):
        path = path[:-4]

    parts = [p for p in path.split("/") if p]
    if len(parts) != 2:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="URL path must strictly match '/owner/repo'.",
        )

    owner, repo = parts[0], parts[1]

    # Validate owner: alphanumeric or single hyphens, 1-39 chars, cannot start or end with hyphen
    if not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9]|-(?=[a-zA-Z0-9])){0,38}", owner):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid GitHub owner name: '{owner}'.",
        )

    # Validate repo name: alphanumeric, hyphens, underscores, dots, 1-100 chars
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,100}", repo) or repo in (".", ".."):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid GitHub repository name: '{repo}'.",
        )

    canonical_url = f"https://github.com/{owner}/{repo}"
    return canonical_url, owner, repo

