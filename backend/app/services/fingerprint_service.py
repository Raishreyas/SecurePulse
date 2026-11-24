"""Deterministic finding fingerprinting service for SecurePulse."""
import hashlib
import json
import re
from typing import Optional, Union, Any
from pathlib import Path

from app.scanners.path_utils import normalize_finding_path

# Regex to detect dependency snippets formatted as:
# "Dependency: <pkg>@<ver> (<ecosystem>)" or "Dependency: <pkg>@<ver>" or "Dependency: <pkg>"
# Supports ordinary packages, scoped npm packages (e.g., @scope/package), and Maven coordinates with colons (e.g., org.apache.logging.log4j:log4j-core)
_DEP_SNIPPET_PATTERN = re.compile(
    r"^Dependency:\s+(?P<pkg>@[a-zA-Z0-9_\-\.\/]+|[a-zA-Z0-9_\-\.\/:]+)(?:@(?P<ver>[^\s\(\)]+))?(?:\s+\((?P<eco>[^\)]+)\))?",
    re.IGNORECASE,
)


def extract_dependency_coordinates(code_snippet: Optional[str]) -> Optional[dict[str, str]]:
    """
    Safely extract package name, version, and ecosystem from a code_snippet if formatted
    by a dependency scanner adapter (such as OSV-Scanner).

    Supports:
    - Ordinary package names: e.g. requests, lodash
    - Scoped npm package names: e.g. @scope/package
    - Optional package versions and ecosystems
    """
    if not code_snippet or not isinstance(code_snippet, str):
        return None
    match = _DEP_SNIPPET_PATTERN.match(code_snippet.strip())
    if not match:
        return None

    raw_pkg = match.group("pkg")
    if not raw_pkg:
        return None

    pkg = raw_pkg.strip().lower()
    ver = (match.group("ver") or "").strip()
    eco = (match.group("eco") or "").strip().lower()

    return {
        "package": pkg,
        "version": ver,
        "ecosystem": eco,
    }


def generate_finding_fingerprint(
    file_path: Optional[str],
    rule_id: Optional[str],
    start_line: Optional[int] = None,
    end_line: Optional[int] = None,
    code_snippet: Optional[str] = None,
    workspace_root: Optional[Union[str, Path]] = None,
) -> Optional[str]:
    """
    Generate a deterministic SHA-256 fingerprint for a finding if sufficient identity
    attributes exist; returns None otherwise.

    Guarantees:
    - Returns None if the finding lacks meaningful identity attributes (never creates
      a shared fallback hash for missing identity data).
    - Code finding requirements: non-empty rule_id AND valid repository-relative file_path.
    - Dependency finding requirements: non-empty vulnerability ID AND valid package coordinate.
    - Normalizes file paths to clean repo-relative POSIX paths for code findings.
    - Canonical JSON serialization before hashing.
    - Excludes timestamps, database IDs, scan IDs, scanner names, and manifest file paths
      from dependency fingerprints so equivalent third-party vulnerabilities deduplicate.
    - Conservative cross-scanner equivalence: identical underlying issue identities
      produce identical hashes regardless of scanner name.
    """
    clean_rule_id = (rule_id or "").strip()
    dep_coords = extract_dependency_coordinates(code_snippet)

    if dep_coords:
        # Dependency vulnerability identity strategy
        # Must have non-empty vulnerability ID and non-empty package
        if not clean_rule_id or not dep_coords["package"]:
            return None

        vuln_id = clean_rule_id.upper()

        payload: dict[str, Any] = {
            "kind": "dependency",
            "vuln_id": vuln_id,
            "package": dep_coords["package"],
            "version": dep_coords["version"],
            "ecosystem": dep_coords["ecosystem"],
        }
    else:
        # Code finding / Secret finding identity strategy
        # Must have non-empty rule_id and a valid normalized repository-relative file path
        norm_path = normalize_finding_path(file_path, workspace_root=workspace_root)
        if not clean_rule_id or not norm_path:
            return None

        payload = {
            "kind": "code",
            "file_path": norm_path,
            "start_line": int(start_line) if start_line is not None else None,
            "end_line": int(end_line) if end_line is not None else None,
            "rule_id": clean_rule_id,
        }

    canonical_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
