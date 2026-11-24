"""Parser for Semgrep JSON output into normalized SecurePulse findings."""
import logging
from pathlib import PurePosixPath, Path
from typing import Any, Optional, Union

from app.schemas.finding import FindingCreate, FindingSeverity
from app.scanners.path_utils import normalize_finding_path, sanitize_relative_path

logger = logging.getLogger(__name__)

# Max length constraints for safety
MAX_SNIPPET_CHARS = 4000
MAX_MESSAGE_CHARS = 1000
MAX_PATH_CHARS = 1024


class SemgrepParserError(Exception):
    """Raised when Semgrep JSON payload cannot be parsed or is structurally invalid."""
    pass


def normalize_semgrep_severity(raw_severity: Optional[str]) -> FindingSeverity:
    """
    Map Semgrep severity strings to normalized SecurePulse FindingSeverity.
    - ERROR -> HIGH
    - WARNING -> MEDIUM
    - INFO -> INFO
    - Fallback -> UNKNOWN (documented fallback for unrecognized/missing values)
    """
    if not raw_severity or not isinstance(raw_severity, str):
        return FindingSeverity.UNKNOWN

    normalized = raw_severity.strip().upper()
    if normalized == "ERROR":
        return FindingSeverity.HIGH
    elif normalized == "WARNING":
        return FindingSeverity.MEDIUM
    elif normalized == "INFO":
        return FindingSeverity.INFO
    elif normalized in ("CRITICAL", "HIGH", "LOW"):
        # Semgrep sometimes uses custom/pro levels
        return FindingSeverity(normalized.lower())
    return FindingSeverity.UNKNOWN


def _parse_safe_int(val: Any) -> Optional[int]:
    """Parse positive integer line/column coordinate safely."""
    if val is None:
        return None
    try:
        parsed = int(val)
        return parsed if parsed >= 0 else None
    except (ValueError, TypeError):
        return None


def _extract_cwe_list(metadata: dict[str, Any]) -> Optional[list[str]]:
    """Extract CWE identifiers as a list of strings if present in metadata."""
    cwe_val = metadata.get("cwe")
    if not cwe_val:
        return None
    if isinstance(cwe_val, list):
        return [str(c).strip() for c in cwe_val if c and str(c).strip()]
    if isinstance(cwe_val, str) and cwe_val.strip():
        return [cwe_val.strip()]
    return None


def _extract_references(metadata: dict[str, Any]) -> Optional[list[str]]:
    """Extract reference URLs from metadata if present."""
    refs = metadata.get("references") or metadata.get("reference")
    if not refs:
        return None
    if isinstance(refs, list):
        return [str(r).strip() for r in refs if r and str(r).strip()]
    if isinstance(refs, str) and refs.strip():
        return [refs.strip()]
    return None


def parse_semgrep_output(
    raw_output: dict[str, Any],
    workspace_root: Optional[Union[str, Path]] = None,
) -> list[FindingCreate]:
    """
    Parse the raw JSON output of a Semgrep run into a list of normalized FindingCreate objects.

    Raises SemgrepParserError if the top-level structure is malformed or invalid.
    Safely skips individual malformed finding items without failing the entire scan.
    """
    if not isinstance(raw_output, dict):
        raise SemgrepParserError(f"Semgrep output must be a JSON dictionary, got {type(raw_output).__name__}.")

    if "results" not in raw_output:
        raise SemgrepParserError("Semgrep output missing required 'results' key.")

    results_list = raw_output["results"]
    if not isinstance(results_list, list):
        raise SemgrepParserError(f"Semgrep 'results' must be a list, got {type(results_list).__name__}.")

    parsed_findings: list[FindingCreate] = []

    for index, item in enumerate(results_list):
        if not isinstance(item, dict):
            logger.warning(f"Skipping non-dictionary result item at index {index}")
            continue

        rule_id = item.get("check_id")
        if not rule_id or not isinstance(rule_id, str) or not rule_id.strip():
            logger.warning(f"Skipping result at index {index}: missing valid 'check_id'")
            continue
        rule_id = rule_id.strip()

        # Sanitize path using workspace-aware normalization
        raw_path = item.get("path")
        safe_path = normalize_finding_path(raw_path, workspace_root=workspace_root)
        if not safe_path:
            logger.warning(f"Skipping result '{rule_id}' at index {index}: unsafe or missing path '{raw_path}'")
            continue

        # Extract extra section
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}

        # Message
        raw_msg = extra.get("message") or item.get("message") or "Security finding identified by Semgrep."
        message = str(raw_msg).strip()
        if len(message) > MAX_MESSAGE_CHARS:
            message = message[:MAX_MESSAGE_CHARS] + "..."

        # Severity
        raw_severity = extra.get("severity")
        severity = normalize_semgrep_severity(raw_severity)

        # Positions
        start_dict = item.get("start") if isinstance(item.get("start"), dict) else {}
        end_dict = item.get("end") if isinstance(item.get("end"), dict) else {}
        start_line = _parse_safe_int(start_dict.get("line"))
        start_col = _parse_safe_int(start_dict.get("col"))
        end_line = _parse_safe_int(end_dict.get("line"))
        end_col = _parse_safe_int(end_dict.get("col"))

        # Metadata
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        confidence = metadata.get("confidence")
        if confidence and isinstance(confidence, str):
            confidence = confidence.strip().lower()
        else:
            confidence = None

        description = metadata.get("description") or metadata.get("shortlink")
        if description and isinstance(description, str):
            description = description.strip()
        else:
            description = None

        cwe = _extract_cwe_list(metadata)
        references = _extract_references(metadata)

        # Snippet (filter out unauthenticated CLI placeholder)
        snippet = extra.get("lines")
        if snippet and isinstance(snippet, str):
            snippet = snippet.strip()
            if not snippet or snippet.lower() == "requires login":
                snippet = None
            elif len(snippet) > MAX_SNIPPET_CHARS:
                snippet = snippet[:MAX_SNIPPET_CHARS] + "\n...[truncated]"
        else:
            snippet = None

        finding = FindingCreate(
            scanner_name="semgrep",
            rule_id=rule_id,
            message=message,
            description=description,
            severity=severity,
            confidence=confidence,
            file_path=safe_path,
            start_line=start_line,
            start_col=start_col,
            end_line=end_line,
            end_col=end_col,
            code_snippet=snippet,
            cwe=cwe,
            references=references,
        )
        parsed_findings.append(finding)

    return parsed_findings

