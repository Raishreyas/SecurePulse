"""Parser for Gitleaks JSON report into normalized SecurePulse findings with strict secret redaction."""
import re
import logging
from pathlib import Path
from typing import Any, Optional, Union

from app.schemas.finding import FindingCreate, FindingSeverity
from app.scanners.path_utils import normalize_finding_path

logger = logging.getLogger(__name__)

# Conservative validation pattern for RuleID: alphanumeric, hyphens, underscores, dots, 1-100 chars
VALID_RULE_ID_PATTERN = re.compile(r"^[a-zA-Z0-9_\-\.]{1,100}$")

# Documented and verified rule-to-CWE mapping for well-known credential rules.
# Never infer CWE mappings through loose keyword matching.
TRUSTED_GITLEAKS_CWE_MAPPING: dict[str, list[str]] = {
    # Hardcoded cryptographic keys / private keys
    "private-key": ["CWE-321: Use of Hard-coded Cryptographic Key"],
    "rsa-private-key": ["CWE-321: Use of Hard-coded Cryptographic Key"],
    "ssh-private-key": ["CWE-321: Use of Hard-coded Cryptographic Key"],
    "pgp-private-key": ["CWE-321: Use of Hard-coded Cryptographic Key"],
    # Hardcoded credentials and API tokens
    "generic-api-key": ["CWE-798: Use of Hard-coded Credentials"],
    "aws-access-token": ["CWE-798: Use of Hard-coded Credentials"],
    "github-pat": ["CWE-798: Use of Hard-coded Credentials"],
    "gitlab-pat": ["CWE-798: Use of Hard-coded Credentials"],
    "slack-access-token": ["CWE-798: Use of Hard-coded Credentials"],
}

# Redaction placeholder: raw Match or Secret values are NEVER stored.
REDACTED_SNIPPET_PLACEHOLDER = "[REDACTED SECRET MATCH]"


class GitleaksParserError(Exception):
    """Raised when Gitleaks JSON payload cannot be parsed or is structurally invalid."""
    pass


def _parse_safe_int(val: Any) -> Optional[int]:
    """Parse positive integer coordinate safely."""
    if val is None:
        return None
    try:
        parsed = int(val)
        return parsed if parsed >= 0 else None
    except (ValueError, TypeError):
        return None


def parse_gitleaks_output(
    raw_output: dict[str, Any],
    workspace_root: Optional[Union[str, Path]] = None,
) -> list[FindingCreate]:
    """
    Parse the raw JSON report from Gitleaks into normalized FindingCreate objects.

    Security Guarantees:
    - NEVER persists the 'Secret' field.
    - NEVER uses raw 'Match' as a code snippet or message.
    - NEVER echoes raw 'Description' which could contain leaked secrets or tokens.
    - Validates 'RuleID' against a strict conservative pattern and length bound.
    - Uses safe generic messages and descriptions based solely on RuleID.
    - Replaces all code snippets with static redaction notices.
    - Rejects paths outside the workspace or traversal attempts.
    - Assigns CWE only for documented, verified rules; leaves empty if uncertain.
    - Raises GitleaksParserError on malformed top-level structure.
    - Safely skips malformed finding items without crashing.
    """
    if not isinstance(raw_output, dict):
        raise GitleaksParserError(f"Gitleaks output must be a JSON dictionary, got {type(raw_output).__name__}.")

    if "results" not in raw_output:
        raise GitleaksParserError("Gitleaks output missing required 'results' key.")

    results_list = raw_output["results"]
    if not isinstance(results_list, list):
        raise GitleaksParserError(f"Gitleaks 'results' must be a list, got {type(results_list).__name__}.")

    parsed_findings: list[FindingCreate] = []

    for index, item in enumerate(results_list):
        if not isinstance(item, dict):
            logger.warning("Skipping non-dictionary Gitleaks finding at index %d", index)
            continue

        raw_rule_id = item.get("RuleID")
        if not raw_rule_id or not isinstance(raw_rule_id, str):
            logger.warning("Skipping Gitleaks finding at index %d: missing or non-string 'RuleID'", index)
            continue

        rule_id = raw_rule_id.strip()
        if not VALID_RULE_ID_PATTERN.match(rule_id):
            logger.warning(
                "Skipping Gitleaks finding at index %d: invalid characters or length in 'RuleID' (length=%d)",
                index, len(rule_id)
            )
            continue

        # Sanitize and bound file path
        raw_file = item.get("File")
        safe_path = normalize_finding_path(raw_file, workspace_root=workspace_root)
        if not safe_path:
            logger.warning("Skipping Gitleaks finding '%s' at index %d: invalid or unsafe path '%s'", rule_id, index, raw_file)
            continue

        # Extract coordinates safely
        start_line = _parse_safe_int(item.get("StartLine"))
        end_line = _parse_safe_int(item.get("EndLine"))
        start_col = _parse_safe_int(item.get("StartColumn"))
        end_col = _parse_safe_int(item.get("EndColumn"))

        # Message and description: strictly use generic redacted text based on validated rule_id.
        # Raw 'Secret', 'Match', or 'Description' are NEVER stored to prevent accidental leaks.
        message = f"Secret detected by Gitleaks: {rule_id}"
        description = f"Potential sensitive secret matching rule '{rule_id}'."

        # Documented CWE assignment only; None if uncertain
        cwe = TRUSTED_GITLEAKS_CWE_MAPPING.get(rule_id.lower())

        finding = FindingCreate(
            scanner_name="gitleaks",
            rule_id=rule_id,
            message=message,
            description=description,
            severity=FindingSeverity.HIGH,
            confidence="high",
            file_path=safe_path,
            start_line=start_line,
            start_col=start_col,
            end_line=end_line,
            end_col=end_col,
            code_snippet=REDACTED_SNIPPET_PLACEHOLDER,
            cwe=cwe,
            references=None,
        )
        parsed_findings.append(finding)

    return parsed_findings
