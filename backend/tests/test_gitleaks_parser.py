"""Unit tests for Gitleaks output parser and secret redaction (Phase 6C)."""
import pytest

from app.schemas.finding import FindingSeverity
from app.scanners.gitleaks_parser import (
    parse_gitleaks_output,
    GitleaksParserError,
    REDACTED_SNIPPET_PLACEHOLDER,
)


def test_parse_gitleaks_output_valid():
    raw_payload = {
        "results": [
            {
                "Description": "Generic API Key",
                "Secret": "SUPER_SECRET_TOKEN_DO_NOT_LEAK",
                "Match": "api_key = 'SUPER_SECRET_TOKEN_DO_NOT_LEAK'",
                "File": "config/settings.py",
                "StartLine": 12,
                "EndLine": 12,
                "StartColumn": 1,
                "EndColumn": 45,
                "RuleID": "generic-api-key",
            }
        ]
    }

    findings = parse_gitleaks_output(raw_payload)
    assert len(findings) == 1
    f = findings[0]
    assert f.scanner_name == "gitleaks"
    assert f.rule_id == "generic-api-key"
    assert f.file_path == "config/settings.py"
    assert f.start_line == 12
    assert f.end_line == 12
    assert f.start_col == 1
    assert f.end_col == 45
    assert f.severity == FindingSeverity.HIGH
    assert f.confidence == "high"
    assert f.code_snippet == REDACTED_SNIPPET_PLACEHOLDER
    assert f.cwe == ["CWE-798: Use of Hard-coded Credentials"]


def test_gitleaks_dummy_secret_never_persisted_even_in_description():
    """Verify that sensitive tokens appearing in Secret, Match, or Description never leak."""
    dummy_secret = "ghp_DUMMY_SUPER_SECRET_12345_DO_NOT_LEAK"
    raw_payload = {
        "results": [
            {
                "Description": f"API key containing {dummy_secret}",
                "Secret": dummy_secret,
                "Match": f"token = '{dummy_secret}'",
                "File": "src/auth.py",
                "RuleID": "github-pat",
            }
        ]
    }

    findings = parse_gitleaks_output(raw_payload)
    assert len(findings) == 1
    f = findings[0]

    # Exhaustive verification across all finding fields
    for field_name in ["message", "description", "code_snippet", "file_path", "rule_id"]:
        val = getattr(f, field_name)
        assert dummy_secret not in str(val), f"Secret leaked in finding field '{field_name}'!"


def test_gitleaks_unmapped_rule_cwe_is_empty():
    """Ensure CWE is None when rule is not in trusted verified list."""
    raw_payload = {
        "results": [
            {
                "RuleID": "custom-unmapped-internal-secret-rule",
                "File": "data.txt",
            }
        ]
    }

    findings = parse_gitleaks_output(raw_payload)
    assert len(findings) == 1
    assert findings[0].cwe is None


def test_gitleaks_rejects_paths_outside_workspace():
    raw_payload = {
        "results": [
            {
                "RuleID": "aws-access-token",
                "File": "/etc/shadow",
            },
            {
                "RuleID": "aws-access-token",
                "File": "../../outside.key",
            },
        ]
    }

    findings = parse_gitleaks_output(raw_payload, workspace_root="/tmp/workspace")
    assert len(findings) == 0


def test_gitleaks_malformed_top_level():
    with pytest.raises(GitleaksParserError, match="must be a JSON dictionary"):
        parse_gitleaks_output("not_a_dict")

    with pytest.raises(GitleaksParserError, match="missing required 'results'"):
        parse_gitleaks_output({"data": []})

    with pytest.raises(GitleaksParserError, match="'results' must be a list"):
        parse_gitleaks_output({"results": {"not": "a list"}})


def test_gitleaks_skips_invalid_items_safely():
    raw_payload = {
        "results": [
            "invalid_non_dict",
            {"RuleID": ""},  # missing rule id
            {"File": "test.py"},  # missing rule id
            {"RuleID": "generic-api-key", "File": ""},  # empty file
            {"RuleID": "generic-api-key", "File": "valid.py"},
        ]
    }

    findings = parse_gitleaks_output(raw_payload)
    assert len(findings) == 1
    assert findings[0].rule_id == "generic-api-key"
    assert findings[0].file_path == "valid.py"


def test_gitleaks_oversized_and_malformed_rule_ids_skipped():
    """Ensure RuleIDs with invalid characters or excessive length are rejected safely."""
    raw_payload = {
        "results": [
            {
                "RuleID": "a" * 101,  # 101 chars > 100 max bound
                "File": "valid.py",
            },
            {
                "RuleID": "invalid;rule$id`with/injection",
                "File": "valid.py",
            },
            {
                "RuleID": "rule with spaces",
                "File": "valid.py",
            },
            {
                "RuleID": "<script>alert(1)</script>",
                "File": "valid.py",
            },
            {
                "RuleID": "valid_rule.id-123",  # Conservative permitted characters
                "File": "valid.py",
            },
        ]
    }

    findings = parse_gitleaks_output(raw_payload)
    assert len(findings) == 1
    assert findings[0].rule_id == "valid_rule.id-123"


