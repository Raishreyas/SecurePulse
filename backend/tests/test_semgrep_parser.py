"""Unit tests for Semgrep output parser."""
import pytest

from app.schemas.finding import FindingSeverity
from app.scanners.semgrep_parser import (
    parse_semgrep_output,
    normalize_semgrep_severity,
    sanitize_relative_path,
    SemgrepParserError,
)


def test_normalize_semgrep_severity():
    assert normalize_semgrep_severity("ERROR") == FindingSeverity.HIGH
    assert normalize_semgrep_severity("error") == FindingSeverity.HIGH
    assert normalize_semgrep_severity("WARNING") == FindingSeverity.MEDIUM
    assert normalize_semgrep_severity("warning") == FindingSeverity.MEDIUM
    assert normalize_semgrep_severity("INFO") == FindingSeverity.INFO
    assert normalize_semgrep_severity("info") == FindingSeverity.INFO
    assert normalize_semgrep_severity("CRITICAL") == FindingSeverity.CRITICAL
    assert normalize_semgrep_severity("LOW") == FindingSeverity.LOW
    assert normalize_semgrep_severity("UNKNOWN_SEV") == FindingSeverity.UNKNOWN
    assert normalize_semgrep_severity("") == FindingSeverity.UNKNOWN
    assert normalize_semgrep_severity(None) == FindingSeverity.UNKNOWN


def test_sanitize_relative_path():
    # Standard clean relative path
    assert sanitize_relative_path("src/app/main.py") == "src/app/main.py"
    # Windows backslashes
    assert sanitize_relative_path("src\\app\\main.py") == "src/app/main.py"
    # Leading ./ and slashes
    assert sanitize_relative_path("./src/app/main.py") == "src/app/main.py"
    assert sanitize_relative_path("/src/app/main.py") == "src/app/main.py"
    # Windows absolute drive letter
    assert sanitize_relative_path("C:\\repos\\project\\src\\main.py") == "repos/project/src/main.py"
    # Safe internal relative traversal
    assert sanitize_relative_path("src/foo/../app/main.py") == "src/app/main.py"
    # Unsafe escape traversal out of root -> None
    assert sanitize_relative_path("../../etc/passwd") is None
    assert sanitize_relative_path("..") is None
    assert sanitize_relative_path("") is None
    assert sanitize_relative_path(None) is None


def test_parse_semgrep_output_valid_single_finding():
    raw_payload = {
        "results": [
            {
                "check_id": "rules.security.sql_injection",
                "path": "app/db.py",
                "start": {"line": 15, "col": 5},
                "end": {"line": 15, "col": 45},
                "extra": {
                    "message": "Potential SQL injection vulnerability detected.",
                    "severity": "ERROR",
                    "metadata": {
                        "cwe": ["CWE-89: SQL Injection"],
                        "references": ["https://owasp.org/sql-injection"],
                        "confidence": "HIGH",
                        "description": "Unsanitized user input formatted into SQL query",
                    },
                    "lines": "cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')",
                },
            }
        ]
    }

    findings = parse_semgrep_output(raw_payload)
    assert len(findings) == 1
    f = findings[0]
    assert f.scanner_name == "semgrep"
    assert f.rule_id == "rules.security.sql_injection"
    assert f.file_path == "app/db.py"
    assert f.severity == FindingSeverity.HIGH
    assert f.confidence == "high"
    assert f.start_line == 15
    assert f.start_col == 5
    assert f.end_line == 15
    assert f.end_col == 45
    assert f.message == "Potential SQL injection vulnerability detected."
    assert f.description == "Unsanitized user input formatted into SQL query"
    assert f.cwe == ["CWE-89: SQL Injection"]
    assert f.references == ["https://owasp.org/sql-injection"]
    assert "cursor.execute" in f.code_snippet


def test_parse_semgrep_output_multiple_findings():
    raw_payload = {
        "results": [
            {
                "check_id": "rule.one",
                "path": "src/a.py",
                "extra": {"message": "Warning finding", "severity": "WARNING"},
            },
            {
                "check_id": "rule.two",
                "path": "src/b.py",
                "extra": {"message": "Info finding", "severity": "INFO"},
            },
        ]
    }

    findings = parse_semgrep_output(raw_payload)
    assert len(findings) == 2
    assert findings[0].severity == FindingSeverity.MEDIUM
    assert findings[1].severity == FindingSeverity.INFO


def test_parse_semgrep_output_clean_results():
    raw_payload = {"results": [], "errors": []}
    findings = parse_semgrep_output(raw_payload)
    assert findings == []


def test_parse_semgrep_output_missing_optional_fields():
    raw_payload = {
        "results": [
            {
                "check_id": "minimal.rule",
                "path": "minimal.py",
                # No extra, no start/end
            }
        ]
    }
    findings = parse_semgrep_output(raw_payload)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "minimal.rule"
    assert f.file_path == "minimal.py"
    assert f.severity == FindingSeverity.UNKNOWN
    assert f.confidence is None
    assert f.start_line is None
    assert f.end_line is None
    assert f.code_snippet is None
    assert f.cwe is None
    assert f.references is None


def test_parse_semgrep_output_skips_malformed_items():
    raw_payload = {
        "results": [
            "not a dict",
            {"check_id": ""},  # empty check_id
            {"check_id": "rule.valid", "path": "../../outside/root.py"},  # unsafe traversal
            {"check_id": "rule.valid2", "path": "valid/path.py", "extra": {"severity": "ERROR"}},
        ]
    }
    findings = parse_semgrep_output(raw_payload)
    assert len(findings) == 1
    assert findings[0].rule_id == "rule.valid2"
    assert findings[0].file_path == "valid/path.py"


def test_parse_semgrep_output_malformed_top_level_raises():
    with pytest.raises(SemgrepParserError, match="must be a JSON dictionary"):
        parse_semgrep_output(["not", "a", "dict"])

    with pytest.raises(SemgrepParserError, match="missing required 'results' key"):
        parse_semgrep_output({"errors": []})

    with pytest.raises(SemgrepParserError, match="'results' must be a list"):
        parse_semgrep_output({"results": "not a list"})


# ==============================================================================
# Path Normalization & Snippet Sanitization Tests
# ==============================================================================

def test_parse_semgrep_output_absolute_windows_path_normalized():
    """Verify an absolute Windows workspace path is normalized to repo-relative."""
    workspace = "C:\\Users\\test\\AppData\\Local\\Temp\\securepulse_scans\\scan_fa0b"
    raw_payload = {
        "results": [
            {
                "check_id": "python.lang.security.eval",
                "path": f"{workspace}\\vulnerable.py",
                "extra": {"message": "eval detected", "severity": "WARNING"},
            }
        ]
    }
    findings = parse_semgrep_output(raw_payload, workspace_root=workspace)
    assert len(findings) == 1
    assert findings[0].file_path == "vulnerable.py"


def test_parse_semgrep_output_relative_path_preserved():
    """Verify relative paths are preserved with and without workspace_root."""
    raw_payload = {
        "results": [
            {
                "check_id": "python.lang.security.eval",
                "path": "src/vulnerable.py",
                "extra": {"message": "eval detected"},
            }
        ]
    }
    # With workspace_root
    findings_with_ws = parse_semgrep_output(raw_payload, workspace_root="C:\\workspace")
    assert len(findings_with_ws) == 1
    assert findings_with_ws[0].file_path == "src/vulnerable.py"

    # Without workspace_root (fallback)
    findings_no_ws = parse_semgrep_output(raw_payload, workspace_root=None)
    assert len(findings_no_ws) == 1
    assert findings_no_ws[0].file_path == "src/vulnerable.py"


def test_parse_semgrep_output_rejects_path_outside_workspace():
    """Verify findings with paths outside workspace or traversal are safely skipped."""
    workspace = "C:\\workspace"
    raw_payload = {
        "results": [
            {
                "check_id": "rule.outside",
                "path": "C:\\Windows\\System32\\cmd.exe",
                "extra": {"message": "outside"},
            },
            {
                "check_id": "rule.sibling",
                "path": "C:\\workspace-sibling\\file.py",
                "extra": {"message": "sibling bypass attempt"},
            },
            {
                "check_id": "rule.traversal",
                "path": "../../outside.py",
                "extra": {"message": "traversal"},
            },
            {
                "check_id": "rule.valid",
                "path": "C:\\workspace\\valid.py",
                "extra": {"message": "valid"},
            },
        ]
    }
    findings = parse_semgrep_output(raw_payload, workspace_root=workspace)
    assert len(findings) == 1
    assert findings[0].rule_id == "rule.valid"
    assert findings[0].file_path == "valid.py"


def test_parse_semgrep_output_filters_login_placeholder():
    """Verify unauthenticated Semgrep 'requires login' snippet is converted to None."""
    raw_payload = {
        "results": [
            {
                "check_id": "rule.login.exact",
                "path": "app.py",
                "extra": {"lines": "requires login"},
            },
            {
                "check_id": "rule.login.whitespace",
                "path": "app.py",
                "extra": {"lines": "  requires login \n"},
            },
            {
                "check_id": "rule.login.case",
                "path": "app.py",
                "extra": {"lines": "Requires Login"},
            },
        ]
    }
    findings = parse_semgrep_output(raw_payload)
    assert len(findings) == 3
    for f in findings:
        assert f.code_snippet is None


def test_parse_semgrep_output_preserves_legitimate_snippet():
    """Verify real code snippets are preserved intact."""
    code = "result = eval(user_input)"
    raw_payload = {
        "results": [
            {
                "check_id": "rule.eval",
                "path": "vulnerable.py",
                "extra": {"lines": code},
            }
        ]
    }
    findings = parse_semgrep_output(raw_payload)
    assert len(findings) == 1
    assert findings[0].code_snippet == code

