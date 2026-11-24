"""Unit tests for the Semgrep scanner CLI adapter (Phase 5A.1)."""
import json
import subprocess
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from app.scanners.base import ScannerExecutionStatus
from app.scanners.semgrep import (
    SemgrepAdapter,
    validate_ruleset_config,
    sanitize_diagnostic_output,
    MAX_DIAGNOSTIC_OUTPUT_CHARS,
    FORWARDED_ENV_VARS,
)


# ==============================================================================
# Configuration Policy & Argument Injection Tests
# ==============================================================================

def test_validate_ruleset_config_accepts_valid_names():
    """Verify standard ruleset identifiers and local paths are accepted."""
    assert validate_ruleset_config("p/default") == "p/default"
    assert validate_ruleset_config("auto") == "auto"
    assert validate_ruleset_config("p/security-audit") == "p/security-audit"
    assert validate_ruleset_config("rules/my-rules.yaml") == "rules/my-rules.yaml"


def test_validate_ruleset_config_rejects_flag_injection():
    """Verify flags starting with hyphen are rejected to prevent CLI option injection."""
    with pytest.raises(ValueError, match="cannot start with hyphen"):
        validate_ruleset_config("--danger-flag")

    with pytest.raises(ValueError, match="cannot start with hyphen"):
        validate_ruleset_config("-c")


def test_validate_ruleset_config_rejects_illegal_characters():
    """Verify command separators and illegal characters are rejected."""
    with pytest.raises(ValueError, match="contains illegal characters"):
        validate_ruleset_config("auto; rm -rf /")

    with pytest.raises(ValueError, match="contains illegal characters"):
        validate_ruleset_config("p/default && calc.exe")

    with pytest.raises(ValueError, match="cannot be empty"):
        validate_ruleset_config("   ")


# ==============================================================================
# Availability & Version Detection Tests
# ==============================================================================

def test_semgrep_unavailable_when_binary_not_found():
    """Verify is_available() returns False when semgrep is not on PATH."""
    adapter = SemgrepAdapter(binary_path="nonexistent_semgrep_binary_12345")
    assert adapter.is_available() is False
    assert adapter.get_version() is None


def test_semgrep_available_and_version_detected():
    """Verify is_available() and get_version() with successful CLI check."""
    adapter = SemgrepAdapter(binary_path="semgrep")

    mock_proc = MagicMock(returncode=0, stdout="1.98.0\n", stderr="")
    with patch("shutil.which", return_value="/usr/bin/semgrep"), \
         patch("subprocess.run", return_value=mock_proc) as mock_run:
        assert adapter.is_available() is True
        assert adapter.get_version() == "1.98.0"

        mock_run.assert_called_with(
            ["/usr/bin/semgrep", "--version"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=10,
        )


def test_semgrep_available_handles_subprocess_error():
    """Verify is_available() returns False gracefully on subprocess exceptions."""
    adapter = SemgrepAdapter(binary_path="semgrep")

    with patch("shutil.which", return_value="/usr/bin/semgrep"), \
         patch("subprocess.run", side_effect=OSError("Execution denied")):
        assert adapter.is_available() is False
        assert adapter.get_version() is None


# ==============================================================================
# Execution States: Unavailable, Missing Target, Timeout
# ==============================================================================

def test_scan_returns_unavailable_when_binary_missing(tmp_path: Path):
    """Verify scan returns UNAVAILABLE status when binary is missing."""
    adapter = SemgrepAdapter(binary_path="missing_semgrep")
    result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.UNAVAILABLE
    assert "not found" in result.error_message.lower()
    assert result.findings_count == 0


def test_scan_returns_failed_when_target_missing():
    """Verify scan returns FAILED status when target directory does not exist."""
    adapter = SemgrepAdapter(binary_path="semgrep")
    missing_dir = Path("D:/definitely_missing_target_dir_98765")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/semgrep"):
        result = adapter.scan(target_dir=missing_dir)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "does not exist" in result.error_message


def test_scan_returns_timeout_when_execution_exceeds_limit(tmp_path: Path):
    """Verify scan returns TIMEOUT status and terminates process tree on timeout."""
    adapter = SemgrepAdapter(binary_path="semgrep", timeout=5)

    mock_proc = MagicMock()
    mock_proc.communicate.side_effect = subprocess.TimeoutExpired(cmd=["semgrep"], timeout=5)

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/semgrep"), \
         patch("subprocess.Popen", return_value=mock_proc), \
         patch("app.scanners.semgrep.kill_process_tree") as mock_kill:
        result = adapter.scan(target_dir=tmp_path, timeout=5)

    assert result.status == ScannerExecutionStatus.TIMEOUT
    assert "timed out after 5 seconds" in result.error_message
    assert result.findings_count == 0
    mock_kill.assert_called_once_with(mock_proc)


# ==============================================================================
# Exit Codes & Fatal Error Tests
# ==============================================================================

def test_scan_fatal_exit_code_2_failed(tmp_path: Path):
    """Verify non-zero fatal exit codes produce FAILED status."""
    adapter = SemgrepAdapter(binary_path="semgrep")
    target_dir = tmp_path / "my_project"
    target_dir.mkdir()

    raw_stderr = f"Error scanning path {target_dir}: rule syntax error."
    mock_proc = MagicMock()
    mock_proc.returncode = 2
    mock_proc.communicate.return_value = ("", raw_stderr)

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/semgrep"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=target_dir)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "rule syntax error" in result.error_message
    assert str(target_dir) not in result.error_message
    assert "<workspace>" in result.error_message


def test_scan_fatal_exit_code_takes_precedence_over_partial_json(tmp_path: Path):
    """Verify fatal exit code 2 produces FAILED even if partial JSON was emitted."""
    adapter = SemgrepAdapter(binary_path="semgrep")

    partial_json = json.dumps({"results": [{"check_id": "rule-1"}]})
    mock_proc = MagicMock()
    mock_proc.returncode = 2
    mock_proc.communicate.return_value = (partial_json, "Fatal crash during execution.")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/semgrep"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "Fatal crash during execution" in result.error_message


def test_scan_fatal_exit_code_7_out_of_memory(tmp_path: Path):
    """Verify exit code 7 (Out of memory) produces FAILED status."""
    adapter = SemgrepAdapter(binary_path="semgrep")

    mock_proc = MagicMock()
    mock_proc.returncode = 7
    mock_proc.communicate.return_value = ("", "Out of memory error.")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/semgrep"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "Out of memory" in result.error_message


# ==============================================================================
# JSON Validation Tests: Malformed, Missing Results, Invalid Results Type
# ==============================================================================

def test_scan_returns_failed_on_malformed_json(tmp_path: Path):
    """Verify scan returns FAILED status when stdout is malformed JSON."""
    adapter = SemgrepAdapter(binary_path="semgrep")

    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = ("Not valid JSON at all!", "")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/semgrep"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "invalid or malformed JSON" in result.error_message


def test_scan_returns_failed_when_results_key_missing(tmp_path: Path):
    """Verify scan returns FAILED status when JSON lacks 'results' key."""
    adapter = SemgrepAdapter(binary_path="semgrep")

    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = (json.dumps({"version": "1.0.0", "errors": []}), "")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/semgrep"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "invalid or malformed JSON" in result.error_message


def test_scan_returns_failed_when_results_not_a_list(tmp_path: Path):
    """Verify scan returns FAILED status when JSON 'results' is not a list."""
    adapter = SemgrepAdapter(binary_path="semgrep")

    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = (json.dumps({"results": "invalid_string_instead_of_list"}), "")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/semgrep"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "invalid or malformed JSON" in result.error_message


def test_scan_returns_failed_when_json_top_level_is_not_dict(tmp_path: Path):
    """Verify scan returns FAILED status when stdout JSON is a list instead of dict."""
    adapter = SemgrepAdapter(binary_path="semgrep")

    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = (json.dumps(["item1", "item2"]), "")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/semgrep"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "invalid or malformed JSON" in result.error_message


# ==============================================================================
# Successful Scans: Exit Codes 0 & 1, Clean vs Findings
# ==============================================================================

def test_scan_success_clean_exit_code_0_zero_findings(tmp_path: Path):
    """Verify clean scan with exit code 0 and empty results array."""
    adapter = SemgrepAdapter(binary_path="semgrep")

    clean_json = {
        "results": [],
        "errors": [],
        "paths": {"scanned": ["main.py"]},
        "version": "1.98.0",
    }
    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = (json.dumps(clean_json), "")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/semgrep"), \
         patch("subprocess.Popen", return_value=mock_proc) as mock_popen:
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.SUCCESS
    assert result.findings_count == 0
    assert result.is_clean is True
    assert result.has_findings is False
    assert result.version == "1.98.0"
    assert result.error_message is None
    assert result.raw_output == clean_json

    # Verify subprocess argument array has shell=False and --json flag
    args, kwargs = mock_popen.call_args
    assert kwargs.get("shell") is False
    assert "--json" in args[0]
    assert "--config" in args[0]


def test_scan_success_exit_code_0_with_findings(tmp_path: Path):
    """Verify successful scan with exit code 0 and security findings."""
    adapter = SemgrepAdapter(binary_path="semgrep")

    findings_json = {
        "results": [
            {
                "check_id": "python.lang.security.deserialization.pickle.avoid-pickle",
                "path": "app/utils.py",
                "start": {"line": 12, "col": 5},
                "end": {"line": 12, "col": 20},
                "extra": {"message": "Avoid using pickle.", "severity": "WARNING"},
            }
        ],
        "errors": [],
        "version": "1.98.0",
    }
    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = (json.dumps(findings_json), "")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/semgrep"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.SUCCESS
    assert result.findings_count == 1
    assert result.is_clean is False
    assert result.has_findings is True
    assert result.version == "1.98.0"


def test_scan_success_exit_code_1_with_blocking_findings(tmp_path: Path):
    """
    Verify exit code 1 with findings is recognized as a successful scan.
    In Semgrep, exit code 1 is emitted when findings are detected under rule-error policies.
    """
    adapter = SemgrepAdapter(binary_path="semgrep")

    findings_json = {
        "results": [
            {
                "check_id": "python.flask.security.audit.hardcoded-config-secret-key",
                "path": "app/config.py",
                "start": {"line": 4, "col": 1},
                "end": {"line": 4, "col": 35},
                "extra": {"message": "Hardcoded secret key.", "severity": "ERROR"},
            }
        ],
        "errors": [],
        "version": "1.98.0",
    }
    mock_proc = MagicMock()
    mock_proc.returncode = 1  # Exit code 1 indicates findings detected
    mock_proc.communicate.return_value = (json.dumps(findings_json), "")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/semgrep"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.SUCCESS
    assert result.findings_count == 1
    assert result.is_clean is False
    assert result.has_findings is True


# ==============================================================================
# Path Sanitization & Diagnostic Bounding Tests
# ==============================================================================

def test_sanitize_diagnostic_output_strips_windows_and_posix_paths(tmp_path: Path):
    """Verify path sanitization replaces Windows backslash and POSIX paths."""
    target_path = tmp_path / "scan_target"
    target_path.mkdir()

    raw_text = (
        f"Windows path: {str(target_path)}\\app.py\n"
        f"Posix path: {target_path.as_posix()}/app.py\n"
        f"Resolved: {str(target_path.resolve())}\\app.py"
    )

    cleaned = sanitize_diagnostic_output(raw_text, target_path)

    assert str(target_path) not in cleaned
    assert target_path.as_posix() not in cleaned
    assert str(target_path.resolve()) not in cleaned
    assert "<workspace>\\app.py" in cleaned
    assert "<workspace>/app.py" in cleaned


def test_sanitize_diagnostic_output_truncates_large_output(tmp_path: Path):
    """Verify diagnostic output is bounded to MAX_DIAGNOSTIC_OUTPUT_CHARS."""
    target_path = tmp_path / "scan_target"
    target_path.mkdir()

    huge_text = "E" * 5000
    cleaned = sanitize_diagnostic_output(huge_text, target_path)

    assert len(cleaned) <= MAX_DIAGNOSTIC_OUTPUT_CHARS + 25
    assert "... [truncated]" in cleaned


# ==============================================================================
# Subprocess Environment Allowlist Tests
# ==============================================================================

def test_scan_environment_forwards_allowlisted_windows_vars(tmp_path: Path):
    """Verify SemgrepAdapter.scan forwards allowlisted Windows runtime variables when present."""
    adapter = SemgrepAdapter(binary_path="semgrep")
    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = (
        json.dumps({"results": [], "errors": [], "version": "1.186.0"}),
        "",
    )

    custom_env = {
        "PATH": "C:\\Windows\\system32;C:\\Python",
        "SYSTEMROOT": "C:\\Windows",
        "LOCALAPPDATA": "C:\\Users\\test\\AppData\\Local",
        "APPDATA": "C:\\Users\\test\\AppData\\Roaming",
        "USERPROFILE": "C:\\Users\\test",
        "TEMP": "C:\\Users\\test\\AppData\\Local\\Temp",
        "TMP": "C:\\Users\\test\\AppData\\Local\\Temp",
        "HOMEDRIVE": "C:",
        "HOMEPATH": "\\Users\\test",
        # Sensitive / unrelated environment variables that MUST NOT be forwarded:
        "GITHUB_TOKEN": "ghp_secret123456789",
        "SECRET_KEY": "super-secret-key",
        "DATABASE_URL": "sqlite:///test.db",
        "AWS_SECRET_ACCESS_KEY": "aws-secret",
    }

    with patch.object(adapter, "_resolve_binary", return_value="C:\\semgrep.exe"), \
         patch.dict("os.environ", custom_env, clear=True), \
         patch("subprocess.Popen", return_value=mock_proc) as mock_popen:
        adapter.scan(target_dir=tmp_path)

        assert mock_popen.called
        call_kwargs = mock_popen.call_args.kwargs
        passed_env = call_kwargs.get("env", {})

        # Verify required/allowlisted runtime vars are present
        assert passed_env.get("PATH") == "C:\\Windows\\system32;C:\\Python"
        assert passed_env.get("SYSTEMROOT") == "C:\\Windows"
        assert passed_env.get("LOCALAPPDATA") == "C:\\Users\\test\\AppData\\Local"
        assert passed_env.get("APPDATA") == "C:\\Users\\test\\AppData\\Roaming"
        assert passed_env.get("USERPROFILE") == "C:\\Users\\test"
        assert passed_env.get("TEMP") == "C:\\Users\\test\\AppData\\Local\\Temp"
        assert passed_env.get("TMP") == "C:\\Users\\test\\AppData\\Local\\Temp"
        assert passed_env.get("HOMEDRIVE") == "C:"
        assert passed_env.get("HOMEPATH") == "\\Users\\test"
        assert passed_env.get("PYTHONIOENCODING") == "utf-8"
        assert passed_env.get("SEMGREP_USER_AGENT_APPEND") == "SecurePulse"

        # Verify secrets and unrelated variables are NOT forwarded
        assert "GITHUB_TOKEN" not in passed_env
        assert "SECRET_KEY" not in passed_env
        assert "DATABASE_URL" not in passed_env
        assert "AWS_SECRET_ACCESS_KEY" not in passed_env


def test_scan_environment_handles_missing_optional_vars(tmp_path: Path):
    """Verify scan does not fail or add None when optional environment variables are missing."""
    adapter = SemgrepAdapter(binary_path="semgrep")
    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = (
        json.dumps({"results": [], "errors": [], "version": "1.186.0"}),
        "",
    )

    minimal_env = {
        "PATH": "/usr/bin",
        "SYSTEMROOT": "/systemroot",
    }

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/semgrep"), \
         patch.dict("os.environ", minimal_env, clear=True), \
         patch("subprocess.Popen", return_value=mock_proc) as mock_popen:
        result = adapter.scan(target_dir=tmp_path)

        assert result.status == ScannerExecutionStatus.SUCCESS
        call_kwargs = mock_popen.call_args.kwargs
        passed_env = call_kwargs.get("env", {})

        assert passed_env.get("PATH") == "/usr/bin"
        assert passed_env.get("SYSTEMROOT") == "/systemroot"
        assert passed_env.get("PYTHONIOENCODING") == "utf-8"
        assert passed_env.get("SEMGREP_USER_AGENT_APPEND") == "SecurePulse"

        for var in FORWARDED_ENV_VARS:
            assert var not in passed_env


def test_semgrep_subprocess_target_argument_and_cwd(tmp_path: Path):
    """
    Verify Semgrep CLI subprocess uses '.' as the scan target argument
    and target workspace directory as cwd.
    """
    adapter = SemgrepAdapter(binary_path="semgrep")
    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = (
        json.dumps({"results": [], "errors": [], "version": "1.106.0"}),
        "",
    )

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/semgrep"), \
         patch("subprocess.Popen", return_value=mock_proc) as mock_popen:
        result = adapter.scan(target_dir=tmp_path)

        assert result.status == ScannerExecutionStatus.SUCCESS
        assert mock_popen.called
        call_args, call_kwargs = mock_popen.call_args
        cmd = call_args[0]
        # CLI target argument must be "."
        assert cmd[-1] == "."
        # Working directory must be the resolved target directory
        assert call_kwargs.get("cwd") == tmp_path.resolve()


def test_semgrep_adapter_popen_utf8_encoding(tmp_path: Path):
    """Verify that Semgrep CLI subprocess is launched with explicit UTF-8 encoding and replace error handling."""
    adapter = SemgrepAdapter(binary_path="semgrep")
    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = (
        json.dumps({"results": [], "errors": [], "version": "1.186.0"}),
        "",
    )

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/semgrep"), \
         patch("subprocess.Popen", return_value=mock_proc) as mock_popen:
        result = adapter.scan(target_dir=tmp_path)

        assert result.status == ScannerExecutionStatus.SUCCESS
        assert mock_popen.called
        call_kwargs = mock_popen.call_args.kwargs
        assert call_kwargs.get("text") is True
        assert call_kwargs.get("encoding") == "utf-8"
        assert call_kwargs.get("errors") == "replace"


def test_semgrep_proxy_env_forwarding(tmp_path: Path):
    """Verify that proxy environment variables (including lowercase fallbacks) are forwarded to Semgrep subprocess."""
    adapter = SemgrepAdapter(binary_path="semgrep")
    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = (
        json.dumps({"results": [], "errors": [], "version": "1.186.0"}),
        "",
    )

    env_with_proxy = {
        "PATH": "C:\\Windows\\system32;C:\\Python",
        "SYSTEMROOT": "C:\\Windows",
        "HTTP_PROXY": "http://corp-proxy:8080",
        "https_proxy": "http://secure-proxy:8443",  # lowercase variant
        "no_proxy": "localhost,127.0.0.1",           # lowercase variant
        "UNSAFE_API_TOKEN": "secret_token_12345",
        "SECRET_KEY": "jwt_secret_val",
    }

    with patch.object(adapter, "_resolve_binary", return_value="C:\\semgrep.exe"), \
         patch.dict("os.environ", env_with_proxy, clear=True), \
         patch("subprocess.Popen", return_value=mock_proc) as mock_popen:
        adapter.scan(target_dir=tmp_path)

        assert mock_popen.called
        call_kwargs = mock_popen.call_args.kwargs
        passed_env = call_kwargs.get("env", {})

        # Verify proxy variables forwarded with uppercase keys
        assert passed_env.get("HTTP_PROXY") == "http://corp-proxy:8080"
        assert passed_env.get("HTTPS_PROXY") == "http://secure-proxy:8443"
        assert passed_env.get("NO_PROXY") == "localhost,127.0.0.1"

        # Verify unrelated and sensitive variables are NOT forwarded
        assert "UNSAFE_API_TOKEN" not in passed_env
        assert "SECRET_KEY" not in passed_env



