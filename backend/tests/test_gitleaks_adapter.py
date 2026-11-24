"""Unit tests for the Gitleaks scanner CLI adapter (Phase 6B)."""
import json
import os
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import patch, MagicMock

import pytest

from app.scanners.base import ScannerExecutionStatus
from app.scanners.gitleaks import (
    GitleaksAdapter,
    sanitize_diagnostic_output,
    MAX_DIAGNOSTIC_OUTPUT_CHARS,
)


def _make_mock_popen(returncode: int = 0, report_content: Any = None, stderr: str = ""):
    """Helper creating a mock Popen factory that populates the report file if requested."""
    def side_effect(*args, **kwargs):
        cmd = args[0] if args else kwargs.get("args", [])
        if "--report-path" in cmd:
            idx = cmd.index("--report-path")
            report_file = Path(cmd[idx + 1])
            if report_content is not None:
                text = report_content if isinstance(report_content, str) else json.dumps(report_content)
                report_file.write_text(text, encoding="utf-8")
        proc = MagicMock()
        proc.returncode = returncode
        proc.communicate.return_value = ("", stderr)
        proc.poll.return_value = returncode
        return proc

    return side_effect


# ==============================================================================
# Availability & Version Detection Tests (Cases 1, 2, 3, 4)
# ==============================================================================

def test_gitleaks_available():
    """1. Gitleaks executable available and returns True."""
    adapter = GitleaksAdapter(binary_path="gitleaks")
    mock_proc = MagicMock(returncode=0, stdout="v8.18.2\n", stderr="")

    with patch("shutil.which", return_value="/usr/bin/gitleaks"), \
         patch("subprocess.run", return_value=mock_proc) as mock_run:
        assert adapter.is_available() is True
        mock_run.assert_called_with(
            ["/usr/bin/gitleaks", "version"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=10,
        )


def test_gitleaks_executable_missing():
    """2. Gitleaks executable missing returns False for availability."""
    adapter = GitleaksAdapter(binary_path="nonexistent_gitleaks_binary_99999")
    with patch("shutil.which", return_value=None):
        assert adapter.is_available() is False
        assert adapter.get_version() is None


def test_gitleaks_version_retrieval():
    """3. Version retrieval extracts clean version string."""
    adapter = GitleaksAdapter(binary_path="gitleaks")
    mock_proc = MagicMock(returncode=0, stdout="v8.18.2\n", stderr="")

    with patch("shutil.which", return_value="/usr/bin/gitleaks"), \
         patch("subprocess.run", return_value=mock_proc):
        version = adapter.get_version()
        assert version == "v8.18.2"


def test_gitleaks_version_caching():
    """4. Version string is cached after initial retrieval."""
    adapter = GitleaksAdapter(binary_path="gitleaks")
    mock_proc = MagicMock(returncode=0, stdout="v8.18.2\n", stderr="")

    with patch("shutil.which", return_value="/usr/bin/gitleaks"), \
         patch("subprocess.run", return_value=mock_proc) as mock_run:
        v1 = adapter.get_version()
        v2 = adapter.get_version()
        assert v1 == "v8.18.2"
        assert v2 == "v8.18.2"
        mock_run.assert_called_once()


# ==============================================================================
# Exit Code Semantics: 0, 10, 1, and Fatal Codes
# ==============================================================================

def test_gitleaks_exit_code_0_with_empty_report_is_success(tmp_path: Path):
    """Exit code 0 with an empty report is SUCCESS with zero findings."""
    adapter = GitleaksAdapter(binary_path="gitleaks")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/gitleaks"), \
         patch.object(adapter, "get_version", return_value="v8.18.2"), \
         patch("subprocess.Popen", side_effect=_make_mock_popen(returncode=0, report_content=[])):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.SUCCESS
    assert result.findings_count == 0
    assert result.is_clean is True
    assert result.has_findings is False
    assert result.version == "v8.18.2"
    assert result.raw_output == {"results": []}


def test_gitleaks_exit_code_10_with_valid_findings_is_success(tmp_path: Path):
    """Exit code 10 with valid findings report is SUCCESS with findings preserved."""
    adapter = GitleaksAdapter(binary_path="gitleaks")

    leak_findings = [
        {
            "Description": "Generic API Key",
            "Secret": "REDACTED",
            "Match": "api_key = \"REDACTED\"",
            "File": "config.py",
            "StartLine": 10,
            "EndLine": 10,
            "RuleID": "generic-api-key",
        },
        {
            "Description": "AWS Access Key",
            "Secret": "REDACTED",
            "Match": "aws_key = \"REDACTED\"",
            "File": "deploy.sh",
            "StartLine": 4,
            "EndLine": 4,
            "RuleID": "aws-access-token",
        },
    ]

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/gitleaks"), \
         patch.object(adapter, "get_version", return_value="v8.18.2"), \
         patch("subprocess.Popen", side_effect=_make_mock_popen(returncode=10, report_content=leak_findings)):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.SUCCESS
    assert result.findings_count == 2
    assert result.has_findings is True
    assert result.is_clean is False
    assert result.version == "v8.18.2"
    assert len(result.raw_output["results"]) == 2


def test_gitleaks_exit_code_1_with_empty_valid_report_is_failed(tmp_path: Path):
    """Exit code 1 indicates an execution/scan error and must produce FAILED even with empty report."""
    adapter = GitleaksAdapter(binary_path="gitleaks")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/gitleaks"), \
         patch("subprocess.Popen", side_effect=_make_mock_popen(returncode=1, report_content=[])):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "exit code 1" in result.error_message


def test_gitleaks_exit_code_1_with_partial_report_with_findings_is_failed(tmp_path: Path):
    """Exit code 1 with a partial report containing findings must still produce FAILED."""
    adapter = GitleaksAdapter(binary_path="gitleaks")

    partial_findings = [
        {
            "Description": "Partial Token",
            "Secret": "partial_secret_val",
            "File": "broken.py",
            "StartLine": 1,
            "EndLine": 1,
            "RuleID": "partial-token",
        }
    ]

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/gitleaks"), \
         patch("subprocess.Popen", side_effect=_make_mock_popen(returncode=1, report_content=partial_findings, stderr="Error reading file broken.py")):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "exit code 1" in result.error_message or "Error reading file" in result.error_message
    assert "partial_secret_val" not in (result.error_message or "")


def test_gitleaks_exit_code_10_with_empty_report_is_failed(tmp_path: Path):
    """Exit code 10 without findings indicates inconsistent CLI output and produces FAILED."""
    adapter = GitleaksAdapter(binary_path="gitleaks")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/gitleaks"), \
         patch("subprocess.Popen", side_effect=_make_mock_popen(returncode=10, report_content=[])):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "empty findings report" in result.error_message


def test_gitleaks_exit_code_0_with_unexpected_findings_is_failed(tmp_path: Path):
    """Exit code 0 accompanied by findings indicates inconsistent state and produces FAILED."""
    adapter = GitleaksAdapter(binary_path="gitleaks")

    findings = [{"Description": "Ghost Secret", "File": "a.txt"}]
    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/gitleaks"), \
         patch("subprocess.Popen", side_effect=_make_mock_popen(returncode=0, report_content=findings)):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "findings were present" in result.error_message


def test_gitleaks_fatal_exit_code(tmp_path: Path):
    """Exit code >= 2 is treated as a fatal execution failure (FAILED)."""
    adapter = GitleaksAdapter(binary_path="gitleaks")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/gitleaks"), \
         patch("subprocess.Popen", side_effect=_make_mock_popen(returncode=2, stderr="fatal: invalid flag --unknown")):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "invalid flag" in result.error_message
    assert result.findings_count == 0


# ==============================================================================
# Timeout, Process Tree Termination & Malformed Structures
# ==============================================================================

def test_gitleaks_timeout_and_process_tree_termination(tmp_path: Path):
    """Timeout triggers TIMEOUT status and invokes kill_process_tree."""
    adapter = GitleaksAdapter(binary_path="gitleaks", timeout=1)

    mock_proc = MagicMock()
    mock_proc.poll.return_value = None
    mock_proc.communicate.side_effect = subprocess.TimeoutExpired(cmd=["gitleaks"], timeout=1)

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/gitleaks"), \
         patch("subprocess.Popen", return_value=mock_proc), \
         patch("app.scanners.gitleaks.kill_process_tree") as mock_kill:
        result = adapter.scan(target_dir=tmp_path, timeout=1)

    assert result.status == ScannerExecutionStatus.TIMEOUT
    assert "timed out after 1 seconds" in result.error_message
    assert result.findings_count == 0
    mock_kill.assert_called_once_with(mock_proc)


def test_gitleaks_malformed_json(tmp_path: Path):
    """Malformed JSON in report file results in FAILED status."""
    adapter = GitleaksAdapter(binary_path="gitleaks")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/gitleaks"), \
         patch("subprocess.Popen", side_effect=_make_mock_popen(returncode=0, report_content="{invalid json")):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "invalid or malformed JSON" in result.error_message


def test_gitleaks_unexpected_json_structure(tmp_path: Path):
    """Report JSON not being a list results in FAILED status."""
    adapter = GitleaksAdapter(binary_path="gitleaks")

    # Dict instead of list
    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/gitleaks"), \
         patch("subprocess.Popen", side_effect=_make_mock_popen(returncode=0, report_content={"not": "a list"})):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "invalid or malformed JSON" in result.error_message


# ==============================================================================
# Secret Redaction & Sanitization Auditing
# ==============================================================================

def test_gitleaks_workspace_path_sanitization(tmp_path: Path):
    """Sanitization strips workspace paths in Windows and POSIX forms and truncates."""
    target_path = tmp_path / "secret_workspace"
    target_path.mkdir()

    raw_stderr = (
        f"Scanning {str(target_path)}\\app.py failed.\n"
        f"Also POSIX {target_path.as_posix()}/deploy.sh had error."
    )

    cleaned = sanitize_diagnostic_output(raw_stderr, target_path)
    assert str(target_path) not in cleaned
    assert target_path.as_posix() not in cleaned
    assert "<workspace>\\app.py" in cleaned
    assert "<workspace>/deploy.sh" in cleaned

    # Bounding check
    huge_err = "X" * 3000
    bounded = sanitize_diagnostic_output(huge_err, target_path)
    assert len(bounded) <= MAX_DIAGNOSTIC_OUTPUT_CHARS + 25
    assert "... [truncated]" in bounded


def test_gitleaks_dummy_secret_in_stderr_never_appears_in_diagnostics(tmp_path: Path):
    """A dummy secret in stderr never appears in diagnostics or error messages."""
    target_path = tmp_path / "scan_repo"
    target_path.mkdir()

    dummy_secret = "ghp_12345SECRETvalueToNeverExpose"
    raw_diagnostic = f"Warning: Failed parsing rule for token={dummy_secret} in {target_path}"

    cleaned = sanitize_diagnostic_output(raw_diagnostic, target_path)

    # Prove dummy secret is never exposed in cleaned diagnostic output
    assert dummy_secret not in cleaned
    assert "token=<redacted>" in cleaned

    # Also verify in a failed scan result
    adapter = GitleaksAdapter(binary_path="gitleaks")
    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/gitleaks"), \
         patch("subprocess.Popen", side_effect=_make_mock_popen(returncode=2, stderr=raw_diagnostic)):
        result = adapter.scan(target_dir=target_path)

    assert result.status == ScannerExecutionStatus.FAILED
    assert dummy_secret not in result.error_message
    assert "token=<redacted>" in result.error_message


def test_gitleaks_dummy_secret_in_report_contents_never_appears_in_error_messages(tmp_path: Path):
    """A dummy secret in report contents never leaks into error_message on failure."""
    target_path = tmp_path / "scan_repo"
    target_path.mkdir()

    dummy_secret = "super_secret_payload_98765"
    malformed_with_secret = f"{{\n  \"leaked_token\": \"{dummy_secret}\"\n  BROKEN_JSON"

    adapter = GitleaksAdapter(binary_path="gitleaks")
    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/gitleaks"), \
         patch("subprocess.Popen", side_effect=_make_mock_popen(returncode=10, report_content=malformed_with_secret)):
        result = adapter.scan(target_dir=target_path)

    assert result.status == ScannerExecutionStatus.FAILED
    assert dummy_secret not in (result.error_message or "")
    assert "invalid or malformed JSON" in result.error_message


def test_gitleaks_raw_finding_data_preserved_internally_when_appropriate(tmp_path: Path):
    """Raw finding data remains available internally in raw_output on SUCCESS."""
    adapter = GitleaksAdapter(binary_path="gitleaks")

    leak_payload = [
        {
            "Description": "High Entropy API Key",
            "Secret": "raw_sensitive_secret_value_123",
            "Match": "key = 'raw_sensitive_secret_value_123'",
            "File": "secrets.env",
            "StartLine": 5,
            "EndLine": 5,
            "RuleID": "high-entropy-key",
        }
    ]

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/gitleaks"), \
         patch.object(adapter, "get_version", return_value="v8.18.2"), \
         patch("subprocess.Popen", side_effect=_make_mock_popen(returncode=10, report_content=leak_payload)):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.SUCCESS
    assert result.findings_count == 1
    # Raw finding data is preserved internally for future parsers
    assert result.raw_output["results"][0]["Secret"] == "raw_sensitive_secret_value_123"
    assert result.raw_output["results"][0]["Match"] == "key = 'raw_sensitive_secret_value_123'"
    assert result.error_message is None


# ==============================================================================
# Subprocess Safety & Configuration Tests
# ==============================================================================

def test_gitleaks_subprocess_shell_false_and_arg_arrays(tmp_path: Path):
    """Subprocess invocation uses shell=False, argument arrays, --redact, and --exit-code 10."""
    adapter = GitleaksAdapter(binary_path="custom-gitleaks")

    with patch.object(adapter, "_resolve_binary", return_value="/opt/bin/custom-gitleaks"), \
         patch.object(adapter, "get_version", return_value="v8.18.2"), \
         patch("subprocess.Popen", side_effect=_make_mock_popen(returncode=0, report_content=[])) as mock_popen:
        adapter.scan(target_dir=tmp_path)

    mock_popen.assert_called_once()
    args, kwargs = mock_popen.call_args
    cmd = args[0]
    assert isinstance(cmd, list)
    assert cmd[0] == "/opt/bin/custom-gitleaks"
    assert cmd[1] == "dir"
    assert cmd[2] == str(tmp_path.resolve())
    assert "--report-format" in cmd
    assert "json" in cmd
    assert "--report-path" in cmd
    assert "--redact" in cmd
    assert "--exit-code" in cmd
    assert "10" in cmd
    assert kwargs.get("shell") is False
    assert kwargs.get("cwd") == tmp_path.resolve()


def test_gitleaks_configurable_executable_and_timeout(tmp_path: Path):
    """Configurable executable path and timeout are respected."""
    adapter = GitleaksAdapter(binary_path="/custom/path/gitleaks", timeout=2)
    assert adapter.binary_path == "/custom/path/gitleaks"
    assert adapter.timeout == 2

    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = ("", "")

    with patch.object(adapter, "_resolve_binary", return_value="/custom/path/gitleaks"), \
         patch.object(adapter, "get_version", return_value="v8.18.2"), \
         patch("subprocess.Popen", return_value=mock_proc):
        adapter.scan(target_dir=tmp_path, timeout=5)

    mock_proc.communicate.assert_called_with(timeout=5)


def test_gitleaks_adapter_popen_utf8_encoding(tmp_path: Path):
    """Verify that Gitleaks CLI subprocess is launched with explicit UTF-8 encoding and replace error handling."""
    adapter = GitleaksAdapter(binary_path="gitleaks")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/gitleaks"), \
         patch.object(adapter, "get_version", return_value="v8.18.2"), \
         patch("subprocess.Popen", side_effect=_make_mock_popen(returncode=0, report_content=[])) as mock_popen:
        result = adapter.scan(target_dir=tmp_path)

        assert result.status == ScannerExecutionStatus.SUCCESS
        assert mock_popen.called
        call_kwargs = mock_popen.call_args.kwargs
        assert call_kwargs.get("text") is True
        assert call_kwargs.get("encoding") == "utf-8"
        assert call_kwargs.get("errors") == "replace"


def test_gitleaks_windows_env_allowlist_forwarding(tmp_path: Path):
    """Verify that safe Windows and proxy environment variables are forwarded to Gitleaks subprocess."""
    adapter = GitleaksAdapter(binary_path="gitleaks")

    mock_env = {
        "PATH": "C:\\Windows\\system32;C:\\Tools",
        "SYSTEMROOT": "C:\\Windows",
        "LOCALAPPDATA": "C:\\Users\\User\\AppData\\Local",
        "APPDATA": "C:\\Users\\User\\AppData\\Roaming",
        "USERPROFILE": "C:\\Users\\User",
        "TEMP": "C:\\Users\\User\\AppData\\Local\\Temp",
        "TMP": "C:\\Users\\User\\AppData\\Local\\Temp",
        "HOMEDRIVE": "C:",
        "HOMEPATH": "\\Users\\User",
        "HTTPS_PROXY": "http://proxy.internal:8080",
        "UNSAFE_API_KEY": "secret_key_to_not_forward",
    }

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/gitleaks"), \
         patch.object(adapter, "get_version", return_value="v8.18.2"), \
         patch.dict(os.environ, mock_env, clear=True), \
         patch("subprocess.Popen", side_effect=_make_mock_popen(returncode=0, report_content=[])) as mock_popen:
        result = adapter.scan(target_dir=tmp_path)

        assert result.status == ScannerExecutionStatus.SUCCESS
        assert mock_popen.called
        call_kwargs = mock_popen.call_args.kwargs
        passed_env = call_kwargs.get("env", {})

        assert passed_env["LOCALAPPDATA"] == "C:\\Users\\User\\AppData\\Local"
        assert passed_env["APPDATA"] == "C:\\Users\\User\\AppData\\Roaming"
        assert passed_env["USERPROFILE"] == "C:\\Users\\User"
        assert passed_env["TEMP"] == "C:\\Users\\User\\AppData\\Local\\Temp"
        assert passed_env["TMP"] == "C:\\Users\\User\\AppData\\Local\\Temp"
        assert passed_env["HOMEDRIVE"] == "C:"
        assert passed_env["HOMEPATH"] == "\\Users\\User"
        assert passed_env["HTTPS_PROXY"] == "http://proxy.internal:8080"
        assert passed_env["PYTHONIOENCODING"] == "utf-8"
        assert "UNSAFE_API_KEY" not in passed_env

