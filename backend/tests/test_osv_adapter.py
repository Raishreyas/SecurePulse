"""Unit tests for the OSV-Scanner CLI adapter (Phase 6A)."""
import json
import os
import subprocess
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from app.scanners.base import ScannerExecutionStatus
from app.scanners.osv import (
    OSVScannerAdapter,
    sanitize_diagnostic_output,
    MAX_DIAGNOSTIC_OUTPUT_CHARS,
    FORWARDED_ENV_VARS,
)


# ==============================================================================
# Availability & Version Detection Tests (Cases 1, 2, 3)
# ==============================================================================

def test_osv_scanner_available():
    """1. OSV-Scanner executable available and returns True."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")
    mock_proc = MagicMock(returncode=0, stdout="osv-scanner version: 1.8.2\n", stderr="")

    with patch("shutil.which", return_value="/usr/bin/osv-scanner"), \
         patch("subprocess.run", return_value=mock_proc) as mock_run:
        assert adapter.is_available() is True
        mock_run.assert_called_with(
            ["/usr/bin/osv-scanner", "--version"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=10,
        )


def test_osv_scanner_executable_missing():
    """2. OSV-Scanner executable missing returns False for availability."""
    adapter = OSVScannerAdapter(binary_path="nonexistent_osv_binary_99999")
    with patch("shutil.which", return_value=None):
        assert adapter.is_available() is False
        assert adapter.get_version() is None


def test_osv_scanner_version_retrieval():
    """3. Version retrieval extracts clean version string."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")
    mock_proc = MagicMock(returncode=0, stdout="1.8.2 (commit abcdef123)\n", stderr="")

    with patch("shutil.which", return_value="/usr/bin/osv-scanner"), \
         patch("subprocess.run", return_value=mock_proc):
        version = adapter.get_version()
        assert version == "1.8.2 (commit abcdef123)"


def test_osv_scanner_version_caching():
    """Verify version string is cached after initial retrieval."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")
    mock_proc = MagicMock(returncode=0, stdout="1.8.2\n", stderr="")

    with patch("shutil.which", return_value="/usr/bin/osv-scanner"), \
         patch("subprocess.run", return_value=mock_proc) as mock_run:
        v1 = adapter.get_version()
        v2 = adapter.get_version()
        assert v1 == "1.8.2"
        assert v2 == "1.8.2"
        mock_run.assert_called_once()


# ==============================================================================
# Successful Scans & Exit Code Behavior (Cases 4, 5, 6, 11, 12)
# ==============================================================================

def test_osv_scanner_success_with_vulnerabilities(tmp_path: Path):
    """4. Successful scan with vulnerabilities detected (exit code 1 or 0 with findings)."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")

    vuln_json = {
        "results": [
            {
                "source": {"path": "package-lock.json", "type": "lockfile"},
                "packages": [
                    {
                        "package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
                        "vulnerabilities": [
                            {"id": "GHSA-p6mc-m468-83gw", "summary": "Prototype Pollution in lodash"},
                            {"id": "GHSA-29mw-wpgm-hmr9", "summary": "Regular Expression Denial of Service"},
                        ],
                    }
                ],
            }
        ]
    }

    mock_proc = MagicMock()
    mock_proc.returncode = 1  # Exit code 1 indicates vulnerabilities found
    mock_proc.communicate.return_value = (json.dumps(vuln_json), "")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch.object(adapter, "get_version", return_value="1.8.2"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.SUCCESS
    assert result.findings_count == 2
    assert result.has_findings is True
    assert result.is_clean is False
    assert result.version == "1.8.2"
    assert result.raw_output == vuln_json


def test_osv_scanner_success_zero_vulnerabilities(tmp_path: Path):
    """5. Successful scan with zero vulnerabilities (exit code 0)."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")

    clean_json = {"results": []}

    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = (json.dumps(clean_json), "")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch.object(adapter, "get_version", return_value="1.8.2"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.SUCCESS
    assert result.findings_count == 0
    assert result.is_clean is True
    assert result.has_findings is False
    assert result.version == "1.8.2"
    assert result.raw_output == clean_json


def test_osv_scanner_non_zero_exit_with_valid_vulnerability_json(tmp_path: Path):
    """6. Non-zero exit code 1 with valid vulnerability JSON is classified as SUCCESS."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")

    vuln_json = {
        "results": [
            {
                "source": {"path": "requirements.txt", "type": "requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "django", "version": "2.2", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {"id": "GHSA-v6rh-hp5x-86rv", "summary": "SQL Injection in Django"}
                        ],
                    }
                ],
            }
        ]
    }

    mock_proc = MagicMock()
    mock_proc.returncode = 1  # Verified OSV-Scanner behavior: exit 1 on findings
    mock_proc.communicate.return_value = (json.dumps(vuln_json), "Vulnerabilities found.")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch.object(adapter, "get_version", return_value="1.8.2"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.SUCCESS
    assert result.findings_count == 1
    assert result.has_findings is True
    assert result.version == "1.8.2"


# ==============================================================================
# Timeout, Fatal Errors & Malformed Structures (Cases 7, 8, 9)
# ==============================================================================

def test_osv_scanner_timeout_and_process_tree_termination(tmp_path: Path):
    """7. Timeout triggers TIMEOUT status and invokes kill_process_tree."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner", timeout=1)

    mock_proc = MagicMock()
    mock_proc.poll.return_value = None
    mock_proc.communicate.side_effect = subprocess.TimeoutExpired(cmd=["osv-scanner"], timeout=1)

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch("subprocess.Popen", return_value=mock_proc), \
         patch("app.scanners.osv.kill_process_tree") as mock_kill:
        result = adapter.scan(target_dir=tmp_path, timeout=1)

    assert result.status == ScannerExecutionStatus.TIMEOUT
    assert "timed out after 1 seconds" in result.error_message
    assert result.findings_count == 0
    mock_kill.assert_called_once_with(mock_proc)


def test_osv_scanner_fatal_exit_code(tmp_path: Path):
    """Exit code >= 2 is treated as a fatal execution failure (FAILED)."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")

    mock_proc = MagicMock()
    mock_proc.returncode = 127  # e.g. general fatal runtime error
    mock_proc.communicate.return_value = ("", "Fatal error: failed to initialize database cache.")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "failed to initialize database cache" in result.error_message
    assert result.findings_count == 0


def test_osv_scanner_malformed_json(tmp_path: Path):
    """8. Malformed JSON on stdout results in FAILED status."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")

    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = ("{malformed: not valid json}", "")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "invalid or malformed JSON" in result.error_message


def test_osv_scanner_unexpected_json_structure(tmp_path: Path):
    """9. Missing 'results' key or results not a list results in FAILED status."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")

    # Missing results key
    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = (json.dumps({"error": "something went wrong"}), "")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "invalid or malformed JSON" in result.error_message

    # Results not a list
    mock_proc.communicate.return_value = (json.dumps({"results": "invalid_string"}), "")
    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result2 = adapter.scan(target_dir=tmp_path)

    assert result2.status == ScannerExecutionStatus.FAILED


# ==============================================================================
# Sanitization & Security (Cases 10, 11, 12)
# ==============================================================================

def test_osv_scanner_sanitization_of_workspace_paths_and_stderr(tmp_path: Path):
    """10. Sanitization strips workspace paths in Windows and POSIX forms and truncates."""
    target_path = tmp_path / "secret_workspace"
    target_path.mkdir()

    raw_stderr = (
        f"Scanning {str(target_path)}\\package-lock.json failed.\n"
        f"Also POSIX {target_path.as_posix()}/yarn.lock was unreachable."
    )

    cleaned = sanitize_diagnostic_output(raw_stderr, target_path)
    assert str(target_path) not in cleaned
    assert target_path.as_posix() not in cleaned
    assert "<workspace>\\package-lock.json" in cleaned
    assert "<workspace>/yarn.lock" in cleaned

    # Bounding check
    huge_err = "X" * 3000
    bounded = sanitize_diagnostic_output(huge_err, target_path)
    assert len(bounded) <= MAX_DIAGNOSTIC_OUTPUT_CHARS + 25
    assert "... [truncated]" in bounded


def test_osv_scanner_subprocess_shell_false_and_arg_arrays(tmp_path: Path):
    """11. Subprocess invocation uses shell=False and argument arrays."""
    adapter = OSVScannerAdapter(binary_path="custom-osv")

    clean_json = {"results": []}
    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = (json.dumps(clean_json), "")

    with patch.object(adapter, "_resolve_binary", return_value="/opt/bin/custom-osv"), \
         patch.object(adapter, "get_version", return_value="1.8.2"), \
         patch("subprocess.Popen", return_value=mock_proc) as mock_popen:
        adapter.scan(target_dir=tmp_path)

    mock_popen.assert_called_once()
    args, kwargs = mock_popen.call_args
    cmd = args[0]
    assert isinstance(cmd, list)
    assert cmd[0] == "/opt/bin/custom-osv"
    assert cmd[1] == "scan"
    assert cmd[2] == "source"
    assert cmd[3] == "--format"
    assert cmd[4] == "json"
    assert cmd[5] == "-r"
    assert cmd[6] == str(tmp_path.resolve())
    assert kwargs.get("shell") is False
    assert kwargs.get("cwd") == tmp_path.resolve()


def test_osv_scanner_configurable_executable_and_timeout(tmp_path: Path):
    """12. Configurable executable path and timeout are respected."""
    adapter = OSVScannerAdapter(binary_path="/custom/path/osv-scanner", timeout=2)
    assert adapter.binary_path == "/custom/path/osv-scanner"
    assert adapter.timeout == 2

    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = (json.dumps({"results": []}), "")

    with patch.object(adapter, "_resolve_binary", return_value="/custom/path/osv-scanner"), \
         patch.object(adapter, "get_version", return_value="1.8.2"), \
         patch("subprocess.Popen", return_value=mock_proc):
        adapter.scan(target_dir=tmp_path, timeout=5)

    # communicate was called with the per-scan override timeout 5
    mock_proc.communicate.assert_called_with(timeout=5)


def test_osv_scanner_no_package_sources_found_is_clean_success(tmp_path: Path):
    """13. 'No package sources found' exit code 2 is handled gracefully as clean SUCCESS with 0 findings."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")
    mock_proc = MagicMock()
    mock_proc.returncode = 2
    mock_proc.communicate.return_value = (
        "",
        "Scanning dir <workspace>\nNo package sources found, --help for usage information.\n",
    )

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch.object(adapter, "get_version", return_value="2.7.0"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.SUCCESS
    assert result.findings_count == 0
    assert result.is_clean is True
    assert result.raw_output == {"results": []}


# ==============================================================================
# Phase 11A.2 Reliability & Regression Tests
# ==============================================================================

def test_osv_scanner_exit_zero_with_benign_progress_stderr_success(tmp_path: Path):
    """1. Exit code 0 with benign progress messages on stderr and valid JSON -> SUCCESS."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")
    mock_proc = MagicMock()
    mock_proc.returncode = 0
    benign_stderr = (
        "Scanning dir C:\\workspace\\repo\n"
        "Starting filesystem walk for root: C:\\\n"
        "Scanned C:\\workspace\\repo\\package-lock.json file and found 778 packages\n"
        "End status: 35 dirs visited, 89 inodes visited, 1 Extract calls, 127.111ms elapsed"
    )
    mock_proc.communicate.return_value = (json.dumps({"results": []}), benign_stderr)

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch.object(adapter, "get_version", return_value="2.7.0"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.SUCCESS
    assert result.findings_count == 0
    assert result.is_clean is True
    assert result.error_message is None
    assert result.raw_output == {"results": []}


def test_osv_scanner_exit_one_with_findings_and_benign_stderr(tmp_path: Path):
    """2. Exit code 1 with findings and benign stderr -> SUCCESS with findings."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")
    mock_proc = MagicMock()
    mock_proc.returncode = 1
    vuln_json = {
        "results": [
            {
                "source": {"path": "package-lock.json", "type": "lockfile"},
                "packages": [
                    {
                        "package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
                        "vulnerabilities": [{"id": "GHSA-p6mc-m468-83gw"}],
                    }
                ],
            }
        ]
    }
    benign_stderr = (
        "Scanning dir <workspace>\n"
        "Scanned package-lock.json file and found 778 packages\n"
        "End status: 35 dirs visited"
    )
    mock_proc.communicate.return_value = (json.dumps(vuln_json), benign_stderr)

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch.object(adapter, "get_version", return_value="2.7.0"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.SUCCESS
    assert result.findings_count == 1
    assert result.has_findings is True
    assert result.error_message is None
    assert result.raw_output == vuln_json


def test_osv_scanner_exit_zero_with_results_null_success(tmp_path: Path):
    """3. Exit code 0 with valid results: null -> SUCCESS with zero findings."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")
    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = (
        json.dumps({"results": None, "experimental_config": {}}),
        "Scanning dir <workspace>\nEnd status: 1 Extract calls",
    )

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch.object(adapter, "get_version", return_value="2.7.0"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.SUCCESS
    assert result.findings_count == 0
    assert result.is_clean is True
    assert result.error_message is None
    assert result.raw_output["results"] == []


def test_osv_scanner_invalid_json_failed_with_sanitized_error(tmp_path: Path):
    """4. Invalid JSON -> FAILED with exit code and sanitized error."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")
    mock_proc = MagicMock()
    mock_proc.returncode = 0
    target_dir = tmp_path / "secret_folder"
    target_dir.mkdir()
    raw_stderr = f"Warning in {str(target_dir)}: parser encountered unexpected token."
    mock_proc.communicate.return_value = ("{malformed: not valid json}", raw_stderr)

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=target_dir)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "invalid or malformed JSON" in result.error_message
    assert "exit code 0" in result.error_message
    assert "<workspace>" in result.error_message
    assert str(target_dir) not in result.error_message


def test_osv_scanner_invalid_results_type_failed(tmp_path: Path):
    """5. Invalid results type (string, dict, number) -> FAILED."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")
    mock_proc = MagicMock()
    mock_proc.returncode = 0

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch("subprocess.Popen", return_value=mock_proc):
        # String results
        mock_proc.communicate.return_value = (json.dumps({"results": "not_a_list"}), "")
        res_str = adapter.scan(target_dir=tmp_path)
        assert res_str.status == ScannerExecutionStatus.FAILED
        assert "invalid or malformed JSON" in res_str.error_message
        assert "neither a list nor null" in res_str.error_message

        # Dict results
        mock_proc.communicate.return_value = (json.dumps({"results": {"item": "val"}}), "")
        res_dict = adapter.scan(target_dir=tmp_path)
        assert res_dict.status == ScannerExecutionStatus.FAILED
        assert "neither a list nor null" in res_dict.error_message

        # Int results
        mock_proc.communicate.return_value = (json.dumps({"results": 12345}), "")
        res_int = adapter.scan(target_dir=tmp_path)
        assert res_int.status == ScannerExecutionStatus.FAILED
        assert "neither a list nor null" in res_int.error_message


def test_osv_scanner_unexpected_exit_code_preserves_exit_code_in_error(tmp_path: Path):
    """6. Non-zero unexpected exit code -> FAILED, with actual exit code visible in error."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")
    mock_proc = MagicMock()
    mock_proc.returncode = 2
    target_dir = tmp_path / "my_project"
    target_dir.mkdir()
    raw_stderr = f"Fatal error in {str(target_dir)}: database corruption."
    mock_proc.communicate.return_value = ("", raw_stderr)

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=target_dir)

    assert result.status == ScannerExecutionStatus.FAILED
    assert "fatal error code 2" in result.error_message
    assert "<workspace>" in result.error_message
    assert str(target_dir) not in result.error_message
    assert "database corruption" in result.error_message


def test_osv_scanner_windows_env_allowlist_forwarding(tmp_path: Path):
    """7. Windows environment allowlist variables are forwarded to subprocess."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")
    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = (json.dumps({"results": []}), "")

    custom_env = {
        "PATH": "C:\\Windows\\system32",
        "SYSTEMROOT": "C:\\Windows",
        "LOCALAPPDATA": "C:\\Users\\test\\AppData\\Local",
        "APPDATA": "C:\\Users\\test\\AppData\\Roaming",
        "USERPROFILE": "C:\\Users\\test",
        "TEMP": "C:\\Users\\test\\AppData\\Local\\Temp",
        "TMP": "C:\\Users\\test\\AppData\\Local\\Temp",
        "HOMEDRIVE": "C:",
        "HOMEPATH": "\\Users\\test",
        "SUPER_SECRET_TOKEN": "should_never_be_forwarded",
    }

    with patch.dict(os.environ, custom_env, clear=True), \
         patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch.object(adapter, "get_version", return_value="2.7.0"), \
         patch("subprocess.Popen", return_value=mock_proc) as mock_popen:
        adapter.scan(target_dir=tmp_path)

    mock_popen.assert_called_once()
    _, kwargs = mock_popen.call_args
    passed_env = kwargs.get("env", {})

    assert passed_env.get("PATH") == "C:\\Windows\\system32"
    assert passed_env.get("SYSTEMROOT") == "C:\\Windows"
    assert passed_env.get("LOCALAPPDATA") == "C:\\Users\\test\\AppData\\Local"
    assert passed_env.get("APPDATA") == "C:\\Users\\test\\AppData\\Roaming"
    assert passed_env.get("USERPROFILE") == "C:\\Users\\test"
    assert passed_env.get("TEMP") == "C:\\Users\\test\\AppData\\Local\\Temp"
    assert passed_env.get("TMP") == "C:\\Users\\test\\AppData\\Local\\Temp"
    assert passed_env.get("HOMEDRIVE") == "C:"
    assert passed_env.get("HOMEPATH") == "\\Users\\test"
    assert passed_env.get("PYTHONIOENCODING") == "utf-8"
    assert "SUPER_SECRET_TOKEN" not in passed_env


def test_osv_scanner_proxy_variables_forwarded_when_present_and_absent(tmp_path: Path):
    """8. Proxy variables forwarded only when present in parent environment."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")
    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = (json.dumps({"results": []}), "")

    env_with_proxy = {
        "PATH": "C:\\Windows\\system32",
        "SYSTEMROOT": "C:\\Windows",
        "HTTP_PROXY": "http://corp-proxy:8080",
        "NO_PROXY": "localhost,127.0.0.1",
    }

    with patch.dict(os.environ, env_with_proxy, clear=True), \
         patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch.object(adapter, "get_version", return_value="2.7.0"), \
         patch("subprocess.Popen", return_value=mock_proc) as mock_popen:
        adapter.scan(target_dir=tmp_path)

    mock_popen.assert_called_once()
    _, kwargs = mock_popen.call_args
    passed_env = kwargs.get("env", {})

    assert passed_env.get("HTTP_PROXY") == "http://corp-proxy:8080"
    assert passed_env.get("NO_PROXY") == "localhost,127.0.0.1"
    assert "HTTPS_PROXY" not in passed_env


def test_osv_scanner_bom_prefixed_stdout_parses_successfully(tmp_path: Path):
    """9. UTF-8 Byte Order Mark (BOM) in stdout is stripped and JSON parsed cleanly."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")
    mock_proc = MagicMock()
    mock_proc.returncode = 0
    clean_json = {"results": []}
    mock_proc.communicate.return_value = ("\ufeff" + json.dumps(clean_json), "")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch.object(adapter, "get_version", return_value="2.7.0"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.SUCCESS
    assert result.findings_count == 0
    assert result.is_clean is True


def test_osv_scanner_banner_prefixed_stdout_extracts_json(tmp_path: Path):
    """10. Leading or trailing diagnostic text on stdout is bypassed via JSON substring extraction."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")
    mock_proc = MagicMock()
    mock_proc.returncode = 1
    vuln_json = {
        "results": [
            {
                "source": {"path": "package-lock.json", "type": "lockfile"},
                "packages": [
                    {
                        "package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
                        "vulnerabilities": [{"id": "GHSA-p6mc-m468-83gw"}],
                    }
                ],
            }
        ]
    }
    raw_stdout = (
        "Warning: running with default options\n"
        + json.dumps(vuln_json)
        + "\nInfo: scan completed successfully\n"
    )
    mock_proc.communicate.return_value = (raw_stdout, "")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch.object(adapter, "get_version", return_value="2.7.0"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.SUCCESS
    assert result.findings_count == 1


def test_osv_scanner_top_level_list_wrapped_to_dict(tmp_path: Path):
    """11. Top-level JSON array is wrapped into dict with 'results' key."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")
    mock_proc = MagicMock()
    mock_proc.returncode = 1
    results_array = [
        {
            "source": {"path": "package-lock.json", "type": "lockfile"},
            "packages": [
                {
                    "package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
                    "vulnerabilities": [{"id": "GHSA-p6mc-m468-83gw"}],
                }
            ],
        }
    ]
    mock_proc.communicate.return_value = (json.dumps(results_array), "")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch.object(adapter, "get_version", return_value="2.7.0"), \
         patch("subprocess.Popen", return_value=mock_proc):
        result = adapter.scan(target_dir=tmp_path)

    assert result.status == ScannerExecutionStatus.SUCCESS
    assert result.findings_count == 1
    assert "results" in result.raw_output


def test_osv_scanner_popen_specifies_utf8_encoding_and_replace_errors(tmp_path: Path):
    """12. Subprocess.Popen explicitly specifies encoding='utf-8' and errors='replace'."""
    adapter = OSVScannerAdapter(binary_path="osv-scanner")
    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = (json.dumps({"results": []}), "")

    with patch.object(adapter, "_resolve_binary", return_value="/usr/bin/osv-scanner"), \
         patch.object(adapter, "get_version", return_value="2.7.0"), \
         patch("subprocess.Popen", return_value=mock_proc) as mock_popen:
        adapter.scan(target_dir=tmp_path)

    mock_popen.assert_called_once()
    _, kwargs = mock_popen.call_args
    assert kwargs.get("text") is True
    assert kwargs.get("encoding") == "utf-8"
    assert kwargs.get("errors") == "replace"


