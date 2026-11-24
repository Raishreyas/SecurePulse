"""Gitleaks scanner CLI execution adapter (Phase 6B)."""
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Optional, Any

from app.core.config import settings
from app.scanners.base import ScannerExecutionStatus, ScannerResult
from app.services.workspace import kill_process_tree

logger = logging.getLogger(__name__)

# Diagnostic output safety bounds
MAX_DIAGNOSTIC_OUTPUT_CHARS = 2000

# Allowlisted environment variables forwarded to the Gitleaks subprocess when present in os.environ.
# These provide runtime, temp, cache, profile, and proxy locations needed on Windows without leaking secrets.
FORWARDED_ENV_VARS = (
    "LOCALAPPDATA",
    "APPDATA",
    "USERPROFILE",
    "TEMP",
    "TMP",
    "HOMEDRIVE",
    "HOMEPATH",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
)

# Regex patterns to detect and redact potential secret values from diagnostic messages
SECRET_KEYWORD_PATTERN = re.compile(
    r"(?i)\b(secret|token|password|passwd|api[_-]?key|bearer|auth[_-]?key|private[_-]?key|credential|match|leak)\b\s*[:=]\s*(\S+)"
)


def sanitize_diagnostic_output(text: str, target_path: Path) -> str:
    """
    Sanitize and bound diagnostic text:
    - Strips absolute local workspace paths in all slash formats (Windows backslash, POSIX forward slash, resolved).
    - Masks potential secret values or credential assignments to prevent leaks in logs and API errors.
    - Truncates output to MAX_DIAGNOSTIC_OUTPUT_CHARS to prevent unbounded error messages.
    """
    if not text:
        return ""

    raw_path_str = str(target_path)
    posix_path_str = target_path.as_posix()
    resolved_path_str = str(target_path.resolve())
    resolved_posix_str = target_path.resolve().as_posix()

    cleaned = text
    for p in {raw_path_str, posix_path_str, resolved_path_str, resolved_posix_str}:
        if p:
            cleaned = cleaned.replace(p, "<workspace>")

    # Redact any obvious credential/secret value assignments: key=value -> key=<redacted>
    cleaned = SECRET_KEYWORD_PATTERN.sub(r"\1=<redacted>", cleaned)

    if len(cleaned) > MAX_DIAGNOSTIC_OUTPUT_CHARS:
        cleaned = cleaned[:MAX_DIAGNOSTIC_OUTPUT_CHARS] + "... [truncated]"

    return cleaned.strip()


class GitleaksAdapter:
    """
    Adapter for executing Gitleaks CLI against repository snapshot workspaces
    for hardcoded secrets, API tokens, and credential detection.

    CLI execution model:
    - `gitleaks dir <target_path> --report-format json --report-path <report_path> --redact --exit-code 10`
    - Uses subprocess argument arrays with shell=False.
    - Findings are captured via a temporary JSON report file, which is cleaned up immediately.

    Exit-code policy (official Gitleaks CLI documentation with explicit --exit-code 10):
    - 0: Scan finished cleanly with zero leaks found (SUCCESS).
    - 10: Leaks detected with valid findings report (SUCCESS).
    - 1: Gitleaks execution / scan error (FAILED, even if partial report exists).
    - 2+: Fatal error, execution failure, or invalid options (FAILED).
    - Only exit code 0 (zero findings) and exit code 10 (findings present) denote SUCCESS.
    """

    def __init__(
        self,
        binary_path: Optional[str] = None,
        timeout: Optional[int] = None,
    ):
        self.binary_path = binary_path or settings.gitleaks_path or "gitleaks"
        self.timeout = timeout or settings.gitleaks_timeout or 120
        self._cached_version: Optional[str] = None

    def _resolve_binary(self) -> Optional[str]:
        """Resolves the executable path, checking PATH and absolute file paths."""
        return (
            shutil.which(self.binary_path)
            or (self.binary_path if os.path.isabs(self.binary_path) and os.path.isfile(self.binary_path) else None)
        )

    def is_available(self) -> bool:
        """
        Check if Gitleaks CLI is installed and operable.
        Returns True only if the executable is found and responds with exit code 0 to 'version'.
        """
        resolved = self._resolve_binary()
        if not resolved:
            return False

        try:
            res = subprocess.run(
                [resolved, "version"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
            return res.returncode == 0
        except (subprocess.SubprocessError, OSError):
            return False

    def get_version(self) -> Optional[str]:
        """Retrieve Gitleaks version string safely."""
        if self._cached_version is not None:
            return self._cached_version

        resolved = self._resolve_binary()
        if not resolved:
            return None

        try:
            res = subprocess.run(
                [resolved, "version"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
            if res.returncode == 0 and res.stdout:
                v = res.stdout.strip().splitlines()[0].strip()
                self._cached_version = v
                return v
            return None
        except (subprocess.SubprocessError, OSError):
            return None

    def scan(
        self,
        target_dir: Path,
        timeout: Optional[int] = None,
    ) -> ScannerResult:
        """
        Execute Gitleaks against target_dir and return a structured ScannerResult.
        """
        resolved = self._resolve_binary()
        if not resolved:
            return ScannerResult(
                tool="gitleaks",
                status=ScannerExecutionStatus.UNAVAILABLE,
                error_message="Gitleaks CLI binary not found on system PATH or configured path.",
            )

        if not target_dir or not Path(target_dir).exists():
            return ScannerResult(
                tool="gitleaks",
                status=ScannerExecutionStatus.FAILED,
                error_message="Target scan directory does not exist.",
            )

        target_path = Path(target_dir).resolve()
        scan_timeout = timeout or self.timeout

        # Create temporary report file path
        report_fd, report_path_str = tempfile.mkstemp(prefix="gitleaks_report_", suffix=".json")
        os.close(report_fd)
        report_path = Path(report_path_str)

        cmd = [
            resolved,
            "dir",
            str(target_path),
            "--report-format",
            "json",
            "--report-path",
            str(report_path),
            "--redact",
            "--exit-code",
            "10",
        ]

        env = {
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "PYTHONIOENCODING": "utf-8",
        }
        for var in FORWARDED_ENV_VARS:
            val = os.environ.get(var)
            if val is None and var in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"):
                val = os.environ.get(var.lower())
            if val is not None:
                env[var] = val

        start_time = time.monotonic()
        try:
            try:
                proc = subprocess.Popen(
                    cmd,
                    shell=False,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    cwd=target_path,
                    env=env,
                )
            except FileNotFoundError:
                return ScannerResult(
                    tool="gitleaks",
                    status=ScannerExecutionStatus.UNAVAILABLE,
                    error_message="Gitleaks executable not found during invocation.",
                )
            except Exception as exc:
                elapsed = time.monotonic() - start_time
                return ScannerResult(
                    tool="gitleaks",
                    status=ScannerExecutionStatus.FAILED,
                    error_message=f"Unexpected error launching Gitleaks: {type(exc).__name__}",
                    execution_time_seconds=elapsed,
                )

            try:
                stdout, stderr = proc.communicate(timeout=scan_timeout)
            except subprocess.TimeoutExpired:
                kill_process_tree(proc)
                try:
                    proc.communicate(timeout=2)
                except Exception:
                    pass
                elapsed = time.monotonic() - start_time
                return ScannerResult(
                    tool="gitleaks",
                    status=ScannerExecutionStatus.TIMEOUT,
                    error_message=f"Gitleaks execution timed out after {scan_timeout} seconds.",
                    execution_time_seconds=elapsed,
                )
            except Exception as exc:
                kill_process_tree(proc)
                elapsed = time.monotonic() - start_time
                return ScannerResult(
                    tool="gitleaks",
                    status=ScannerExecutionStatus.FAILED,
                    error_message=f"Unexpected error communicating with Gitleaks: {type(exc).__name__}",
                    execution_time_seconds=elapsed,
                )

            elapsed = time.monotonic() - start_time
            stderr = stderr.strip() if stderr else ""

            # Sanitize and bound diagnostic error output
            sanitized_stderr = sanitize_diagnostic_output(stderr, target_path)

            # Gitleaks exit code verification:
            # 0: Clean scan (zero leaks found)
            # 10: Leaks found (non-fatal if valid report containing findings is generated)
            # 1: Gitleaks execution / scan error (fatal FAILED, even if partial report exists)
            # >= 2 / other: Fatal error or invalid options (FAILED)
            if proc.returncode == 1:
                err_msg = (
                    sanitized_stderr
                    or "Gitleaks execution or scan error (exit code 1)."
                )
                return ScannerResult(
                    tool="gitleaks",
                    status=ScannerExecutionStatus.FAILED,
                    error_message=err_msg,
                    execution_time_seconds=elapsed,
                )

            if proc.returncode not in (0, 10):
                err_msg = (
                    sanitized_stderr
                    or f"Gitleaks exited with fatal error code {proc.returncode}."
                )
                return ScannerResult(
                    tool="gitleaks",
                    status=ScannerExecutionStatus.FAILED,
                    error_message=err_msg,
                    execution_time_seconds=elapsed,
                )

            # Read findings from the report file
            raw_report_content = ""
            if report_path.exists():
                try:
                    raw_report_content = report_path.read_text(encoding="utf-8", errors="replace").strip()
                except Exception:
                    raw_report_content = ""

            parsed_json: Optional[Any] = None
            if raw_report_content:
                try:
                    parsed_json = json.loads(raw_report_content)
                except json.JSONDecodeError:
                    parsed_json = None
            elif proc.returncode == 0:
                # An empty report file or missing report on exit code 0 represents 0 findings
                parsed_json = []

            # Gitleaks outputs a list of finding objects
            if not isinstance(parsed_json, list):
                err_msg = (
                    sanitized_stderr
                    or f"Gitleaks completed with exit code {proc.returncode} but produced invalid or malformed JSON output."
                )
                return ScannerResult(
                    tool="gitleaks",
                    status=ScannerExecutionStatus.FAILED,
                    error_message=err_msg,
                    execution_time_seconds=elapsed,
                )

            # Verification of findings vs exit code:
            # Exit code 10 requires at least one finding
            if proc.returncode == 10 and len(parsed_json) == 0:
                err_msg = (
                    sanitized_stderr
                    or "Gitleaks reported leaks (exit code 10) but produced an empty findings report."
                )
                return ScannerResult(
                    tool="gitleaks",
                    status=ScannerExecutionStatus.FAILED,
                    error_message=err_msg,
                    execution_time_seconds=elapsed,
                )

            # Exit code 0 requires zero findings
            if proc.returncode == 0 and len(parsed_json) > 0:
                err_msg = (
                    sanitized_stderr
                    or "Gitleaks reported clean status (exit code 0) but findings were present in report."
                )
                return ScannerResult(
                    tool="gitleaks",
                    status=ScannerExecutionStatus.FAILED,
                    error_message=err_msg,
                    execution_time_seconds=elapsed,
                )

            findings_count = len(parsed_json)
            version = self.get_version()

            return ScannerResult(
                tool="gitleaks",
                status=ScannerExecutionStatus.SUCCESS,
                version=version,
                findings_count=findings_count,
                raw_output={"results": parsed_json},
                execution_time_seconds=elapsed,
            )

        finally:
            # Always clean up the temporary report file
            if report_path.exists():
                try:
                    report_path.unlink()
                except OSError:
                    pass

