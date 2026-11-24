"""Semgrep scanner CLI execution adapter."""
import json
import logging
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Optional, Any

from app.core.config import settings
from app.scanners.base import ScannerExecutionStatus, ScannerResult
from app.services.workspace import kill_process_tree

logger = logging.getLogger(__name__)

# Diagnostic output safety bounds
MAX_DIAGNOSTIC_OUTPUT_CHARS = 2000

# Pattern for safe rule configuration names (e.g. "p/default", "auto", "p/ci", local paths)
SAFE_CONFIG_PATTERN = re.compile(r"^[a-zA-Z0-9_\-./\\]+$")

# Allowlisted environment variables forwarded to the Semgrep subprocess when present in os.environ.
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


def validate_ruleset_config(config: str) -> str:
    """
    Validate that the ruleset configuration string is safe and does not inject CLI flags.
    Raises ValueError if invalid.
    """
    if not config or not isinstance(config, str) or not config.strip():
        raise ValueError("Semgrep rule configuration cannot be empty.")

    cleaned = config.strip()
    if cleaned.startswith("-"):
        raise ValueError(f"Invalid Semgrep rule configuration '{cleaned}': cannot start with hyphen.")

    if not SAFE_CONFIG_PATTERN.fullmatch(cleaned):
        raise ValueError(
            f"Invalid Semgrep rule configuration '{cleaned}': contains illegal characters."
        )

    return cleaned


def sanitize_diagnostic_output(text: str, target_path: Path) -> str:
    """
    Sanitize and bound diagnostic text:
    - Strips absolute local workspace paths in all slash formats (Windows backslash, POSIX forward slash, resolved).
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

    if len(cleaned) > MAX_DIAGNOSTIC_OUTPUT_CHARS:
        cleaned = cleaned[:MAX_DIAGNOSTIC_OUTPUT_CHARS] + "... [truncated]"

    return cleaned.strip()


class SemgrepAdapter:
    """
    Adapter for executing Semgrep CLI against repository snapshot workspaces.

    Configuration policy:
    - Default ruleset: "p/default" (or configured in settings.semgrep_config).
    - Note on network dependency: Rule identifiers like "p/default" or "auto" fetch rules
      from the Semgrep Registry and require outbound HTTPS access. For air-gapped/offline
      environments, supply a path to a local rules directory or YAML file.

    Exit-code policy:
    - 0: Scan finished cleanly without blocking findings.
    - 1: Findings detected (when rules or flags configure findings as blocking).
    - 2+: Fatal error, rule syntax error, crash, or execution failure.
    - Only exit codes 0 and 1 with a verified JSON 'results' list denote SUCCESS.
    """

    def __init__(
        self,
        binary_path: Optional[str] = None,
        timeout: Optional[int] = None,
        default_config: Optional[str] = None,
    ):
        self.binary_path = binary_path or settings.semgrep_path or "semgrep"
        self.timeout = timeout or settings.semgrep_timeout or 120
        raw_config = default_config or settings.semgrep_config or "p/default"
        self.default_config = validate_ruleset_config(raw_config)

    def _resolve_binary(self) -> Optional[str]:
        """Resolves the executable path, checking PATH and absolute file paths."""
        return (
            shutil.which(self.binary_path)
            or (self.binary_path if os.path.isabs(self.binary_path) and os.path.isfile(self.binary_path) else None)
        )

    def is_available(self) -> bool:
        """
        Check if Semgrep CLI is installed and operable.
        Returns True only if the executable is found and responds with exit code 0 to --version.
        """
        resolved = self._resolve_binary()
        if not resolved:
            return False

        try:
            res = subprocess.run(
                [resolved, "--version"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
            return res.returncode == 0
        except (subprocess.SubprocessError, OSError):
            return False

    def get_version(self) -> Optional[str]:
        """Retrieve Semgrep version string safely."""
        resolved = self._resolve_binary()
        if not resolved:
            return None

        try:
            res = subprocess.run(
                [resolved, "--version"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
            if res.returncode == 0 and res.stdout:
                return res.stdout.strip().splitlines()[0].strip()
            return None
        except (subprocess.SubprocessError, OSError):
            return None

    def scan(
        self,
        target_dir: Path,
        config: Optional[str] = None,
        timeout: Optional[int] = None,
    ) -> ScannerResult:
        """
        Execute Semgrep against target_dir and return a structured ScannerResult.
        """
        resolved = self._resolve_binary()
        if not resolved:
            return ScannerResult(
                tool="semgrep",
                status=ScannerExecutionStatus.UNAVAILABLE,
                error_message="Semgrep CLI binary not found on system PATH or configured path.",
            )

        if not target_dir or not Path(target_dir).exists():
            return ScannerResult(
                tool="semgrep",
                status=ScannerExecutionStatus.FAILED,
                error_message="Target scan directory does not exist.",
            )

        target_path = Path(target_dir).resolve()
        rule_config = validate_ruleset_config(config) if config else self.default_config
        scan_timeout = timeout or self.timeout

        cmd = [
            resolved,
            "scan",
            "--config",
            rule_config,
            "--json",
            "--quiet",
            "--disable-version-check",
            "--no-git-ignore",
            ".",
        ]

        env = {
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "PYTHONIOENCODING": "utf-8",
            "SEMGREP_USER_AGENT_APPEND": "SecurePulse",
        }
        for var in FORWARDED_ENV_VARS:
            val = os.environ.get(var)
            if val is None and var in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"):
                val = os.environ.get(var.lower())
            if val is not None:
                env[var] = val

        start_time = time.monotonic()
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
                tool="semgrep",
                status=ScannerExecutionStatus.UNAVAILABLE,
                error_message="Semgrep executable not found during invocation.",
            )
        except Exception as exc:
            elapsed = time.monotonic() - start_time
            return ScannerResult(
                tool="semgrep",
                status=ScannerExecutionStatus.FAILED,
                error_message=f"Unexpected error launching Semgrep: {type(exc).__name__}",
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
                tool="semgrep",
                status=ScannerExecutionStatus.TIMEOUT,
                error_message=f"Semgrep execution timed out after {scan_timeout} seconds.",
                execution_time_seconds=elapsed,
            )
        except Exception as exc:
            kill_process_tree(proc)
            elapsed = time.monotonic() - start_time
            return ScannerResult(
                tool="semgrep",
                status=ScannerExecutionStatus.FAILED,
                error_message=f"Unexpected error communicating with Semgrep: {type(exc).__name__}",
                execution_time_seconds=elapsed,
            )

        elapsed = time.monotonic() - start_time
        stdout = stdout.strip() if stdout else ""
        stderr = stderr.strip() if stderr else ""

        # Sanitize and bound diagnostic error output
        sanitized_stderr = sanitize_diagnostic_output(stderr, target_path)

        # Semgrep exit code verification:
        # Exit codes 0 and 1 are non-fatal (0 = clean, 1 = findings found).
        # Any exit code >= 2 is a fatal error or crash.
        if proc.returncode not in (0, 1):
            err_msg = (
                sanitized_stderr
                or f"Semgrep exited with fatal error code {proc.returncode}."
            )
            return ScannerResult(
                tool="semgrep",
                status=ScannerExecutionStatus.FAILED,
                error_message=err_msg,
                execution_time_seconds=elapsed,
            )

        # Attempt parsing stdout JSON
        parsed_json: Optional[dict[str, Any]] = None
        if stdout:
            try:
                parsed_json = json.loads(stdout)
            except json.JSONDecodeError:
                parsed_json = None

        # Verify JSON structure: must be a dict with a "results" key that is a list
        if not isinstance(parsed_json, dict) or "results" not in parsed_json or not isinstance(parsed_json["results"], list):
            err_msg = (
                sanitized_stderr
                or f"Semgrep completed with exit code {proc.returncode} but produced invalid or malformed JSON output."
            )
            return ScannerResult(
                tool="semgrep",
                status=ScannerExecutionStatus.FAILED,
                error_message=err_msg,
                execution_time_seconds=elapsed,
            )

        results_list = parsed_json["results"]
        findings_count = len(results_list)
        version = parsed_json.get("version") or self.get_version()

        return ScannerResult(
            tool="semgrep",
            status=ScannerExecutionStatus.SUCCESS,
            version=version,
            findings_count=findings_count,
            raw_output=parsed_json,
            execution_time_seconds=elapsed,
        )
