"""OSV-Scanner CLI execution adapter (Phase 6A)."""
import json
import logging
import os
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

# Allowlisted environment variables forwarded to the OSV-Scanner subprocess when present in os.environ.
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


class OSVScannerAdapter:
    """
    Adapter for executing OSV-Scanner CLI against repository snapshot workspaces
    for software composition analysis (SCA) and open-source dependency vulnerabilities.

    CLI execution model:
    - `osv-scanner --format json -r <target_path>`
    - Uses subprocess argument arrays with shell=False.

    Exit-code policy:
    - 0: Scan finished cleanly without vulnerabilities.
    - 1: Vulnerabilities found (non-fatal when valid JSON is returned).
    - 2+: Fatal error, execution failure, or invalid options.
    - Only exit codes 0 and 1 accompanied by valid JSON with a 'results' list denote SUCCESS.
    """

    def __init__(
        self,
        binary_path: Optional[str] = None,
        timeout: Optional[int] = None,
    ):
        self.binary_path = binary_path or settings.osv_scanner_path or "osv-scanner"
        self.timeout = timeout or settings.osv_scanner_timeout or 120
        self._cached_version: Optional[str] = None

    def _resolve_binary(self) -> Optional[str]:
        """Resolves the executable path, checking PATH and absolute file paths."""
        return (
            shutil.which(self.binary_path)
            or (self.binary_path if os.path.isabs(self.binary_path) and os.path.isfile(self.binary_path) else None)
        )

    def is_available(self) -> bool:
        """
        Check if OSV-Scanner CLI is installed and operable.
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
        """Retrieve OSV-Scanner version string safely."""
        if self._cached_version is not None:
            return self._cached_version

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
        Execute OSV-Scanner against target_dir and return a structured ScannerResult.
        """
        resolved = self._resolve_binary()
        if not resolved:
            return ScannerResult(
                tool="osv-scanner",
                status=ScannerExecutionStatus.UNAVAILABLE,
                error_message="OSV-Scanner CLI binary not found on system PATH or configured path.",
            )

        if not target_dir or not Path(target_dir).exists():
            return ScannerResult(
                tool="osv-scanner",
                status=ScannerExecutionStatus.FAILED,
                error_message="Target scan directory does not exist.",
            )

        target_path = Path(target_dir).resolve()
        scan_timeout = timeout or self.timeout

        cmd = [
            resolved,
            "scan",
            "source",
            "--format",
            "json",
            "-r",
            str(target_path),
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
                tool="osv-scanner",
                status=ScannerExecutionStatus.UNAVAILABLE,
                error_message="OSV-Scanner executable not found during invocation.",
            )
        except Exception as exc:
            elapsed = time.monotonic() - start_time
            return ScannerResult(
                tool="osv-scanner",
                status=ScannerExecutionStatus.FAILED,
                error_message=f"Unexpected error launching OSV-Scanner: {type(exc).__name__}",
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
                tool="osv-scanner",
                status=ScannerExecutionStatus.TIMEOUT,
                error_message=f"OSV-Scanner execution timed out after {scan_timeout} seconds.",
                execution_time_seconds=elapsed,
            )
        except Exception as exc:
            kill_process_tree(proc)
            elapsed = time.monotonic() - start_time
            return ScannerResult(
                tool="osv-scanner",
                status=ScannerExecutionStatus.FAILED,
                error_message=f"Unexpected error communicating with OSV-Scanner: {type(exc).__name__}",
                execution_time_seconds=elapsed,
            )

        elapsed = time.monotonic() - start_time
        stdout = stdout.strip() if stdout else ""
        stderr = stderr.strip() if stderr else ""

        # --- DIAGNOSTIC LOGGING (temporary) ---
        _post_valid_json = False
        _post_result_groups = 0
        _post_total_packages = 0
        if stdout:
            try:
                _post_parsed = json.loads(stdout)
                _post_valid_json = isinstance(_post_parsed, dict) and "results" in _post_parsed
                if _post_valid_json:
                    _post_result_groups = len(_post_parsed["results"])
                    for _r in _post_parsed["results"]:
                        if isinstance(_r, dict):
                            _pkgs = _r.get("packages")
                            if isinstance(_pkgs, list):
                                _post_total_packages += len(_pkgs)
            except Exception:
                pass
        logger.info(
            "[OSV-DIAG] exit_code=%s stdout_valid_json=%s result_groups=%d total_package_records=%d stderr_preview=%s",
            proc.returncode, _post_valid_json, _post_result_groups, _post_total_packages,
            stderr[:200] if stderr else ""
        )
        # --- END DIAGNOSTIC LOGGING ---

        # Sanitize and bound diagnostic error output
        sanitized_stderr = sanitize_diagnostic_output(stderr, target_path)

        # OSV-Scanner exit code verification:
        # Exit code 0: clean scan (no vulnerabilities found).
        # Exit code 1: vulnerabilities found.
        # Exit code >= 2: fatal error or runtime failure.
        if proc.returncode not in (0, 1):
            # Gracefully treat "No package sources found" as a clean scan with 0 findings
            # (occurs when a repository has no dependency lockfiles or manifests)
            if "No package sources found" in stderr or "No package sources found" in stdout:
                return ScannerResult(
                    tool="osv-scanner",
                    status=ScannerExecutionStatus.SUCCESS,
                    version=self.get_version(),
                    findings_count=0,
                    raw_output={"results": []},
                    execution_time_seconds=elapsed,
                )

            diag = f": {sanitized_stderr}" if sanitized_stderr else "."
            err_msg = f"OSV-Scanner exited with fatal error code {proc.returncode}{diag}"
            return ScannerResult(
                tool="osv-scanner",
                status=ScannerExecutionStatus.FAILED,
                error_message=err_msg,
                execution_time_seconds=elapsed,
            )

        # Attempt parsing stdout JSON with BOM stripping and fallback substring extraction
        parsed_json: Optional[Any] = None
        cleaned_stdout = stdout.lstrip("\ufeff").strip() if stdout else ""
        if cleaned_stdout:
            try:
                parsed_json = json.loads(cleaned_stdout)
            except json.JSONDecodeError:
                start_brace = cleaned_stdout.find("{")
                end_brace = cleaned_stdout.rfind("}")
                if start_brace != -1 and end_brace != -1 and end_brace > start_brace:
                    try:
                        parsed_json = json.loads(cleaned_stdout[start_brace:end_brace + 1])
                    except json.JSONDecodeError:
                        parsed_json = None

        # Wrap top-level list into dict if OSV-Scanner emitted an array
        if isinstance(parsed_json, list):
            parsed_json = {"results": parsed_json}

        diag = f": {sanitized_stderr}" if sanitized_stderr else "."

        # Verify JSON structure: must be a dict
        if not isinstance(parsed_json, dict):
            return ScannerResult(
                tool="osv-scanner",
                status=ScannerExecutionStatus.FAILED,
                error_message=f"OSV-Scanner completed with exit code {proc.returncode} but produced invalid or malformed JSON output{diag}",
                execution_time_seconds=elapsed,
            )

        if "results" not in parsed_json:
            return ScannerResult(
                tool="osv-scanner",
                status=ScannerExecutionStatus.FAILED,
                error_message=f"OSV-Scanner completed with exit code {proc.returncode} but produced invalid or malformed JSON output (missing 'results' key){diag}",
                execution_time_seconds=elapsed,
            )

        raw_results = parsed_json["results"]
        if raw_results is None:
            results_list = []
            parsed_json["results"] = []
        elif isinstance(raw_results, list):
            results_list = raw_results
        else:
            return ScannerResult(
                tool="osv-scanner",
                status=ScannerExecutionStatus.FAILED,
                error_message=f"OSV-Scanner completed with exit code {proc.returncode} but produced invalid or malformed JSON output ('results' is neither a list nor null){diag}",
                execution_time_seconds=elapsed,
            )

        results_list = parsed_json["results"]

        # Count total vulnerabilities across packages
        findings_count = 0
        for res in results_list:
            if isinstance(res, dict):
                packages = res.get("packages")
                if isinstance(packages, list):
                    for pkg in packages:
                        if isinstance(pkg, dict):
                            vulns = pkg.get("vulnerabilities")
                            if isinstance(vulns, list):
                                findings_count += len(vulns)

        version = (parsed_json.get("version") if isinstance(parsed_json, dict) else None) or self.get_version()

        return ScannerResult(
            tool="osv-scanner",
            status=ScannerExecutionStatus.SUCCESS,
            version=version,
            findings_count=findings_count,
            raw_output=parsed_json,
            execution_time_seconds=elapsed,
        )

