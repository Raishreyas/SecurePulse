"""Parser for OSV-Scanner JSON output into normalized SecurePulse findings."""
import logging
import math
from pathlib import Path
from typing import Any, Optional, Union

from app.schemas.finding import FindingCreate, FindingSeverity
from app.scanners.path_utils import normalize_finding_path

logger = logging.getLogger(__name__)

MAX_MESSAGE_CHARS = 1000
MAX_DESCRIPTION_CHARS = 4000


class OSVParserError(Exception):
    """Raised when OSV-Scanner JSON output is structurally invalid."""
    pass


# Strict severity precedence order: CRITICAL > HIGH > MEDIUM > LOW > INFO > UNKNOWN
SEVERITY_ORDER: dict[FindingSeverity, int] = {
    FindingSeverity.CRITICAL: 5,
    FindingSeverity.HIGH: 4,
    FindingSeverity.MEDIUM: 3,
    FindingSeverity.LOW: 2,
    FindingSeverity.INFO: 1,
    FindingSeverity.UNKNOWN: 0,
}


def canonicalize_osv_vulnerability_id(
    vuln_id: str,
    aliases: Optional[Any] = None,
) -> str:
    """
    Determine a deterministic canonical vulnerability ID from a primary ID and its aliases.

    Precedence:
    1. CVE identifier (e.g., CVE-2023-12345), sorted alphabetically if multiple exist.
    2. GHSA identifier (e.g., GHSA-xxxx-xxxx-xxxx), sorted alphabetically if multiple exist.
    3. Primary vulnerability ID (stripped).

    Guarantees:
    - Normalizes recognized CVE and GHSA IDs to uppercase.
    - Result is deterministic and independent of alias list ordering.
    - Defensively handles None, empty strings, non-list aliases, and non-string elements.
    """
    clean_id = (vuln_id or "").strip()

    candidates: set[str] = set()
    if clean_id:
        candidates.add(clean_id)

    if isinstance(aliases, list):
        for a in aliases:
            if isinstance(a, str) and a.strip():
                candidates.add(a.strip())
    elif isinstance(aliases, str) and aliases.strip():
        candidates.add(aliases.strip())

    cve_candidates: list[str] = []
    ghsa_candidates: list[str] = []

    for c in candidates:
        upper = c.upper()
        if upper.startswith("CVE-"):
            cve_candidates.append(upper)
        elif upper.startswith("GHSA-"):
            ghsa_candidates.append(upper)

    if cve_candidates:
        cve_candidates.sort()
        return cve_candidates[0]

    if ghsa_candidates:
        ghsa_candidates.sort()
        return ghsa_candidates[0]

    return clean_id.upper()


def cvss_roundup(val: float) -> float:
    """
    FIRST.org CVSS v3.1 Appendix A Floating Point Rounding.
    Returns the smallest number, specified to 1 decimal place, >= input.
    """
    int_input = round(val * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    else:
        return (math.floor(int_input / 10000) + 1) / 10.0


# CVSS v3.0 / v3.1 Metric Weight Dictionaries (FIRST.org Specification)
_CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_CVSS_AC = {"L": 0.77, "H": 0.44}
_CVSS_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
_CVSS_UI = {"N": 0.85, "R": 0.62}
_CVSS_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_REQUIRED_BASE_METRICS = frozenset({"AV", "AC", "PR", "UI", "S", "C", "I", "A"})


def parse_cvss_vector_to_score(vector: Optional[str]) -> Optional[float]:
    """
    Calculate CVSS v3.0 / v3.1 base score from a vector string according to FIRST.org specification.

    Returns:
    - Base score as float (0.0 - 10.0) if vector is valid CVSS v3.0 or v3.1.
    - None if vector is malformed, missing required base metrics, or an unsupported version (e.g. CVSS v4.0 or v2.0).
    """
    if not vector or not isinstance(vector, str):
        return None

    cleaned = vector.strip()
    if not cleaned:
        return None

    parts = cleaned.split("/")
    if len(parts) < 9:  # Prefix + 8 base metrics minimum
        return None

    prefix = parts[0].upper()
    if prefix not in ("CVSS:3.1", "CVSS:3.0"):
        # Unsupported version (e.g. CVSS:4.0, CVSS:2.0, or invalid format)
        return None

    metrics: dict[str, str] = {}
    for part in parts[1:]:
        if not part:
            continue
        if ":" not in part:
            return None
        k, v = part.split(":", 1)
        k_upper, v_upper = k.strip().upper(), v.strip().upper()
        if not k_upper or not v_upper:
            return None
        if k_upper in metrics:
            # Duplicate metric is invalid
            return None
        metrics[k_upper] = v_upper

    # Check all 8 required base metrics exist
    if not _REQUIRED_BASE_METRICS.issubset(metrics.keys()):
        return None

    # Validate Scope
    scope = metrics["S"]
    if scope not in ("U", "C"):
        return None

    # Validate & map metrics
    av_code = metrics["AV"]
    ac_code = metrics["AC"]
    pr_code = metrics["PR"]
    ui_code = metrics["UI"]
    c_code = metrics["C"]
    i_code = metrics["I"]
    a_code = metrics["A"]

    if av_code not in _CVSS_AV or ac_code not in _CVSS_AC or ui_code not in _CVSS_UI:
        return None
    if c_code not in _CVSS_CIA or i_code not in _CVSS_CIA or a_code not in _CVSS_CIA:
        return None

    av_val = _CVSS_AV[av_code]
    ac_val = _CVSS_AC[ac_code]
    pr_val = _CVSS_PR_C.get(pr_code) if scope == "C" else _CVSS_PR_U.get(pr_code)
    if pr_val is None:
        return None
    ui_val = _CVSS_UI[ui_code]
    c_val = _CVSS_CIA[c_code]
    i_val = _CVSS_CIA[i_code]
    a_val = _CVSS_CIA[a_code]

    # ISS (Impact Sub-Score)
    iss = 1.0 - ((1.0 - c_val) * (1.0 - i_val) * (1.0 - a_val))

    # Impact
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    # Exploitability
    exploitability = 8.22 * av_val * ac_val * pr_val * ui_val

    # Base Score
    if impact <= 0:
        return 0.0

    if scope == "U":
        base_score = cvss_roundup(min(impact + exploitability, 10.0))
    else:
        base_score = cvss_roundup(min(1.08 * (impact + exploitability), 10.0))

    return round(base_score, 1)


def normalize_osv_severity(
    raw_severity: Optional[str] = None,
    cvss_score: Optional[Union[float, str]] = None,
) -> FindingSeverity:
    """
    Map OSV-Scanner / advisory database severity strings, CVSS scores, or CVSS vector strings
    to normalized SecurePulse FindingSeverity.

    Mappings:
    - CRITICAL / CVSS >= 9.0 -> CRITICAL
    - HIGH / CVSS >= 7.0 -> HIGH
    - MODERATE / MEDIUM / CVSS >= 4.0 -> MEDIUM
    - LOW / CVSS > 0.0 -> LOW
    - Fallback -> UNKNOWN
    """
    if raw_severity and isinstance(raw_severity, str):
        normalized = raw_severity.strip().upper()
        if normalized == "CRITICAL":
            return FindingSeverity.CRITICAL
        elif normalized == "HIGH":
            return FindingSeverity.HIGH
        elif normalized in ("MODERATE", "MEDIUM"):
            return FindingSeverity.MEDIUM
        elif normalized == "LOW":
            return FindingSeverity.LOW
        elif normalized.startswith(("CVSS:3.1/", "CVSS:3.0/")):
            parsed = parse_cvss_vector_to_score(raw_severity)
            if parsed is not None:
                return normalize_osv_severity(cvss_score=parsed)

    if cvss_score is not None:
        try:
            score = float(cvss_score)
            if score >= 9.0:
                return FindingSeverity.CRITICAL
            elif score >= 7.0:
                return FindingSeverity.HIGH
            elif score >= 4.0:
                return FindingSeverity.MEDIUM
            elif score > 0.0:
                return FindingSeverity.LOW
        except (ValueError, TypeError):
            # Check if cvss_score is a vector string
            if isinstance(cvss_score, str):
                parsed = parse_cvss_vector_to_score(cvss_score)
                if parsed is not None:
                    return normalize_osv_severity(cvss_score=parsed)

    return FindingSeverity.UNKNOWN


def _extract_references(vuln: dict[str, Any]) -> Optional[list[str]]:
    """Extract reference URLs from an OSV vulnerability record."""
    refs_raw = vuln.get("references")
    if not refs_raw or not isinstance(refs_raw, list):
        return None

    urls: list[str] = []
    for ref in refs_raw:
        if isinstance(ref, dict):
            url = ref.get("url")
            if url and isinstance(url, str) and url.strip():
                urls.append(url.strip())
        elif isinstance(ref, str) and ref.strip():
            urls.append(ref.strip())

    return urls if urls else None


def _extract_cwes(vuln: dict[str, Any]) -> Optional[list[str]]:
    """Extract CWE identifiers from database_specific metadata if present."""
    db_spec = vuln.get("database_specific")
    if not isinstance(db_spec, dict):
        return None

    cwe_raw = db_spec.get("cwe_ids") or db_spec.get("cwes") or db_spec.get("cwe")
    if not cwe_raw:
        return None

    if isinstance(cwe_raw, list):
        cwes = [str(c).strip() for c in cwe_raw if c and str(c).strip()]
        return cwes if cwes else None
    elif isinstance(cwe_raw, str) and cwe_raw.strip():
        return [cwe_raw.strip()]

    return None


def _extract_severity(vuln: dict[str, Any]) -> FindingSeverity:
    """Extract and normalize severity from database_specific, ecosystem_specific, or CVSS records."""
    # 1. Check database_specific.severity
    db_spec = vuln.get("database_specific") if isinstance(vuln.get("database_specific"), dict) else {}
    raw_sev = db_spec.get("severity")
    if raw_sev:
        mapped = normalize_osv_severity(raw_sev)
        if mapped != FindingSeverity.UNKNOWN:
            return mapped

    # 2. Check ecosystem_specific.severity
    eco_spec = vuln.get("ecosystem_specific") if isinstance(vuln.get("ecosystem_specific"), dict) else {}
    eco_sev = eco_spec.get("severity")
    if eco_sev:
        mapped = normalize_osv_severity(eco_sev)
        if mapped != FindingSeverity.UNKNOWN:
            return mapped

    # 3. Check severity list (CVSS scores or vector strings)
    sev_list = vuln.get("severity")
    if isinstance(sev_list, list):
        for entry in sev_list:
            if isinstance(entry, dict):
                score_val = entry.get("score")
                if score_val is not None:
                    mapped = normalize_osv_severity(cvss_score=score_val)
                    if mapped != FindingSeverity.UNKNOWN:
                        return mapped

    return FindingSeverity.UNKNOWN


def parse_osv_output(
    raw_output: dict[str, Any],
    workspace_root: Optional[Union[str, Path]] = None,
) -> list[FindingCreate]:
    """
    Parse the raw JSON output of OSV-Scanner into a list of normalized FindingCreate objects.

    Raises OSVParserError if the top-level structure is invalid.
    Safely skips individual malformed packages or vulnerabilities without crashing.
    """
    if not isinstance(raw_output, dict):
        raise OSVParserError(f"OSV-Scanner output must be a JSON dictionary, got {type(raw_output).__name__}.")

    if "results" not in raw_output:
        raise OSVParserError("OSV-Scanner output missing required 'results' key.")

    results_list = raw_output["results"]
    if results_list is None:
        results_list = []
    elif not isinstance(results_list, list):
        raise OSVParserError(f"OSV-Scanner 'results' must be a list, got {type(results_list).__name__}.")

    parsed_findings: list[FindingCreate] = []

    for res_idx, res_item in enumerate(results_list):
        if not isinstance(res_item, dict):
            logger.warning(f"Skipping non-dictionary OSV result entry at index {res_idx}")
            continue

        # Extract and sanitize source file path (e.g. package-lock.json)
        source_dict = res_item.get("source") if isinstance(res_item.get("source"), dict) else {}
        raw_source_path = source_dict.get("path")
        safe_path = normalize_finding_path(raw_source_path, workspace_root=workspace_root)
        if not safe_path:
            logger.warning(
                f"Skipping OSV result at index {res_idx}: invalid, traversal, or missing source path '{raw_source_path}'"
            )
            continue

        packages = res_item.get("packages")
        if not isinstance(packages, list):
            continue

        for pkg_idx, pkg_entry in enumerate(packages):
            if not isinstance(pkg_entry, dict):
                continue

            pkg_info = pkg_entry.get("package") if isinstance(pkg_entry.get("package"), dict) else {}
            pkg_name = pkg_info.get("name") or "unknown-package"
            pkg_version = pkg_info.get("version") or ""
            ecosystem = pkg_info.get("ecosystem") or ""

            # Construct safe dependency identifier snippet
            pkg_coord = f"{pkg_name}@{pkg_version}" if pkg_version else str(pkg_name)
            if ecosystem:
                snippet = f"Dependency: {pkg_coord} ({ecosystem})"
            else:
                snippet = f"Dependency: {pkg_coord}"

            vulns = pkg_entry.get("vulnerabilities")
            if not isinstance(vulns, list):
                continue

            # Pass 1: Validate vulnerability records and compute canonical IDs & direct severities.
            # Build mapping of canonical vulnerability ID to highest known severity among sibling records in this package.
            highest_known_severity: dict[str, FindingSeverity] = {}
            validated_vulns: list[tuple[dict[str, Any], str, FindingSeverity]] = []

            for vuln_idx, vuln in enumerate(vulns):
                if not isinstance(vuln, dict):
                    continue

                vuln_id = vuln.get("id")
                if not vuln_id or not isinstance(vuln_id, str) or not vuln_id.strip():
                    logger.warning(f"Skipping OSV vulnerability at index {vuln_idx}: missing 'id'")
                    continue
                vuln_id = vuln_id.strip()

                raw_aliases = vuln.get("aliases")
                canonical_id = canonicalize_osv_vulnerability_id(vuln_id, raw_aliases)
                severity = _extract_severity(vuln)

                validated_vulns.append((vuln, canonical_id, severity))

                if severity != FindingSeverity.UNKNOWN:
                    current_best = highest_known_severity.get(canonical_id)
                    if (
                        current_best is None
                        or SEVERITY_ORDER.get(severity, 0) > SEVERITY_ORDER.get(current_best, 0)
                    ):
                        highest_known_severity[canonical_id] = severity

            # Pass 2: Create FindingCreate objects, propagating the highest known severity
            # from sibling records for the same canonical ID in this package if severity was UNKNOWN.
            for vuln, canonical_id, severity in validated_vulns:
                effective_severity = severity
                if effective_severity == FindingSeverity.UNKNOWN and canonical_id in highest_known_severity:
                    effective_severity = highest_known_severity[canonical_id]

                # Extract summary and details
                summary = vuln.get("summary") or f"Vulnerability {canonical_id} affecting {pkg_coord}"
                message = str(summary).strip()
                if len(message) > MAX_MESSAGE_CHARS:
                    message = message[:MAX_MESSAGE_CHARS] + "..."

                description = vuln.get("details")
                if description and isinstance(description, str):
                    description = description.strip()
                    if len(description) > MAX_DESCRIPTION_CHARS:
                        description = description[:MAX_DESCRIPTION_CHARS] + "\n...[truncated]"
                else:
                    description = None

                cwe = _extract_cwes(vuln)
                references = _extract_references(vuln)

                finding = FindingCreate(
                    scanner_name="osv-scanner",
                    rule_id=canonical_id,
                    message=message,
                    description=description,
                    severity=effective_severity,
                    confidence="high",
                    file_path=safe_path,
                    start_line=None,
                    start_col=None,
                    end_line=None,
                    end_col=None,
                    code_snippet=snippet,
                    cwe=cwe,
                    references=references,
                )
                parsed_findings.append(finding)

    return parsed_findings
