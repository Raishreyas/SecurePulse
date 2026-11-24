"""Cross-scanner finding deduplication service for SecurePulse."""
import logging
from dataclasses import dataclass, field
from typing import Any, Sequence, Optional

from app.models.finding import Finding
from app.services.fingerprint_service import generate_finding_fingerprint

logger = logging.getLogger(__name__)

# Consistent severity ranking for primary finding promotion (higher is more severe)
SEVERITY_RANK: dict[str, int] = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "info": 1,
    "unknown": 0,
}


def get_severity_rank(finding: Any) -> int:
    """
    Safely extract and rank the severity of a finding.
    Supports FindingSeverity enum, strings with varying case/whitespace,
    or objects missing severity (defaults safely to 0 for UNKNOWN).
    """
    raw_sev = getattr(finding, "severity", None)
    if raw_sev is None:
        return 0

    if hasattr(raw_sev, "value"):
        sev_str = str(raw_sev.value).strip().lower()
    else:
        sev_str = str(raw_sev).strip().lower()

    return SEVERITY_RANK.get(sev_str, 0)


@dataclass
class DeduplicatedFindingGroup:
    """Represents a unique finding issue across one or more scanner reports."""
    fingerprint: Optional[str]
    primary_finding: Any  # Finding ORM instance or FindingCreate/Base
    scanners: list[str] = field(default_factory=list)
    source_finding_ids: list[int] = field(default_factory=list)
    raw_findings_count: int = 0


@dataclass
class DeduplicationResult:
    """Result of cross-scanner deduplication."""
    unique_findings: list[DeduplicatedFindingGroup]
    raw_count: int
    unique_count: int
    deduplication_ratio: float  # e.g., 0.0 if empty, 1.0 if all unique, < 1.0 if duplicates exist
    scanner_raw_counts: dict[str, int]
    scanner_unique_contributions: dict[str, int]


def deduplicate_findings(findings: Sequence[Any]) -> DeduplicationResult:
    """
    Deduplicate a list of finding records across scanners based on stable fingerprints.

    Guarantees:
    - Never mutates or deletes original input finding records.
    - Preserves scanner provenance and source finding IDs.
    - Computes fingerprints dynamically if missing on the input finding.
    - Findings lacking a valid fingerprint remain strictly separate unique groups
      (never grouped together).
    - Handles empty inputs safely.
    - Computes distinct raw and unique counts and deduplication statistics.
    """
    if not findings:
        return DeduplicationResult(
            unique_findings=[],
            raw_count=0,
            unique_count=0,
            deduplication_ratio=0.0,
            scanner_raw_counts={},
            scanner_unique_contributions={},
        )

    scanner_raw_counts: dict[str, int] = {}
    grouped_by_fp: dict[str, DeduplicatedFindingGroup] = {}
    unidentifiable_groups: list[DeduplicatedFindingGroup] = []

    for finding in findings:
        # Determine scanner name
        scanner_name = getattr(finding, "scanner_name", "unknown") or "unknown"
        scanner_raw_counts[scanner_name] = scanner_raw_counts.get(scanner_name, 0) + 1

        # Retrieve or compute fingerprint
        fp = getattr(finding, "fingerprint", None)
        if not fp:
            fp = generate_finding_fingerprint(
                file_path=getattr(finding, "file_path", None),
                rule_id=getattr(finding, "rule_id", None),
                start_line=getattr(finding, "start_line", None),
                end_line=getattr(finding, "end_line", None),
                code_snippet=getattr(finding, "code_snippet", None),
            )

        finding_id = getattr(finding, "id", None)

        if not fp:
            # Finding has insufficient identity information; never group with other findings.
            unidentifiable_groups.append(
                DeduplicatedFindingGroup(
                    fingerprint=None,
                    primary_finding=finding,
                    scanners=[scanner_name],
                    source_finding_ids=[finding_id] if finding_id is not None else [],
                    raw_findings_count=1,
                )
            )
        else:
            if fp not in grouped_by_fp:
                grouped_by_fp[fp] = DeduplicatedFindingGroup(
                    fingerprint=fp,
                    primary_finding=finding,
                    scanners=[scanner_name],
                    source_finding_ids=[finding_id] if finding_id is not None else [],
                    raw_findings_count=1,
                )
            else:
                group = grouped_by_fp[fp]
                group.raw_findings_count += 1
                if scanner_name not in group.scanners:
                    group.scanners.append(scanner_name)
                if finding_id is not None and finding_id not in group.source_finding_ids:
                    group.source_finding_ids.append(finding_id)

                # Severity-aware primary finding selection:
                # Promote incoming finding to primary_finding if its severity rank is strictly higher
                if get_severity_rank(finding) > get_severity_rank(group.primary_finding):
                    group.primary_finding = finding

    unique_list = list(grouped_by_fp.values()) + unidentifiable_groups
    raw_total = len(findings)
    unique_total = len(unique_list)
    ratio = round(unique_total / raw_total, 4) if raw_total > 0 else 0.0

    # Calculate unique scanner contributions (scanners associated with unique groups)
    scanner_unique: dict[str, int] = {}
    for group in unique_list:
        for sc in group.scanners:
            scanner_unique[sc] = scanner_unique.get(sc, 0) + 1

    return DeduplicationResult(
        unique_findings=unique_list,
        raw_count=raw_total,
        unique_count=unique_total,
        deduplication_ratio=ratio,
        scanner_raw_counts=scanner_raw_counts,
        scanner_unique_contributions=scanner_unique,
    )
