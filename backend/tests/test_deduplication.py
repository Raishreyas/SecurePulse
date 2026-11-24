"""Unit tests for finding deduplication service (Phase 7B & Hardening)."""
import pytest
from app.models.finding import Finding
from app.schemas.finding import FindingSeverity
from app.services.deduplication_service import (
    deduplicate_findings,
    get_severity_rank,
    SEVERITY_RANK,
)
from app.services.fingerprint_service import generate_finding_fingerprint
from app.services.risk_scoring_service import calculate_risk_score


def test_deduplicate_empty_input():
    """Empty list returns zero counts and clean stats."""
    res = deduplicate_findings([])
    assert res.raw_count == 0
    assert res.unique_count == 0
    assert res.deduplication_ratio == 0.0
    assert res.unique_findings == []
    assert res.scanner_raw_counts == {}


def test_deduplicate_single_finding():
    """Single finding produces 1 unique item and accurate stats."""
    fp = generate_finding_fingerprint("src/a.py", "rule1", 10, 10)
    finding = Finding(
        id=1,
        scan_id=10,
        scanner_name="semgrep",
        rule_id="rule1",
        file_path="src/a.py",
        start_line=10,
        end_line=10,
        severity=FindingSeverity.HIGH.value,
        fingerprint=fp,
    )
    res = deduplicate_findings([finding])
    assert res.raw_count == 1
    assert res.unique_count == 1
    assert res.deduplication_ratio == 1.0
    assert len(res.unique_findings) == 1
    assert res.unique_findings[0].scanners == ["semgrep"]
    assert res.unique_findings[0].source_finding_ids == [1]


def test_deduplicate_across_multiple_scanners():
    """Same underlying issue reported by two scanners is grouped into 1 unique issue."""
    fp = generate_finding_fingerprint("src/config.py", "hardcoded-secret", 5, 5)
    f1 = Finding(
        id=101,
        scan_id=1,
        scanner_name="semgrep",
        rule_id="hardcoded-secret",
        file_path="src/config.py",
        start_line=5,
        end_line=5,
        severity=FindingSeverity.CRITICAL.value,
        fingerprint=fp,
    )
    f2 = Finding(
        id=102,
        scan_id=1,
        scanner_name="gitleaks",
        rule_id="hardcoded-secret",
        file_path="src/config.py",
        start_line=5,
        end_line=5,
        severity=FindingSeverity.CRITICAL.value,
        fingerprint=fp,
    )

    res = deduplicate_findings([f1, f2])
    assert res.raw_count == 2
    assert res.unique_count == 1
    assert res.deduplication_ratio == 0.5
    assert len(res.unique_findings) == 1
    group = res.unique_findings[0]
    assert sorted(group.scanners) == ["gitleaks", "semgrep"]
    assert sorted(group.source_finding_ids) == [101, 102]
    assert res.scanner_raw_counts == {"semgrep": 1, "gitleaks": 1}
    assert res.scanner_unique_contributions == {"semgrep": 1, "gitleaks": 1}


def test_deduplicate_distinct_findings_remain_separate():
    """Distinct findings produce distinct groups."""
    fp1 = generate_finding_fingerprint("src/a.py", "rule1", 1, 2)
    fp2 = generate_finding_fingerprint("src/b.py", "rule2", 10, 20)
    f1 = Finding(id=1, scan_id=1, scanner_name="semgrep", fingerprint=fp1, severity="high")
    f2 = Finding(id=2, scan_id=1, scanner_name="semgrep", fingerprint=fp2, severity="low")

    res = deduplicate_findings([f1, f2])
    assert res.raw_count == 2
    assert res.unique_count == 2
    assert res.deduplication_ratio == 1.0


def test_unidentifiable_findings_remain_strictly_separate():
    """Findings without fingerprints or identity attributes are NEVER grouped together."""
    f1 = Finding(
        id=1,
        scan_id=1,
        scanner_name="semgrep",
        rule_id="",  # empty rule_id -> unidentifiable
        file_path="src/app.py",
        severity="high",
        fingerprint=None,
    )
    f2 = Finding(
        id=2,
        scan_id=1,
        scanner_name="gitleaks",
        rule_id="",  # empty rule_id -> unidentifiable
        file_path="src/app.py",
        severity="high",
        fingerprint=None,
    )
    f3 = Finding(
        id=3,
        scan_id=1,
        scanner_name="osv-scanner",
        rule_id="",
        file_path="",
        severity="medium",
        fingerprint=None,
    )

    res = deduplicate_findings([f1, f2, f3])
    # 3 raw findings, none identifiable -> 3 distinct unique groups
    assert res.raw_count == 3
    assert res.unique_count == 3
    assert res.deduplication_ratio == 1.0
    for group in res.unique_findings:
        assert group.fingerprint is None
        assert group.raw_findings_count == 1

    # Verify risk scoring scores each unidentifiable finding separately
    # High (7) + High (7) + Medium (4) = 18
    risk_res = calculate_risk_score(res.unique_findings)
    assert risk_res.risk_score == 18
    assert risk_res.total_unique_findings == 3
    assert risk_res.severity_breakdown["high"] == 2
    assert risk_res.severity_breakdown["medium"] == 1


def test_deduplicate_osv_alias_records_share_fingerprint_and_single_unique_group():
    """
    Verify two raw OSV finding records for the same dependency issue (canonicalized from aliases)
    generate the identical fingerprint, group into 1 unique finding, and score once.
    """
    code_snippet = "Dependency: urllib3@1.26.4 (PyPI)"
    file_path = "requirements.txt"
    canonical_rule_id = "CVE-2021-33503"

    fp1 = generate_finding_fingerprint(
        file_path=file_path,
        rule_id=canonical_rule_id,
        code_snippet=code_snippet,
    )
    fp2 = generate_finding_fingerprint(
        file_path=file_path,
        rule_id=canonical_rule_id,
        code_snippet=code_snippet,
    )

    # Identical fingerprint generated
    assert fp1 is not None
    assert fp1 == fp2

    # Two raw records (e.g. originally PYSEC and GHSA) in the database
    f1 = Finding(
        id=201,
        scan_id=1,
        scanner_name="osv-scanner",
        rule_id=canonical_rule_id,
        file_path=file_path,
        code_snippet=code_snippet,
        severity="high",
        fingerprint=fp1,
    )
    f2 = Finding(
        id=202,
        scan_id=1,
        scanner_name="osv-scanner",
        rule_id=canonical_rule_id,
        file_path=file_path,
        code_snippet=code_snippet,
        severity="high",
        fingerprint=fp2,
    )

    res = deduplicate_findings([f1, f2])

    # Preserves both raw records while collapsing to 1 unique group
    assert res.raw_count == 2
    assert res.unique_count == 1
    assert res.deduplication_ratio == 0.5
    assert len(res.unique_findings) == 1
    assert res.unique_findings[0].fingerprint == fp1
    assert sorted(res.unique_findings[0].source_finding_ids) == [201, 202]

    # Verify risk score: High (7) is counted ONCE, not twice (14)
    risk_res = calculate_risk_score(res.unique_findings)
    assert risk_res.risk_score == 7
    assert risk_res.total_unique_findings == 1
    assert risk_res.severity_breakdown["high"] == 1


# ==============================================================================
# Severity-Aware Primary Finding Promotion Tests
# ==============================================================================

def test_deduplicate_promotes_higher_severity_primary_finding():
    """Verify primary_finding is promoted strictly when an incoming duplicate has higher severity."""
    fp = "test-shared-fp-12345"

    # 1. UNKNOWN followed by CRITICAL promotes CRITICAL
    f_unk = Finding(id=1, fingerprint=fp, severity="unknown", scanner_name="osv-scanner", message="raw unk")
    f_crit = Finding(id=2, fingerprint=fp, severity="critical", scanner_name="osv-scanner", message="raw crit")
    res1 = deduplicate_findings([f_unk, f_crit])
    assert len(res1.unique_findings) == 1
    assert res1.unique_findings[0].primary_finding.id == 2
    assert res1.unique_findings[0].primary_finding.severity == "critical"
    assert res1.unique_findings[0].raw_findings_count == 2
    assert sorted(res1.unique_findings[0].source_finding_ids) == [1, 2]

    # 2. UNKNOWN followed by MEDIUM promotes MEDIUM
    f_med = Finding(id=3, fingerprint=fp, severity="medium", scanner_name="osv-scanner", message="raw med")
    res2 = deduplicate_findings([f_unk, f_med])
    assert len(res2.unique_findings) == 1
    assert res2.unique_findings[0].primary_finding.id == 3
    assert res2.unique_findings[0].primary_finding.severity == "medium"

    # 3. MEDIUM followed by UNKNOWN retains MEDIUM
    res3 = deduplicate_findings([f_med, f_unk])
    assert len(res3.unique_findings) == 1
    assert res3.unique_findings[0].primary_finding.id == 3
    assert res3.unique_findings[0].primary_finding.severity == "medium"

    # 4. LOW followed by HIGH promotes HIGH
    f_low = Finding(id=4, fingerprint=fp, severity="low", scanner_name="semgrep")
    f_high = Finding(id=5, fingerprint=fp, severity="high", scanner_name="semgrep")
    res4 = deduplicate_findings([f_low, f_high])
    assert len(res4.unique_findings) == 1
    assert res4.unique_findings[0].primary_finding.id == 5
    assert res4.unique_findings[0].primary_finding.severity == "high"


def test_deduplicate_equal_severity_retains_first_seen_deterministic():
    """Verify equal severity does not replace primary_finding (retaining deterministic first-seen)."""
    fp = "test-equal-fp-999"
    f1 = Finding(id=10, fingerprint=fp, severity="high", message="first high")
    f2 = Finding(id=20, fingerprint=fp, severity="high", message="second high")

    res = deduplicate_findings([f1, f2])
    assert len(res.unique_findings) == 1
    # First-seen is retained
    assert res.unique_findings[0].primary_finding.id == 10
    assert res.unique_findings[0].primary_finding.message == "first high"
    assert res.unique_findings[0].raw_findings_count == 2
    assert sorted(res.unique_findings[0].source_finding_ids) == [10, 20]


def test_deduplicate_severity_defensive_types_and_safety():
    """Verify enum, mixed case strings, whitespace, and invalid/missing severities are handled safely."""
    # Severity ranks: CRITICAL(5) > HIGH(4) > MEDIUM(3) > LOW(2) > INFO(1) > UNKNOWN(0)
    assert get_severity_rank(Finding(severity=FindingSeverity.CRITICAL)) == 5
    assert get_severity_rank(Finding(severity=FindingSeverity.HIGH)) == 4
    assert get_severity_rank(Finding(severity=FindingSeverity.MEDIUM)) == 3
    assert get_severity_rank(Finding(severity=FindingSeverity.LOW)) == 2
    assert get_severity_rank(Finding(severity=FindingSeverity.INFO)) == 1
    assert get_severity_rank(Finding(severity=FindingSeverity.UNKNOWN)) == 0

    # Strings with mixed case and whitespace
    assert get_severity_rank(Finding(severity="  Critical  ")) == 5
    assert get_severity_rank(Finding(severity="HIGH")) == 4
    assert get_severity_rank(Finding(severity="mEdIuM")) == 3

    # Missing / None / unrecognized strings default safely to 0 (UNKNOWN)
    assert get_severity_rank(Finding(severity=None)) == 0
    assert get_severity_rank(Finding(severity="not_a_valid_severity")) == 0
    assert get_severity_rank(object()) == 0

    # Promotion across defensive types
    fp = "test-types-fp"
    f_missing = Finding(id=1, fingerprint=fp, severity=None)
    f_enum = Finding(id=2, fingerprint=fp, severity=FindingSeverity.HIGH)
    res = deduplicate_findings([f_missing, f_enum])
    assert res.unique_findings[0].primary_finding.id == 2
    assert res.unique_findings[0].primary_finding.severity == FindingSeverity.HIGH


def test_risk_scoring_uses_promoted_primary_finding_severity():
    """
    Verify risk scoring receives and calculates the promoted primary finding severity
    even when an UNKNOWN advisory arrived first in the scanner stream.
    """
    fp = "test-risk-promotion-fp"
    f_unk = Finding(id=1, fingerprint=fp, severity="unknown", scanner_name="osv-scanner")
    f_crit = Finding(id=2, fingerprint=fp, severity="critical", scanner_name="osv-scanner")

    res = deduplicate_findings([f_unk, f_crit])
    assert res.unique_findings[0].primary_finding.severity == "critical"

    risk_res = calculate_risk_score(res.unique_findings)
    # Critical should score 10 points (not 0 points for unknown)
    assert risk_res.risk_score == 10
    assert risk_res.total_unique_findings == 1
    assert risk_res.severity_breakdown["critical"] == 1
    assert risk_res.severity_contributions["critical"] == 10
    assert risk_res.severity_breakdown.get("unknown", 0) == 0


def test_deduplicate_identical_dependency_across_manifests():
    """
    Verify that identical dependency vulnerabilities declared across different manifest
    files (e.g. pom.xml vs submodule/build.gradle) retain their distinct file paths,
    share the same fingerprint, deduplicate into 1 unique group, and score once.
    """
    rule_id = "CVE-2021-44228"
    snippet = "Dependency: org.apache.logging.log4j:log4j-core@2.14.1 (Maven)"
    path1 = "pom.xml"
    path2 = "submodule/build.gradle"

    fp1 = generate_finding_fingerprint(
        file_path=path1,
        rule_id=rule_id,
        code_snippet=snippet,
    )
    fp2 = generate_finding_fingerprint(
        file_path=path2,
        rule_id=rule_id,
        code_snippet=snippet,
    )

    # 1. Both have the same dependency fingerprint despite different file paths
    assert fp1 is not None
    assert fp2 is not None
    assert fp1 == fp2

    # Two finding records representing the same vulnerable dependency in different manifests
    f1 = Finding(
        id=501,
        scan_id=1,
        scanner_name="osv-scanner",
        rule_id=rule_id,
        file_path=path1,
        code_snippet=snippet,
        severity="critical",
        fingerprint=fp1,
    )
    f2 = Finding(
        id=502,
        scan_id=1,
        scanner_name="osv-scanner",
        rule_id=rule_id,
        file_path=path2,
        code_snippet=snippet,
        severity="critical",
        fingerprint=fp2,
    )

    # 2. Both persisted findings retain their original distinct file paths
    assert f1.file_path == "pom.xml"
    assert f2.file_path == "submodule/build.gradle"

    # Deduplicate findings
    res = deduplicate_findings([f1, f2])

    # 3. Deduplication produces one unique vulnerability group
    assert res.raw_count == 2
    assert res.unique_count == 1
    assert res.deduplication_ratio == 0.5
    assert len(res.unique_findings) == 1

    group = res.unique_findings[0]
    assert group.fingerprint == fp1
    assert sorted(group.source_finding_ids) == [501, 502]
    assert group.raw_findings_count == 2

    # 4. Risk scoring counts the vulnerability once (Critical = 10 points)
    risk_res = calculate_risk_score(res.unique_findings)
    assert risk_res.risk_score == 10
    assert risk_res.total_unique_findings == 1
    assert risk_res.severity_breakdown["critical"] == 1
    assert risk_res.severity_contributions["critical"] == 10


