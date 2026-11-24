"""Unit tests for deterministic severity-based risk scoring (Phase 7C)."""
import pytest
from app.models.finding import Finding
from app.schemas.finding import FindingSeverity
from app.services.deduplication_service import deduplicate_findings
from app.services.risk_scoring_service import calculate_risk_score, SEVERITY_WEIGHTS


def test_risk_score_zero_findings():
    """Zero findings yields risk score 0 and clean breakdown."""
    res = calculate_risk_score([])
    assert res.risk_score == 0
    assert res.total_unique_findings == 0
    assert res.score_capped is False
    assert res.severity_breakdown == {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    assert res.severity_contributions == {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    assert "Risk score is 0" in res.explanation


def test_risk_score_single_severities():
    """Check each single severity contribution against specification weights."""
    # Critical = 10
    res_c = calculate_risk_score([Finding(severity=FindingSeverity.CRITICAL.value)])
    assert res_c.risk_score == 10
    assert res_c.severity_breakdown["critical"] == 1
    assert res_c.severity_contributions["critical"] == 10

    # High = 7
    res_h = calculate_risk_score([Finding(severity=FindingSeverity.HIGH.value)])
    assert res_h.risk_score == 7
    assert res_h.severity_breakdown["high"] == 1
    assert res_h.severity_contributions["high"] == 7

    # Medium = 4
    res_m = calculate_risk_score([Finding(severity=FindingSeverity.MEDIUM.value)])
    assert res_m.risk_score == 4
    assert res_m.severity_breakdown["medium"] == 1
    assert res_m.severity_contributions["medium"] == 4

    # Low = 1
    res_l = calculate_risk_score([Finding(severity=FindingSeverity.LOW.value)])
    assert res_l.risk_score == 1
    assert res_l.severity_breakdown["low"] == 1
    assert res_l.severity_contributions["low"] == 1

    # Info = 0
    res_i = calculate_risk_score([Finding(severity=FindingSeverity.INFO.value)])
    assert res_i.risk_score == 0
    assert res_i.severity_breakdown["info"] == 1
    assert res_i.severity_contributions["info"] == 0


def test_risk_score_ten_criticals_produces_100():
    """10 Critical findings gives exactly 100."""
    findings = [Finding(severity="critical") for _ in range(10)]
    res = calculate_risk_score(findings)
    assert res.risk_score == 100
    assert res.score_capped is False


def test_risk_score_capped_at_100():
    """Scores above 100 are strictly capped at 100 and flag score_capped=True."""
    findings = [Finding(severity="critical") for _ in range(15)]  # raw = 150
    res = calculate_risk_score(findings)
    assert res.risk_score == 100
    assert res.score_capped is True
    assert "capped at 100" in res.explanation


def test_risk_score_uses_deduplicated_groups():
    """Cross-scanner duplicate findings contribute only once when scored via deduplication."""
    f1 = Finding(id=1, file_path="a.py", rule_id="r1", start_line=1, severity="critical", scanner_name="semgrep")
    f2 = Finding(id=2, file_path="a.py", rule_id="r1", start_line=1, severity="critical", scanner_name="gitleaks")

    dedup = deduplicate_findings([f1, f2])
    res = calculate_risk_score(dedup.unique_findings)

    assert dedup.raw_count == 2
    assert dedup.unique_count == 1
    assert res.risk_score == 10  # Only counted once
    assert res.severity_breakdown["critical"] == 1


def test_risk_score_unknown_severity_conservative():
    """Unknown or malformed severity values contribute 0 points safely."""
    f_unk = Finding(severity="unknown")
    f_invalid = Finding(severity="SUPER_CRITICAL")
    res = calculate_risk_score([f_unk, f_invalid])
    assert res.risk_score == 0
    assert res.total_unique_findings == 2

