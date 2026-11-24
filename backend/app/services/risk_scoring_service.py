"""Deterministic, explainable severity-based risk scoring service for SecurePulse."""
import logging
from dataclasses import dataclass
from typing import Any, Sequence

from app.schemas.finding import FindingSeverity

logger = logging.getLogger(__name__)

# Centrally defined severity weights (Phase 7 specification)
SEVERITY_WEIGHTS: dict[str, int] = {
    FindingSeverity.CRITICAL.value: 10,
    FindingSeverity.HIGH.value: 7,
    FindingSeverity.MEDIUM.value: 4,
    FindingSeverity.LOW.value: 1,
    FindingSeverity.INFO.value: 0,
}

# Documented conservative fallback weight for unknown or unrecognized severity
UNKNOWN_SEVERITY_WEIGHT = 0


@dataclass
class RiskScoringResult:
    """Structured result of severity-based risk scoring."""
    risk_score: int
    total_unique_findings: int
    severity_breakdown: dict[str, int]
    severity_contributions: dict[str, int]
    score_capped: bool
    explanation: str


def calculate_risk_score(unique_findings: Sequence[Any]) -> RiskScoringResult:
    """
    Calculate deterministic, explainable risk score for a sequence of unique findings.

    Formula:
      risk_score = min(100, sum(severity_weights))

    Guarantees:
    - Bounded strictly between 0 and 100.
    - Zero findings produce score 0.
    - Severity weights: Critical=10, High=7, Medium=4, Low=1, Info=0.
    - Unknown/unrecognized severities default conservatively to 0 points (never treated as Critical).
    - Severity breakdown always includes all 5 supported severity levels.
    - Score is deterministic with no machine-learning or contextual multipliers.
    """
    breakdown = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    contributions = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }

    raw_score = 0
    total_unique = len(unique_findings)

    for item in unique_findings:
        # Resolve finding object (either direct Finding or DeduplicatedFindingGroup)
        primary = getattr(item, "primary_finding", item)
        raw_sev = getattr(primary, "severity", "unknown")

        if isinstance(raw_sev, FindingSeverity):
            norm_sev = raw_sev.value
        elif isinstance(raw_sev, str):
            norm_sev = raw_sev.strip().lower()
        else:
            norm_sev = "unknown"

        if norm_sev in breakdown:
            breakdown[norm_sev] += 1
            weight = SEVERITY_WEIGHTS.get(norm_sev, UNKNOWN_SEVERITY_WEIGHT)
            contributions[norm_sev] += weight
            raw_score += weight
        else:
            # Documented conservative behavior: treat unknown/unrecognized severity as 0 weight
            logger.debug("Unrecognized finding severity '%s'; applying conservative 0 weight.", norm_sev)

    capped = raw_score > 100
    final_score = min(100, max(0, raw_score))

    explanation_parts = [
        f"{count} {sev.upper()} (score contribution: {contributions[sev]})"
        for sev, count in breakdown.items()
        if count > 0
    ]
    if not explanation_parts:
        explanation = "No security findings detected. Risk score is 0."
    else:
        breakdown_str = ", ".join(explanation_parts)
        if capped:
            explanation = f"Calculated raw score {raw_score} from {total_unique} unique findings ({breakdown_str}) capped at 100 maximum."
        else:
            explanation = f"Calculated score {final_score} from {total_unique} unique findings ({breakdown_str})."

    return RiskScoringResult(
        risk_score=final_score,
        total_unique_findings=total_unique,
        severity_breakdown=breakdown,
        severity_contributions=contributions,
        score_capped=capped,
        explanation=explanation,
    )

