"""Explainable risk scoring.

The score is **not** a probability of compromise. It is a weighted sum of a
rule base score and explicit contextual factors, clamped to 0-100 and mapped
to a severity level using configurable thresholds.
"""

from __future__ import annotations

from dataclasses import dataclass, field

DEFAULT_THRESHOLDS = {"informational": 25, "low": 50, "medium": 70, "high": 85}

SEVERITY_ORDER = ["informational", "low", "medium", "high", "critical"]


@dataclass
class ScoreResult:
    score: int
    severity: str
    factors: list[dict] = field(default_factory=list)


def severity_for(score: int, thresholds: dict[str, int] | None = None) -> str:
    thresholds = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    if score >= thresholds.get("high", 85):
        return "critical"
    if score >= thresholds.get("medium", 70):
        return "high"
    if score >= thresholds.get("low", 50):
        return "medium"
    if score >= thresholds.get("informational", 25):
        return "low"
    return "informational"


def compute_score(
    base_score: int,
    factors: list[dict],
    thresholds: dict[str, int] | None = None,
    multiplier: float = 1.0,
) -> ScoreResult:
    """Combine a base score with factor points and return an explained result."""

    total = float(base_score)
    for factor in factors:
        try:
            total += int(factor.get("points", 0))
        except (TypeError, ValueError):
            continue
    total *= multiplier
    score = int(round(max(0, min(100, total))))
    return ScoreResult(score=score, severity=severity_for(score, thresholds), factors=list(factors))


def factor(key: str, label: str, points: int) -> dict:
    return {"key": key, "label": label, "points": int(points)}


def explain_score(score: int, severity: str, factors: list[dict]) -> str:
    positives = [f for f in factors if int(f.get("points", 0)) > 0]
    negatives = [f for f in factors if int(f.get("points", 0)) < 0]
    parts = [f"Score {score}/100 (niveau {severity})."]
    if positives:
        parts.append(
            "Majorations : " + "; ".join(f"{f['label']} (+{f['points']})" for f in positives) + "."
        )
    if negatives:
        parts.append(
            "Minorations : " + "; ".join(f"{f['label']} ({f['points']})" for f in negatives) + "."
        )
    parts.append(
        "Le score est une indication de priorité d'investigation, et non une "
        "probabilité mathématique de compromission."
    )
    return " ".join(parts)
