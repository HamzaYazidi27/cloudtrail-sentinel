"""Unit tests for the explainable risk scoring model."""

from __future__ import annotations

from app.services.risk_scoring.scoring import (
    compute_score,
    explain_score,
    factor,
    severity_for,
)


def test_default_thresholds():
    assert severity_for(0) == "informational"
    assert severity_for(24) == "informational"
    assert severity_for(25) == "low"
    assert severity_for(49) == "low"
    assert severity_for(50) == "medium"
    assert severity_for(69) == "medium"
    assert severity_for(70) == "high"
    assert severity_for(84) == "high"
    assert severity_for(85) == "critical"
    assert severity_for(100) == "critical"


def test_custom_thresholds_are_honoured():
    thresholds = {"informational": 20, "low": 40, "medium": 60, "high": 80}
    assert severity_for(30, thresholds) == "low"
    assert severity_for(85, thresholds) == "critical"


def test_score_is_clamped_to_zero_and_hundred():
    assert compute_score(10, [factor("x", "x", -50)]).score == 0
    assert compute_score(95, [factor("x", "x", 50)]).score == 100


def test_factors_are_summed():
    result = compute_score(50, [factor("a", "A", 10), factor("b", "B", 5)])
    assert result.score == 65
    assert result.severity == "medium"
    assert len(result.factors) == 2


def test_multiplier_is_applied():
    result = compute_score(50, [], multiplier=1.2)
    assert result.score == 60


def test_explanation_mentions_positive_and_negative_factors():
    text = explain_score(
        80,
        "high",
        [factor("a", "Action critique", 20), factor("b", "Contexte légitime", -10)],
    )
    assert "80/100" in text
    assert "Action critique (+20)" in text
    assert "Contexte légitime (-10)" in text
    assert "probabilité" in text


def test_explanation_without_factors_still_explains():
    text = explain_score(50, "medium", [])
    assert "Score 50/100" in text
