"""Loading of the YAML detection rule definitions."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy.orm import Session

from app.models.db import DetectionRule

RULES_FILE = "detection_rules.yaml"
SEQUENCES_FILE = "sequences.yaml"


class RuleLoadError(Exception):
    """Raised when a rule file is malformed."""


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    name: str
    description: str
    category: str
    severity: str
    base_score: int
    enabled: bool
    matcher: str
    parameters: dict[str, Any] = field(default_factory=dict)
    mitre_attack: str = ""
    explanation: str = ""
    remediation: str = ""
    source_file: str = ""

    @property
    def param_event_names(self) -> set[str]:
        names = self.parameters.get("event_names") or []
        return {str(n) for n in names}


@dataclass(frozen=True)
class SequenceSpec:
    sequence_id: str
    rule_id: str
    name: str
    description: str
    window_minutes: int
    risk_bonus: int
    steps: tuple[tuple[str, ...], ...]


def _require(data: dict[str, Any], key: str, context: str) -> Any:
    if key not in data or data[key] in (None, ""):
        raise RuleLoadError(f"Champ '{key}' manquant dans {context}.")
    return data[key]


def load_rule_specs(rules_dir: str | Path) -> list[RuleSpec]:
    rules_dir = Path(rules_dir)
    path = rules_dir / RULES_FILE
    if not path.exists():
        raise RuleLoadError(f"Fichier de règles introuvable : {path}")
    with path.open("r", encoding="utf-8") as handle:
        payload = yaml.safe_load(handle) or {}
    rules_payload = payload.get("rules")
    if not isinstance(rules_payload, list) or not rules_payload:
        raise RuleLoadError("Aucune règle déclarée dans detection_rules.yaml.")
    specs: list[RuleSpec] = []
    seen: set[str] = set()
    for index, raw in enumerate(rules_payload, start=1):
        if not isinstance(raw, dict):
            raise RuleLoadError(f"Règle #{index} : structure invalide.")
        rule_id = str(_require(raw, "id", f"règle #{index}"))
        if rule_id in seen:
            raise RuleLoadError(f"Identifiant de règle dupliqué : {rule_id}")
        seen.add(rule_id)
        severity = str(_require(raw, "severity", rule_id)).lower()
        if severity not in {"informational", "low", "medium", "high", "critical"}:
            raise RuleLoadError(f"{rule_id} : sévérité inconnue '{severity}'.")
        base_score = int(_require(raw, "base_score", rule_id))
        if not 0 <= base_score <= 100:
            raise RuleLoadError(f"{rule_id} : base_score doit être compris entre 0 et 100.")
        specs.append(
            RuleSpec(
                rule_id=rule_id,
                name=str(_require(raw, "name", rule_id)),
                description=str(raw.get("description", "")).strip(),
                category=str(_require(raw, "category", rule_id)),
                severity=severity,
                base_score=base_score,
                enabled=bool(raw.get("enabled", True)),
                matcher=str(_require(raw, "matcher", rule_id)),
                parameters=dict(raw.get("parameters") or {}),
                mitre_attack=str(raw.get("mitre_attack", "") or ""),
                explanation=str(raw.get("explanation", "") or "").strip(),
                remediation=str(raw.get("remediation", "") or "").strip(),
                source_file=str(path.name),
            )
        )
    return specs


def load_sequences(rules_dir: str | Path) -> list[SequenceSpec]:
    rules_dir = Path(rules_dir)
    path = rules_dir / SEQUENCES_FILE
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as handle:
        payload = yaml.safe_load(handle) or {}
    sequences: list[SequenceSpec] = []
    for raw in payload.get("sequences") or []:
        if not isinstance(raw, dict):
            continue
        steps: list[tuple[str, ...]] = []
        for step in raw.get("steps") or []:
            names = tuple(str(n) for n in (step.get("event_names") or []))
            if names:
                steps.append(names)
        if not steps:
            continue
        sequences.append(
            SequenceSpec(
                sequence_id=str(raw.get("id", f"SEQ-{len(sequences) + 1:03d}")),
                rule_id=str(raw.get("rule_id", "IAM-014")),
                name=str(raw.get("name", "Séquence")),
                description=str(raw.get("description", "")).strip(),
                window_minutes=int(raw.get("window_minutes", 60)),
                risk_bonus=int(raw.get("risk_bonus", 15)),
                steps=tuple(steps),
            )
        )
    return sequences


def sync_rules_to_db(db: Session, specs: list[RuleSpec]) -> None:
    """Insert missing rules and refresh their metadata, preserving the flag."""

    if db.bind.dialect.name == 'postgresql':
        from sqlalchemy import text
        db.execute(text('SELECT pg_advisory_xact_lock(380023)'))
    existing = {r.rule_id: r for r in db.query(DetectionRule).all()}
    for spec in specs:
        row = existing.get(spec.rule_id)
        if row is None:
            db.add(
                DetectionRule(
                    rule_id=spec.rule_id,
                    name=spec.name,
                    description=spec.description,
                    category=spec.category,
                    severity=spec.severity,
                    base_score=spec.base_score,
                    enabled=spec.enabled,
                    matcher=spec.matcher,
                    parameters=json.dumps(spec.parameters, ensure_ascii=False),
                    source_file=spec.source_file,
                    mitre_attack=spec.mitre_attack,
                    explanation=spec.explanation,
                    remediation=spec.remediation,
                )
            )
            continue
        row.name = spec.name
        row.description = spec.description
        row.category = spec.category
        row.severity = spec.severity
        row.base_score = spec.base_score
        row.matcher = spec.matcher
        row.parameters = json.dumps(spec.parameters, ensure_ascii=False)
        row.source_file = spec.source_file
        row.mitre_attack = spec.mitre_attack
        row.explanation = spec.explanation
        row.remediation = spec.remediation
    db.commit()


def effective_rules(db: Session, specs: list[RuleSpec]) -> list[RuleSpec]:
    """Return YAML rules with the runtime enabled/disabled flag from the DB."""

    states = {r.rule_id: r.enabled for r in db.query(DetectionRule.rule_id, DetectionRule.enabled)}
    if not states:
        return list(specs)
    return [
        RuleSpec(
            rule_id=s.rule_id,
            name=s.name,
            description=s.description,
            category=s.category,
            severity=s.severity,
            base_score=s.base_score,
            enabled=states.get(s.rule_id, s.enabled),
            matcher=s.matcher,
            parameters=s.parameters,
            mitre_attack=s.mitre_attack,
            explanation=s.explanation,
            remediation=s.remediation,
            source_file=s.source_file,
        )
        for s in specs
    ]
