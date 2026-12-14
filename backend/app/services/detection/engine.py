"""CloudTrail Sentinel detection engine.

The engine is fully deterministic: every alert is produced by an explicit rule
declared in ``rules/detection_rules.yaml`` and evaluated by a Python matcher
registered in this module. Sequence rules (IAM-014 / IAM-015) are produced by
the correlation engine and mapped back to their rule definition.

No network call, no machine learning model and no LLM is involved.
"""

from __future__ import annotations

import json
from app.services.identity import session_of, digest
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable, Iterable

from app.models.db import CloudTrailEvent
from app.services.detection.rules import RuleSpec, SequenceSpec
from app.services.detection.runtime_settings import RuntimeSettings
from app.services.normalizer.normalizer import (
    is_admin_policy_reference,
    is_sensitive_event,
    policy_document_of,
    policy_grant_level,
    policy_statements,
    privilege_delta,
)
from app.services.risk_scoring.scoring import compute_score, explain_score, factor


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def _list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return [str(value)]


def _collect_actions(doc: dict[str, Any] | None) -> list[str]:
    if not doc:
        return []
    actions: list[str] = []
    for statement in policy_statements(doc):
        actions.extend(_list(statement.get("Action")))
    return actions


def _collect_principals(doc: dict[str, Any] | None) -> list[str]:
    if not doc:
        return []
    principals: list[str] = []
    for statement in policy_statements(doc):
        principal = statement.get("Principal")
        if isinstance(principal, dict):
            for value in principal.values():
                principals.extend(_list(value))
        elif principal is not None:
            principals.extend(_list(principal))
    return principals


def _has_condition(doc: dict[str, Any] | None) -> bool:
    if not doc:
        return False
    return any(statement.get("Condition") for statement in policy_statements(doc))


def _policy_refs(params: dict[str, Any], response: dict[str, Any]) -> list[str]:
    refs: list[str] = []
    for key in ("policyArn", "policyName", "policyArnList", "policyNames", "policyArns"):
        value = params.get(key)
        if isinstance(value, list):
            refs.extend(str(v) for v in value)
        elif value:
            refs.append(str(value))
    policy = _dict(response.get("policy"))
    for key in ("arn", "policyName"):
        if policy.get(key):
            refs.append(str(policy[key]))
    return refs


def _target_user(params: dict[str, Any], response: dict[str, Any]) -> str | None:
    for key in ("userName", "userNameOverride"):
        if params.get(key):
            return str(params[key])
    access_key = _dict(response.get("accessKey"))
    if access_key.get("userName"):
        return str(access_key["userName"])
    if response.get("userName"):
        return str(response["userName"])
    user = _dict(response.get("user"))
    if user.get("userName"):
        return str(user["userName"])
    return None


def _event_summary(event: CloudTrailEvent) -> str:
    return (
        f"{event.event_name} — {event.identity_name or 'identité inconnue'}"
        f" depuis {event.source_ip or 'IP inconnue'} ({event.aws_region or 'région inconnue'})"
    )


def _evidence_item(event: CloudTrailEvent, role: str | None = None) -> dict[str, Any]:
    return {
        "event_id": event.event_id,
        "event_name": event.event_name,
        "event_time": event.event_time.isoformat(timespec="seconds") + "Z",
        "role": role,
        "summary": _event_summary(event),
    }


# --------------------------------------------------------------------------- #
# Context
# --------------------------------------------------------------------------- #
class EventContext:
    """Lazy view over a raw CloudTrail record plus its normalised DB row."""

    def __init__(
        self,
        event: CloudTrailEvent,
        settings: RuntimeSettings,
        baseline: dict[str, Any] | None = None,
        policy_index: dict[tuple[str, str], dict[str, Any]] | None = None,
    ):
        self.event = event
        self.settings = settings
        self.baseline = baseline or {}
        self.policy_index = policy_index or {}
        self.record: dict[str, Any] = _dict(event.raw_event)
        self.params: dict[str, Any] = _dict(self.record.get("requestParameters"))
        self.response: dict[str, Any] = _dict(self.record.get("responseElements"))
        self.identity: dict[str, Any] = _dict(self.record.get("userIdentity"))
        self.session: dict[str, Any] = _dict(self.identity.get("sessionContext"))
        self.identity_type = str(self.identity.get("type") or event.identity_type or "Unknown")
        self.identity_name = event.identity_name or str(self.identity.get("principalId") or "unknown")
        self.caller_name = str(self.identity.get("userName") or self.identity_name)
        self.event_name = event.event_name
        self.event_source = event.event_source or ""
        self.is_root = self.identity_type == "Root"
        self.off_hours = settings.is_off_hours(event.event_time.hour)
        self.is_known_ip = settings.is_known_ip(event.source_ip)
        self.account_id = str(
            self.identity.get("accountId") or event.identity_account_id or ""
        )
        self._doc: dict[str, Any] | None | bool = False

    # ------------------------------------------------------------------ policy
    def policy_doc(self) -> dict[str, Any] | None:
        if self._doc is False:
            self._doc = policy_document_of(self.record)
        return self._doc if isinstance(self._doc, dict) else None

    @property
    def grant(self) -> dict[str, Any]:
        return policy_grant_level(self.policy_doc())

    def policy_refs(self) -> list[str]:
        return _policy_refs(self.params, self.response)

    def target_user(self) -> str | None:
        return _target_user(self.params, self.response)

    def ip_is_new_for_identity(self) -> bool:
        """True when this IP appears for the first time *after* the identity's
        first observed event (i.e. it is new relative to the local history)."""

        ip = self.event.source_ip
        if not ip:
            return False
        ip_first = self.baseline.get("ip_first", {}).get((session_of(self.event), ip))
        identity_first = self.baseline.get("identity_first", {}).get(session_of(self.event))
        if ip_first is None or identity_first is None:
            return False
        return ip_first > identity_first and ip_first == self.event.event_time

    def find_policy_document(self, arn: str | None, version_id: str | None = None):
        if not arn:
            return None
        if version_id:
            return self.policy_index.get((arn, str(version_id)))
        candidates = [
            doc for (key_arn, _ver), doc in self.policy_index.items() if key_arn == arn
        ]
        return candidates[-1] if candidates else None


# --------------------------------------------------------------------------- #
# Detection model
# --------------------------------------------------------------------------- #
@dataclass
class Detection:
    rule: RuleSpec
    event: CloudTrailEvent
    ctx: EventContext
    title: str
    description: str
    justification: str
    remediation: str
    base_score: int
    factors: list[dict] = field(default_factory=list)
    evidence: list[dict] = field(default_factory=list)
    dedup_key: str = ""
    correlation_group_key: str | None = None
    sequence_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    uncertain: bool = False
    score: int = 0
    severity: str = "informational"


@dataclass
class CorrelationResult:
    sequence: SequenceSpec
    identity: str
    events: list[CloudTrailEvent]
    group_key: str


@dataclass
class AnalysisOutcome:
    detections: list[Detection]
    correlations: list[CorrelationResult]
    rules_executed: int
    events_analysed: int


# --------------------------------------------------------------------------- #
# Per-event matchers
# --------------------------------------------------------------------------- #
def m_privilege_escalation(ctx: EventContext, rule: RuleSpec) -> Detection | None:
    if ctx.event_name not in rule.param_event_names:
        return None
    refs = ctx.policy_refs()
    admin_refs = [r for r in refs if is_admin_policy_reference(r)]
    grant = ctx.grant
    admin_doc = bool(ctx.policy_doc()) and grant["wildcard_action"] and grant["wildcard_resource"]
    if not admin_refs and not admin_doc:
        return None

    factors: list[dict] = []
    if admin_refs:
        factors.append(
            factor("admin_policy", f"Politique administrateur référencée ({admin_refs[0]})", 8)
        )
    if admin_doc:
        factors.append(
            factor("admin_document", "Document de politique avec Action et Resource en joker", 6)
        )
    target = ctx.target_user()
    if target and target != ctx.caller_name:
        factors.append(factor("target_other", f"Politique appliquée à une autre identité ({target})", 8))
    if ctx.event.event_name in {"PutUserPolicy", "PutRolePolicy", "PutGroupPolicy"}:
        factors.append(factor("inline_policy", "Politique intégrée (peu visible)", 5))

    title = f"Escalade de privilèges — {target or ctx.identity_name}"
    description = (
        f"La politique {admin_refs[0] if admin_refs else 'comportant des jokers'} a été "
        f"associée à {target or ctx.identity_name} par {ctx.identity_name}."
    )
    return Detection(
        rule=rule,
        event=ctx.event,
        ctx=ctx,
        title=title,
        description=description,
        justification="",
        remediation=rule.remediation,
        base_score=rule.base_score,
        factors=factors,
        evidence=[_evidence_item(ctx.event, "Événement déclencheur")],
        dedup_key=f"{rule.rule_id}:{ctx.event.event_id}",
        metadata={"admin_policy_refs": admin_refs, "policy_grant": grant},
    )


def m_wildcard_permissions(ctx: EventContext, rule: RuleSpec) -> Detection | None:
    if ctx.event_name not in rule.param_event_names:
        return None
    doc = ctx.policy_doc()
    if not doc:
        return None
    grant = policy_grant_level(doc)
    if not (grant["wildcard_action"] or grant["wildcard_resource"]):
        return None
    actions = _collect_actions(doc)
    prefixes = {a.split(":", 1)[0] for a in actions if a and a != "*" and ":" in a}
    service_scoped = len(prefixes) == 1 and "iam" not in prefixes and not grant["wildcard_action"]

    factors = [
        factor("wildcard_action", "Action en joker (*)", 8) if grant["wildcard_action"] else None,
        factor("wildcard_resource", "Resource en joker (*)", 5) if grant["wildcard_resource"] else None,
    ]
    factors = [f for f in factors if f]
    if grant["wildcard_action"] and grant["wildcard_resource"]:
        factors.append(factor("both_wildcards", "Joker sur Action et Resource", 5))
    if grant["admin_actions"]:
        factors.append(
            factor("iam_actions", f"Actions IAM sensibles ({len(grant['admin_actions'])})", 7)
        )
    if service_scoped:
        factors.append(
            factor(
                "service_scoped",
                f"Contexte de rôle de service (préfixe {next(iter(prefixes))})",
                -18,
            )
        )

    title = f"Permissions génériques — {ctx.target_user() or ctx.identity_name}"
    description = (
        "Le document de politique contient des permissions très larges "
        f"(Action=* : {grant['wildcard_action']}, Resource=* : {grant['wildcard_resource']})."
    )
    return Detection(
        rule=rule,
        event=ctx.event,
        ctx=ctx,
        title=title,
        description=description,
        justification="",
        remediation=rule.remediation,
        base_score=rule.base_score,
        factors=factors,
        evidence=[_evidence_item(ctx.event, "Politique analysée")],
        dedup_key=f"{rule.rule_id}:{ctx.event.event_id}",
        metadata={"policy_grant": grant, "service_scoped": service_scoped},
    )


def m_suspicious_access_key(ctx: EventContext, rule: RuleSpec) -> Detection | None:
    if ctx.event_name not in rule.param_event_names:
        return None
    target = ctx.target_user()
    factors: list[dict] = []
    strong = False
    if target and target != ctx.caller_name:
        factors.append(
            factor("other_user", f"Clé créée pour un autre utilisateur ({target})", 16)
        )
        strong = True
    if ctx.is_root:
        factors.append(factor("root_caller", "Clé créée par l'identité root", 18))
        strong = True
    mfa = ctx.session.get("mfaAuthenticated")
    if mfa is False:
        factors.append(factor("no_mfa", "Session sans authentification MFA", 5))
        strong = True
    if not strong:
        return None

    title = f"Création suspecte de clé d'accès — {target or ctx.identity_name}"
    description = (
        f"Une clé d'accès a été créée pour {target or 'une identité'} par "
        f"{ctx.identity_name} depuis {ctx.event.source_ip or 'une IP inconnue'}."
    )
    return Detection(
        rule=rule,
        event=ctx.event,
        ctx=ctx,
        title=title,
        description=description,
        justification="",
        remediation=rule.remediation,
        base_score=rule.base_score,
        factors=factors,
        evidence=[_evidence_item(ctx.event, "Création de clé")],
        dedup_key=f"{rule.rule_id}:{ctx.event.event_id}",
        metadata={"mfa_evidence": "absent" if mfa is None else str(mfa)},
    )


def m_policy_modification(ctx: EventContext, rule: RuleSpec) -> Detection | None:
    if ctx.event_name not in rule.param_event_names:
        return None
    # Privilege escalation and wildcard permissions are covered by IAM-001/002.
    if any(is_admin_policy_reference(r) for r in ctx.policy_refs()):
        return None
    grant = ctx.grant
    if grant["wildcard_action"] or grant["wildcard_resource"]:
        return None

    factors: list[dict] = []
    if ctx.event_name.startswith("Delete"):
        factors.append(factor("deletion", "Suppression de politique", -8))
    if ctx.event_name in {"CreatePolicy", "CreatePolicyVersion"}:
        factors.append(factor("new_version", "Nouvelle politique ou nouvelle version", 4))
    if ctx.event_name.startswith("Attach"):
        factors.append(factor("attach", "Attachement à une identité", 4))
    if ctx.event.event_status == "failed":
        factors.append(factor("failed_call", "Appel en échec", -6))

    title = f"Modification de politique IAM — {ctx.identity_name}"
    description = (
        f"{ctx.event_name} a été appelé par {ctx.identity_name} sur "
        f"{(ctx.policy_refs() or ['une politique inconnue'])[0]}."
    )
    return Detection(
        rule=rule,
        event=ctx.event,
        ctx=ctx,
        title=title,
        description=description,
        justification="",
        remediation=rule.remediation,
        base_score=rule.base_score,
        factors=factors,
        evidence=[_evidence_item(ctx.event, "Modification de politique")],
        dedup_key=f"{rule.rule_id}:{ctx.event.event_id}",
        metadata={"policy_refs": ctx.policy_refs()},
    )


def m_default_policy_version(ctx: EventContext, rule: RuleSpec) -> Detection | None:
    if ctx.event_name not in rule.param_event_names:
        return None
    arn = ctx.params.get("policyArn") or ctx.params.get("policyName")
    version_id = ctx.params.get("versionId") or ctx.params.get("version")
    new_doc = ctx.find_policy_document(arn, version_id)
    old_doc = None
    if arn and new_doc:
        # Most recent other version of the same policy in the imported history.
        candidates = [
            (key, doc)
            for (key, doc) in ctx.policy_index.items()
            if key[0] == arn and key[1] != str(version_id)
        ]
        if candidates:
            old_doc = candidates[-1][1]

    factors: list[dict] = []
    uncertain = False
    base = rule.base_score
    if new_doc and old_doc:
        delta = privilege_delta(old_doc, new_doc)
        if delta > 0:
            factors.append(
                factor("privilege_gain", f"La nouvelle version est plus permissive (delta {delta:+d})", 22)
            )
        else:
            factors.append(
                factor("no_gain", "Aucun gain de privilège détecté entre les versions", -10)
            )
    elif new_doc:
        factors.append(factor("no_baseline", "Version précédente indisponible dans les journaux", -6))
        uncertain = True
    else:
        base = 45
        factors.append(
            factor("no_document", "Document de la nouvelle version absent des journaux", -13)
        )
        uncertain = True

    title = f"Changement de version par défaut — {arn or 'politique inconnue'}"
    description = (
        f"La version {version_id or '?'} de la politique {arn or '?'} a été activée "
        f"par {ctx.identity_name}."
    )
    return Detection(
        rule=rule,
        event=ctx.event,
        ctx=ctx,
        title=title,
        description=description,
        justification="",
        remediation=rule.remediation,
        base_score=base,
        factors=factors,
        evidence=[_evidence_item(ctx.event, "Activation de version")],
        dedup_key=f"{rule.rule_id}:{ctx.event.event_id}",
        uncertain=uncertain,
        metadata={"policy_arn": arn, "version_id": version_id},
    )


def m_role_trust(ctx: EventContext, rule: RuleSpec) -> Detection | None:
    if ctx.event_name not in rule.param_event_names:
        return None
    doc = ctx.policy_doc()
    if not doc:
        return None
    principals = _collect_principals(doc)
    wildcard = [p for p in principals if p == "*" or p.endswith(":*")]
    external_root = [
        p
        for p in principals
        if p.endswith(":root") and ctx.account_id and ctx.account_id not in p
    ]
    if not wildcard and not external_root:
        return None

    factors: list[dict] = []
    if wildcard:
        factors.append(factor("wildcard_principal", f"Principal ouvert ({wildcard[0]})", 18))
    if external_root:
        factors.append(
            factor("external_account", f"Compte externe autorisé ({external_root[0]})", 12)
        )
    if not _has_condition(doc):
        factors.append(factor("no_condition", "Absence de condition dans la politique de confiance", 6))
    grant = policy_grant_level(doc)
    if grant["wildcard_action"]:
        factors.append(factor("wildcard_action", "Action en joker dans la confiance", 4))

    title = f"Relation de confiance de rôle suspecte — {ctx.target_user() or ctx.identity_name}"
    description = (
        "La politique de confiance autorise un principal largement ouvert "
        f"({', '.join(wildcard + external_root)})."
    )
    return Detection(
        rule=rule,
        event=ctx.event,
        ctx=ctx,
        title=title,
        description=description,
        justification="",
        remediation=rule.remediation,
        base_score=rule.base_score,
        factors=factors,
        evidence=[_evidence_item(ctx.event, "Politique de confiance")],
        dedup_key=f"{rule.rule_id}:{ctx.event.event_id}",
        metadata={"principals": principals, "policy_grant": grant},
    )


def m_inline_policy(ctx: EventContext, rule: RuleSpec) -> Detection | None:
    if ctx.event_name not in rule.param_event_names:
        return None
    factors: list[dict] = []
    base = rule.base_score
    if ctx.event_name.startswith("Delete"):
        base = 40
        factors.append(factor("deletion", "Suppression de politique intégrée", -8))
    else:
        doc = ctx.policy_doc()
        if not doc:
            return None
        grant = policy_grant_level(doc)
        if not (grant["wildcard_action"] or grant["wildcard_resource"] or grant["admin_actions"]):
            return None
        if grant["wildcard_action"]:
            factors.append(factor("wildcard_action", "Action en joker dans une politique inline", 12))
        if grant["wildcard_resource"]:
            factors.append(factor("wildcard_resource", "Resource en joker dans une politique inline", 8))
        if grant["admin_actions"]:
            factors.append(factor("iam_actions", "Actions IAM dans une politique inline", 8))
        if grant["wildcard_action"] and grant["wildcard_resource"]:
            factors.append(factor("both_wildcards", "Joker sur Action et Resource", 5))

    title = f"Modification de politique inline — {ctx.target_user() or ctx.identity_name}"
    description = f"{ctx.event_name} sur {ctx.target_user() or ctx.identity_name}."
    return Detection(
        rule=rule,
        event=ctx.event,
        ctx=ctx,
        title=title,
        description=description,
        justification="",
        remediation=rule.remediation,
        base_score=base,
        factors=factors,
        evidence=[_evidence_item(ctx.event, "Politique inline")],
        dedup_key=f"{rule.rule_id}:{ctx.event.event_id}",
        metadata={"policy_grant": ctx.grant},
    )


def m_logging_tampering(ctx: EventContext, rule: RuleSpec) -> Detection | None:
    if ctx.event_name not in rule.param_event_names:
        return None
    critical = set(rule.parameters.get("critical_events") or [])
    base = 90 if ctx.event_name in critical else (72 if ctx.event_name == "UpdateTrail" else 68)
    factors = [
        factor("visibility_loss", "Réduction de la visibilité de l'audit", 8),
        factor(
            "action_critical",
            f"Action critique : {ctx.event_name}",
            0,
        ),
    ]
    title = f"Altération de la journalisation — {ctx.event_name}"
    description = (
        f"{ctx.event_name} a été exécuté par {ctx.identity_name} depuis "
        f"{ctx.event.source_ip or 'une IP inconnue'}."
    )
    return Detection(
        rule=rule,
        event=ctx.event,
        ctx=ctx,
        title=title,
        description=description,
        justification="",
        remediation=rule.remediation,
        base_score=base,
        factors=factors,
        evidence=[_evidence_item(ctx.event, "Action CloudTrail")],
        dedup_key=f"{rule.rule_id}:{ctx.event.event_id}",
        metadata={"event_source": ctx.event_source},
    )


def m_root_activity(ctx: EventContext, rule: RuleSpec) -> Detection | None:
    if not ctx.is_root:
        return None
    if ctx.event_name == "ConsoleLogin":
        return None
    if ctx.event.read_only:
        return None
    ignore = tuple(rule.parameters.get("ignore_prefixes") or [])
    if ctx.event_name.startswith(ignore):
        return None
    if not is_sensitive_event(ctx.event_name, ctx.event_source):
        return None
    title = f"Activité root sensible — {ctx.event_name}"
    description = (
        f"L'identité root a exécuté {ctx.event_name} depuis "
        f"{ctx.event.source_ip or 'une IP inconnue'}."
    )
    return Detection(
        rule=rule,
        event=ctx.event,
        ctx=ctx,
        title=title,
        description=description,
        justification="",
        remediation=rule.remediation,
        base_score=rule.base_score,
        factors=[factor("root_write", "Écriture réalisée par l'identité root", 6)],
        evidence=[_evidence_item(ctx.event, "Action root")],
        dedup_key=f"{rule.rule_id}:{ctx.event.event_id}",
        metadata={"identity_type": ctx.identity_type},
    )


def m_mfa_change(ctx: EventContext, rule: RuleSpec) -> Detection | None:
    if ctx.event_name not in rule.param_event_names:
        return None
    if ctx.event_name == "EnableMFADevice":
        return None
    base = {
        "DeactivateMFADevice": 66,
        "DeleteVirtualMFADevice": 60,
        "ResyncMFADevice": 45,
        "CreateVirtualMFADevice": 24,
    }.get(ctx.event_name, 30)
    factors = [
        factor(
            "mfa_action",
            f"Action MFA : {ctx.event_name}",
            6 if ctx.event_name in {"DeactivateMFADevice", "DeleteVirtualMFADevice"} else 0,
        )
    ]
    target = ctx.target_user() or ctx.params.get("serialNumber")
    title = f"Modification MFA — {target or ctx.identity_name}"
    description = f"{ctx.event_name} par {ctx.identity_name} ({target or 'cible inconnue'})."
    return Detection(
        rule=rule,
        event=ctx.event,
        ctx=ctx,
        title=title,
        description=description,
        justification="",
        remediation=rule.remediation,
        base_score=base,
        factors=factors,
        evidence=[_evidence_item(ctx.event, "Changement MFA")],
        dedup_key=f"{rule.rule_id}:{ctx.event.event_id}",
    )


def m_unusual_source_ip(ctx: EventContext, rule: RuleSpec) -> Detection | None:
    if ctx.event_name not in rule.param_event_names:
        return None
    if ctx.event.source_ip is None or ctx.is_known_ip:
        return None
    if not ctx.ip_is_new_for_identity():
        return None
    high_risk = {
        "CreateAccessKey",
        "DeleteAccessKey",
        "AttachUserPolicy",
        "PutUserPolicy",
        "CreatePolicy",
        "UpdateAssumeRolePolicy",
        "StopLogging",
        "DeleteTrail",
    }
    factors = [factor("new_ip", "Adresse IP jamais observée pour cette identité", 8)]
    if ctx.event_name in high_risk:
        factors.append(factor("high_risk_event", f"Action sensible : {ctx.event_name}", 6))
    title = f"Adresse IP source inhabituelle — {ctx.identity_name}"
    description = (
        f"{ctx.event_name} depuis {ctx.event.source_ip}, adresse absente de la liste de "
        "confiance et de l'historique connu de l'identité."
    )
    return Detection(
        rule=rule,
        event=ctx.event,
        ctx=ctx,
        title=title,
        description=description,
        justification="",
        remediation=rule.remediation,
        base_score=rule.base_score,
        factors=factors,
        evidence=[_evidence_item(ctx.event, "Source inhabituelle")],
        dedup_key=f"{rule.rule_id}:IP:{session_of(ctx.event)}:{ctx.event.source_ip}",
        metadata={"source_ip": ctx.event.source_ip},
    )


PER_EVENT_MATCHERS: dict[str, Callable[[EventContext, RuleSpec], Detection | None]] = {
    "privilege_escalation": m_privilege_escalation,
    "wildcard_permissions": m_wildcard_permissions,
    "suspicious_access_key": m_suspicious_access_key,
    "policy_modification": m_policy_modification,
    "default_policy_version": m_default_policy_version,
    "role_trust": m_role_trust,
    "inline_policy": m_inline_policy,
    "logging_tampering": m_logging_tampering,
    "root_activity": m_root_activity,
    "mfa_change": m_mfa_change,
    "unusual_source_ip": m_unusual_source_ip,
}


# --------------------------------------------------------------------------- #
# Aggregate matchers (need the whole event history)
# --------------------------------------------------------------------------- #
def a_multiple_access_keys(
    events: list[CloudTrailEvent], rule: RuleSpec, settings: RuntimeSettings
) -> list[Detection]:
    window = timedelta(minutes=settings.multiple_keys_window)
    threshold = settings.multiple_keys_threshold
    groups: dict[str, list[CloudTrailEvent]] = defaultdict(list)
    for event in events:
        if event.event_name != "CreateAccessKey":
            continue
        ctx = EventContext(event, settings)
        target = ctx.target_user() or event.identity_name or "unknown"
        groups[(session_of(event), target)].append(event)

    detections: list[Detection] = []
    for (account, target), evs in groups.items():
        evs.sort(key=lambda e: e.event_time)
        best_count, best_events = 0, []
        for i, start in enumerate(evs):
            in_window = [e for e in evs[i:] if e.event_time - start.event_time <= window]
            if len(in_window) > best_count:
                best_count, best_events = len(in_window), in_window
        if best_count < threshold:
            continue
        last = best_events[-1]
        ctx = EventContext(last, settings)
        factors = [
            factor(
                "keys_in_window",
                f"{best_count} clés créées en {settings.multiple_keys_window} min pour {target}",
                6 * min(best_count - threshold, 4),
            )
        ]
        detections.append(
            Detection(
                rule=rule,
                event=last,
                ctx=ctx,
                title=f"Créations multiples de clés d'accès — {target}",
                description=(
                    f"{best_count} clés d'accès ont été créées pour {target} en "
                    f"{settings.multiple_keys_window} minutes."
                ),
                justification="",
                remediation=rule.remediation,
                base_score=rule.base_score,
                factors=factors,
                evidence=[_evidence_item(e, "Création de clé") for e in best_events],
                dedup_key=f"{rule.rule_id}:AGG:{digest(account,target)}",
                metadata={"count": best_count, "window_minutes": settings.multiple_keys_window},
            )
        )
    return detections


def _console_outcome(event: CloudTrailEvent) -> str | None:
    """Return "success"/"failure" for a ConsoleLogin event, or None."""

    record = _dict(event.raw_event)
    response = _dict(record.get("responseElements"))
    value = response.get("ConsoleLogin")
    if isinstance(value, str) and value:
        return value.lower()
    if event.event_status == "failed":
        return "failure"
    return None


def a_console_auth(
    events: list[CloudTrailEvent], rule: RuleSpec, settings: RuntimeSettings
) -> list[Detection]:
    window = timedelta(minutes=settings.console_failure_window)
    threshold = settings.console_failure_threshold
    detections: list[Detection] = []
    console = [e for e in events if e.event_name == "ConsoleLogin"]

    groups: dict[str, list[CloudTrailEvent]] = defaultdict(list)
    for event in console:
        groups[session_of(event)].append(event)

    for identity, evs in groups.items():
        evs.sort(key=lambda e: e.event_time)
        failures = [e for e in evs if _console_outcome(e) == "failure"]
        best_count, best_events = 0, []
        for i, start in enumerate(failures):
            in_window = [
                e for e in failures[i:] if e.event_time - start.event_time <= window
            ]
            if len(in_window) > best_count:
                best_count, best_events = len(in_window), in_window
        if best_count >= threshold:
            last = best_events[-1]
            ctx = EventContext(last, settings)
            factors = [
                factor(
                    "failures",
                    f"{best_count} échecs ConsoleLogin en {settings.console_failure_window} min",
                    5 * min(best_count - threshold, 4),
                )
            ]
            detections.append(
                Detection(
                    rule=rule,
                    event=last,
                    ctx=ctx,
                    title=f"Échecs de connexion console — {identity}",
                    description=(
                        f"{best_count} échecs d'authentification console pour {identity} "
                        f"en {settings.console_failure_window} minutes."
                    ),
                    justification="",
                    remediation=rule.remediation,
                    base_score=rule.base_score,
                    factors=factors,
                    evidence=[_evidence_item(e, "Échec d'authentification") for e in best_events],
                    dedup_key=f"{rule.rule_id}:AGG:FAIL:{identity}",
                    metadata={"failures": best_count, "identity": identity},
                )
            )

        for event in evs:
            if _console_outcome(event) != "success":
                continue
            ctx = EventContext(event, settings)
            mfa_used = ctx.response.get("MFAUsed")
            factors: list[dict] = []
            base = 0
            subtype = ""
            if ctx.is_root:
                base = 80
                subtype = "ROOT"
                factors.append(factor("root_console", "Connexion console de l'identité root", 8))
            elif mfa_used is False or str(mfa_used).lower() == "no":
                base = 72
                subtype = "NOMFA"
                factors.append(factor("no_mfa", "Connexion réussie sans MFA", 8))
            if base:
                detections.append(
                    Detection(
                        rule=rule,
                        event=event,
                        ctx=ctx,
                        title=f"Connexion console à risque — {identity}",
                        description=(
                            f"Connexion console réussie pour {identity} depuis "
                            f"{event.source_ip or 'une IP inconnue'} (MFAUsed={mfa_used})."
                        ),
                        justification="",
                        remediation=rule.remediation,
                        base_score=base,
                        factors=factors,
                        evidence=[_evidence_item(event, "Connexion console")],
                        dedup_key=f"{rule.rule_id}:AGG:{subtype}:{event.event_id}",
                        metadata={"mfa_used": mfa_used, "subtype": subtype},
                    )
                )
    return detections


AGGREGATE_MATCHERS: dict[str, Callable[..., list[Detection]]] = {
    "multiple_access_keys": a_multiple_access_keys,
    "suspicious_console_auth": a_console_auth,
}


# --------------------------------------------------------------------------- #
# Correlation engine
# --------------------------------------------------------------------------- #
def correlate(
    events: list[CloudTrailEvent],
    sequences: list[SequenceSpec],
    settings: RuntimeSettings,
) -> list[CorrelationResult]:
    """Find ordered event sequences per identity inside a sliding time window."""

    by_identity: dict[str, list[CloudTrailEvent]] = defaultdict(list)
    for event in events:
        by_identity[session_of(event)].append(event)

    results: list[CorrelationResult] = []
    for identity, evs in by_identity.items():
        evs.sort(key=lambda e: (e.event_time, e.event_id))
        for sequence in sequences:
            chains = _find_chains(evs, sequence, settings)
            kept: list[list[CloudTrailEvent]] = []
            for chain in sorted(chains, key=lambda c: len(c), reverse=True):
                ids = {e.event_id for e in chain}
                if any(ids.issubset({e.event_id for e in other}) for other in kept):
                    continue
                if any(chain[-1].event_id == other[-1].event_id for other in kept):
                    continue
                kept.append(chain)
            for chain in kept:
                group_key = f"{sequence.sequence_id}:{identity}:{chain[0].event_id}"
                results.append(
                    CorrelationResult(
                        sequence=sequence,
                        identity=evs[0].identity_name or "unknown",
                        events=chain,
                        group_key=group_key,
                    )
                )
    return results


def _find_chains(
    evs: list[CloudTrailEvent], sequence: SequenceSpec, settings: RuntimeSettings
) -> list[list[CloudTrailEvent]]:
    window = timedelta(minutes=sequence.window_minutes)
    chains: list[list[CloudTrailEvent]] = []
    for start_index, start in enumerate(evs):
        if start.event_name not in sequence.steps[0]:
            continue
        chain = [start]
        cursor = start_index
        matched = True
        for step in sequence.steps[1:]:
            found = None
            for j in range(cursor + 1, len(evs)):
                candidate = evs[j]
                if candidate.event_time - start.event_time > window:
                    break
                if candidate.event_time > chain[-1].event_time and candidate.event_name in step:
                    found = j
                    break
            if found is None:
                matched = False
                break
            chain.append(evs[found])
            cursor = found
        if matched and len(chain) == len(sequence.steps):
            if chain[-1].event_time - chain[0].event_time <= window:
                chains.append(chain)
    return chains


# --------------------------------------------------------------------------- #
# Engine
# --------------------------------------------------------------------------- #
class DetectionEngine:
    def __init__(
        self,
        rules: list[RuleSpec],
        sequences: list[SequenceSpec],
        settings: RuntimeSettings,
    ):
        self.all_rules = list(rules)
        self.rules = [r for r in rules if r.enabled]
        self.rules_by_id = {r.rule_id: r for r in rules}
        self.sequences = list(sequences)
        self.settings = settings

    # ------------------------------------------------------------------ public
    def analyse(self, events: list[CloudTrailEvent]) -> AnalysisOutcome:
        events = sorted(events, key=lambda e: (e.event_time, e.event_id))
        baseline = _build_baseline(events)
        policy_index = {}
        detections: list[Detection] = []

        from itertools import groupby
        for _, batch in groupby(events, key=lambda e:e.event_time):
            tied=list(batch)
            for event in tied:
                ctx=EventContext(event,self.settings,baseline,policy_index)
                for rule in self.rules:
                    matcher = PER_EVENT_MATCHERS.get(rule.matcher)
                    if matcher and (detection:=matcher(ctx,rule)):
                        detections.append(detection)
            policy_index.update(_build_policy_index([e for e in tied if e.event_status == "success"]))

        for rule in self.rules:
            aggregate = AGGREGATE_MATCHERS.get(rule.matcher)
            if aggregate:
                detections.extend(aggregate(events, rule, self.settings))

        correlations = correlate(events, self.sequences, self.settings)
        for result in correlations:
            rule = self.rules_by_id.get(result.sequence.rule_id)
            if rule is None or not rule.enabled:
                continue
            detections.append(self._sequence_detection(result, rule))

        for detection in detections:
            self._finalize(detection)

        # Merge detections sharing a dedup key (e.g. IAM-013 on several events
        # from the same identity/IP pair): the highest scoring one is kept.
        merged: dict[str, Detection] = {}
        for detection in detections:
            current = merged.get(detection.dedup_key)
            if current is None or detection.score > current.score:
                merged[detection.dedup_key] = detection
        detections = list(merged.values())

        return AnalysisOutcome(
            detections=detections,
            correlations=correlations,
            rules_executed=len(self.rules),
            events_analysed=len(events),
        )

    # ----------------------------------------------------------------- private
    def _sequence_detection(self, result: CorrelationResult, rule: RuleSpec) -> Detection:
        last = result.events[-1]
        ctx = EventContext(last, self.settings)
        minutes = round((last.event_time - result.events[0].event_time).total_seconds() / 60)
        factors = [
            factor(
                "sequence_bonus",
                f"Séquence « {result.sequence.name} » ({len(result.events)} événements)",
                result.sequence.risk_bonus,
            ),
            factor(
                "sequence_speed",
                f"Enchaînement en {minutes} minute(s)",
                4 if minutes <= 15 else 0,
            ),
        ]
        evidence = [
            _evidence_item(e, f"Étape {index + 1}/{len(result.events)}")
            for index, e in enumerate(result.events)
        ]
        return Detection(
            rule=rule,
            event=last,
            ctx=ctx,
            title=result.sequence.name,
            description=(
                f"{len(result.events)} actions successives de {result.identity} en "
                f"{minutes} minute(s) : "
                + " → ".join(e.event_name for e in result.events)
                + "."
            ),
            justification="",
            remediation=rule.remediation,
            base_score=rule.base_score,
            factors=factors,
            evidence=evidence,
            dedup_key=f"{rule.rule_id}:{result.group_key}",
            correlation_group_key=result.group_key,
            sequence_id=result.sequence.sequence_id,
            metadata={
                "sequence_id": result.sequence.sequence_id,
                "identity": result.identity,
                "minutes": minutes,
            },
        )

    def _finalize(self, detection: Detection) -> None:
        factors = list(detection.factors)
        factors.extend(
            f
            for f in global_factors(detection.ctx)
            if f["key"] not in {existing["key"] for existing in factors}
        )
        result = compute_score(
            detection.base_score, factors, self.settings.thresholds
        )
        detection.factors = factors
        detection.score = result.score
        detection.severity = result.severity
        explanation = detection.rule.explanation or detection.rule.description
        detection.justification = (
            f"{explanation} {explain_score(result.score, result.severity, factors)}"
        )
        if detection.uncertain:
            detection.justification += (
                " Données insuffisantes dans les journaux pour conclure avec certitude : "
                "la détection est marquée comme incertaine."
            )


def global_factors(ctx: EventContext) -> list[dict]:
    """Contextual factors shared by every rule (applied exactly once)."""

    factors: list[dict] = []
    if ctx.is_root:
        factors.append(factor("identity_root", "Identité root AWS", 12))
    if ctx.off_hours:
        factors.append(factor("off_hours", "Action hors des heures ouvrées configurées", 4))
    if ctx.event.source_ip and ctx.settings.known_source_ips and not ctx.is_known_ip:
        factors.append(factor("unusual_ip", "Adresse IP source absente de la liste de confiance", 6))
    return factors


def _build_baseline(events: list[CloudTrailEvent]) -> dict[str, Any]:
    """First-seen timestamps per (identity, IP) and per identity."""

    ip_first: dict[tuple[str, str], datetime] = {}
    identity_first: dict[str, datetime] = {}
    for event in events:
        identity = session_of(event)
        if identity not in identity_first or event.event_time < identity_first[identity]:
            identity_first[identity] = event.event_time
        if event.source_ip:
            key = (identity, event.source_ip)
            if key not in ip_first or event.event_time < ip_first[key]:
                ip_first[key] = event.event_time
    return {"ip_first": ip_first, "identity_first": identity_first}


def _build_policy_index(
    events: list[CloudTrailEvent],
) -> dict[tuple[str, str], dict[str, Any]]:
    index: dict[tuple[str, str], dict[str, Any]] = {}
    for event in events:
        if event.event_name not in {"CreatePolicy", "CreatePolicyVersion"}:
            continue
        record = _dict(event.raw_event)
        doc = policy_document_of(record)
        if not doc:
            continue
        params = _dict(record.get("requestParameters"))
        response = _dict(record.get("responseElements"))
        policy = _dict(response.get("policy"))
        version = _dict(response.get("policyVersion"))
        arn = params.get("policyArn") or policy.get("arn") or version.get("arn")
        version_id = params.get("versionId") or version.get("versionId")
        if arn:
            index[(str(arn), str(version_id or ""))] = doc
    return index


def events_from_records(
    records: Iterable[dict[str, Any]],
) -> list[CloudTrailEvent]:
    """Utility mainly used by tests to build in-memory event objects."""

    from app.services.normalizer.normalizer import normalize_record

    events: list[CloudTrailEvent] = []
    for record in records:
        data = normalize_record(record)
        if not data:
            continue
        event = CloudTrailEvent(**{k: v for k, v in data.items() if k != "raw_event"})
        event.raw_event = data.get("raw_event")
        event.id = len(events) + 1
        events.append(event)
    return events
