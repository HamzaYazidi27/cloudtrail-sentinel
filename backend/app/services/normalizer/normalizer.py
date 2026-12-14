"""Normalization of raw CloudTrail records into the application schema.

The normaliser is intentionally defensive: CloudTrail records vary between
services and over time, so every field is optional except the three mandatory
ones enforced by the collector.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from app.services.identity import actor, digest
from app.services.collector.parser import _parse_datetime

# --------------------------------------------------------------------------- #
# Event taxonomies (names come from the official AWS CloudTrail event reference)
# --------------------------------------------------------------------------- #

SENSITIVE_IAM_EVENTS: frozenset[str] = frozenset(
    {
        # users & groups
        "ConsoleLogin", "CreateUser", "DeleteUser", "UpdateUser", "GetUser",
        "CreateLoginProfile", "DeleteLoginProfile", "UpdateLoginProfile",
        "CreateAccessKey", "DeleteAccessKey", "UpdateAccessKey",
        "AddUserToGroup", "RemoveUserFromGroup",
        "CreateGroup", "DeleteGroup", "UpdateGroup",
        # policies
        "CreatePolicy", "CreatePolicyVersion", "DeletePolicy", "DeletePolicyVersion",
        "PutUserPolicy", "PutGroupPolicy", "PutRolePolicy",
        "DeleteUserPolicy", "DeleteGroupPolicy", "DeleteRolePolicy",
        "AttachUserPolicy", "AttachGroupPolicy", "AttachRolePolicy",
        "DetachUserPolicy", "DetachGroupPolicy", "DetachRolePolicy",
        "SetDefaultPolicyVersion", "PutRolePermissionsBoundary",
        "PutUserPermissionsBoundary", "PutGroupPolicy",
        # roles & trust
        "CreateRole", "UpdateRole", "DeleteRole", "UpdateAssumeRolePolicy",
        "TagRole", "UntagRole", "CreateInstanceProfile", "AddRoleToInstanceProfile",
        "RemoveRoleFromInstanceProfile", "CreateServiceLinkedRole",
        "DeleteServiceLinkedRole", "PutRolePolicy",
        # MFA
        "CreateVirtualMFADevice", "DeleteVirtualMFADevice", "EnableMFADevice",
        "DeactivateMFADevice", "ResyncMFADevice", "EnableMFADevice",
        # account level
        "ChangePassword", "CreateAccountAlias", "DeleteAccountAlias",
        "SetSecurityTokenServicePreferences", "UpdateSAMLProvider",
        "CreateSAMLProvider", "DeleteSAMLProvider", "CreateOpenIDConnectProvider",
        "DeleteOpenIDConnectProvider", "CreateInstanceProfile",
    }
)

CLOUDTRAIL_EVENTS: frozenset[str] = frozenset(
    {
        "CreateTrail", "DeleteTrail", "UpdateTrail", "StartLogging", "StopLogging",
        "PutEventSelectors", "PutInsightSelectors", "AddTags",
    }
)

PRIVILEGED_POLICY_NAMES: frozenset[str] = frozenset(
    {
        "AdministratorAccess",
        "PowerUserAccess",
        "IAMFullAccess",
        "AdministratorAccess-AmberS",
        "AWSAdministratorAccess",
        "SecurityAudit",
    }
)

PRIVILEGED_POLICY_ARNS: tuple[str, ...] = (
    "arn:aws:iam::aws:policy/AdministratorAccess",
    "arn:aws:iam::aws:policy/PowerUserAccess",
    "arn:aws:iam::aws:policy/IAMFullAccess",
    "arn:aws:iam::aws:policy/job-function/AdministratorAccess",
    "arn:aws:iam::aws:policy/AWSAdministratorAccess",
)

HIGH_RISK_SERVICES: frozenset[str] = frozenset(
    {
        "iam.amazonaws.com",
        "sts.amazonaws.com",
        "cloudtrail.amazonaws.com",
        "organizations.amazonaws.com",
        "guardduty.amazonaws.com",
        "kms.amazonaws.com",
    }
)


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def _dump_json(value: Any, limit: int = 60_000) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        # CloudTrail sometimes embeds requestParameters as a JSON string.
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            value = {"raw": value}
    try:
        text = json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        text = str(value)
    return text[:limit] if text else None


def _identity_type(user_identity: dict[str, Any]) -> str:
    return str(user_identity.get("type") or "Unknown")


def _identity_name(user_identity: dict[str, Any], fallback: str | None = None) -> str | None:
    if not user_identity:
        return fallback
    if str(user_identity.get("type") or "") == "Root":
        return "root"
    if str(user_identity.get("type") or "") == "AssumedRole":
        session = _as_dict(user_identity.get("sessionContext"))
        issuer = _as_dict(session.get("sessionIssuer"))
        if issuer.get("userName"):
            return str(issuer["userName"])
        if issuer.get("arn"):
            tail = str(issuer["arn"]).rsplit("/", 1)[-1]
            if tail:
                return tail
    for key in ("userName", "sessionUserName", "name"):
        if user_identity.get(key):
            return str(user_identity[key])
    arn = user_identity.get("arn")
    if isinstance(arn, str) and "/" in arn:
        tail = arn.rsplit("/", 1)[-1]
        if tail and tail not in {"root", "assumed-role"}:
            return tail
    session = _as_dict(user_identity.get("sessionContext"))
    issuer = _as_dict(session.get("sessionIssuer"))
    if issuer.get("userName"):
        return str(issuer["userName"])
    if issuer.get("arn"):
        tail = str(issuer["arn"]).rsplit("/", 1)[-1]
        if tail:
            return tail
    if user_identity.get("principalId"):
        return str(user_identity["principalId"])
    return fallback


def _event_status(record: dict[str, Any]) -> str:
    if record.get("errorCode") or record.get("errorMessage"):
        return "failed"
    if record.get("eventTime"):
        return "success"
    return "unknown"


def normalize_record(
    record: dict[str, Any],
    *,
    scenario_id: str | None = None,
    is_synthetic: bool = False,
    import_job_id: int | None = None,
) -> dict[str, Any] | None:
    """Return a dict ready to be inserted as a ``CloudTrailEvent`` row."""

    event_id = record.get("eventID")
    event_time = _parse_datetime(record.get("eventTime"))
    if not event_id or event_time is None or not record.get("eventName"):
        return None

    user_identity = _as_dict(record.get("userIdentity"))
    identity_type = _identity_type(user_identity)
    identity_name = _identity_name(user_identity, fallback=str(record.get("principalId") or "unknown"))
    session = _as_dict(user_identity.get("sessionContext"))
    session_issuer = _as_dict(session.get("sessionIssuer"))

    arn = user_identity.get("arn") or session_issuer.get("arn")
    account_id = (
        user_identity.get("accountId")
        or session_issuer.get("accountId")
        or record.get("recipientAccountId")
    )

    source_ip = record.get("sourceIPAddress")
    if isinstance(source_ip, str) and "," in source_ip:
        source_ip = source_ip.split(",")[0].strip()

    scenario = record.get("scenarioId") or record.get("scenario_id") or scenario_id
    synthetic = bool(record.get("synthetic") or is_synthetic)

    return {
        **actor(record),
        "fingerprint": digest(record),
        "event_id": str(event_id),
        "event_version": str(record.get("eventVersion") or "")[:16] or None,
        "event_time": event_time,
        "event_name": str(record.get("eventName"))[:128],
        "event_source": (str(record.get("eventSource"))[:160] if record.get("eventSource") else None),
        "aws_region": (str(record.get("awsRegion"))[:32] if record.get("awsRegion") else None),
        "source_ip": (str(source_ip)[:80] if source_ip else None),
        "user_agent": (str(record.get("userAgent"))[:300] if record.get("userAgent") else None),
        "identity_type": identity_type[:32],
        "identity_arn": (str(arn)[:300] if arn else None),
        "identity_name": (str(identity_name)[:128] if identity_name else None),
        "identity_account_id": (str(account_id)[:32] if account_id else None),
        "principal_id": (
            str(user_identity.get("principalId"))[:160] if user_identity.get("principalId") else None
        ),
        "recipient_account_id": (
            str(record.get("recipientAccountId"))[:32] if record.get("recipientAccountId") else None
        ),
        "read_only": _to_bool(record.get("readOnly")),
        "management_event": _to_bool(record.get("managementEvent")),
        "error_code": (str(record.get("errorCode"))[:64] if record.get("errorCode") else None),
        "error_message": (
            str(record.get("errorMessage"))[:600] if record.get("errorMessage") else None
        ),
        "request_parameters": _dump_json(record.get("requestParameters")),
        "response_elements": _dump_json(record.get("responseElements")),
        "raw_event": _dump_json(record, limit=200_000),
        "event_status": _event_status(record),
        "risk_level": "informational",
        "risk_score": 0,
        "is_synthetic": synthetic,
        "scenario_id": (str(scenario)[:64] if scenario else None),
        "import_job_id": import_job_id,
    }


def _to_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes"}
    if isinstance(value, (int, float)):
        return bool(value)
    return None


def is_sensitive_event(event_name: str | None, event_source: str | None = None) -> bool:
    if not event_name:
        return False
    if event_name in SENSITIVE_IAM_EVENTS:
        return True
    if event_name in CLOUDTRAIL_EVENTS and (event_source or "").startswith("cloudtrail"):
        return True
    return False


def is_admin_policy_reference(value: Any) -> bool:
    """True when ``value`` designates a known administrator-level policy."""

    if not value:
        return False
    text = str(value)
    if text in PRIVILEGED_POLICY_NAMES:
        return True
    return any(text == arn or text.endswith("/" + arn.split("/")[-1]) for arn in PRIVILEGED_POLICY_ARNS)


def policy_document_of(record: dict[str, Any]) -> dict[str, Any] | None:
    """Extract a policy document from request or response parameters."""

    from urllib.parse import unquote

    for container_key in ("requestParameters", "responseElements"):
        container = record.get(container_key)
        if isinstance(container, str):
            try:
                container = json.loads(container)
            except json.JSONDecodeError:
                container = None
        if not isinstance(container, dict):
            continue
        for key in ("policyDocument", "assumeRolePolicyDocument", "policyDoc", "document"):
            doc = container.get(key)
            if isinstance(doc, str):
                for candidate in (doc, unquote(doc)):
                    try:
                        parsed = json.loads(candidate)
                        if isinstance(parsed, dict) and parsed.get("Statement") is not None:
                            return parsed
                    except json.JSONDecodeError:
                        continue
            if isinstance(doc, dict) and doc.get("Statement") is not None:
                return doc
    return None


def policy_statements(doc: dict[str, Any]) -> list[dict[str, Any]]:
    statements = doc.get("Statement") if isinstance(doc, dict) else None
    if isinstance(statements, dict):
        return [statements]
    if isinstance(statements, list):
        return [s for s in statements if isinstance(s, dict)]
    return []


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return [str(value)]


def policy_grant_level(doc: dict[str, Any] | None) -> dict[str, Any]:
    """Summarise how permissive a policy document is (explicable, deterministic)."""

    result = {
        "allow_statements": 0,
        "wildcard_action": False,
        "wildcard_resource": False,
        "wildcard_principal": False,
        "admin_actions": [],
        "statement_count": 0,
    }
    if not doc:
        return result
    for statement in policy_statements(doc):
        result["statement_count"] += 1
        if str(statement.get("Effect", "")).lower() != "allow":
            continue
        result["allow_statements"] += 1
        actions = _as_list(statement.get("Action"))
        resources = _as_list(statement.get("Resource"))
        principals = []
        principal = statement.get("Principal")
        if isinstance(principal, dict):
            for v in principal.values():
                principals.extend(_as_list(v))
        elif principal:
            principals.extend(_as_list(principal))
        # Only a true ``*`` is considered a wildcard: prefix wildcards such as
        # ``s3:Get*`` or ``arn:aws:s3:::bucket/*`` are scoped permissions and
        # are deliberately not flagged (they are the legitimate pattern).
        if any(a.strip() == "*" for a in actions):
            result["wildcard_action"] = True
        if any(r.strip() == "*" for r in resources):
            result["wildcard_resource"] = True
        if any(p == "*" or p.endswith(":root") for p in principals):
            result["wildcard_principal"] = True
        for action in actions:
            lowered = action.lower()
            if lowered in {"*", "iam:*", "sts:assumerole"} or lowered.startswith("iam:"):
                result["admin_actions"].append(action)
    return result


def privilege_delta(old_doc: dict[str, Any] | None, new_doc: dict[str, Any] | None) -> int:
    """Rough, explainable privilege comparison between two policy versions.

    Returns a signed delta: positive when the new document is more permissive.
    """

    old = policy_grant_level(old_doc)
    new = policy_grant_level(new_doc)
    score_old = old["allow_statements"] + 3 * int(old["wildcard_action"]) + 3 * int(
        old["wildcard_resource"]
    )
    score_new = new["allow_statements"] + 3 * int(new["wildcard_action"]) + 3 * int(
        new["wildcard_resource"]
    )
    return score_new - score_old


def business_hours_hour(dt: datetime) -> int:
    return dt.hour
