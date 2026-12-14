#!/usr/bin/env python3
"""Generate the synthetic CloudTrail demonstration dataset.

The produced records follow the official CloudTrail record structure
(eventVersion, userIdentity, eventTime, eventSource, eventName, ...). They are
clearly flagged with ``synthetic: true`` and a ``scenarioId`` so that neither
the application nor the academic deliverables can present them as real AWS
activity. All account IDs and IP addresses are documentation ranges
(RFC 5737 / AWS documentation account).

Usage:
    python scripts/generate_scenarios.py
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCENARIO_DIR = PROJECT_ROOT / "data" / "scenarios"
SAMPLES_DIR = PROJECT_ROOT / "data" / "samples"

ACCOUNT = "111122223333"
CLI = "aws-cli/2.22.35 Python/3.12.6 Linux/6.8.0 exec-env/CloudShell"
OFFICE_A = "203.0.113.10"
OFFICE_B = "203.0.113.12"
OFFICE_C = "203.0.113.14"
OFFICE_D = "203.0.113.16"
OFFICE_E = "203.0.113.18"
OFFICE_F = "203.0.113.20"
OFFICE_G = "203.0.113.26"
OFFICE_VPN = "203.0.113.30"
ATTACKER = "198.51.100.66"
LAPTOP = "203.0.113.24"

ADMIN_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "FullAccess", "Effect": "Allow", "Action": "*", "Resource": "*"}],
}
WILDCARD_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "Wildcard", "Effect": "Allow", "Action": ["*"], "Resource": ["*"]}],
}
SCOPED_DOC = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ReadOnlyReports",
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:ListBucket"],
            "Resource": ["arn:aws:s3:::reports/*"],
        }
    ],
}
V1_DOC = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ReadOnly",
            "Effect": "Allow",
            "Action": ["s3:GetObject"],
            "Resource": ["arn:aws:s3:::reports/*"],
        }
    ],
}
TRUST_OPEN = {
    "Version": "2012-10-17",
    "Statement": [
        {"Sid": "OpenTrust", "Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}
    ],
}
TRUST_SERVICE = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ServiceTrust",
            "Effect": "Allow",
            "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def user(name: str) -> dict:
    return {
        "type": "IAMUser",
        "principalId": f"AIDA{uuid.uuid5(uuid.NAMESPACE_DNS, name).hex[:16].upper()}",
        "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
        "accountId": ACCOUNT,
        "userName": name,
    }


def assumed_role(role: str, session_name: str = "AuditSession") -> dict:
    return {
        "type": "AssumedRole",
        "principalId": f"AROA{uuid.uuid5(uuid.NAMESPACE_DNS, role).hex[:16].upper()}:{session_name}",
        "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/{session_name}",
        "accountId": ACCOUNT,
        "sessionContext": {
            "sessionIssuer": {
                "type": "Role",
                "principalId": f"AROA{uuid.uuid5(uuid.NAMESPACE_DNS, role).hex[:16].upper()}",
                "arn": f"arn:aws:iam::{ACCOUNT}:role/{role}",
                "accountId": ACCOUNT,
                "userName": role,
            },
            "webIdFederationData": {},
            "attributes": {"mfaAuthenticated": "false", "creationDate": "2026-11-19T15:00:00Z"},
        },
    }


def root_identity() -> dict:
    return {
        "type": "Root",
        "principalId": ACCOUNT,
        "arn": f"arn:aws:iam::{ACCOUNT}:root",
        "accountId": ACCOUNT,
    }


def record(
    scenario: str,
    index: int,
    *,
    name: str,
    source: str,
    identity: dict,
    ip: str,
    when: str,
    params: dict | None = None,
    resp: dict | None = None,
    read_only: bool = False,
    management: bool = True,
    error: str | None = None,
    user_agent: str = CLI,
    event_type: str = "AwsApiCall",
    extra: dict | None = None,
) -> dict:
    event = {
        "eventVersion": "1.09",
        "userIdentity": identity,
        "eventTime": when,
        "eventSource": source,
        "eventName": name,
        "awsRegion": "eu-west-1",
        "sourceIPAddress": ip,
        "userAgent": user_agent,
        "requestParameters": params or {},
        "responseElements": resp or {},
        "requestID": str(uuid.uuid5(uuid.NAMESPACE_URL, f"cloudtrail-sentinel/{scenario}/{index}-req")),
        "eventID": str(uuid.uuid5(uuid.NAMESPACE_URL, f"cloudtrail-sentinel/{scenario}/{index}")),
        "eventType": event_type,
        "readOnly": read_only,
        "managementEvent": management,
        "recipientAccountId": ACCOUNT,
    }
    if error:
        event["errorCode"] = error
    if extra:
        event.update(extra)
    return event


def console_login(
    scenario: str,
    index: int,
    *,
    identity: dict,
    ip: str,
    when: str,
    success: bool,
    mfa: str,
) -> dict:
    return record(
        scenario,
        index,
        name="ConsoleLogin",
        source="signin.amazonaws.com",
        identity=identity,
        ip=ip,
        when=when,
        read_only=True,
        event_type="AwsConsoleSignIn",
        user_agent="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
        resp={"ConsoleLogin": "Success" if success else "Failure", "MFAUsed": mfa},
        extra={
            "additionalEventData": {"LoginTo": f"https://{ACCOUNT}.signin.aws.amazon.com/console", "MobileVersion": "No"},
            "errorCode": None if success else "AuthenticationFailed",
        },
    )


def build_scenarios() -> list[dict]:
    scenarios: list[dict] = []

    # ---------------------------------------------------------------- 01 normal
    alice = user("alice")
    records = [
        record("01-normal-activity", 1, name="DescribeInstances", source="ec2.amazonaws.com",
               identity=alice, ip=OFFICE_A, when="2026-11-18T09:02:11Z", read_only=True),
        record("01-normal-activity", 2, name="ListBuckets", source="s3.amazonaws.com",
               identity=alice, ip=OFFICE_A, when="2026-11-18T09:05:43Z", read_only=True),
        record("01-normal-activity", 3, name="GetUser", source="iam.amazonaws.com",
               identity=alice, ip=OFFICE_A, when="2026-11-18T09:11:02Z", read_only=True,
               params={"userName": "alice"}),
        record("01-normal-activity", 4, name="CreateUser", source="iam.amazonaws.com",
               identity=alice, ip=OFFICE_A, when="2026-11-18T09:20:17Z",
               params={"userName": "svc-reporting"},
               resp={"user": {"userName": "svc-reporting", "arn": f"arn:aws:iam::{ACCOUNT}:user/svc-reporting", "createDate": "2026-11-18T09:20:17Z"}}),
        record("01-normal-activity", 5, name="AttachUserPolicy", source="iam.amazonaws.com",
               identity=alice, ip=OFFICE_A, when="2026-11-18T09:22:05Z",
               params={"userName": "svc-reporting", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}),
        record("01-normal-activity", 6, name="CreateAccessKey", source="iam.amazonaws.com",
               identity=alice, ip=OFFICE_A, when="2026-11-18T09:30:48Z",
               params={"userName": "alice"},
               resp={"accessKey": {"userName": "alice", "status": "Active", "accessKeyId": "AKIA-SYNTHETIC-ALICE-01", "createDate": "2026-11-18T09:30:48Z"}}),
        record("01-normal-activity", 7, name="ListRoles", source="iam.amazonaws.com",
               identity=alice, ip=OFFICE_A, when="2026-11-18T09:41:29Z", read_only=True),
    ]
    scenarios.append(
        {
            "scenarioId": "01-normal-activity",
            "scenarioName": "Activité normale",
            "description": "Une administratrice effectue des lectures et des opérations IAM légitimes (création d'un compte de service avec ReadOnlyAccess, clé créée pour elle-même depuis le réseau bureautique en heures ouvrées).",
            "expected": [
                {"rule_id": "IAM-005", "severity": "low", "note": "AttachUserPolicy non administrateur : audit de faible priorité."},
                {"rule_id": "IAM-003", "severity": "none", "note": "Clé créée par l'utilisateur pour lui-même : aucune alerte."},
            ],
            "records": records,
        }
    )

    # ------------------------------------------------------- 02 admin privilege
    bob = user("bob")
    records = [
        record("02-admin-privilege", 1, name="DescribeAccountAttributes", source="iam.amazonaws.com",
               identity=bob, ip=OFFICE_B, when="2026-11-18T10:01:12Z", read_only=True),
        record("02-admin-privilege", 2, name="AttachUserPolicy", source="iam.amazonaws.com",
               identity=bob, ip=OFFICE_B, when="2026-11-18T10:05:44Z",
               params={"userName": "svc-reporting", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
        record("02-admin-privilege", 3, name="ListAttachedUserPolicies", source="iam.amazonaws.com",
               identity=bob, ip=OFFICE_B, when="2026-11-18T10:06:03Z", read_only=True,
               params={"userName": "svc-reporting"}),
    ]
    scenarios.append(
        {
            "scenarioId": "02-admin-privilege",
            "scenarioName": "Attribution de privilèges administrateur",
            "description": "Un utilisateur IAM attache la politique gérée AdministratorAccess à un compte de service, sans justification.",
            "expected": [
                {"rule_id": "IAM-001", "severity": "critical", "note": "Politique administrateur attachée à une autre identité."},
            ],
            "records": records,
        }
    )

    # ---------------------------------------------------- 03 wildcard policy
    carol = user("carol")
    records = [
        record("03-wildcard-policy", 1, name="CreatePolicy", source="iam.amazonaws.com",
               identity=carol, ip=OFFICE_C, when="2026-11-18T11:00:31Z",
               params={"policyName": "TeamFullAccess", "policyDocument": V1_DOC},
               resp={"policy": {"policyName": "TeamFullAccess", "arn": f"arn:aws:iam::{ACCOUNT}:policy/TeamFullAccess", "defaultVersionId": "v1"}}),
        record("03-wildcard-policy", 2, name="CreatePolicyVersion", source="iam.amazonaws.com",
               identity=carol, ip=OFFICE_C, when="2026-11-18T11:05:12Z",
               params={"policyArn": f"arn:aws:iam::{ACCOUNT}:policy/TeamFullAccess", "policyDocument": WILDCARD_DOC, "setAsDefault": False},
               resp={"policyVersion": {"versionId": "v2", "isDefaultVersion": False, "createDate": "2026-11-18T11:05:12Z"}}),
        record("03-wildcard-policy", 3, name="SetDefaultPolicyVersion", source="iam.amazonaws.com",
               identity=carol, ip=OFFICE_C, when="2026-11-18T11:10:55Z",
               params={"policyArn": f"arn:aws:iam::{ACCOUNT}:policy/TeamFullAccess", "versionId": "v2"}),
    ]
    scenarios.append(
        {
            "scenarioId": "03-wildcard-policy",
            "scenarioName": "Politique IAM trop permissive",
            "description": "Création d'une politique avec Action:* et Resource:*, puis activation d'une version par défaut plus permissive.",
            "expected": [
                {"rule_id": "IAM-002", "severity": "high", "note": "Joker sur Action et Resource."},
                {"rule_id": "IAM-006", "severity": "high", "note": "Version v2 plus permissive activée."},
            ],
            "records": records,
        }
    )

    # ------------------------------------------------------ 04 suspicious key
    mallory = user("mallory")
    records = [
        record("04-access-key", 1, name="ListBuckets", source="s3.amazonaws.com",
               identity=mallory, ip=OFFICE_VPN, when="2026-11-18T16:00:08Z", read_only=True),
        record("04-access-key", 2, name="GetUser", source="iam.amazonaws.com",
               identity=mallory, ip=OFFICE_VPN, when="2026-11-18T16:02:44Z", read_only=True,
               params={"userName": "alice"}),
        record("04-access-key", 3, name="CreateAccessKey", source="iam.amazonaws.com",
               identity=mallory, ip=ATTACKER, when="2026-11-19T03:14:27Z",
               params={"userName": "alice"},
               resp={"accessKey": {"userName": "alice", "status": "Active", "accessKeyId": "AKIA-SYNTHETIC-ALICE-02", "createDate": "2026-11-19T03:14:27Z"}}),
        record("04-access-key", 4, name="CreateAccessKey", source="iam.amazonaws.com",
               identity=mallory, ip=ATTACKER, when="2026-11-19T03:34:51Z",
               params={"userName": "alice"},
               resp={"accessKey": {"userName": "alice", "status": "Active", "accessKeyId": "AKIA-SYNTHETIC-ALICE-03", "createDate": "2026-11-19T03:34:51Z"}}),
    ]
    scenarios.append(
        {
            "scenarioId": "04-access-key",
            "scenarioName": "Création suspecte de clé d'accès",
            "description": "Un compte compromis crée deux clés pour l'utilisateur alice depuis une IP inconnue à 03:14, après une activité normale la veille.",
            "expected": [
                {"rule_id": "IAM-003", "severity": "high", "note": "Clé créée pour un autre utilisateur, IP inconnue, hors heures ouvrées."},
                {"rule_id": "IAM-004", "severity": "medium", "note": "Deux clés en 20 minutes pour la même cible."},
                {"rule_id": "IAM-013", "severity": "medium", "note": "IP jamais observée pour mallory."},
            ],
            "records": records,
        }
    )

    # -------------------------------------------------------- 05 role trust
    dave = user("dave")
    records = [
        record("05-role-trust", 1, name="GetRole", source="iam.amazonaws.com",
               identity=dave, ip=OFFICE_D, when="2026-11-19T15:15:02Z", read_only=True,
               params={"roleName": "SecurityAuditing"}),
        record("05-role-trust", 2, name="UpdateAssumeRolePolicy", source="iam.amazonaws.com",
               identity=dave, ip=OFFICE_D, when="2026-11-19T15:20:36Z",
               params={"roleName": "SecurityAuditing", "policyDocument": TRUST_OPEN}),
        record("05-role-trust", 3, name="CreateRole", source="iam.amazonaws.com",
               identity=dave, ip=OFFICE_D, when="2026-11-19T15:24:10Z",
               params={"roleName": "EC2ReportingRole", "assumeRolePolicyDocument": TRUST_SERVICE},
               resp={"role": {"roleName": "EC2ReportingRole", "arn": f"arn:aws:iam::{ACCOUNT}:role/EC2ReportingRole"}}),
    ]
    scenarios.append(
        {
            "scenarioId": "05-role-trust",
            "scenarioName": "Relation de confiance de rôle suspecte",
            "description": "La politique de confiance d'un rôle est remplacée par un Principal AWS:* ; un rôle de service EC2 légitime est créé juste après (témoin négatif).",
            "expected": [
                {"rule_id": "IAM-007", "severity": "critical", "note": "Principal ouvert et absence de condition."},
                {"rule_id": "IAM-007", "severity": "none", "note": "Le rôle de service EC2 ne doit pas déclencher d'alerte."},
            ],
            "records": records,
        }
    )

    # ---------------------------------------------------- 06 logging tampering
    eve = assumed_role("security-admin", "EveSession")
    records = [
        record("06-logging-tampering", 1, name="DescribeTrails", source="cloudtrail.amazonaws.com",
               identity=eve, ip=OFFICE_E, when="2026-11-19T16:38:12Z", read_only=True),
        record("06-logging-tampering", 2, name="StopLogging", source="cloudtrail.amazonaws.com",
               identity=eve, ip=OFFICE_E, when="2026-11-19T16:40:03Z", params={"Name": "org-trail"}),
        record("06-logging-tampering", 3, name="UpdateTrail", source="cloudtrail.amazonaws.com",
               identity=eve, ip=OFFICE_E, when="2026-11-19T16:41:47Z",
               params={"Name": "org-trail", "S3BucketName": "sentinel-logs-backup", "IncludeGlobalServiceEvents": False}),
        record("06-logging-tampering", 4, name="DeactivateMFADevice", source="iam.amazonaws.com",
               identity=eve, ip=OFFICE_E, when="2026-11-19T16:42:30Z",
               params={"userName": "alice", "serialNumber": f"arn:aws:iam::{ACCOUNT}:mfa/alice"}),
        record("06-logging-tampering", 5, name="CreateAccessKey", source="iam.amazonaws.com",
               identity=eve, ip=OFFICE_E, when="2026-11-19T16:45:19Z",
               params={"userName": "svc-backup"},
               resp={"accessKey": {"userName": "svc-backup", "status": "Active", "accessKeyId": "AKIA-SYNTHETIC-BACKUP-01", "createDate": "2026-11-19T16:45:19Z"}}),
    ]
    scenarios.append(
        {
            "scenarioId": "06-logging-tampering",
            "scenarioName": "Tentative de réduction de la journalisation",
            "description": "Un rôle d'administration arrête un Trail, modifie sa configuration, désactive le MFA d'un utilisateur puis crée une clé d'accès.",
            "expected": [
                {"rule_id": "IAM-009", "severity": "critical", "note": "StopLogging puis UpdateTrail."},
                {"rule_id": "IAM-015", "severity": "critical", "note": "Journalisation altérée puis changement IAM."},
                {"rule_id": "IAM-012", "severity": "high", "note": "MFA désactivé pour alice."},
            ],
            "records": records,
        }
    )

    # ------------------------------------------------------------ 07 sequence
    frank = user("frank")
    records = [
        record("07-sequence", 1, name="GetUser", source="iam.amazonaws.com",
               identity=frank, ip=OFFICE_F, when="2026-11-20T13:58:20Z", read_only=True,
               params={"userName": "svc-bot"}),
        record("07-sequence", 2, name="CreateAccessKey", source="iam.amazonaws.com",
               identity=frank, ip=OFFICE_F, when="2026-11-20T14:00:41Z",
               params={"userName": "svc-bot"},
               resp={"accessKey": {"userName": "svc-bot", "status": "Active", "accessKeyId": "AKIA-SYNTHETIC-BOT-01", "createDate": "2026-11-20T14:00:41Z"}}),
        record("07-sequence", 3, name="AttachUserPolicy", source="iam.amazonaws.com",
               identity=frank, ip=OFFICE_F, when="2026-11-20T14:12:09Z",
               params={"userName": "svc-bot", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
        record("07-sequence", 4, name="PutRolePolicy", source="iam.amazonaws.com",
               identity=frank, ip=OFFICE_F, when="2026-11-20T14:15:33Z",
               params={"roleName": "svc-bot-role", "policyName": "inline-full", "policyDocument": WILDCARD_DOC}),
    ]
    scenarios.append(
        {
            "scenarioId": "07-sequence",
            "scenarioName": "Corrélation de plusieurs actions",
            "description": "Création d'une clé puis attachement de privilèges administrateur en 12 minutes, puis politique inline très large : séquence caractéristique d'une escalade.",
            "expected": [
                {"rule_id": "IAM-003", "severity": "medium", "note": "Clé créée pour un autre utilisateur."},
                {"rule_id": "IAM-001", "severity": "critical", "note": "AdministratorAccess attaché à svc-bot."},
                {"rule_id": "IAM-014", "severity": "critical", "note": "Séquence clé → politique privilégiée (SEQ-001)."},
                {"rule_id": "IAM-008", "severity": "high", "note": "Politique inline avec jokers."},
            ],
            "records": records,
        }
    )

    # ---------------------------------------------------------- 08 root usage
    root = root_identity()
    records = [
        console_login("08-root-activity", 1, identity=root, ip=ATTACKER,
                      when="2026-11-20T20:15:02Z", success=True, mfa="No"),
        record("08-root-activity", 2, name="CreateAccessKey", source="iam.amazonaws.com",
               identity=root, ip=ATTACKER, when="2026-11-20T20:17:48Z",
               params={"userName": "alice"},
               resp={"accessKey": {"userName": "alice", "status": "Active", "accessKeyId": "AKIA-SYNTHETIC-ROOT-01", "createDate": "2026-11-20T20:17:48Z"}}),
    ]
    scenarios.append(
        {
            "scenarioId": "08-root-activity",
            "scenarioName": "Activité root inhabituelle",
            "description": "Connexion console root sans MFA depuis une IP inconnue, puis création d'une clé d'accès pour un utilisateur.",
            "expected": [
                {"rule_id": "IAM-011", "severity": "critical", "note": "Connexion console root sans MFA."},
                {"rule_id": "IAM-010", "severity": "critical", "note": "Action sensible réalisée par root."},
                {"rule_id": "IAM-003", "severity": "high", "note": "Clé créée par root pour alice."},
            ],
            "records": records,
        }
    )

    # ------------------------------------------------------ 09 console failures
    grace = user("grace")
    records = [
        console_login("09-console-failures", 1, identity=grace, ip=ATTACKER,
                      when="2026-11-20T08:30:11Z", success=False, mfa="No"),
        console_login("09-console-failures", 2, identity=grace, ip=ATTACKER,
                      when="2026-11-20T08:31:05Z", success=False, mfa="No"),
        console_login("09-console-failures", 3, identity=grace, ip=ATTACKER,
                      when="2026-11-20T08:31:52Z", success=False, mfa="No"),
        console_login("09-console-failures", 4, identity=grace, ip=ATTACKER,
                      when="2026-11-20T08:32:40Z", success=False, mfa="No"),
        console_login("09-console-failures", 5, identity=grace, ip=ATTACKER,
                      when="2026-11-20T08:33:29Z", success=False, mfa="No"),
        console_login("09-console-failures", 6, identity=grace, ip=LAPTOP,
                      when="2026-11-20T08:35:10Z", success=True, mfa="No"),
    ]
    scenarios.append(
        {
            "scenarioId": "09-console-failures",
            "scenarioName": "Multiples échecs de connexion",
            "description": "Cinq échecs ConsoleLogin en trois minutes suivis d'une connexion réussie sans MFA : motif de password spraying suivi d'un accès.",
            "expected": [
                {"rule_id": "IAM-011", "severity": "high", "note": "Série d'échecs d'authentification."},
                {"rule_id": "IAM-011", "severity": "high", "note": "Connexion réussie sans MFA."},
                {"rule_id": "IAM-013", "severity": "medium", "note": "IP de la connexion finale jamais observée."},
            ],
            "records": records,
        }
    )

    # ------------------------------------------------------- 10 legit lookalike
    heidi = user("heidi")
    records = [
        record("10-legit-lookalike", 1, name="ListUsers", source="iam.amazonaws.com",
               identity=heidi, ip=OFFICE_G, when="2026-11-20T09:55:10Z", read_only=True),
        record("10-legit-lookalike", 2, name="CreateUser", source="iam.amazonaws.com",
               identity=heidi, ip=OFFICE_G, when="2026-11-20T10:00:22Z",
               params={"userName": "svc-intern"},
               resp={"user": {"userName": "svc-intern", "arn": f"arn:aws:iam::{ACCOUNT}:user/svc-intern"}}),
        record("10-legit-lookalike", 3, name="PutUserPolicy", source="iam.amazonaws.com",
               identity=heidi, ip=OFFICE_G, when="2026-11-20T10:02:14Z",
               params={"userName": "svc-intern", "policyName": "InternReadOnly", "policyDocument": SCOPED_DOC}),
        record("10-legit-lookalike", 4, name="CreateAccessKey", source="iam.amazonaws.com",
               identity=heidi, ip=OFFICE_G, when="2026-11-20T10:05:41Z",
               params={"userName": "heidi"},
               resp={"accessKey": {"userName": "heidi", "status": "Active", "accessKeyId": "AKIA-SYNTHETIC-HEIDI-01", "createDate": "2026-11-20T10:05:41Z"}}),
        record("10-legit-lookalike", 5, name="GetAccountSummary", source="iam.amazonaws.com",
               identity=heidi, ip=OFFICE_G, when="2026-11-20T10:12:03Z", read_only=True),
    ]
    scenarios.append(
        {
            "scenarioId": "10-legit-lookalike",
            "scenarioName": "Activité légitime similaire à une activité suspecte",
            "description": "Provisionnement réel d'un stagiaire avec une politique inline restrictive et une clé créée par l'utilisateur pour lui-même, en heures ouvrées : témoin de contrôle des faux positifs.",
            "expected": [
                {"rule_id": "IAM-008", "severity": "none", "note": "La politique inline est restrictive : aucune alerte."},
                {"rule_id": "IAM-003", "severity": "none", "note": "Clé créée pour soi-même depuis une IP connue : aucune alerte."},
                {"rule_id": "IAM-005", "severity": "low", "note": "Simple audit de modification, au plus."},
            ],
            "records": records,
        }
    )
    return scenarios


def main() -> None:
    SCENARIO_DIR.mkdir(parents=True, exist_ok=True)
    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    scenarios = build_scenarios()
    index = []
    combined = []
    for scenario in scenarios:
        directory = SCENARIO_DIR / scenario["scenarioId"]
        directory.mkdir(parents=True, exist_ok=True)
        payload = {
            "synthetic": True,
            "scenarioId": scenario["scenarioId"],
            "scenarioName": scenario["scenarioName"],
            "description": scenario["description"],
            "expected": scenario["expected"],
            "Records": scenario["records"],
        }
        (directory / "events.json").write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        (directory / "README.md").write_text(
            "# Scénario — " + scenario["scenarioName"] + "\n\n"
            "> Données **synthétiques** de laboratoire. Aucun compte AWS réel n'a été utilisé.\n\n"
            + scenario["description"] + "\n\n"
            + "## Résultat attendu\n\n"
            + "\n".join(
                f"- **{item['rule_id']}** ({item['severity']}) — {item['note']}"
                for item in scenario["expected"]
            )
            + "\n",
            encoding="utf-8",
        )
        index.append(
            {
                "scenarioId": scenario["scenarioId"],
                "scenarioName": scenario["scenarioName"],
                "description": scenario["description"],
                "events": len(scenario["records"]),
                "expected": scenario["expected"],
            }
        )
        combined.extend(scenario["records"])

    (SCENARIO_DIR / "index.json").write_text(
        json.dumps({"synthetic": True, "scenarios": index}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (SAMPLES_DIR / "cloudtrail_sentinel_demo.json").write_text(
        json.dumps(
            {
                "synthetic": True,
                "scenarioId": "demo-complet",
                "scenarioName": "Jeu de démonstration complet",
                "description": "Union des dix scénarios synthétiques (données de laboratoire).",
                "Records": combined,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    # JSON Lines sample (same records, one per line) for the import test.
    with (SAMPLES_DIR / "cloudtrail_sentinel_demo.jsonl").open("w", encoding="utf-8") as handle:
        for record_payload in combined[:20]:
            handle.write(json.dumps(record_payload, ensure_ascii=False) + "\n")

    print(f"Scénarios générés : {len(scenarios)}")
    print(f"Événements synthétiques : {len(combined)}")
    for entry in index:
        print(f"  - {entry['scenarioId']}: {entry['events']} événements")


if __name__ == "__main__":
    main()
