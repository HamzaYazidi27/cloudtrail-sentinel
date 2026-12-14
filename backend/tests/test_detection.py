"""One unit test per detection rule, including negative controls."""

from __future__ import annotations

from app.services.detection.engine import DetectionEngine
from app.services.detection.runtime_settings import RuntimeSettings
from tests.helpers import assumed_role, load_rules, make_event, root, run_engine, run_rules

ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
WILDCARD_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "Full", "Effect": "Allow", "Action": "*", "Resource": "*"}],
}
SCOPED_DOC = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ReadOnly",
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:ListBucket"],
            "Resource": ["arn:aws:s3:::reports/*"],
        }
    ],
}


def _only(detections, rule_id):
    return [d for d in detections if d.rule.rule_id == rule_id]


# ------------------------------------------------------------------ IAM-001
def test_iam_001_detects_admin_policy_attachment():
    event = make_event(
        "AttachUserPolicy",
        params={"userName": "svc", "policyArn": ADMIN_ARN},
    )
    detections = _only(run_rules([event], {"IAM-001"}), "IAM-001")
    assert len(detections) == 1
    assert detections[0].severity == "critical"
    assert detections[0].score >= 85
    assert "AdministratorAccess" in detections[0].justification


def test_iam_001_ignores_readonly_policy():
    event = make_event(
        "AttachUserPolicy",
        params={"userName": "svc", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
    )
    assert _only(run_rules([event], {"IAM-001"}), "IAM-001") == []


# ------------------------------------------------------------------ IAM-002
def test_iam_002_detects_wildcard_policy():
    event = make_event("CreatePolicy", params={"policyName": "X", "policyDocument": WILDCARD_DOC})
    detections = _only(run_rules([event], {"IAM-002"}), "IAM-002")
    assert len(detections) == 1
    assert detections[0].score >= 70


def test_iam_002_ignores_scoped_policy():
    event = make_event("CreatePolicy", params={"policyName": "X", "policyDocument": SCOPED_DOC})
    assert _only(run_rules([event], {"IAM-002"}), "IAM-002") == []


def test_iam_002_reduces_score_for_service_scoped_policy():
    doc = {
        "Statement": [
            {"Effect": "Allow", "Action": ["ec2:Describe*"], "Resource": ["*"]}
        ]
    }
    event = make_event("CreatePolicy", params={"policyDocument": doc})
    detections = _only(run_rules([event], {"IAM-002"}), "IAM-002")
    assert detections[0].score < 55


# ------------------------------------------------------------------ IAM-003
def test_iam_003_detects_key_created_for_another_user():
    event = make_event(
        "CreateAccessKey",
        params={"userName": "bob"},
        resp={"accessKey": {"userName": "bob"}},
    )
    detections = _only(run_rules([event], {"IAM-003"}), "IAM-003")
    assert len(detections) == 1
    assert detections[0].severity in {"medium", "high", "critical"}


def test_iam_003_ignores_key_created_for_oneself():
    event = make_event(
        "CreateAccessKey",
        params={"userName": "alice"},
        resp={"accessKey": {"userName": "alice"}},
    )
    assert _only(run_rules([event], {"IAM-003"}), "IAM-003") == []


# ------------------------------------------------------------------ IAM-004
def test_iam_004_detects_multiple_keys_in_window():
    first = make_event(
        "CreateAccessKey",
        params={"userName": "bob"},
        when="2026-11-18T10:00:00Z",
        event_id="k1",
    )
    second = make_event(
        "CreateAccessKey",
        params={"userName": "bob"},
        when="2026-11-18T10:20:00Z",
        event_id="k2",
    )
    detections = _only(run_rules([first, second], {"IAM-004"}), "IAM-004")
    assert len(detections) == 1
    assert detections[0].metadata["count"] == 2


def test_iam_004_ignores_keys_outside_window():
    first = make_event("CreateAccessKey", params={"userName": "bob"}, when="2026-11-18T10:00:00Z", event_id="k1")
    second = make_event("CreateAccessKey", params={"userName": "bob"}, when="2026-11-18T14:00:00Z", event_id="k2")
    assert _only(run_rules([first, second], {"IAM-004"}), "IAM-004") == []


# ------------------------------------------------------------------ IAM-005
def test_iam_005_reports_low_risk_policy_modification():
    event = make_event(
        "AttachUserPolicy",
        params={"userName": "svc", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
    )
    detections = _only(run_rules([event], {"IAM-005"}), "IAM-005")
    assert len(detections) == 1
    assert detections[0].severity in {"low", "informational"}


def test_iam_005_leaves_admin_attachment_to_iam_001():
    event = make_event("AttachUserPolicy", params={"userName": "svc", "policyArn": ADMIN_ARN})
    assert _only(run_rules([event], {"IAM-005"}), "IAM-005") == []


# ------------------------------------------------------------------ IAM-006
def test_iam_006_flags_a_more_permissive_default_version():
    arn = "arn:aws:iam::111122223333:policy/P"
    make_event(
        "CreatePolicy",
        params={"policyName": "P", "policyDocument": SCOPED_DOC},
        resp={"policy": {"arn": arn, "defaultVersionId": "v1"}},
        when="2026-11-18T09:00:00Z",
        event_id="p0",
    )
    create = make_event(
        "CreatePolicyVersion",
        params={"policyArn": arn, "policyDocument": WILDCARD_DOC},
        resp={"policyVersion": {"versionId": "v2"}},
        when="2026-11-18T10:00:00Z",
        event_id="p1",
    )
    activate = make_event(
        "SetDefaultPolicyVersion",
        params={"policyArn": arn, "versionId": "v2"},
        when="2026-11-18T10:05:00Z",
        event_id="p2",
    )
    detections = _only(
        run_rules(
            [
                make_event(
                    "CreatePolicy",
                    params={"policyName": "P", "policyDocument": SCOPED_DOC},
                    resp={"policy": {"arn": arn, "defaultVersionId": "v1"}},
                    when="2026-11-18T09:00:00Z",
                    event_id="p0",
                ),
                create,
                activate,
            ],
            {"IAM-006"},
        ),
        "IAM-006",
    )
    assert len(detections) == 1
    assert detections[0].score >= 70


def test_iam_006_marks_uncertain_when_document_missing():
    event = make_event(
        "SetDefaultPolicyVersion",
        params={"policyArn": "arn:aws:iam::111122223333:policy/Unknown", "versionId": "v9"},
    )
    detections = _only(run_rules([event], {"IAM-006"}), "IAM-006")
    assert len(detections) == 1
    assert detections[0].uncertain is True
    assert "incertaine" in detections[0].justification


# ------------------------------------------------------------------ IAM-007
def test_iam_007_detects_open_trust_policy():
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}
    event = make_event(
        "UpdateAssumeRolePolicy",
        params={"roleName": "R", "policyDocument": doc},
    )
    detections = _only(run_rules([event], {"IAM-007"}), "IAM-007")
    assert len(detections) == 1
    assert detections[0].severity == "critical"


def test_iam_007_ignores_service_principal():
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    event = make_event("CreateRole", params={"roleName": "R", "assumeRolePolicyDocument": doc})
    assert _only(run_rules([event], {"IAM-007"}), "IAM-007") == []


# ------------------------------------------------------------------ IAM-008
def test_iam_008_detects_wildcard_inline_policy():
    event = make_event(
        "PutRolePolicy",
        params={"roleName": "R", "policyName": "inline", "policyDocument": WILDCARD_DOC},
    )
    detections = _only(run_rules([event], {"IAM-008"}), "IAM-008")
    assert len(detections) == 1
    assert detections[0].score >= 70


def test_iam_008_ignores_scoped_inline_policy():
    event = make_event(
        "PutUserPolicy",
        params={"userName": "u", "policyName": "scoped", "policyDocument": SCOPED_DOC},
    )
    assert _only(run_rules([event], {"IAM-008"}), "IAM-008") == []


# ------------------------------------------------------------------ IAM-009
def test_iam_009_detects_stop_logging_as_critical():
    event = make_event("StopLogging", source="cloudtrail.amazonaws.com", params={"Name": "t"})
    detections = _only(run_rules([event], {"IAM-009"}), "IAM-009")
    assert len(detections) == 1
    assert detections[0].severity == "critical"
    assert detections[0].score >= 90


def test_iam_009_ignores_start_logging():
    event = make_event("StartLogging", source="cloudtrail.amazonaws.com", params={"Name": "t"})
    assert _only(run_rules([event], {"IAM-009"}), "IAM-009") == []


# ------------------------------------------------------------------ IAM-010
def test_iam_010_detects_sensitive_root_activity():
    event = make_event("CreateAccessKey", identity=root(), params={"userName": "alice"})
    detections = _only(run_rules([event], {"IAM-010"}), "IAM-010")
    assert len(detections) == 1
    assert detections[0].severity in {"high", "critical"}


def test_iam_010_ignores_read_only_root_calls():
    event = make_event("DescribeInstances", source="ec2.amazonaws.com", identity=root(), read_only=True)
    assert _only(run_rules([event], {"IAM-010"}), "IAM-010") == []


# ------------------------------------------------------------------ IAM-011
def _console(success: bool, when: str, ip: str = "198.51.100.9", mfa: str = "No"):
    extra = {
        "eventType": "AwsConsoleSignIn",
        "additionalEventData": {"MobileVersion": "No"},
    }
    if not success:
        extra["errorCode"] = "AuthenticationFailed"
    return make_event(
        "ConsoleLogin",
        source="signin.amazonaws.com",
        ip=ip,
        when=when,
        resp={"ConsoleLogin": "Success" if success else "Failure", "MFAUsed": mfa},
        extra=extra,
        read_only=True,
    )


def test_iam_011_detects_brute_force_sequence():
    events = [
        _console(False, "2026-11-18T08:00:00Z"),
        _console(False, "2026-11-18T08:01:00Z"),
        _console(False, "2026-11-18T08:02:00Z"),
    ]
    detections = _only(run_rules(events, {"IAM-011"}), "IAM-011")
    assert len(detections) == 1
    assert detections[0].severity in {"medium", "high", "critical"}


def test_iam_011_ignores_a_single_failure():
    events = [_console(False, "2026-11-18T08:00:00Z")]
    assert _only(run_rules(events, {"IAM-011"}), "IAM-011") == []


def test_iam_011_detects_login_without_mfa():
    events = [_console(True, "2026-11-18T08:10:00Z", mfa="No")]
    detections = _only(run_rules(events, {"IAM-011"}), "IAM-011")
    assert len(detections) == 1
    assert "MFA" in detections[0].title or "MFA" in detections[0].description


# ------------------------------------------------------------------ IAM-012
def test_iam_012_detects_mfa_deactivation():
    event = make_event("DeactivateMFADevice", params={"userName": "alice", "serialNumber": "arn:aws:iam::1:mfa/a"})
    detections = _only(run_rules([event], {"IAM-012"}), "IAM-012")
    assert len(detections) == 1
    assert detections[0].score >= 60


def test_iam_012_ignores_mfa_activation():
    event = make_event("EnableMFADevice", params={"userName": "alice"})
    assert _only(run_rules([event], {"IAM-012"}), "IAM-012") == []


# ------------------------------------------------------------------ IAM-013
def test_iam_013_detects_new_source_ip_for_identity():
    history = make_event("ListBuckets", source="s3.amazonaws.com", ip="203.0.113.10", when="2026-11-18T09:00:00Z", event_id="h1")
    event = make_event("CreateAccessKey", params={"userName": "alice"}, ip="198.51.100.66", when="2026-11-18T10:00:00Z", event_id="h2")
    detections = _only(run_rules([history, event], {"IAM-013"}), "IAM-013")
    assert len(detections) == 1
    assert detections[0].metadata["source_ip"] == "198.51.100.66"


def test_iam_013_respects_the_allow_list():
    history = make_event("ListBuckets", source="s3.amazonaws.com", ip="203.0.113.10", when="2026-11-18T09:00:00Z", event_id="h1")
    event = make_event("CreateAccessKey", params={"userName": "alice"}, ip="198.51.100.66", when="2026-11-18T10:00:00Z", event_id="h2")
    engine = DetectionEngine(
        [s for s in load_rules() if s.rule_id == "IAM-013"],
        [],
        RuntimeSettings({"known_source_ips": ["198.51.100.66"]}),
    )
    assert engine.analyse([history, event]).detections == []


# ------------------------------------------------------------------ IAM-014/015
def test_iam_014_correlates_key_creation_and_privilege_escalation():
    events = [
        make_event("CreateAccessKey", params={"userName": "svc"}, when="2026-11-18T14:00:00Z", event_id="s1"),
        make_event("AttachUserPolicy", params={"userName": "svc", "policyArn": ADMIN_ARN}, when="2026-11-18T14:12:00Z", event_id="s2"),
    ]
    outcome = run_engine(events, sequences=True)
    detections = _only(outcome.detections, "IAM-014")
    assert len(detections) == 1
    assert detections[0].severity in {"high", "critical"}
    assert len(detections[0].evidence) == 2
    assert detections[0].correlation_group_key


def test_iam_015_correlates_logging_tampering_and_iam_change():
    events = [
        make_event("StopLogging", source="cloudtrail.amazonaws.com", when="2026-11-18T16:00:00Z", event_id="t1"),
        make_event("CreateAccessKey", params={"userName": "svc"}, when="2026-11-18T16:10:00Z", event_id="t2"),
    ]
    outcome = run_engine(events, sequences=True)
    detections = _only(outcome.detections, "IAM-015")
    assert len(detections) == 1
    assert detections[0].severity == "critical"
    assert detections[0].score >= 90


def test_sequence_requires_same_identity():
    events = [
        make_event("CreateAccessKey", params={"userName": "svc"}, when="2026-11-18T14:00:00Z", event_id="x1"),
        make_event(
            "AttachUserPolicy",
            params={"userName": "svc", "policyArn": ADMIN_ARN},
            when="2026-11-18T14:12:00Z",
            event_id="x2",
            identity={"type": "IAMUser", "arn": "arn:aws:iam::1:user/other", "accountId": "1", "userName": "other"},
        ),
    ]
    outcome = run_engine(events, sequences=True)
    assert _only(outcome.detections, "IAM-014") == []
