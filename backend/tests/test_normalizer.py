"""Unit tests for the normaliser and the policy analysis helpers."""

from __future__ import annotations

import json

from app.services.normalizer.normalizer import (
    is_admin_policy_reference,
    is_sensitive_event,
    normalize_record,
    policy_document_of,
    policy_grant_level,
    privilege_delta,
)
from tests.helpers import assumed_role, record, root, user


def test_normalizes_a_complete_record():
    data = normalize_record(record(name="CreateAccessKey", params={"userName": "bob"}))
    assert data["event_name"] == "CreateAccessKey"
    assert data["identity_name"] == "alice"
    assert data["identity_type"] == "IAMUser"
    assert data["aws_region"] == "eu-west-1"
    assert data["event_status"] == "success"
    assert data["risk_level"] == "informational"


def test_root_identity_is_named_root():
    data = normalize_record(record(identity=root(), name="CreateUser"))
    assert data["identity_name"] == "root"
    assert data["identity_type"] == "Root"


def test_assumed_role_uses_role_name():
    data = normalize_record(record(identity=assumed_role("security-admin")))
    assert data["identity_name"] == "security-admin"


def test_missing_optional_fields_do_not_crash():
    data = normalize_record(
        {
            "eventID": "min-1",
            "eventTime": "2026-11-18T10:00:00Z",
            "eventName": "ListBuckets",
        }
    )
    assert data is not None
    assert data["event_source"] is None
    assert data["source_ip"] is None
    assert data["read_only"] is None
    assert data["identity_name"] is not None


def test_error_code_marks_event_failed():
    data = normalize_record(record(name="CreateUser", error="AccessDenied"))
    assert data["event_status"] == "failed"
    assert data["error_code"] == "AccessDenied"


def test_request_parameters_may_be_a_json_string():
    payload = record(
        name="PutUserPolicy",
        params=json.dumps({"userName": "bob", "policyDocument": {"Statement": []}}),
    )
    data = normalize_record(payload)
    assert json.loads(data["request_parameters"])["userName"] == "bob"


def test_policy_document_is_extracted_from_request_parameters():
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    payload = record(name="CreatePolicy", params={"policyDocument": doc})
    assert policy_document_of(payload) == doc


def test_policy_document_is_extracted_from_a_json_string():
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*"}]}
    payload = record(name="PutRolePolicy", params={"policyDocument": json.dumps(doc)})
    assert policy_document_of(payload) == doc


def test_prefix_wildcards_are_not_flagged():
    doc = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:Get*", "s3:List*"],
                "Resource": ["arn:aws:s3:::reports/*"],
            }
        ]
    }
    grant = policy_grant_level(doc)
    assert grant["wildcard_action"] is False
    assert grant["wildcard_resource"] is False


def test_true_wildcards_are_flagged():
    doc = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    grant = policy_grant_level(doc)
    assert grant["wildcard_action"] is True
    assert grant["wildcard_resource"] is True
    assert grant["allow_statements"] == 1


def test_privilege_delta_is_positive_when_more_permissive():
    old = {"Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::b/*"]}]}
    new = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    assert privilege_delta(old, new) > 0
    assert privilege_delta(new, old) < 0


def test_admin_policy_reference_detection():
    assert is_admin_policy_reference("AdministratorAccess")
    assert is_admin_policy_reference("arn:aws:iam::aws:policy/AdministratorAccess")
    assert not is_admin_policy_reference("ReadOnlyAccess")


def test_sensitive_event_classification():
    assert is_sensitive_event("CreateAccessKey", "iam.amazonaws.com")
    assert is_sensitive_event("StopLogging", "cloudtrail.amazonaws.com")
    assert is_sensitive_event("ConsoleLogin", "signin.amazonaws.com")
    assert not is_sensitive_event("DescribeInstances", "ec2.amazonaws.com")


def test_identity_fallback_when_user_identity_missing():
    data = normalize_record(
        {
            "eventID": "no-identity",
            "eventTime": "2026-11-18T10:00:00Z",
            "eventName": "ListBuckets",
            "sourceIPAddress": "198.51.100.7",
        }
    )
    assert data is not None
    assert data["identity_name"] is not None
