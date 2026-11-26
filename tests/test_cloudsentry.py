"""
Tests run against moto, which fakes AWS locally, so no real account or cost is needed.
"""

import json
import os
import sys

import boto3
import pytest
from moto import mock_aws

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import cloudsentry

ADMIN_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}

S3_STAR_POLICY = {
    "Version": "2012-10-17",
    "Statement": {"Effect": "Allow", "Action": ["s3:*"], "Resource": "*"},
}

SAFE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::reports/*"}],
}


@pytest.fixture
def aws():
    os.environ["AWS_ACCESS_KEY_ID"] = "testing"
    os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
    os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
    with mock_aws():
        yield boto3.Session(region_name="us-east-1")


def get_checks(findings):
    checks = []
    for finding in findings:
        checks.append(finding["check"])
    return checks


def test_admin_policy_is_critical():
    findings = cloudsentry.analyze_policy_document(ADMIN_POLICY, "test")
    assert len(findings) == 1
    assert findings[0]["severity"] == "CRITICAL"


def test_service_wildcard_with_single_statement_dict():
    findings = cloudsentry.analyze_policy_document(S3_STAR_POLICY, "test")
    assert findings[0]["check"] == "IAM_SERVICE_WILDCARD"
    assert findings[0]["severity"] == "MEDIUM"


def test_least_privilege_policy_is_clean():
    assert cloudsentry.analyze_policy_document(SAFE_POLICY, "test") == []


def test_deny_statement_is_ignored():
    deny = {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
    assert cloudsentry.analyze_policy_document(deny, "test") == []


def test_bad_severity_raises():
    with pytest.raises(ValueError):
        cloudsentry.make_finding("r", "c", "SCARY", "d", "fix")


def test_iam_scan_finds_managed_and_inline(aws):
    iam = aws.client("iam")
    iam.create_policy(PolicyName="TooBroad", PolicyDocument=json.dumps(ADMIN_POLICY))
    iam.create_policy(PolicyName="Fine", PolicyDocument=json.dumps(SAFE_POLICY))
    iam.create_user(UserName="dev-intern")
    iam.put_user_policy(UserName="dev-intern", PolicyName="s3all", PolicyDocument=json.dumps(S3_STAR_POLICY))

    findings = cloudsentry.scan_iam(aws)
    assert len(findings) == 2
    resources = ""
    for finding in findings:
        resources = resources + finding["resource"] + " "
    assert "TooBroad" in resources
    assert "dev-intern" in resources


def test_s3_scan_flags_unprotected_bucket(aws):
    s3 = aws.client("s3")
    s3.create_bucket(Bucket="open-bucket")
    s3.create_bucket(Bucket="locked-bucket")
    s3.put_public_access_block(
        Bucket="locked-bucket",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    account_id = aws.client("sts").get_caller_identity()["Account"]

    findings = cloudsentry.scan_s3(aws, account_id)
    checks = get_checks(findings)
    assert "S3_ACCOUNT_PAB_MISSING" in checks

    flagged = []
    for finding in findings:
        if finding["check"] == "S3_BUCKET_PAB_MISSING":
            flagged.append(finding["resource"])
    assert flagged == ["s3://open-bucket"]
