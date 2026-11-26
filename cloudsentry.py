"""
CloudSentry: scans an AWS account for two common misconfigurations.

1. S3: missing or partially disabled Block Public Access settings
   (account level and bucket level), plus buckets whose policy makes them public.
2. IAM: customer managed and inline policies that Allow wildcard actions
   such as "Action": "*" or "s3:*".

Findings are written to JSON and CSV with a severity and a remediation step.
The script only uses read-only API calls, so it is safe to run against a live account.
"""

import argparse
import csv
import json
import os
import sys
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError, NoCredentialsError

# The four settings that together make up S3 Block Public Access
PAB_FLAGS = [
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
]

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def make_finding(resource, check, severity, detail, remediation):
    """Builds one finding record. Every check returns a list of these."""
    if severity not in SEVERITY_ORDER:
        raise ValueError("Unknown severity: " + str(severity))
    finding = {
        "resource": resource,
        "check": check,
        "severity": severity,
        "detail": detail,
        "remediation": remediation,
    }
    return finding


def find_disabled_flags(config):
    """Returns the Block Public Access flags that are missing or set to False."""
    disabled = []
    for flag in PAB_FLAGS:
        if config.get(flag) != True:
            disabled.append(flag)
    return disabled


# ---------------------------------------------------------------- S3 checks


def check_account_public_access_block(session, account_id):
    """Account level Block Public Access overrides every bucket, so it matters most."""
    findings = []
    s3control = session.client("s3control")
    resource = "account:" + account_id
    remediation = (
        "aws s3control put-public-access-block --account-id " + account_id +
        " --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,"
        "BlockPublicPolicy=true,RestrictPublicBuckets=true"
    )

    try:
        response = s3control.get_public_access_block(AccountId=account_id)
    except ClientError as error:
        code = error.response["Error"]["Code"]
        if code == "NoSuchPublicAccessBlockConfiguration":
            findings.append(make_finding(
                resource, "S3_ACCOUNT_PAB_MISSING", "HIGH",
                "No account level S3 Block Public Access configuration exists",
                remediation,
            ))
            return findings
        raise

    disabled = find_disabled_flags(response["PublicAccessBlockConfiguration"])
    if len(disabled) > 0:
        findings.append(make_finding(
            resource, "S3_ACCOUNT_PAB_PARTIAL", "HIGH",
            "Account level Block Public Access flags disabled: " + ", ".join(disabled),
            remediation,
        ))
    return findings


def check_bucket(s3, bucket_name):
    """Checks one bucket for Block Public Access gaps and a public bucket policy."""
    findings = []
    resource = "s3://" + bucket_name
    remediation = (
        "aws s3api put-public-access-block --bucket " + bucket_name +
        " --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,"
        "BlockPublicPolicy=true,RestrictPublicBuckets=true"
    )

    # Check 1: bucket level Block Public Access
    try:
        response = s3.get_public_access_block(Bucket=bucket_name)
        disabled = find_disabled_flags(response["PublicAccessBlockConfiguration"])
        if len(disabled) > 0:
            findings.append(make_finding(
                resource, "S3_BUCKET_PAB_PARTIAL", "MEDIUM",
                "Bucket Block Public Access flags disabled: " + ", ".join(disabled),
                remediation,
            ))
    except ClientError as error:
        code = error.response["Error"]["Code"]
        if code == "NoSuchPublicAccessBlockConfiguration":
            findings.append(make_finding(
                resource, "S3_BUCKET_PAB_MISSING", "MEDIUM",
                "Bucket has no Block Public Access configuration",
                remediation,
            ))
        else:
            raise

    # Check 2: does the bucket policy actually make the bucket public?
    try:
        status = s3.get_bucket_policy_status(Bucket=bucket_name)
        if status["PolicyStatus"]["IsPublic"] == True:
            findings.append(make_finding(
                resource, "S3_BUCKET_POLICY_PUBLIC", "CRITICAL",
                "Bucket policy grants access to the public (Principal \"*\")",
                "Remove the public statement from the bucket policy, then enable Block Public Access",
            ))
    except ClientError as error:
        code = error.response["Error"]["Code"]
        # No bucket policy at all means nothing to evaluate here
        if code != "NoSuchBucketPolicy":
            raise

    return findings


def scan_s3(session, account_id):
    findings = []
    findings.extend(check_account_public_access_block(session, account_id))

    s3 = session.client("s3")
    buckets = s3.list_buckets()["Buckets"]
    for bucket in buckets:
        findings.extend(check_bucket(s3, bucket["Name"]))
    return findings


# --------------------------------------------------------------- IAM checks


def to_list(value):
    """IAM lets Action, Resource and Statement be a single value or a list."""
    if type(value) == list:
        return value
    if type(value) == str or type(value) == dict:
        return [value]
    raise ValueError("Unexpected policy value type: " + str(type(value)))


def analyze_policy_document(document, policy_label):
    """Flags Allow statements that grant wildcard actions."""
    findings = []
    statements = to_list(document["Statement"])

    for statement in statements:
        if statement.get("Effect") != "Allow":
            continue

        actions = to_list(statement.get("Action", []))
        resources = to_list(statement.get("Resource", []))
        all_resources = "*" in resources

        for action in actions:
            if action == "*" or action == "*:*":
                if all_resources:
                    severity = "CRITICAL"
                    detail = "Allows every action on every resource (full admin)"
                else:
                    severity = "HIGH"
                    detail = "Allows every action on: " + ", ".join(resources)
                findings.append(make_finding(
                    policy_label, "IAM_WILDCARD_ACTION", severity, detail,
                    "Replace \"*\" with the specific actions this identity needs (least privilege)",
                ))
            elif action.endswith(":*"):
                service = action.split(":")[0]
                if all_resources:
                    severity = "MEDIUM"
                else:
                    severity = "LOW"
                findings.append(make_finding(
                    policy_label, "IAM_SERVICE_WILDCARD", severity,
                    "Allows all " + service + " actions (" + action + ") on: " + ", ".join(resources),
                    "Scope " + action + " down to the specific " + service + " actions required",
                ))
    return findings


def scan_managed_policies(iam):
    """Customer managed policies only. AWS managed ones are out of our control."""
    findings = []
    paginator = iam.get_paginator("list_policies")
    for page in paginator.paginate(Scope="Local"):
        for policy in page["Policies"]:
            version = iam.get_policy_version(
                PolicyArn=policy["Arn"],
                VersionId=policy["DefaultVersionId"],
            )
            document = version["PolicyVersion"]["Document"]
            findings.extend(analyze_policy_document(document, policy["Arn"]))
    return findings


def scan_inline_policies(iam):
    """Inline policies live on the user or role directly and are easy to miss."""
    findings = []

    user_pages = iam.get_paginator("list_users").paginate()
    for page in user_pages:
        for user in page["Users"]:
            name = user["UserName"]
            policy_names = iam.list_user_policies(UserName=name)["PolicyNames"]
            for policy_name in policy_names:
                response = iam.get_user_policy(UserName=name, PolicyName=policy_name)
                label = "user/" + name + " (inline: " + policy_name + ")"
                findings.extend(analyze_policy_document(response["PolicyDocument"], label))

    role_pages = iam.get_paginator("list_roles").paginate()
    for page in role_pages:
        for role in page["Roles"]:
            name = role["RoleName"]
            policy_names = iam.list_role_policies(RoleName=name)["PolicyNames"]
            for policy_name in policy_names:
                response = iam.get_role_policy(RoleName=name, PolicyName=policy_name)
                label = "role/" + name + " (inline: " + policy_name + ")"
                findings.extend(analyze_policy_document(response["PolicyDocument"], label))

    return findings


def scan_iam(session):
    iam = session.client("iam")
    findings = []
    findings.extend(scan_managed_policies(iam))
    findings.extend(scan_inline_policies(iam))
    return findings


# ---------------------------------------------------------------- reporting


def count_by_severity(findings):
    counts = {}
    for severity in SEVERITY_ORDER:
        counts[severity] = 0
    for finding in findings:
        counts[finding["severity"]] = counts[finding["severity"]] + 1
    return counts


def sort_findings(findings):
    """Most severe first, so the report reads top down by priority."""
    ordered = []
    for severity in SEVERITY_ORDER:
        for finding in findings:
            if finding["severity"] == severity:
                ordered.append(finding)
    return ordered


def write_reports(findings, account_id, output_dir):
    os.makedirs(output_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = os.path.join(output_dir, "cloudsentry_" + stamp + ".json")
    csv_path = os.path.join(output_dir, "cloudsentry_" + stamp + ".csv")

    report = {
        "account_id": account_id,
        "scanned_at": stamp,
        "summary": count_by_severity(findings),
        "findings": findings,
    }
    with open(json_path, "w") as json_file:
        json.dump(report, json_file, indent=2)

    columns = ["severity", "check", "resource", "detail", "remediation"]
    with open(csv_path, "w", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=columns)
        writer.writeheader()
        for finding in findings:
            writer.writerow(finding)

    return json_path, csv_path


def main():
    parser = argparse.ArgumentParser(description="CloudSentry AWS S3 and IAM misconfiguration scanner")
    parser.add_argument("--profile", default=None, help="AWS CLI profile to use")
    parser.add_argument("--region", default="us-east-1", help="Region for API calls")
    parser.add_argument("--output-dir", default="reports", help="Where to save the JSON and CSV reports")
    args = parser.parse_args()

    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    try:
        account_id = session.client("sts").get_caller_identity()["Account"]
    except NoCredentialsError:
        print("No AWS credentials found. Run: aws configure --profile cloudsentry")
        sys.exit(2)

    print("Scanning account " + account_id + " ...")
    findings = []
    findings.extend(scan_s3(session, account_id))
    findings.extend(scan_iam(session))
    findings = sort_findings(findings)

    for finding in findings:
        print("[" + finding["severity"] + "] " + finding["check"] + " | " + finding["resource"])
        print("    " + finding["detail"])

    counts = count_by_severity(findings)
    print("")
    print("Summary: " + json.dumps(counts))
    json_path, csv_path = write_reports(findings, account_id, args.output_dir)
    print("Reports: " + json_path + " and " + csv_path)

    # Non-zero exit when serious findings exist, so a CI pipeline can fail the build
    if counts["CRITICAL"] > 0 or counts["HIGH"] > 0:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
