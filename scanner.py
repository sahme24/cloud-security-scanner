"""
Cloud Security Misconfiguration Scanner
Author: Salman Ahmed
Description: Scans AWS environments for common misconfigurations across
             IAM policies, S3 buckets, and security groups.
"""

import boto3
import json
import sys
from datetime import datetime
from botocore.exceptions import ClientError, NoCredentialsError

# ── Colours for terminal output ──────────────────────────────────────────────
RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
RESET  = "\033[0m"
BOLD   = "\033[1m"

findings = []

def log(level, resource, message):
    colour = {"CRITICAL": RED, "HIGH": RED, "MEDIUM": YELLOW, "LOW": GREEN, "INFO": CYAN}.get(level, RESET)
    print(f"{colour}[{level}]{RESET} {BOLD}{resource}{RESET}: {message}")
    findings.append({"level": level, "resource": resource, "message": message, "timestamp": datetime.utcnow().isoformat()})


# ── IAM Checks ───────────────────────────────────────────────────────────────

def check_iam(session):
    print(f"\n{BOLD}{CYAN}=== IAM Policy Checks ==={RESET}")
    iam = session.client("iam")

    # Root account MFA
    try:
        summary = iam.get_account_summary()["SummaryMap"]
        if summary.get("AccountMFAEnabled", 0) == 0:
            log("CRITICAL", "IAM/Root", "Root account does not have MFA enabled")
        else:
            log("INFO", "IAM/Root", "Root account MFA is enabled ✓")
    except ClientError as e:
        log("INFO", "IAM/Root", f"Could not check root MFA: {e.response['Error']['Code']}")

    # Users with admin-star policies
    try:
        paginator = iam.get_paginator("list_users")
        for page in paginator.paginate():
            for user in page["Users"]:
                username = user["UserName"]
                # Attached managed policies
                attached = iam.list_attached_user_policies(UserName=username)["AttachedPolicies"]
                for policy in attached:
                    if policy["PolicyName"] in ("AdministratorAccess",):
                        log("HIGH", f"IAM/User:{username}", f"User has AdministratorAccess policy attached directly")
                # Inline policies — check for wildcard actions
                inline = iam.list_user_policies(UserName=username)["PolicyNames"]
                for pname in inline:
                    doc = iam.get_user_policy(UserName=username, PolicyName=pname)["PolicyDocument"]
                    for stmt in doc.get("Statement", []):
                        actions = stmt.get("Action", [])
                        if isinstance(actions, str):
                            actions = [actions]
                        if "*" in actions and stmt.get("Effect") == "Allow":
                            log("CRITICAL", f"IAM/User:{username}", f"Inline policy '{pname}' allows Action:* — wildcard admin access")
    except ClientError as e:
        log("INFO", "IAM/Users", f"Could not enumerate users: {e.response['Error']['Code']}")

    # Password policy
    try:
        policy = iam.get_account_password_policy()["PasswordPolicy"]
        if not policy.get("RequireUppercaseCharacters"):
            log("MEDIUM", "IAM/PasswordPolicy", "Password policy does not require uppercase characters")
        if not policy.get("RequireSymbols"):
            log("MEDIUM", "IAM/PasswordPolicy", "Password policy does not require symbols")
        if policy.get("MinimumPasswordLength", 0) < 14:
            log("MEDIUM", "IAM/PasswordPolicy", f"Minimum password length is {policy.get('MinimumPasswordLength')} (recommend ≥14)")
    except ClientError:
        log("HIGH", "IAM/PasswordPolicy", "No account password policy set — default weak passwords allowed")


# ── S3 Checks ────────────────────────────────────────────────────────────────

def check_s3(session):
    print(f"\n{BOLD}{CYAN}=== S3 Bucket Checks ==={RESET}")
    s3 = session.client("s3")

    try:
        buckets = s3.list_buckets()["Buckets"]
    except ClientError as e:
        log("INFO", "S3", f"Could not list buckets: {e.response['Error']['Code']}")
        return

    for bucket in buckets:
        name = bucket["Name"]

        # Public access block
        try:
            pub = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            if not all(pub.values()):
                disabled = [k for k, v in pub.items() if not v]
                log("HIGH", f"S3/{name}", f"Public access block partially disabled: {disabled}")
            else:
                log("INFO", f"S3/{name}", "Public access block fully enabled ✓")
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code == "NoSuchPublicAccessBlockConfiguration":
                log("CRITICAL", f"S3/{name}", "No public access block configured — bucket may be publicly accessible")
            else:
                log("INFO", f"S3/{name}", f"Could not check public access block: {code}")

        # Bucket ACL
        try:
            acl = s3.get_bucket_acl(Bucket=name)
            for grant in acl["Grants"]:
                grantee = grant.get("Grantee", {})
                uri = grantee.get("URI", "")
                if "AllUsers" in uri:
                    log("CRITICAL", f"S3/{name}", f"Bucket ACL grants access to AllUsers (public read/write)")
                elif "AuthenticatedUsers" in uri:
                    log("HIGH", f"S3/{name}", f"Bucket ACL grants access to all Authenticated AWS users")
        except ClientError:
            pass

        # Versioning
        try:
            ver = s3.get_bucket_versioning(Bucket=name)
            if ver.get("Status") != "Enabled":
                log("LOW", f"S3/{name}", "Versioning not enabled — no protection against accidental deletion")
        except ClientError:
            pass

        # Encryption
        try:
            s3.get_bucket_encryption(Bucket=name)
            log("INFO", f"S3/{name}", "Default encryption enabled ✓")
        except ClientError as e:
            if e.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
                log("MEDIUM", f"S3/{name}", "No default encryption configured")


# ── Security Group Checks ─────────────────────────────────────────────────────

def check_security_groups(session):
    print(f"\n{BOLD}{CYAN}=== Security Group Checks ==={RESET}")
    ec2 = session.client("ec2")

    try:
        sgs = ec2.describe_security_groups()["SecurityGroups"]
    except ClientError as e:
        log("INFO", "EC2/SecurityGroups", f"Could not describe security groups: {e.response['Error']['Code']}")
        return

    DANGEROUS_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB"}

    for sg in sgs:
        sg_id   = sg["GroupId"]
        sg_name = sg.get("GroupName", sg_id)

        for perm in sg.get("IpPermissions", []):
            from_port = perm.get("FromPort", 0)
            to_port   = perm.get("ToPort", 65535)
            protocol  = perm.get("IpProtocol", "-1")

            for ip_range in perm.get("IpRanges", []):
                cidr = ip_range.get("CidrIp", "")
                if cidr == "0.0.0.0/0":
                    if protocol == "-1":
                        log("CRITICAL", f"SG/{sg_name}", f"All traffic allowed from 0.0.0.0/0 (any port, any protocol)")
                    else:
                        for port, service in DANGEROUS_PORTS.items():
                            if from_port <= port <= to_port:
                                log("HIGH", f"SG/{sg_name}", f"{service} (port {port}) open to 0.0.0.0/0")

            for ipv6_range in perm.get("Ipv6Ranges", []):
                if ipv6_range.get("CidrIpv6") == "::/0":
                    for port, service in DANGEROUS_PORTS.items():
                        if from_port <= port <= to_port:
                            log("HIGH", f"SG/{sg_name}", f"{service} (port {port}) open to ::/0 (all IPv6)")


# ── Report ────────────────────────────────────────────────────────────────────

def generate_report():
    print(f"\n{BOLD}{'='*60}{RESET}")
    print(f"{BOLD}SCAN SUMMARY{RESET}")
    print(f"{'='*60}")
    counts = {}
    for f in findings:
        counts[f["level"]] = counts.get(f["level"], 0) + 1
    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        if level in counts:
            colour = {"CRITICAL": RED, "HIGH": RED, "MEDIUM": YELLOW, "LOW": GREEN, "INFO": CYAN}[level]
            print(f"  {colour}{level:<10}{RESET}: {counts[level]}")
    print(f"\nTotal findings: {len(findings)}")

    # Save JSON report
    report_path = f"scan_report_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json"
    with open(report_path, "w") as f:
        json.dump({"scan_time": datetime.utcnow().isoformat(), "findings": findings}, f, indent=2)
    print(f"\nDetailed report saved to: {report_path}")


# ── Entry Point ───────────────────────────────────────────────────────────────

def main():
    print(f"{BOLD}{CYAN}")
    print("╔══════════════════════════════════════════════════╗")
    print("║   Cloud Security Misconfiguration Scanner        ║")
    print("║   Author: Salman Ahmed                           ║")
    print("╚══════════════════════════════════════════════════╝")
    print(RESET)

    profile = sys.argv[1] if len(sys.argv) > 1 else None
    try:
        session = boto3.Session(profile_name=profile)
        session.client("sts").get_caller_identity()
        print(f"{GREEN}AWS credentials verified ✓{RESET}\n")
    except NoCredentialsError:
        print(f"{RED}No AWS credentials found. Configure with 'aws configure' or set environment variables.{RESET}")
        sys.exit(1)

    check_iam(session)
    check_s3(session)
    check_security_groups(session)
    generate_report()


if __name__ == "__main__":
    main()
