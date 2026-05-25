# Cloud Security Misconfiguration Scanner

> **Author:** Salman Ahmed  
> **Stack:** Python · AWS · IAM · S3 · EC2

A Python-based CLI tool that audits AWS environments for common security misconfigurations across IAM, S3, and EC2 Security Groups — helping teams identify and remediate cloud exposure before attackers do.

---

## What It Checks

| Category | Check |
|---|---|
| **IAM** | Root MFA enabled, wildcard Action policies, direct AdministratorAccess, password policy strength |
| **S3** | Public access blocks, bucket ACL (AllUsers / AuthenticatedUsers), versioning, default encryption |
| **Security Groups** | SSH/RDP/DB ports open to `0.0.0.0/0` or `::/0`, all-traffic rules |

## Severity Levels

- 🔴 **CRITICAL** — Immediate risk (public S3 bucket, wildcard IAM policy)
- 🟠 **HIGH** — Significant exposure (SSH open to world, no MFA)
- 🟡 **MEDIUM** — Should be fixed (weak password policy, no encryption)
- 🟢 **LOW** — Best practice improvement
- 🔵 **INFO** — Informational / passing checks

## Setup

```bash
git clone https://github.com/sahme24/cloud-security-scanner
cd cloud-security-scanner
pip install -r requirements.txt
aws configure   # or set AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY env vars
```

## Usage

```bash
# Use default AWS profile
python scanner.py

# Use a named profile
python scanner.py my-profile
```

## Sample Output

```
╔══════════════════════════════════════════════════╗
║   Cloud Security Misconfiguration Scanner        ║
║   Author: Salman Ahmed                           ║
╚══════════════════════════════════════════════════╝

=== IAM Policy Checks ===
[CRITICAL] IAM/User:deploy-bot: Inline policy 'deploy' allows Action:* — wildcard admin access
[HIGH]     IAM/User:old-admin: User has AdministratorAccess policy attached directly
[MEDIUM]   IAM/PasswordPolicy: Minimum password length is 8 (recommend ≥14)

=== S3 Bucket Checks ===
[CRITICAL] S3/my-public-bucket: No public access block configured
[HIGH]     S3/logs-bucket: Public access block partially disabled: ['BlockPublicAcls']

=== Security Group Checks ===
[HIGH]     SG/launch-wizard-1: SSH (port 22) open to 0.0.0.0/0
[HIGH]     SG/db-sg: MySQL (port 3306) open to 0.0.0.0/0

SCAN SUMMARY
  CRITICAL  : 2
  HIGH      : 3
  MEDIUM    : 1

Detailed report saved to: scan_report_20260115_143022.json
```

## Output

Results are printed to the terminal with colour-coded severity and saved to a timestamped `scan_report_YYYYMMDD_HHMMSS.json` file for tracking and remediation.

## Requirements

- Python 3.8+
- AWS credentials with `iam:Get*`, `iam:List*`, `s3:Get*`, `s3:List*`, `ec2:DescribeSecurityGroups` permissions
