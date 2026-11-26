# CloudSentry

Read-only Python scanner that audits an AWS account for two high-impact misconfigurations:

| Check | Severity | What it catches |
|---|---|---|
| `S3_ACCOUNT_PAB_MISSING` / `_PARTIAL` | HIGH | Account-level S3 Block Public Access missing or partly off |
| `S3_BUCKET_PAB_MISSING` / `_PARTIAL` | MEDIUM | Bucket-level Block Public Access missing or partly off |
| `S3_BUCKET_POLICY_PUBLIC` | CRITICAL | Bucket policy grants access to `Principal: "*"` |
| `IAM_WILDCARD_ACTION` | CRITICAL / HIGH | `Allow` with `Action: "*"` (CRITICAL when `Resource: "*"`) |
| `IAM_SERVICE_WILDCARD` | MEDIUM / LOW | `Allow` with `service:*` such as `s3:*` |

IAM coverage: customer managed policies plus inline user and role policies.
Every finding includes a remediation step. Output is JSON and CSV in `reports/`.
Exit code is 1 when CRITICAL or HIGH findings exist, so it can gate a CI pipeline.

## Run

```bash
pip install -r requirements.txt
aws configure --profile cloudsentry      # IAM user with the SecurityAudit managed policy
python cloudsentry.py --profile cloudsentry
```

## Test (no AWS account needed)

```bash
pip install -r requirements-dev.txt
pytest -q
```

Tests use moto to mock S3, IAM and STS locally.

## Results

Live AWS account scan: 4 findings before remediation (1 CRITICAL, 1 HIGH, 2 MEDIUM), 0 after.

- Before: docs/scan-before.txt
- After: docs/scan-after.txt
