# DriftLock

**Finds the over-permissioned roles and public buckets before they find you.**

A static-analysis auditor for AWS IAM and S3 misconfigurations — the two biggest sources of real-world cloud breaches (wildcard permissions, public buckets, missing MFA, stale credentials). Runs against an exported account configuration snapshot and produces a severity-scored, client-ready Markdown report.

![tests](https://github.com/YOUR_USERNAME/driftlock/actions/workflows/ci.yml/badge.svg)

## Why this exists

Cloud security hiring in 2026 skews heavily toward IAM and identity — per ISC2, cloud security is the #1 in-demand skill area, and misconfigured IAM/storage is consistently the root cause behind major breaches (Capital One, Uber, countless S3 leaks). Most teams still find these issues manually or pay for a full CSPM platform. DriftLock is a lightweight, transparent starting point you can read every line of.

## What it checks

| Rule | Severity | Detects |
|---|---|---|
| IAM-001 | Critical | Wildcard action + wildcard resource (`*`/`*`) — effectively full admin |
| IAM-002 | High | Wildcard action grant, even if resource is scoped |
| IAM-003 | Critical | Role trust policy allows any AWS account to assume it |
| IAM-004 | High | Privileged/admin IAM user with no MFA enabled |
| IAM-005 | Medium | Access key not rotated in 90+ days |
| S3-001 | Critical/High | Publicly readable or writable S3 bucket |
| S3-002 | Medium | S3 bucket with no default encryption |

Every finding includes the exact evidence and a specific, actionable remediation — not just a pass/fail flag.

## Quickstart

```bash
git clone https://github.com/YOUR_USERNAME/driftlock.git
cd driftlock
pip install -r requirements.txt

# See it work end-to-end against two mock accounts (no AWS credentials needed)
python demo.py
```

This generates two reports in `reports/`:
- `demo_vulnerable_report.md` — an account with realistic misconfigurations (8 findings, including 2 Critical)
- `demo_hardened_report.md` — a properly locked-down account (0 findings)

## Scanning a real AWS account

DriftLock reads a JSON snapshot in its own simplified schema (see `data/sample_vulnerable_account.json` for the format) rather than calling AWS APIs directly, so it can run read-only and offline against exported data.

1. Export your account's IAM and S3 config:
   ```bash
   aws iam get-account-authorization-details --output json > raw_iam.json
   aws s3api list-buckets --output json > raw_buckets.json
   ```
2. Transform the raw AWS output into DriftLock's schema (`account_name`, `iam_policies`, `iam_roles`, `iam_users`, `s3_buckets` — see the sample files for the exact shape).
3. Run:
   ```bash
   python cli.py --config my_account.json --account-name "Prod Account" --out reports/prod_report.md
   ```

A future version could call `boto3` directly — kept out of v1 intentionally so the tool never needs live AWS credentials to be evaluated or demoed.

## Project structure

```
driftlock/
├── src/
│   ├── rules.py             # detection rule library
│   ├── analyzer.py          # loads config, runs rules, summarizes
│   └── report_generator.py  # Markdown report generation
├── data/
│   ├── sample_vulnerable_account.json
│   └── sample_hardened_account.json
├── tests/
│   └── test_rules.py
├── reports/                  # generated reports land here
├── demo.py                   # runnable demo, no AWS needed
├── cli.py                    # CLI for scanning real account exports
└── requirements.txt
```

## Sample finding

```
### Finding 1: IAM-001 — Full admin access via wildcard action + resource
Severity: Critical
Resource: LegacyAdminPolicy (attached to: role/deploy-bot, user/contractor-jsmith)
Evidence: Statement allows Action:'*' on Resource:'*'
Recommendation: Replace wildcard grants with least-privilege permissions
scoped to specific actions and resource ARNs...
```

## Limitations

This is a static configuration-state assessment, not a runtime penetration test or a full CIS AWS Foundations Benchmark implementation. It does not evaluate actual least-privilege usage patterns — pair it with IAM Access Analyzer + CloudTrail for that. Rules are intentionally conservative, high-confidence starting points.

## License

MIT — see [LICENSE](LICENSE).
