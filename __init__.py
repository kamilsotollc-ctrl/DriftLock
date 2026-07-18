# Cloud IAM & Storage Misconfiguration Assessment

**Account/Target:** demo-vulnerable-account  
**Date:** 2026-07-18  
**Framework reference:** CIS AWS Foundations Benchmark, AWS Well-Architected Security Pillar

---

## Executive Summary

This assessment identified **8 finding(s)** across IAM policies, role trust relationships, user MFA/key hygiene, and S3 bucket exposure.

| Severity | Count |
|---|---|
| Critical | 2 |
| High | 3 |
| Medium | 3 |

---

## Findings

### Finding 1: IAM-001 — Full admin access via wildcard action + resource

**Severity:** Critical

**Resource:** `LegacyAdminPolicy (attached to: role/deploy-bot, user/contractor-jsmith)`

**Evidence:** Statement allows Action:'*' on Resource:'*'

**Recommendation:** Replace wildcard grants with least-privilege permissions scoped to specific actions and resource ARNs. If broad access is genuinely required, use AWS-managed policies with defined boundaries and add a permissions boundary or SCP to cap blast radius.

---

### Finding 2: IAM-003 — IAM role assumable by any AWS account

**Severity:** Critical

**Resource:** `cross-account-integration-role`

**Evidence:** trust_policy Principal: {'AWS': '*'}

**Recommendation:** Scope the trust policy Principal to specific account IDs, IAM role ARNs, or a federated identity provider. Add an ExternalId condition for any cross-account trust relationships to prevent confused-deputy attacks.

---

### Finding 3: IAM-002 — Wildcard action grant (any API call permitted)

**Severity:** High

**Resource:** `S3FullAccessAnyBucket (attached to: role/data-pipeline)`

**Evidence:** Statement allows Action:'*' scoped to ['arn:aws:s3:::*']

**Recommendation:** Enumerate the specific actions actually needed rather than granting all API calls against the resource. Use IAM Access Analyzer's policy generator against real CloudTrail usage to derive a tight policy.

---

### Finding 4: S3-001 — Publicly accessible S3 bucket

**Severity:** High

**Resource:** `customer-uploads-prod`

**Evidence:** principal='*', acl='public-read', block_public_access=False

**Recommendation:** Enable S3 Block Public Access at the bucket and account level unless public hosting is an explicit, reviewed requirement (e.g. static website assets). Remove wildcard Principal entries from bucket policies and use presigned URLs or CloudFront OAC for controlled public delivery instead.

---

### Finding 5: IAM-004 — Privileged IAM user without MFA

**Severity:** High

**Resource:** `contractor-jsmith`

**Evidence:** is_admin=true, mfa_enabled=false

**Recommendation:** Enforce MFA for all IAM users with administrative or destructive permissions via an IAM policy condition (aws:MultiFactorAuthPresent). Prefer IAM Identity Center / federated SSO over long-lived IAM user credentials where possible.

---

### Finding 6: S3-002 — S3 bucket without default encryption

**Severity:** Medium

**Resource:** `customer-uploads-prod`

**Evidence:** default_encryption=false

**Recommendation:** Enable default server-side encryption (SSE-S3 or SSE-KMS) on the bucket. For sensitive data, prefer SSE-KMS with a customer-managed key so access can be audited and revoked independently of bucket permissions.

---

### Finding 7: S3-002 — S3 bucket without default encryption

**Severity:** Medium

**Resource:** `internal-backups`

**Evidence:** default_encryption=false

**Recommendation:** Enable default server-side encryption (SSE-S3 or SSE-KMS) on the bucket. For sensitive data, prefer SSE-KMS with a customer-managed key so access can be audited and revoked independently of bucket permissions.

---

### Finding 8: IAM-005 — Access key not rotated in over 90 days

**Severity:** Medium

**Resource:** `contractor-jsmith`

**Evidence:** access_key_age_days=214

**Recommendation:** Rotate access keys at minimum every 90 days, or eliminate long-lived keys entirely in favor of IAM roles with temporary credentials (STS) for programmatic access.

---

## Methodology

This scan is a static, rule-based analysis of an exported IAM/S3 configuration snapshot — it does not require live write access to the account. Rules check for wildcard IAM grants, overly permissive role trust policies, public S3 exposure, missing encryption, absent MFA on privileged users, and stale access keys.

**Limitations:** This is a configuration-state assessment, not a runtime penetration test. It does not evaluate actual least-privilege usage (compare against CloudTrail with IAM Access Analyzer for that), and rules are intentionally conservative starting points, not a complete CIS benchmark implementation.
