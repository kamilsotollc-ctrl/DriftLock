{
  "account_name": "demo-vulnerable-account",
  "iam_policies": [
    {
      "policy_name": "LegacyAdminPolicy",
      "attached_to": ["role/deploy-bot", "user/contractor-jsmith"],
      "statements": [
        {"effect": "Allow", "action": "*", "resource": "*"}
      ]
    },
    {
      "policy_name": "S3FullAccessAnyBucket",
      "attached_to": ["role/data-pipeline"],
      "statements": [
        {"effect": "Allow", "action": "*", "resource": ["arn:aws:s3:::*"]}
      ]
    }
  ],
  "iam_roles": [
    {
      "role_name": "cross-account-integration-role",
      "trust_policy_principal": "*"
    },
    {
      "role_name": "deploy-bot",
      "trust_policy_principal": "arn:aws:iam::123456789012:root"
    }
  ],
  "iam_users": [
    {
      "user_name": "contractor-jsmith",
      "is_admin": true,
      "mfa_enabled": false,
      "access_key_age_days": 214
    },
    {
      "user_name": "svc-ci-deploy",
      "is_admin": false,
      "mfa_enabled": false,
      "access_key_age_days": 45
    }
  ],
  "s3_buckets": [
    {
      "bucket_name": "customer-uploads-prod",
      "acl": "public-read",
      "policy_principal": "*",
      "policy_allows_write": false,
      "block_public_access": false,
      "default_encryption": false
    },
    {
      "bucket_name": "internal-backups",
      "acl": "private",
      "policy_principal": "",
      "policy_allows_write": false,
      "block_public_access": true,
      "default_encryption": false
    }
  ]
}
