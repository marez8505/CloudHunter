# CloudHunter Configuration Files

This directory contains simulated cloud environment configurations for security testing and demonstration purposes.

## Files

| File | Description |
|------|-------------|
| `aws_environment.json` | Simulated AWS environment with intentional misconfigurations |
| `azure_environment.json` | Simulated Azure environment with intentional misconfigurations |
| `gcp_environment.json` | Simulated GCP environment with intentional misconfigurations |
| `secure_aws.json` | Well-configured AWS baseline (passes all checks) |

## Configuration Schema

Each JSON file follows this top-level schema:

```json
{
  "provider": "AWS|Azure|GCP",
  "iam": { ... },
  "s3_buckets|storage_accounts|cloud_storage": [ ... ],
  "security_groups|network_security_groups|vpc_firewalls": [ ... ],
  "ec2_instances|virtual_machines|compute_instances": [ ... ],
  "cloudtrail|activity_log|cloud_logging": { ... }
}
```

## Intentional Misconfigurations in aws_environment.json

- Root MFA disabled
- Admin user with no MFA and stale access key (400 days old, unused 180 days)
- Service account with AdministratorAccess and 720-day-old key
- Two S3 buckets with public access enabled
- Two buckets with no encryption
- SSH (port 22) and RDP (port 3389) open to 0.0.0.0/0
- MySQL and PostgreSQL databases exposed to the internet
- CloudTrail not multi-region, missing log validation
- RDS instances unencrypted and publicly accessible
- EBS volumes unencrypted
- VPC flow logs disabled

## Usage

```bash
# Audit with misconfigurations
python -m cloudhunter audit --config cloudhunter/configs/aws_environment.json --provider aws

# Compare secure vs insecure
python -m cloudhunter compare --configs cloudhunter/configs/aws_environment.json,cloudhunter/configs/secure_aws.json
```
