# ☁️ CloudHunter

**Cloud Security Assessment & Misconfiguration Detection Tool**

> Author: Edward Marez | License: MIT | Python 3.9+

CloudHunter audits cloud environments for security misconfigurations, analyzes IAM policies for privilege escalation paths, detects exposed storage and databases, maps findings to compliance frameworks (CIS, SOC 2, NIST 800-53), and generates professional HTML reports — all from simulated JSON configs that demonstrate deep cloud security knowledge without requiring live credentials.

---

## Why Cloud Security?

Cloud misconfiguration is now the **#1 cause of data breaches** — ahead of traditional vulnerabilities. The Capital One breach (2019, $80M fine), the Twitch leak (2021, 125GB), and thousands of S3 bucket exposures all trace back to misconfigurations that CloudHunter is designed to catch.

Cloud security is the **fastest-growing segment** of cybersecurity hiring:
- AWS Security Specialty certification commands a 30%+ salary premium
- Cloud security engineers rank among the top 5 highest-paid security roles
- Every organization migrating to cloud needs someone who can assess security posture

CloudHunter demonstrates **exactly the skills employers are hiring for**: IAM analysis, misconfiguration detection, compliance mapping, and attack path modeling.

---

## The Cloud Shared Responsibility Model

Understanding what you're responsible for is the foundation of cloud security:

```
┌─────────────────────────────────────────────────────────────┐
│              CUSTOMER RESPONSIBILITY                        │
│  • IAM policies, MFA, password policies                     │
│  • Data classification and encryption choices               │
│  • Network security groups and firewall rules               │
│  • Application-level access controls                        │
│  • Logging and monitoring configuration                     │
│  • Patching OS/apps on IaaS (EC2, VMs, GCE)                │
├─────────────────────────────────────────────────────────────┤
│              SHARED RESPONSIBILITY                          │
│  • Encryption in transit (TLS certificates)                 │
│  • Patch management (PaaS services)                         │
├─────────────────────────────────────────────────────────────┤
│              CLOUD PROVIDER RESPONSIBILITY                  │
│  • Physical data center security                            │
│  • Hypervisor and virtualization layer                      │
│  • Network infrastructure                                   │
│  • Managed service patching (RDS engine, etc.)              │
└─────────────────────────────────────────────────────────────┘
```

**The critical insight:** The provider secures the *cloud*. You secure what's *in* the cloud. Most breaches happen in the customer-responsibility layer — exactly what CloudHunter checks.

---

## Features

| Feature | Description |
|---------|-------------|
| **Multi-Cloud Audit** | AWS, Azure, and GCP security checks |
| **IAM Analyzer** | Overly permissive policies, stale keys, missing MFA, service account abuse |
| **Storage Scanner** | Public buckets/blobs, missing encryption, missing logging |
| **Network Auditor** | SG/NSG/firewall rules — SSH/RDP/DB ports open to 0.0.0.0/0 |
| **Compute Analyzer** | Unencrypted EBS, IMDSv1 SSRF risk, admin IAM roles on instances |
| **Logging Analyzer** | CloudTrail/Activity Log/Cloud Audit configuration gaps |
| **Encryption Analyzer** | KMS rotation, TDE, disk encryption, TLS versions |
| **Attack Path Analysis** | Multi-step attack chain narratives with MITRE ATT&CK mapping |
| **Privilege Escalation** | IAM escalation path detection (15+ techniques) |
| **Compliance Mapper** | CIS Cloud Benchmarks, SOC 2, NIST 800-53 / FedRAMP |
| **Risk Scoring** | Severity + exploitability scoring per finding |
| **HTML Reports** | Executive and technical reports with dark-mode UI |
| **Multi-Cloud Compare** | Side-by-side security posture comparison |

---

## Installation

```bash
git clone https://github.com/edwardmarez/cloudhunter
cd cloudhunter
pip install -e ".[dev]"
```

Or install dependencies directly:

```bash
pip install -r requirements.txt
```

---

## Quick Start

```bash
# Run the full demo — audits all 3 clouds and generates an HTML report
python -m cloudhunter demo

# Full audit of a specific environment
python -m cloudhunter audit --config cloudhunter/configs/aws_environment.json

# IAM-only analysis
python -m cloudhunter iam --config cloudhunter/configs/aws_environment.json

# Storage security
python -m cloudhunter storage --config cloudhunter/configs/azure_environment.json

# Network security
python -m cloudhunter network --config cloudhunter/configs/gcp_environment.json

# Attack path analysis
python -m cloudhunter attack-paths --config cloudhunter/configs/aws_environment.json

# Compliance mapping
python -m cloudhunter compliance --config cloudhunter/configs/aws_environment.json --framework cis
python -m cloudhunter compliance --config cloudhunter/configs/aws_environment.json --framework soc2
python -m cloudhunter compliance --config cloudhunter/configs/aws_environment.json --framework nist

# Compare misconfigured vs. secure
python -m cloudhunter compare \
  --configs cloudhunter/configs/aws_environment.json,cloudhunter/configs/secure_aws.json

# Generate HTML report from saved results
python -m cloudhunter report --input audit_results.json --output report.html
```

---

## Common Cloud Misconfigurations & Impact

### 1. IAM Misconfigurations (Most Dangerous)

| Misconfiguration | Impact | CIS Control |
|-----------------|--------|-------------|
| Root MFA disabled | Full account takeover via password | CIS 1.5 |
| Admin user without MFA | Phishing → account takeover | CIS 1.10 |
| `Action: *` on `Resource: *` | Any API call in the account | CIS 1.16 |
| Service account with admin | Leaked key = account owner | CIS 1.16 |
| Access keys >365 days old | Leaked/stolen keys still work | CIS 1.14 |
| Cross-account admin role | External account gets full access | AWS best practice |

### 2. Storage Misconfigurations

| Misconfiguration | Impact | CIS Control |
|-----------------|--------|-------------|
| Public S3 bucket | Unauthenticated data access | CIS 2.1.5 |
| No encryption at rest | Physical media access exposes data | CIS 2.1.1 |
| No versioning | Ransomware or deletion unrecoverable | CIS 2.1.3 |
| No access logging | Data exfiltration undetected | CIS 2.6 |
| Azure: HTTPS disabled | Credentials in plaintext | CIS Azure 3.1 |

### 3. Network Misconfigurations

| Misconfiguration | Impact | Severity |
|-----------------|--------|----------|
| SSH (22) open to 0.0.0.0/0 | Brute force / exploit directly | CRITICAL |
| RDP (3389) open to internet | BlueKeep-style exploits | CRITICAL |
| MySQL/PostgreSQL on internet | Direct database attack | HIGH |
| Docker API (2375) exposed | Full container/host takeover | CRITICAL |
| Kubernetes API (6443) exposed | Full cluster compromise | CRITICAL |

### 4. Logging Gaps

| Missing Control | Impact |
|----------------|--------|
| CloudTrail disabled | No record of attacker API calls |
| Single-region trail | Actions in other regions invisible |
| No CloudWatch integration | No real-time alerting |
| VPC flow logs disabled | Network lateral movement undetected |

---

## Attack Path Examples

CloudHunter doesn't just list individual findings — it chains them into realistic attack narratives:

### Path 1: Stale Key → Admin → Data Exfiltration

```
[1] Scan GitHub/DockerHub for leaked AWS access keys
[2] Find active key for 'service-account' (age: 720 days)
[3] Authenticate with AWS CLI using leaked key
[4] Enumerate IAM — confirm AdministratorAccess
[5] List all S3 buckets (s3:ListAllMyBuckets)
[6] Download contents of unencrypted buckets
[7] Create backdoor IAM user for persistence
[8] Disable CloudTrail to erase evidence
```

**MITRE ATT&CK:** T1552.001, T1078.004, T1613, T1530, T1537, T1098, T1562.008

**Remediation:** Rotate keys → Replace with IAM roles → Remove AdministratorAccess → Enable GuardDuty

---

### Path 2: SSRF → IMDSv1 → Account Takeover (Capital One Attack Pattern)

```
[1] Identify web application on EC2 with public IP
[2] Find SSRF vulnerability (URL parameter, webhook, etc.)
[3] SSRF to http://169.254.169.254/latest/meta-data/iam/security-credentials/
[4] Receive temporary credentials for admin role 'EC2AdminRole'
[5] Use credentials from attacker's machine via AWS CLI
[6] Exfiltrate all S3 buckets, RDS data, Secrets Manager
[7] Create backdoor IAM user for persistence
```

**Impact:** This is exactly how the 2019 Capital One breach happened — $80M settlement.

**Remediation:** `aws ec2 modify-instance-metadata-options --http-tokens required`

---

### Path 3: Public Storage → Unauthenticated Breach

```
[1] Use GrayhatWarfare/S3Scanner to enumerate bucket names
[2] Discover 2 public buckets: acme-backups, acme-public-assets
[3] List contents — no authentication required
[4] Download all objects in bulk
[5] Extract PII, credentials, financial data
```

**No credentials needed.** This is the most common cloud breach pattern.

---

## Compliance Mapping

### CIS Cloud Benchmarks

CloudHunter maps findings to the **CIS Amazon Web Services Foundations Benchmark v3.0**, **CIS Microsoft Azure Foundations Benchmark v2.0**, and **CIS Google Cloud Platform Foundation Benchmark v2.0**.

```
Example CIS AWS Score for aws_environment.json:

  Framework : CIS AWS Foundations Benchmark
  Score     : 34.8%
  Passed    : 8 / 23 controls
  Level 1   : 28.6%

  Failed Controls:
    [L1] 1.4:  Ensure no root account access key exists
    [L1] 1.5:  Ensure MFA is enabled for the root account
    [L1] 1.10: Ensure MFA is enabled for all IAM users with console access
    [L1] 2.1.5: Ensure S3 public access is blocked
    [L1] 2.3.3: Ensure RDS instances are not publicly accessible
    [L1] 3.1:  Ensure CloudTrail is enabled in all regions
    [L1] 5.2:  Ensure no security groups allow 0.0.0.0/0 on admin ports
```

### SOC 2 Trust Services Criteria

Maps findings to CC (Common Criteria) controls:

- **CC6.1** — Logical access controls, authentication
- **CC6.3** — Role-based access, least privilege
- **CC6.6** — Network boundary controls
- **CC6.7** — Encryption at rest and in transit
- **CC7.1** — Vulnerability and threat detection
- **CC7.2** — Security incident monitoring

### NIST SP 800-53 / FedRAMP

Computes separate scores for FedRAMP Low, Moderate, and High baselines.

---

## Simulated vs. Secure Comparison

```
┌──────────────────────────────────────────────────────────────┐
│              Security Posture Comparison                     │
├────────────────────────┬──────────────────┬──────────────────┤
│ Metric                 │ aws_environment  │ secure_aws       │
│                        │ (misconfigured)  │ (baseline)       │
├────────────────────────┼──────────────────┼──────────────────┤
│ Security Grade         │ F                │ A                │
│ Critical Findings      │ 12               │ 0                │
│ High Findings          │ 18               │ 0                │
│ Total Findings         │ 38               │ 2                │
│ Risk Score             │ 280              │ 6                │
│ CIS Score              │ 34.8%            │ 96.2%            │
│ Root MFA               │ ✗ DISABLED       │ ✓ ENABLED        │
│ Access Keys            │ ✗ 720 days old   │ ✓ Rotated 60d    │
│ S3 Public Buckets      │ ✗ 2 public       │ ✓ All private    │
│ SSH to internet        │ ✗ OPEN           │ ✓ RESTRICTED     │
│ RDS Encryption         │ ✗ NONE           │ ✓ KMS encrypted  │
│ CloudTrail             │ ✗ Single-region  │ ✓ Multi-region   │
│ GuardDuty              │ ✗ DISABLED       │ ✓ ENABLED        │
└────────────────────────┴──────────────────┴──────────────────┘
```

---

## Project Structure

```
CloudHunter/
├── cloudhunter/
│   ├── __init__.py               # Package exports
│   ├── __main__.py               # python -m cloudhunter entry point
│   ├── main.py                   # CLI commands
│   ├── utils.py                  # Shared data structures (Finding, AuditResult, Severity)
│   ├── report_generator.py       # HTML report generation
│   ├── providers/
│   │   ├── base_provider.py      # Abstract cloud provider
│   │   ├── aws_auditor.py        # AWS-specific checks (root, GuardDuty, Config)
│   │   ├── azure_auditor.py      # Azure-specific checks (PIM, Key Vault, SQL)
│   │   └── gcp_auditor.py        # GCP-specific checks (org policy, Cloud SQL, KMS)
│   ├── analyzers/
│   │   ├── iam_analyzer.py       # IAM users, roles, policies, service accounts
│   │   ├── storage_analyzer.py   # S3/Blob/GCS public access, encryption, logging
│   │   ├── network_analyzer.py   # SG/NSG/firewall rules, VPC flow logs
│   │   ├── compute_analyzer.py   # EC2/VM/GCE — EBS, IMDSv2, RDS
│   │   ├── logging_analyzer.py   # CloudTrail, Activity Log, Cloud Audit
│   │   └── encryption_analyzer.py# KMS rotation, TLS, disk encryption
│   ├── attack_paths/
│   │   ├── path_finder.py        # Multi-step attack chain scenarios
│   │   └── privilege_escalation.py# IAM escalation detection
│   ├── compliance/
│   │   ├── cis_cloud.py          # CIS AWS/Azure/GCP Benchmark mapping
│   │   ├── soc2_mapper.py        # SOC 2 Trust Services mapping
│   │   └── nist_cloud.py         # NIST 800-53 / FedRAMP mapping
│   └── configs/
│       ├── aws_environment.json  # Intentionally misconfigured AWS
│       ├── azure_environment.json# Intentionally misconfigured Azure
│       ├── gcp_environment.json  # Intentionally misconfigured GCP
│       └── secure_aws.json       # Well-configured AWS baseline
├── tests/
│   ├── test_iam_analyzer.py
│   ├── test_storage_analyzer.py
│   ├── test_network_analyzer.py
│   ├── test_attack_paths.py
│   └── test_compliance.py
├── requirements.txt
├── setup.py
├── LICENSE
└── README.md
```

---

## Running Tests

```bash
# Run all tests
pytest tests/ -v

# With coverage
pytest tests/ -v --cov=cloudhunter --cov-report=term-missing

# Run specific test file
pytest tests/test_iam_analyzer.py -v
```

---

## Career Relevance

Cloud security is the **fastest-growing specialty** in cybersecurity:

| Role | Median Salary (2026) | Growth |
|------|---------------------|--------|
| Cloud Security Engineer | $165,000 | +40% (5yr) |
| Cloud Security Architect | $195,000 | +35% (5yr) |
| DevSecOps Engineer | $155,000 | +50% (5yr) |
| Cloud Penetration Tester | $145,000 | +45% (5yr) |

**Key certifications that align with CloudHunter knowledge:**
- AWS Certified Security – Specialty (SCS-C02)
- Google Professional Cloud Security Engineer
- Microsoft Certified: Azure Security Engineer Associate (AZ-500)
- CCSP (Certified Cloud Security Professional)

**What CloudHunter demonstrates:**
- Deep understanding of cloud shared responsibility model
- Ability to identify, prioritize, and remediate misconfigurations
- Knowledge of IAM privilege escalation techniques (matches PNPT/OSCP cloud modules)
- Compliance framework expertise (CIS Benchmarks, SOC 2, NIST/FedRAMP)
- Attack path thinking (MITRE ATT&CK Cloud matrix)
- Python engineering — clean architecture, dataclasses, type hints, testing

---

## References

- [CIS Amazon Web Services Foundations Benchmark v3.0](https://www.cisecurity.org/benchmark/amazon_web_services)
- [CIS Microsoft Azure Foundations Benchmark v2.0](https://www.cisecurity.org/benchmark/azure)
- [CIS Google Cloud Platform Foundation Benchmark v2.0](https://www.cisecurity.org/benchmark/google_cloud_computing_platform)
- [NIST SP 800-53 Rev 5](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final)
- [MITRE ATT&CK Cloud Matrix](https://attack.mitre.org/matrices/enterprise/cloud/)
- [AWS Security Best Practices](https://docs.aws.amazon.com/security/latest/ug/welcome.html)
- [Rhino Security Labs — IAM Privilege Escalation](https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/)
- [Capital One Data Breach Analysis](https://krebsonsecurity.com/2019/07/capital-one-data-theft-impacts-106m-people/)

---

## License

MIT License — Copyright (c) 2026 Edward Marez
