"""CIS Cloud Benchmarks compliance mapping.

References:
  - CIS Amazon Web Services Foundations Benchmark v3.0.0
  - CIS Microsoft Azure Foundations Benchmark v2.0.0
  - CIS Google Cloud Platform Foundation Benchmark v2.0.0
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from cloudhunter.utils import AuditResult, Finding, Severity


@dataclass
class CISControl:
    """A single CIS Benchmark control."""

    control_id:   str
    title:        str
    description:  str
    level:        int    # 1 = basic, 2 = advanced
    framework:    str    # CIS_AWS, CIS_Azure, CIS_GCP
    category:     str
    impact:       str = "Medium"


# CIS AWS Foundations Benchmark v3.0
CIS_AWS_CONTROLS: Dict[str, CISControl] = {
    "1.4":  CISControl("1.4",  "Ensure no root account access key exists",                "The root account should not have access keys", 1, "CIS_AWS", "IAM", "Critical"),
    "1.5":  CISControl("1.5",  "Ensure MFA is enabled for the root account",              "Root account MFA must be enabled",             1, "CIS_AWS", "IAM", "Critical"),
    "1.7":  CISControl("1.7",  "Eliminate use of the root user for administrative tasks", "Root should not be used for daily tasks",       1, "CIS_AWS", "IAM", "High"),
    "1.8":  CISControl("1.8",  "Ensure IAM password policy requires min length of 14+",  "Password policy minimum length ≥ 14",          1, "CIS_AWS", "IAM", "Medium"),
    "1.9":  CISControl("1.9",  "Ensure IAM password policy prevents reuse of 24+ passwords", "Prevent last 24 passwords reuse",           1, "CIS_AWS", "IAM", "Medium"),
    "1.10": CISControl("1.10", "Ensure MFA is enabled for all IAM users with console access", "All console users need MFA",               1, "CIS_AWS", "IAM", "Critical"),
    "1.12": CISControl("1.12", "Ensure credentials unused for 45+ days are disabled",   "Disable dormant credentials",                  1, "CIS_AWS", "IAM", "Medium"),
    "1.14": CISControl("1.14", "Ensure access keys are rotated every 90 days or less",  "Rotate access keys ≤ 90 days",                 1, "CIS_AWS", "IAM", "High"),
    "1.16": CISControl("1.16", "Ensure IAM policies are attached only to groups or roles", "No inline policies on users",                1, "CIS_AWS", "IAM", "Medium"),
    "2.1.1": CISControl("2.1.1","Ensure S3 buckets are encrypted at rest",               "S3 encryption at rest required",              1, "CIS_AWS", "Storage", "High"),
    "2.1.3": CISControl("2.1.3","Ensure S3 versioning is enabled",                       "Enable S3 object versioning",                 2, "CIS_AWS", "Storage", "Medium"),
    "2.1.5": CISControl("2.1.5","Ensure S3 public access is blocked",                    "Block all public S3 access",                  1, "CIS_AWS", "Storage", "Critical"),
    "2.2.1": CISControl("2.2.1","Ensure EBS volumes are encrypted",                      "All EBS volumes must be encrypted",           1, "CIS_AWS", "Encryption", "High"),
    "2.3.1": CISControl("2.3.1","Ensure RDS instances are encrypted at rest",            "RDS storage encryption required",             1, "CIS_AWS", "Encryption", "High"),
    "2.3.3": CISControl("2.3.3","Ensure RDS instances are not publicly accessible",      "RDS must not be internet-facing",             1, "CIS_AWS", "Network", "Critical"),
    "3.1":  CISControl("3.1",  "Ensure CloudTrail is enabled in all regions",           "Multi-region CloudTrail must be enabled",     1, "CIS_AWS", "Logging", "Critical"),
    "3.2":  CISControl("3.2",  "Ensure CloudTrail log file validation is enabled",      "Log file validation prevents tampering",      1, "CIS_AWS", "Logging", "Medium"),
    "3.7":  CISControl("3.7",  "Ensure CloudTrail logs are encrypted with KMS CMK",     "Encrypt CloudTrail logs with KMS",           2, "CIS_AWS", "Encryption", "Medium"),
    "3.8":  CISControl("3.8",  "Ensure KMS key rotation is enabled",                    "Annual KMS key rotation required",           2, "CIS_AWS", "Encryption", "Medium"),
    "3.9":  CISControl("3.9",  "Ensure VPC flow logging is enabled",                    "VPC flow logs capture network traffic",       1, "CIS_AWS", "Logging", "Medium"),
    "3.10": CISControl("3.10", "Ensure GuardDuty is enabled",                           "Enable threat detection",                    1, "CIS_AWS", "Monitoring", "High"),
    "5.2":  CISControl("5.2",  "Ensure no security groups allow 0.0.0.0/0 on admin ports", "Block SSH/RDP from internet",            1, "CIS_AWS", "Network", "Critical"),
    "5.4":  CISControl("5.4",  "Ensure default security group restricts all traffic",   "Default SG should have no rules",            1, "CIS_AWS", "Network", "High"),
    "5.6":  CISControl("5.6",  "Ensure EC2 instances use IMDSv2",                       "Enforce token-required metadata service",    1, "CIS_AWS", "Compute", "High"),
}

# CIS Azure Foundations Benchmark v2.0
CIS_AZURE_CONTROLS: Dict[str, CISControl] = {
    "1.1":  CISControl("1.1",  "Ensure MFA is enabled for all privileged users",       "Admin accounts need MFA",                     1, "CIS_Azure", "IAM", "Critical"),
    "1.2":  CISControl("1.2",  "Ensure MFA is enabled for all non-privileged users",   "All users need MFA via Conditional Access",   1, "CIS_Azure", "IAM", "Critical"),
    "1.3":  CISControl("1.3",  "Ensure legacy authentication protocols are blocked",   "Block Basic Auth / legacy protocols",         1, "CIS_Azure", "IAM", "High"),
    "1.13": CISControl("1.13", "Ensure Privileged Identity Management is used",        "Enable JIT access for privileged roles",      2, "CIS_Azure", "IAM", "High"),
    "3.1":  CISControl("3.1",  "Ensure storage account requires secure transfer",      "HTTPS-only for storage accounts",             1, "CIS_Azure", "Encryption", "High"),
    "3.7":  CISControl("3.7",  "Ensure public access is disabled on storage accounts", "Block all public blob access",               1, "CIS_Azure", "Storage", "Critical"),
    "3.15": CISControl("3.15", "Ensure minimum TLS version is 1.2",                    "Storage must use TLS 1.2+",                  1, "CIS_Azure", "Encryption", "High"),
    "4.1.1":CISControl("4.1.1","Ensure SQL Server firewall rules are restrictive",     "No 0.0.0.0 SQL firewall rules",              1, "CIS_Azure", "Network", "Critical"),
    "4.1.2":CISControl("4.1.2","Ensure TDE is enabled on SQL databases",               "Transparent Data Encryption required",       1, "CIS_Azure", "Encryption", "High"),
    "5.1.1":CISControl("5.1.1","Ensure Activity Log Diagnostic Settings are enabled",  "Export Activity Log",                        1, "CIS_Azure", "Logging", "Critical"),
    "5.2.1":CISControl("5.2.1","Ensure Activity Log alerts exist for critical events", "Alert on policy/security changes",           1, "CIS_Azure", "Monitoring", "High"),
    "6.2":  CISControl("6.2",  "Ensure SSH access from the internet is evaluated",     "Restrict SSH access",                        1, "CIS_Azure", "Network", "Critical"),
    "7.2":  CISControl("7.2",  "Ensure managed disks are encrypted at rest",           "Azure Disk Encryption required",             1, "CIS_Azure", "Encryption", "High"),
    "8.4":  CISControl("8.4",  "Ensure Key Vault soft delete is enabled",              "Protect against accidental key deletion",    1, "CIS_Azure", "Encryption", "High"),
    "8.5":  CISControl("8.5",  "Ensure Key Vault is not publicly accessible",          "Use Private Endpoints for Key Vault",        2, "CIS_Azure", "Network", "High"),
}

# CIS GCP Foundations Benchmark v2.0
CIS_GCP_CONTROLS: Dict[str, CISControl] = {
    "1.2":  CISControl("1.2",  "Ensure allUsers/allAuthenticatedUsers IAM bindings are removed", "Remove public IAM bindings", 1, "CIS_GCP", "IAM", "Critical"),
    "1.4":  CISControl("1.4",  "Ensure service account key creation is restricted",    "Disable SA key creation org-policy",         1, "CIS_GCP", "IAM", "Medium"),
    "1.5":  CISControl("1.5",  "Ensure no service account has admin privileges",       "SA should not hold owner/editor",            1, "CIS_GCP", "IAM", "Critical"),
    "1.6":  CISControl("1.6",  "Ensure service account keys are rotated regularly",    "Rotate SA keys every 90 days",               1, "CIS_GCP", "IAM", "High"),
    "1.8":  CISControl("1.8",  "Ensure org policy domain restriction is enforced",     "Restrict IAM to org domain",                 1, "CIS_GCP", "IAM", "High"),
    "1.10": CISControl("1.10", "Ensure KMS key rotation is enabled",                   "Annual KMS key rotation",                    2, "CIS_GCP", "Encryption", "Medium"),
    "2.1":  CISControl("2.1",  "Ensure Cloud Audit Logging is enabled",               "Enable all audit log types",                 1, "CIS_GCP", "Logging", "Critical"),
    "2.2":  CISControl("2.2",  "Ensure audit log sinks are configured",               "Export logs for retention",                  1, "CIS_GCP", "Logging", "Medium"),
    "3.3":  CISControl("3.3",  "Ensure DNSSEC is enabled for Cloud DNS",              "Enable DNSSEC on all zones",                 1, "CIS_GCP", "Network", "Medium"),
    "3.6":  CISControl("3.6",  "Ensure SSH access from internet is restricted",       "Block SSH from 0.0.0.0/0",                  1, "CIS_GCP", "Network", "Critical"),
    "3.7":  CISControl("3.7",  "Ensure RDP access from internet is restricted",       "Block RDP from 0.0.0.0/0",                  1, "CIS_GCP", "Network", "Critical"),
    "4.2":  CISControl("4.2",  "Ensure compute instances do not use full API scope",  "Restrict VM API access scopes",              1, "CIS_GCP", "Compute", "High"),
    "4.4":  CISControl("4.4",  "Ensure OS Login is enabled for all compute instances","Enforce IAM-based SSH",                      1, "CIS_GCP", "Compute", "Medium"),
    "4.5":  CISControl("4.5",  "Ensure serial port access is not enabled",            "Disable serial console on VMs",              1, "CIS_GCP", "Compute", "High"),
    "5.2":  CISControl("5.2",  "Ensure uniform bucket-level access is enabled",       "Use IAM-only access on GCS buckets",         1, "CIS_GCP", "Storage", "Medium"),
    "6.3":  CISControl("6.3",  "Ensure Cloud SQL requires all connections use SSL",   "SSL required for database connections",      1, "CIS_GCP", "Encryption", "High"),
    "6.5":  CISControl("6.5",  "Ensure Cloud SQL authorized networks do not allow 0.0.0.0/0", "Restrict SQL network access",        1, "CIS_GCP", "Network", "Critical"),
}

ALL_CONTROLS = {**CIS_AWS_CONTROLS, **CIS_AZURE_CONTROLS, **CIS_GCP_CONTROLS}


class CISCloudMapper:
    """Maps audit findings to CIS Cloud Benchmark controls."""

    PROVIDER_CONTROLS = {
        "AWS":   CIS_AWS_CONTROLS,
        "Azure": CIS_AZURE_CONTROLS,
        "GCP":   CIS_GCP_CONTROLS,
    }

    FRAMEWORK_KEYS = {
        "AWS":   "CIS_AWS",
        "Azure": "CIS_Azure",
        "GCP":   "CIS_GCP",
    }

    def __init__(self, provider: str) -> None:
        self.provider = provider
        self.controls = self.PROVIDER_CONTROLS.get(provider, CIS_AWS_CONTROLS)
        self.framework_key = self.FRAMEWORK_KEYS.get(provider, "CIS_AWS")

    def map_findings(self, result: AuditResult) -> Dict[str, Any]:
        """Map audit findings to CIS controls and compute compliance score."""
        passed    : List[str] = []
        failed    : List[str] = []
        not_checked: List[str] = []

        # Collect all CIS control IDs mentioned in findings
        failed_control_ids: set = set()
        for finding in result.findings:
            for cid in finding.compliance.get(self.framework_key, []):
                failed_control_ids.add(cid)

        for cid, control in self.controls.items():
            if cid in failed_control_ids:
                failed.append(cid)
            else:
                passed.append(cid)

        total   = len(self.controls)
        n_pass  = len(passed)
        score   = round((n_pass / total) * 100, 1) if total else 0.0

        # Level 1 vs Level 2 breakdown
        l1_controls = {c: v for c, v in self.controls.items() if v.level == 1}
        l1_failed   = [c for c in failed if c in l1_controls]
        l1_score    = round(((len(l1_controls) - len(l1_failed)) / len(l1_controls)) * 100, 1) if l1_controls else 100.0

        # Category breakdown
        cat_summary: Dict[str, Dict] = {}
        for cid, control in self.controls.items():
            cat = control.category
            if cat not in cat_summary:
                cat_summary[cat] = {"total": 0, "passed": 0, "failed": 0}
            cat_summary[cat]["total"] += 1
            if cid in failed_control_ids:
                cat_summary[cat]["failed"] += 1
            else:
                cat_summary[cat]["passed"] += 1

        # Findings mapped to controls
        control_findings: Dict[str, List[Dict]] = {}
        for finding in result.findings:
            for cid in finding.compliance.get(self.framework_key, []):
                if cid not in control_findings:
                    control_findings[cid] = []
                control_findings[cid].append({
                    "check_id":  finding.check_id,
                    "title":     finding.title,
                    "severity":  finding.severity.value,
                })

        return {
            "framework":        f"CIS {self.provider} Foundations Benchmark",
            "provider":         self.provider,
            "total_controls":   total,
            "passed":           n_pass,
            "failed":           len(failed),
            "compliance_score": score,
            "level1_score":     l1_score,
            "failed_controls":  failed,
            "passed_controls":  passed,
            "by_category":      cat_summary,
            "control_findings": control_findings,
            "controls":         {
                cid: {
                    "title":       c.title,
                    "level":       c.level,
                    "category":    c.category,
                    "impact":      c.impact,
                    "status":      "FAIL" if cid in failed_control_ids else "PASS",
                    "findings":    control_findings.get(cid, []),
                }
                for cid, c in self.controls.items()
            },
        }
