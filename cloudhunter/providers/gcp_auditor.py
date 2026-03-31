"""GCP-specific security checks."""

from __future__ import annotations

from cloudhunter.providers.base_provider import BaseCloudProvider
from cloudhunter.analyzers.iam_analyzer       import IAMAnalyzer
from cloudhunter.analyzers.storage_analyzer   import StorageAnalyzer
from cloudhunter.analyzers.network_analyzer   import NetworkAnalyzer
from cloudhunter.analyzers.compute_analyzer   import ComputeAnalyzer
from cloudhunter.analyzers.logging_analyzer   import LoggingAnalyzer
from cloudhunter.analyzers.encryption_analyzer import EncryptionAnalyzer
from cloudhunter.utils import Finding, Severity


class GCPAuditor(BaseCloudProvider):
    PROVIDER_LABEL = "GCP"

    def run_all_checks(self) -> None:
        for analyzer_cls in (IAMAnalyzer, StorageAnalyzer, NetworkAnalyzer,
                              ComputeAnalyzer, LoggingAnalyzer, EncryptionAnalyzer):
            for finding in analyzer_cls(self.config, "GCP").analyze():
                self._add(finding)

        self._check_org_policies()
        self._check_cloud_sql()
        self._check_kms()
        self._check_dns()

    # ------------------------------------------------------------------
    # GCP-specific checks
    # ------------------------------------------------------------------

    def _check_org_policies(self) -> None:
        op = self._get("iam", "org_policy", default={})
        if not op:
            return

        if not op.get("domain_restricted_sharing", False):
            self._add(Finding(
                check_id    = "GCP-ORG-001",
                title       = "Org policy: domain-restricted sharing not enforced",
                severity    = Severity.HIGH,
                description = (
                    "The 'iam.allowedPolicyMemberDomains' organization policy is not set. "
                    "IAM bindings can be granted to accounts outside your organization domain, "
                    "enabling external parties to gain access."
                ),
                resource    = "GCP Organization Policy",
                provider    = "GCP",
                category    = "IAM",
                remediation = (
                    "Set 'iam.allowedPolicyMemberDomains' org policy to restrict IAM bindings "
                    "to your organization's domain only."
                ),
                references  = ["CIS GCP 1.8"],
                compliance  = {"CIS_GCP": ["1.8"], "NIST_800_53": ["AC-3"]},
                risk_score  = 7,
                exploitability = 5,
            ))

        if not op.get("disable_service_account_key_creation", False):
            self._add(Finding(
                check_id    = "GCP-ORG-002",
                title       = "Org policy: service account key creation not restricted",
                severity    = Severity.MEDIUM,
                description = (
                    "Users can create external service account keys. "
                    "Exported keys are long-lived credentials that can be leaked."
                ),
                resource    = "GCP Organization Policy",
                provider    = "GCP",
                category    = "IAM",
                remediation = (
                    "Set 'iam.disableServiceAccountKeyCreation' org policy. "
                    "Use Workload Identity Federation instead of service account keys."
                ),
                references  = ["CIS GCP 1.4"],
                compliance  = {"CIS_GCP": ["1.4"], "NIST_800_53": ["IA-5"]},
                risk_score  = 4,
                exploitability = 4,
            ))

        if not op.get("require_os_login", False):
            self._add(Finding(
                check_id    = "GCP-ORG-003",
                title       = "Org policy: OS Login not enforced on Compute instances",
                severity    = Severity.MEDIUM,
                description = (
                    "OS Login is not enforced via org policy. SSH keys can be added directly "
                    "to instance metadata, bypassing centralized IAM SSH management."
                ),
                resource    = "GCP Organization Policy",
                provider    = "GCP",
                category    = "Compute",
                remediation = (
                    "Enable 'compute.requireOsLogin' org policy. "
                    "This enforces Google IAM-based SSH authentication for all VMs."
                ),
                references  = ["CIS GCP 4.4"],
                compliance  = {"CIS_GCP": ["4.4"], "NIST_800_53": ["IA-2"]},
                risk_score  = 4,
                exploitability = 4,
            ))

    def _check_cloud_sql(self) -> None:
        dbs = self._get("cloud_sql", default=[])
        for db in (dbs if isinstance(dbs, list) else []):
            name = db.get("name", "unknown")

            if not db.get("ssl_required", True):
                self._add(Finding(
                    check_id    = "GCP-SQL-001",
                    title       = f"Cloud SQL '{name}': SSL/TLS not required",
                    severity    = Severity.HIGH,
                    description = (
                        f"Cloud SQL instance '{name}' does not require SSL. "
                        "Database connections may transmit credentials and data in plaintext."
                    ),
                    resource    = f"Cloud SQL/{name}",
                    provider    = "GCP",
                    category    = "Encryption",
                    remediation = "Enable 'Require SSL connections' on all Cloud SQL instances.",
                    references  = ["CIS GCP 6.3"],
                    compliance  = {"CIS_GCP": ["6.3"], "NIST_800_53": ["SC-8"]},
                    risk_score  = 7,
                    exploitability = 6,
                ))

            for rule in db.get("authorized_networks", []):
                if rule.get("cidr") == "0.0.0.0/0":
                    self._add(Finding(
                        check_id    = "GCP-SQL-002",
                        title       = f"Cloud SQL '{name}': authorized network allows all IPs",
                        severity    = Severity.CRITICAL,
                        description = (
                            f"Cloud SQL instance '{name}' authorized network '{rule.get('name')}' "
                            "allows access from 0.0.0.0/0 — the entire internet. "
                            "The database is directly internet-accessible."
                        ),
                        resource    = f"Cloud SQL/{name}",
                        provider    = "GCP",
                        category    = "Network",
                        remediation = (
                            "Remove 0.0.0.0/0 authorized network. "
                            "Use Cloud SQL Proxy or Private IP connectivity instead."
                        ),
                        references  = ["CIS GCP 6.5"],
                        compliance  = {"CIS_GCP": ["6.5"], "NIST_800_53": ["SC-7"]},
                        risk_score  = 10,
                        exploitability = 9,
                    ))

            if not db.get("backup_enabled", True):
                self._add(Finding(
                    check_id    = "GCP-SQL-003",
                    title       = f"Cloud SQL '{name}': automated backups disabled",
                    severity    = Severity.MEDIUM,
                    description = f"Cloud SQL '{name}' has automated backups disabled. Data loss risk on failure.",
                    resource    = f"Cloud SQL/{name}",
                    provider    = "GCP",
                    category    = "Data Protection",
                    remediation = "Enable automated backups for all Cloud SQL instances.",
                    references  = ["CIS GCP 6.7"],
                    compliance  = {"CIS_GCP": ["6.7"], "NIST_800_53": ["CP-9"]},
                    risk_score  = 4,
                    exploitability = 2,
                ))

    def _check_kms(self) -> None:
        kms = self._get("cloud_kms", default={})
        for kr in kms.get("key_rings", []):
            for key in kr.get("keys", []):
                if key.get("rotation_period_days", 0) == 0:
                    self._add(Finding(
                        check_id    = "GCP-KMS-001",
                        title       = f"KMS key '{key.get('name')}': automatic rotation not configured",
                        severity    = Severity.MEDIUM,
                        description = (
                            f"KMS key '{key.get('name')}' in key ring '{kr.get('name')}' "
                            "has no automatic rotation period configured. "
                            "Keys should rotate at least every 365 days."
                        ),
                        resource    = f"KMS/{kr.get('name')}/{key.get('name')}",
                        provider    = "GCP",
                        category    = "Encryption",
                        remediation = "Set a key rotation period of 365 days or less on all KMS keys.",
                        references  = ["CIS GCP 1.10"],
                        compliance  = {"CIS_GCP": ["1.10"], "NIST_800_53": ["SC-12"]},
                        risk_score  = 4,
                        exploitability = 2,
                    ))

    def _check_dns(self) -> None:
        dns = self._get("dns", default={})
        if not dns.get("dnssec_enabled", True):
            self._add(Finding(
                check_id    = "GCP-DNS-001",
                title       = "DNSSEC not enabled for Cloud DNS zones",
                severity    = Severity.MEDIUM,
                description = (
                    "DNSSEC is not enabled on Cloud DNS zones. "
                    "DNS spoofing/hijacking attacks can redirect traffic to attacker-controlled servers."
                ),
                resource    = "Cloud DNS",
                provider    = "GCP",
                category    = "Network",
                remediation = "Enable DNSSEC on all Cloud DNS managed zones.",
                references  = ["CIS GCP 3.3"],
                compliance  = {"CIS_GCP": ["3.3"], "NIST_800_53": ["SC-20"]},
                risk_score  = 4,
                exploitability = 3,
            ))
