"""AWS-specific security checks."""

from __future__ import annotations

from typing import Any, Dict, List

from cloudhunter.providers.base_provider import BaseCloudProvider
from cloudhunter.analyzers.iam_analyzer       import IAMAnalyzer
from cloudhunter.analyzers.storage_analyzer   import StorageAnalyzer
from cloudhunter.analyzers.network_analyzer   import NetworkAnalyzer
from cloudhunter.analyzers.compute_analyzer   import ComputeAnalyzer
from cloudhunter.analyzers.logging_analyzer   import LoggingAnalyzer
from cloudhunter.analyzers.encryption_analyzer import EncryptionAnalyzer
from cloudhunter.utils import Finding, Severity


class AWSAuditor(BaseCloudProvider):
    PROVIDER_LABEL = "AWS"

    def run_all_checks(self) -> None:
        # Run each specialist analyzer
        iam   = IAMAnalyzer(self.config, "AWS")
        stor  = StorageAnalyzer(self.config, "AWS")
        net   = NetworkAnalyzer(self.config, "AWS")
        comp  = ComputeAnalyzer(self.config, "AWS")
        log   = LoggingAnalyzer(self.config, "AWS")
        enc   = EncryptionAnalyzer(self.config, "AWS")

        for analyzer in (iam, stor, net, comp, log, enc):
            for finding in analyzer.analyze():
                self._add(finding)

        # AWS-specific extra checks
        self._check_root_account()
        self._check_password_policy()
        self._check_guardduty()
        self._check_securityhub()
        self._check_config_service()

    # ------------------------------------------------------------------
    # AWS-specific checks
    # ------------------------------------------------------------------

    def _check_root_account(self) -> None:
        root = self._get("iam", "root_account", default={})
        if not root:
            return

        if not root.get("mfa_enabled", True):
            self._add(Finding(
                check_id    = "AWS-IAM-001",
                title       = "Root account MFA not enabled",
                severity    = Severity.CRITICAL,
                description = (
                    "The AWS root account does not have MFA enabled. "
                    "The root account has unrestricted access to all resources. "
                    "Compromise of root credentials is catastrophic."
                ),
                resource    = "AWS Root Account",
                provider    = "AWS",
                category    = "IAM",
                remediation = (
                    "Enable MFA on the root account immediately. "
                    "Use a hardware MFA device (YubiKey) for highest assurance. "
                    "Store the MFA device and root credentials in a secure offline vault."
                ),
                references  = [
                    "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html",
                    "CIS AWS 1.5",
                ],
                compliance  = {
                    "CIS_AWS": ["1.5"],
                    "NIST_800_53": ["IA-2", "IA-5"],
                    "SOC2": ["CC6.1"],
                },
                risk_score       = 10,
                exploitability   = 9,
            ))

        if root.get("access_keys_count", 0) > 0:
            self._add(Finding(
                check_id    = "AWS-IAM-002",
                title       = "Root account has programmatic access keys",
                severity    = Severity.CRITICAL,
                description = (
                    "The root account has active access keys. "
                    "These should never exist — root credentials should only be used "
                    "for account creation and billing tasks via the console."
                ),
                resource    = "AWS Root Account",
                provider    = "AWS",
                category    = "IAM",
                remediation = (
                    "Delete all root access keys immediately. "
                    "Create IAM users or roles for programmatic access with least privilege."
                ),
                references  = ["CIS AWS 1.4", "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html"],
                compliance  = {"CIS_AWS": ["1.4"], "NIST_800_53": ["AC-2", "IA-5"]},
                risk_score  = 10,
                exploitability = 8,
            ))

        last_used = root.get("last_used_days", 999)
        if last_used < 30:
            self._add(Finding(
                check_id    = "AWS-IAM-003",
                title       = f"Root account used recently ({last_used} days ago)",
                severity    = Severity.HIGH,
                description = (
                    f"The root account was used {last_used} day(s) ago. "
                    "Regular root usage indicates missing least-privilege IAM setup."
                ),
                resource    = "AWS Root Account",
                provider    = "AWS",
                category    = "IAM",
                remediation = (
                    "Create dedicated IAM admin users/roles. "
                    "Reserve root only for tasks that explicitly require it."
                ),
                references  = ["CIS AWS 1.7"],
                compliance  = {"CIS_AWS": ["1.7"], "NIST_800_53": ["AC-6"]},
                risk_score  = 7,
                exploitability = 6,
            ))

    def _check_password_policy(self) -> None:
        policy = self._get("iam", "password_policy", default={})
        if not policy:
            self._add(Finding(
                check_id    = "AWS-IAM-004",
                title       = "No IAM password policy configured",
                severity    = Severity.HIGH,
                description = "No IAM password policy is set. AWS default allows weak passwords.",
                resource    = "IAM Password Policy",
                provider    = "AWS",
                category    = "IAM",
                remediation = "Configure a strong IAM password policy (length ≥14, complexity, rotation ≤90 days).",
                references  = ["CIS AWS 1.8-1.11"],
                compliance  = {"CIS_AWS": ["1.8","1.9","1.10","1.11"], "NIST_800_53": ["IA-5"]},
                risk_score  = 7,
                exploitability = 5,
            ))
            return

        issues = []
        if policy.get("minimum_length", 0) < 14:
            issues.append(f"minimum length is {policy.get('minimum_length',0)} (require ≥14)")
        if not policy.get("require_uppercase"):
            issues.append("uppercase letters not required")
        if not policy.get("require_numbers"):
            issues.append("numbers not required")
        if not policy.get("require_symbols"):
            issues.append("symbols not required")
        if policy.get("max_age_days", 0) == 0:
            issues.append("no password expiration policy")
        if policy.get("prevent_reuse", 0) < 24:
            issues.append(f"password reuse prevention set to only {policy.get('prevent_reuse',0)} (require 24)")

        if issues:
            self._add(Finding(
                check_id    = "AWS-IAM-005",
                title       = "Weak IAM password policy",
                severity    = Severity.MEDIUM,
                description = "IAM password policy is weak: " + "; ".join(issues) + ".",
                resource    = "IAM Password Policy",
                provider    = "AWS",
                category    = "IAM",
                remediation = (
                    "Update password policy: min length 14, require uppercase/lowercase/numbers/symbols, "
                    "90-day rotation, prevent reuse of last 24 passwords."
                ),
                references  = ["CIS AWS 1.8-1.11"],
                compliance  = {"CIS_AWS": ["1.8","1.9","1.10","1.11"], "NIST_800_53": ["IA-5"]},
                risk_score  = 4,
                exploitability = 3,
                extra        = {"issues": issues},
            ))

    def _check_guardduty(self) -> None:
        gd = self._get("guardduty", default={})
        if not gd.get("enabled", False):
            self._add(Finding(
                check_id    = "AWS-MON-001",
                title       = "Amazon GuardDuty not enabled",
                severity    = Severity.HIGH,
                description = (
                    "GuardDuty is disabled. Without it, threats such as compromised "
                    "instances, credential theft, and reconnaissance go undetected."
                ),
                resource    = "GuardDuty",
                provider    = "AWS",
                category    = "Monitoring",
                remediation = (
                    "Enable GuardDuty in all regions. "
                    "Configure SNS notifications and integrate with Security Hub."
                ),
                references  = [
                    "https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_settingup.html",
                    "CIS AWS 3.10",
                ],
                compliance  = {"CIS_AWS": ["3.10"], "NIST_800_53": ["SI-4", "IR-4"]},
                risk_score  = 7,
                exploitability = 4,
            ))

    def _check_securityhub(self) -> None:
        sh = self._get("securityhub", default={})
        if not sh.get("enabled", False):
            self._add(Finding(
                check_id    = "AWS-MON-002",
                title       = "AWS Security Hub not enabled",
                severity    = Severity.MEDIUM,
                description = (
                    "Security Hub is not enabled. Missing unified security findings "
                    "aggregation and compliance checks."
                ),
                resource    = "Security Hub",
                provider    = "AWS",
                category    = "Monitoring",
                remediation = (
                    "Enable Security Hub and subscribe to AWS Foundational Security Best Practices, "
                    "CIS AWS Foundations, and PCI DSS standards."
                ),
                references  = ["https://docs.aws.amazon.com/securityhub/latest/userguide/what-is-securityhub.html"],
                compliance  = {"NIST_800_53": ["SI-4"], "SOC2": ["CC7.1"]},
                risk_score  = 4,
                exploitability = 2,
            ))

    def _check_config_service(self) -> None:
        cfg = self._get("config_service", default={})
        if not cfg.get("enabled", False):
            self._add(Finding(
                check_id    = "AWS-MON-003",
                title       = "AWS Config not enabled",
                severity    = Severity.MEDIUM,
                description = (
                    "AWS Config is not enabled. Without it, configuration change "
                    "tracking and compliance auditing are not possible."
                ),
                resource    = "AWS Config",
                provider    = "AWS",
                category    = "Monitoring",
                remediation = "Enable AWS Config in all regions to track resource configuration changes.",
                references  = ["CIS AWS 2.5"],
                compliance  = {"CIS_AWS": ["2.5"], "NIST_800_53": ["CM-2", "CM-6"]},
                risk_score  = 4,
                exploitability = 2,
            ))
