"""Logging and monitoring analyzer — checks CloudTrail, Activity Logs, Cloud Audit Logs."""

from __future__ import annotations

from typing import Any, Dict, Generator, List

from cloudhunter.utils import Finding, Severity


class LoggingAnalyzer:
    """Checks that audit logging and monitoring are properly configured."""

    def __init__(self, config: Dict[str, Any], provider: str) -> None:
        self.config   = config
        self.provider = provider

    def analyze(self) -> List[Finding]:
        findings: List[Finding] = []
        if self.provider == "AWS":
            findings.extend(self._check_cloudtrail())
        elif self.provider == "Azure":
            findings.extend(self._check_activity_log())
        elif self.provider == "GCP":
            findings.extend(self._check_cloud_logging())
        return findings

    # ------------------------------------------------------------------
    # AWS CloudTrail
    # ------------------------------------------------------------------

    def _check_cloudtrail(self) -> Generator[Finding, None, None]:
        ct = self.config.get("cloudtrail", {})

        if not ct.get("enabled", False):
            yield Finding(
                check_id    = "AWS-LOG-001",
                title       = "CloudTrail is not enabled",
                severity    = Severity.CRITICAL,
                description = (
                    "CloudTrail is disabled. No API call history is being recorded. "
                    "Attackers can operate without any audit trail of their actions."
                ),
                resource    = "CloudTrail",
                provider    = "AWS",
                category    = "Logging",
                remediation = (
                    "Enable CloudTrail immediately. Configure multi-region trail, "
                    "enable log file validation, encrypt with KMS, and send to CloudWatch Logs."
                ),
                references  = ["CIS AWS 3.1"],
                compliance  = {
                    "CIS_AWS": ["3.1"],
                    "NIST_800_53": ["AU-2", "AU-12"],
                    "SOC2": ["CC7.2"],
                },
                risk_score  = 10,
                exploitability = 3,
            )
            return  # No point in further checks

        if not ct.get("multi_region", False):
            yield Finding(
                check_id    = "AWS-LOG-002",
                title       = "CloudTrail is not configured for all regions",
                severity    = Severity.HIGH,
                description = (
                    "CloudTrail is only logging in a single region. "
                    "Attackers can perform actions in other AWS regions without any audit trail."
                ),
                resource    = "CloudTrail",
                provider    = "AWS",
                category    = "Logging",
                remediation = (
                    "Configure CloudTrail as a multi-region trail covering all regions. "
                    "Enable global service events for IAM, STS, etc."
                ),
                references  = ["CIS AWS 3.1"],
                compliance  = {"CIS_AWS": ["3.1"], "NIST_800_53": ["AU-12"]},
                risk_score  = 7,
                exploitability = 3,
            )

        if not ct.get("log_validation", False):
            yield Finding(
                check_id    = "AWS-LOG-003",
                title       = "CloudTrail log file validation is disabled",
                severity    = Severity.MEDIUM,
                description = (
                    "CloudTrail log file validation is not enabled. "
                    "Without validation, tampered or deleted log files cannot be detected."
                ),
                resource    = "CloudTrail",
                provider    = "AWS",
                category    = "Logging",
                remediation = "Enable CloudTrail log file validation to detect log tampering.",
                references  = ["CIS AWS 3.2"],
                compliance  = {"CIS_AWS": ["3.2"], "NIST_800_53": ["AU-9"]},
                risk_score  = 4,
                exploitability = 2,
            )

        if not ct.get("kms_encrypted", False):
            yield Finding(
                check_id    = "AWS-LOG-004",
                title       = "CloudTrail logs are not encrypted with KMS",
                severity    = Severity.MEDIUM,
                description = (
                    "CloudTrail S3 log files are not encrypted with a KMS key. "
                    "Default SSE-S3 encryption does not provide key separation for logs."
                ),
                resource    = "CloudTrail",
                provider    = "AWS",
                category    = "Encryption",
                remediation = "Enable CloudTrail encryption with a dedicated KMS CMK.",
                references  = ["CIS AWS 3.7"],
                compliance  = {"CIS_AWS": ["3.7"], "NIST_800_53": ["SC-28"]},
                risk_score  = 4,
                exploitability = 2,
            )

        if not ct.get("cloudwatch_logs_enabled", False):
            yield Finding(
                check_id    = "AWS-LOG-005",
                title       = "CloudTrail is not integrated with CloudWatch Logs",
                severity    = Severity.MEDIUM,
                description = (
                    "CloudTrail logs are not sent to CloudWatch Logs. "
                    "Without this integration, real-time alerting on critical events is not possible."
                ),
                resource    = "CloudTrail",
                provider    = "AWS",
                category    = "Monitoring",
                remediation = (
                    "Configure CloudTrail to deliver logs to CloudWatch Logs. "
                    "Create metric filters and alarms for: root login, console without MFA, "
                    "IAM changes, SG changes, and NACL changes."
                ),
                references  = ["CIS AWS 3.4"],
                compliance  = {"CIS_AWS": ["3.4"], "NIST_800_53": ["AU-6", "SI-4"]},
                risk_score  = 4,
                exploitability = 2,
            )

        if not ct.get("include_global_events", False):
            yield Finding(
                check_id    = "AWS-LOG-006",
                title       = "CloudTrail does not include global service events (IAM, STS)",
                severity    = Severity.LOW,
                description = (
                    "Global service events (IAM, STS, Route53) are not being logged. "
                    "IAM changes and STS assume-role calls won't appear in CloudTrail."
                ),
                resource    = "CloudTrail",
                provider    = "AWS",
                category    = "Logging",
                remediation = "Enable 'Include global service events' on the CloudTrail configuration.",
                references  = ["CIS AWS 3.1"],
                compliance  = {"CIS_AWS": ["3.1"], "NIST_800_53": ["AU-12"]},
                risk_score  = 2,
                exploitability = 2,
            )

    # ------------------------------------------------------------------
    # Azure Activity Log
    # ------------------------------------------------------------------

    def _check_activity_log(self) -> Generator[Finding, None, None]:
        al = self.config.get("activity_log", {})

        if not al.get("enabled", False):
            yield Finding(
                check_id    = "AZ-LOG-001",
                title       = "Azure Activity Log is not enabled",
                severity    = Severity.CRITICAL,
                description = (
                    "Azure Activity Log (audit log) is not enabled. "
                    "Control plane operations on Azure resources are not being recorded."
                ),
                resource    = "Azure Activity Log",
                provider    = "Azure",
                category    = "Logging",
                remediation = "Enable Activity Log and configure diagnostic settings to export to Log Analytics.",
                references  = ["CIS Azure 5.1.1"],
                compliance  = {"CIS_Azure": ["5.1.1"], "NIST_800_53": ["AU-2"]},
                risk_score  = 10,
                exploitability = 3,
            )
            return

        retention = al.get("retention_days", 90)
        if retention < 365:
            yield Finding(
                check_id    = "AZ-LOG-002",
                title       = f"Azure Activity Log retention is only {retention} days (require 365+)",
                severity    = Severity.MEDIUM,
                description = (
                    f"Activity Log retention is set to {retention} days. "
                    "CIS and most compliance frameworks require at least 1 year of log retention."
                ),
                resource    = "Azure Activity Log",
                provider    = "Azure",
                category    = "Logging",
                remediation = (
                    "Set Activity Log retention to at least 365 days. "
                    "Export to Log Analytics workspace or Storage Account for long-term retention."
                ),
                references  = ["CIS Azure 5.1.2"],
                compliance  = {"CIS_Azure": ["5.1.2"], "NIST_800_53": ["AU-11"]},
                risk_score  = 4,
                exploitability = 2,
            )

        if not al.get("export_to_storage", False):
            yield Finding(
                check_id    = "AZ-LOG-003",
                title       = "Azure Activity Log not exported to long-term storage",
                severity    = Severity.LOW,
                description = "Activity Log is not being exported to a Storage Account for archival.",
                resource    = "Azure Activity Log",
                provider    = "Azure",
                category    = "Logging",
                remediation = "Configure a diagnostic setting to export Activity Log to a Storage Account.",
                references  = ["CIS Azure 5.1.3"],
                compliance  = {"CIS_Azure": ["5.1.3"], "NIST_800_53": ["AU-11"]},
                risk_score  = 2,
                exploitability = 1,
            )

        if not al.get("alerts_configured", False):
            yield Finding(
                check_id    = "AZ-LOG-004",
                title       = "No Azure Monitor alerts configured on Activity Log",
                severity    = Severity.HIGH,
                description = (
                    "No Activity Log alerts are configured. "
                    "Critical events (policy changes, privilege escalation, resource deletion) "
                    "will go unnoticed."
                ),
                resource    = "Azure Monitor",
                provider    = "Azure",
                category    = "Monitoring",
                remediation = (
                    "Create Activity Log alerts for: policy assignment changes, "
                    "security solution changes, SQL server firewall changes, "
                    "RBAC changes, and resource deletions."
                ),
                references  = ["CIS Azure 5.2.1 - 5.2.9"],
                compliance  = {"CIS_Azure": ["5.2.1"], "NIST_800_53": ["AU-6", "SI-4"]},
                risk_score  = 7,
                exploitability = 2,
            )

    # ------------------------------------------------------------------
    # GCP Cloud Audit Logs
    # ------------------------------------------------------------------

    def _check_cloud_logging(self) -> Generator[Finding, None, None]:
        cl = self.config.get("cloud_logging", {})

        if not cl.get("enabled", False):
            yield Finding(
                check_id    = "GCP-LOG-001",
                title       = "GCP Cloud Audit Logging is not enabled",
                severity    = Severity.CRITICAL,
                description = "Cloud Audit Logging is disabled. No audit trail exists for GCP operations.",
                resource    = "Cloud Audit Logging",
                provider    = "GCP",
                category    = "Logging",
                remediation = "Enable Cloud Audit Logging for all services at the organization level.",
                references  = ["CIS GCP 2.1"],
                compliance  = {"CIS_GCP": ["2.1"], "NIST_800_53": ["AU-2"]},
                risk_score  = 10,
                exploitability = 3,
            )
            return

        data_access = cl.get("data_access_logs", {})
        if not data_access.get("data_reads", False):
            yield Finding(
                check_id    = "GCP-LOG-002",
                title       = "GCP Data Access audit logs: DATA_READ not enabled",
                severity    = Severity.MEDIUM,
                description = (
                    "Data read operations are not being logged. "
                    "Data exfiltration via read operations won't be captured in audit logs."
                ),
                resource    = "Cloud Audit Logging",
                provider    = "GCP",
                category    = "Logging",
                remediation = "Enable DATA_READ audit logs for all services, especially Cloud Storage and BigQuery.",
                references  = ["CIS GCP 2.1"],
                compliance  = {"CIS_GCP": ["2.1"], "NIST_800_53": ["AU-2"]},
                risk_score  = 4,
                exploitability = 2,
            )

        if not data_access.get("data_writes", False):
            yield Finding(
                check_id    = "GCP-LOG-003",
                title       = "GCP Data Access audit logs: DATA_WRITE not enabled",
                severity    = Severity.MEDIUM,
                description = (
                    "Data write operations are not being logged. "
                    "Unauthorized writes to Cloud Storage, BigQuery, etc. won't be recorded."
                ),
                resource    = "Cloud Audit Logging",
                provider    = "GCP",
                category    = "Logging",
                remediation = "Enable DATA_WRITE audit logs for all services.",
                references  = ["CIS GCP 2.1"],
                compliance  = {"CIS_GCP": ["2.1"], "NIST_800_53": ["AU-2"]},
                risk_score  = 4,
                exploitability = 2,
            )

        if not cl.get("log_sinks") or len(cl.get("log_sinks", [])) == 0:
            yield Finding(
                check_id    = "GCP-LOG-004",
                title       = "No GCP log sinks configured for log export",
                severity    = Severity.MEDIUM,
                description = (
                    "No log sinks are configured to export logs to Cloud Storage, BigQuery, or Pub/Sub. "
                    "Logs are only retained for 30 days by default in Cloud Logging."
                ),
                resource    = "Cloud Logging",
                provider    = "GCP",
                category    = "Logging",
                remediation = (
                    "Create log sinks to export audit logs to Cloud Storage for long-term retention "
                    "and BigQuery for analysis."
                ),
                references  = ["CIS GCP 2.2"],
                compliance  = {"CIS_GCP": ["2.2"], "NIST_800_53": ["AU-11"]},
                risk_score  = 4,
                exploitability = 2,
            )
