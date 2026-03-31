"""Azure-specific security checks."""

from __future__ import annotations

from cloudhunter.providers.base_provider import BaseCloudProvider
from cloudhunter.analyzers.iam_analyzer       import IAMAnalyzer
from cloudhunter.analyzers.storage_analyzer   import StorageAnalyzer
from cloudhunter.analyzers.network_analyzer   import NetworkAnalyzer
from cloudhunter.analyzers.compute_analyzer   import ComputeAnalyzer
from cloudhunter.analyzers.logging_analyzer   import LoggingAnalyzer
from cloudhunter.analyzers.encryption_analyzer import EncryptionAnalyzer
from cloudhunter.utils import Finding, Severity


class AzureAuditor(BaseCloudProvider):
    PROVIDER_LABEL = "Azure"

    def run_all_checks(self) -> None:
        for analyzer_cls in (IAMAnalyzer, StorageAnalyzer, NetworkAnalyzer,
                              ComputeAnalyzer, LoggingAnalyzer, EncryptionAnalyzer):
            for finding in analyzer_cls(self.config, "Azure").analyze():
                self._add(finding)

        self._check_mfa_policies()
        self._check_key_vault()
        self._check_security_center()
        self._check_sql_security()

    # ------------------------------------------------------------------
    # Azure-specific checks
    # ------------------------------------------------------------------

    def _check_mfa_policies(self) -> None:
        cap = self._get("iam", "conditional_access_policies", default={})
        if not cap.get("mfa_all_users", False):
            self._add(Finding(
                check_id    = "AZ-IAM-001",
                title       = "Conditional Access Policy: MFA not required for all users",
                severity    = Severity.CRITICAL,
                description = (
                    "No Conditional Access Policy requires MFA for all users. "
                    "Accounts can be compromised through password spray or phishing "
                    "without MFA as a second barrier."
                ),
                resource    = "Azure AD Conditional Access",
                provider    = "Azure",
                category    = "IAM",
                remediation = (
                    "Create a Conditional Access Policy requiring MFA for all users. "
                    "Target all cloud apps, all users (excluding break-glass), "
                    "and grant access only when MFA is satisfied."
                ),
                references  = [
                    "https://docs.microsoft.com/en-us/azure/active-directory/conditional-access/howto-conditional-access-policy-all-users-mfa",
                    "CIS Azure 1.2",
                ],
                compliance  = {"CIS_Azure": ["1.2"], "NIST_800_53": ["IA-2"], "SOC2": ["CC6.1"]},
                risk_score  = 10,
                exploitability = 8,
            ))

        if not cap.get("block_legacy_auth", False):
            self._add(Finding(
                check_id    = "AZ-IAM-002",
                title       = "Legacy authentication protocols not blocked",
                severity    = Severity.HIGH,
                description = (
                    "Legacy authentication (Basic Auth, SMTP, IMAP, POP3) is not blocked. "
                    "These protocols bypass MFA and are frequently targeted in spray attacks."
                ),
                resource    = "Azure AD Conditional Access",
                provider    = "Azure",
                category    = "IAM",
                remediation = (
                    "Create a Conditional Access Policy to block legacy authentication clients. "
                    "Use client app condition 'Other clients' and 'Exchange ActiveSync clients'."
                ),
                references  = ["CIS Azure 1.3"],
                compliance  = {"CIS_Azure": ["1.3"], "NIST_800_53": ["AC-17"]},
                risk_score  = 7,
                exploitability = 7,
            ))

        if not self._get("iam", "privileged_identity_management_enabled", default=False):
            self._add(Finding(
                check_id    = "AZ-IAM-003",
                title       = "Azure AD Privileged Identity Management (PIM) not enabled",
                severity    = Severity.HIGH,
                description = (
                    "PIM is not enabled. Admins hold permanent privileged roles instead of "
                    "just-in-time (JIT) access. Permanent privileges increase blast radius "
                    "if accounts are compromised."
                ),
                resource    = "Azure AD PIM",
                provider    = "Azure",
                category    = "IAM",
                remediation = (
                    "Enable Azure AD PIM. Configure eligible (JIT) assignments for all "
                    "privileged roles. Require approval and justification for activation."
                ),
                references  = ["CIS Azure 1.13"],
                compliance  = {"CIS_Azure": ["1.13"], "NIST_800_53": ["AC-6"], "SOC2": ["CC6.3"]},
                risk_score  = 7,
                exploitability = 5,
            ))

    def _check_key_vault(self) -> None:
        vaults = self._get("key_vault", default=[])
        for kv in (vaults if isinstance(vaults, list) else []):
            name = kv.get("name", "unknown")

            if not kv.get("soft_delete_enabled", True):
                self._add(Finding(
                    check_id    = "AZ-KV-001",
                    title       = f"Key Vault '{name}': soft delete not enabled",
                    severity    = Severity.HIGH,
                    description = (
                        f"Key Vault '{name}' does not have soft delete enabled. "
                        "Accidental or malicious deletion of secrets/keys cannot be recovered."
                    ),
                    resource    = f"Key Vault/{name}",
                    provider    = "Azure",
                    category    = "Encryption",
                    remediation = "Enable soft delete and purge protection on all Key Vaults.",
                    references  = ["CIS Azure 8.4"],
                    compliance  = {"CIS_Azure": ["8.4"], "NIST_800_53": ["CP-9"]},
                    risk_score  = 7,
                    exploitability = 3,
                ))

            if kv.get("public_network_access", False):
                self._add(Finding(
                    check_id    = "AZ-KV-002",
                    title       = f"Key Vault '{name}': publicly accessible over the internet",
                    severity    = Severity.HIGH,
                    description = (
                        f"Key Vault '{name}' allows public network access. "
                        "Attackers who obtain valid credentials can exfiltrate all secrets."
                    ),
                    resource    = f"Key Vault/{name}",
                    provider    = "Azure",
                    category    = "Encryption",
                    remediation = (
                        "Restrict Key Vault network access to specific VNets and IPs. "
                        "Use Private Endpoints for fully private access."
                    ),
                    references  = ["CIS Azure 8.5"],
                    compliance  = {"CIS_Azure": ["8.5"], "NIST_800_53": ["SC-7"]},
                    risk_score  = 7,
                    exploitability = 5,
                ))

            if not kv.get("logging_enabled", True):
                self._add(Finding(
                    check_id    = "AZ-KV-003",
                    title       = f"Key Vault '{name}': diagnostic logging not enabled",
                    severity    = Severity.MEDIUM,
                    description = f"Key Vault '{name}' diagnostic logging is disabled. Secret access is unaudited.",
                    resource    = f"Key Vault/{name}",
                    provider    = "Azure",
                    category    = "Logging",
                    remediation = "Enable AuditEvent diagnostic logs for all Key Vaults. Send to Log Analytics.",
                    references  = ["CIS Azure 5.1.5"],
                    compliance  = {"CIS_Azure": ["5.1.5"], "NIST_800_53": ["AU-2"]},
                    risk_score  = 4,
                    exploitability = 2,
                ))

    def _check_security_center(self) -> None:
        sc = self._get("security_center", default={})
        if not sc.get("enabled", False):
            self._add(Finding(
                check_id    = "AZ-SEC-001",
                title       = "Microsoft Defender for Cloud (Security Center) not enabled",
                severity    = Severity.HIGH,
                description = (
                    "Microsoft Defender for Cloud is not enabled. "
                    "Missing vulnerability assessment, threat detection, and compliance posture."
                ),
                resource    = "Microsoft Defender for Cloud",
                provider    = "Azure",
                category    = "Monitoring",
                remediation = (
                    "Enable Microsoft Defender for Cloud. "
                    "Upgrade to Defender plans for critical services (Servers, Storage, SQL, etc.)."
                ),
                references  = ["CIS Azure 2.1"],
                compliance  = {"CIS_Azure": ["2.1"], "NIST_800_53": ["SI-4"], "SOC2": ["CC7.1"]},
                risk_score  = 7,
                exploitability = 3,
            ))

    def _check_sql_security(self) -> None:
        dbs = self._get("sql_databases", default=[])
        for db in (dbs if isinstance(dbs, list) else []):
            name = db.get("name", "unknown")

            if not db.get("tde_enabled", True):
                self._add(Finding(
                    check_id    = "AZ-SQL-001",
                    title       = f"SQL Database '{name}': Transparent Data Encryption disabled",
                    severity    = Severity.HIGH,
                    description = f"SQL Database '{name}' does not have TDE enabled. Data at rest is unencrypted.",
                    resource    = f"SQL Database/{name}",
                    provider    = "Azure",
                    category    = "Encryption",
                    remediation = "Enable Transparent Data Encryption on all Azure SQL Databases.",
                    references  = ["CIS Azure 4.1.2"],
                    compliance  = {"CIS_Azure": ["4.1.2"], "NIST_800_53": ["SC-28"]},
                    risk_score  = 7,
                    exploitability = 4,
                ))

            # Check for overly permissive firewall rules
            for rule in db.get("firewall_rules", []):
                if rule.get("end_ip") == "255.255.255.255" or (
                    rule.get("start_ip") == "0.0.0.0" and rule.get("end_ip") != "0.0.0.0"
                ):
                    self._add(Finding(
                        check_id    = "AZ-SQL-002",
                        title       = f"SQL Server firewall rule '{rule.get('name')}' allows all internet traffic",
                        severity    = Severity.CRITICAL,
                        description = (
                            f"SQL Server firewall rule '{rule.get('name')}' allows connections from "
                            f"{rule.get('start_ip')} to {rule.get('end_ip')} — effectively the entire internet."
                        ),
                        resource    = f"SQL Database/{name}",
                        provider    = "Azure",
                        category    = "Network",
                        remediation = (
                            "Remove overly broad firewall rules. Allow only specific IP ranges. "
                            "Use Private Endpoints for internal-only access."
                        ),
                        references  = ["CIS Azure 4.1.1"],
                        compliance  = {"CIS_Azure": ["4.1.1"], "NIST_800_53": ["SC-7"]},
                        risk_score  = 10,
                        exploitability = 9,
                    ))
