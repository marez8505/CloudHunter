"""Encryption analyzer — checks KMS key rotation and encryption at rest/in transit."""

from __future__ import annotations

from typing import Any, Dict, Generator, List

from cloudhunter.utils import Finding, Severity


class EncryptionAnalyzer:
    """Checks KMS key configuration and encryption settings."""

    def __init__(self, config: Dict[str, Any], provider: str) -> None:
        self.config   = config
        self.provider = provider

    def analyze(self) -> List[Finding]:
        findings: List[Finding] = []
        if self.provider == "AWS":
            findings.extend(self._check_aws_kms())
        elif self.provider == "GCP":
            findings.extend(self._check_gcp_kms())
        elif self.provider == "Azure":
            findings.extend(self._check_azure_encryption())
        return findings

    # ------------------------------------------------------------------
    # AWS KMS
    # ------------------------------------------------------------------

    def _check_aws_kms(self) -> Generator[Finding, None, None]:
        keys = self.config.get("kms_keys", [])
        for key in keys:
            kid   = key.get("alias") or key.get("id", "unknown")
            state = key.get("state", "Enabled")

            if not key.get("rotation_enabled", False) and state == "Enabled":
                yield Finding(
                    check_id    = f"AWS-KMS-ROTATION-{kid[:25]}",
                    title       = f"KMS key '{kid}' does not have automatic rotation enabled",
                    severity    = Severity.MEDIUM,
                    description = (
                        f"KMS key '{kid}' does not have automatic annual rotation enabled. "
                        "If the key material is compromised, it will remain compromised indefinitely."
                    ),
                    resource    = f"KMS/{kid}",
                    provider    = "AWS",
                    category    = "Encryption",
                    remediation = (
                        "Enable automatic KMS key rotation (rotates annually). "
                        "Note: rotation only applies to CMKs (customer-managed keys), not AWS-managed keys."
                    ),
                    references  = ["CIS AWS 3.8"],
                    compliance  = {
                        "CIS_AWS": ["3.8"],
                        "NIST_800_53": ["SC-12"],
                        "SOC2": ["CC6.7"],
                    },
                    risk_score  = 4,
                    exploitability = 2,
                )

    # ------------------------------------------------------------------
    # GCP KMS (handled in GCPAuditor but also checked here)
    # ------------------------------------------------------------------

    def _check_gcp_kms(self) -> Generator[Finding, None, None]:
        # GCP KMS checks are also in gcp_auditor.py to avoid duplication
        # This method provides a hook for additional checks
        return
        yield  # Make this a generator

    # ------------------------------------------------------------------
    # Azure encryption
    # ------------------------------------------------------------------

    def _check_azure_encryption(self) -> Generator[Finding, None, None]:
        # Check storage accounts for encryption key source
        for sa in self.config.get("storage_accounts", []):
            name   = sa.get("name", "unknown")
            source = sa.get("encryption_key_source", "Microsoft.Storage")

            if source == "Microsoft.Storage":
                yield Finding(
                    check_id    = f"AZ-ENC-STOR-CMK-{name[:20]}",
                    title       = f"Storage Account '{name}' uses Microsoft-managed encryption keys",
                    severity    = Severity.LOW,
                    description = (
                        f"Storage Account '{name}' uses Microsoft-managed keys for encryption. "
                        "For regulated data, customer-managed keys (CMK) provide key ownership and control."
                    ),
                    resource    = f"Storage Account/{name}",
                    provider    = "Azure",
                    category    = "Encryption",
                    remediation = (
                        "For sensitive data, configure customer-managed keys (CMK) via Azure Key Vault. "
                        "This provides key rotation control and separation of duties."
                    ),
                    references  = ["CIS Azure 3.2"],
                    compliance  = {"CIS_Azure": ["3.2"], "NIST_800_53": ["SC-28"]},
                    risk_score  = 2,
                    exploitability = 1,
                )

        # Check service principals for expiring credentials
        for sp in self.config.get("iam", {}).get("service_principals", []):
            name      = sp.get("name", "unknown")
            cert_exp  = sp.get("certificate_expiry_days", 9999)
            secret_age = sp.get("secret_age_days", 0)

            if cert_exp < 0:
                yield Finding(
                    check_id    = f"AZ-SP-CERT-EXPIRED-{name[:20]}",
                    title       = f"Service principal '{name}' certificate has expired",
                    severity    = Severity.HIGH,
                    description = (
                        f"Service principal '{name}' has an expired certificate ({abs(cert_exp)} days ago). "
                        "If the SP has an expired credential still in use, it may indicate certificate pinning issues "
                        "or the SP may be using a secret instead of the certificate for auth."
                    ),
                    resource    = f"Service Principal/{name}",
                    provider    = "Azure",
                    category    = "IAM",
                    remediation = "Renew the certificate. Audit which auth method is actually being used.",
                    references  = ["CIS Azure 1.14"],
                    compliance  = {"CIS_Azure": ["1.14"], "NIST_800_53": ["IA-5"]},
                    risk_score  = 7,
                    exploitability = 3,
                )

            if secret_age > 365:
                yield Finding(
                    check_id    = f"AZ-SP-SECRET-{name[:20]}",
                    title       = f"Service principal '{name}' secret is {secret_age} days old",
                    severity    = Severity.HIGH,
                    description = (
                        f"Service principal '{name}' client secret is {secret_age} days old. "
                        "Long-lived secrets increase exposure risk if they are leaked."
                    ),
                    resource    = f"Service Principal/{name}",
                    provider    = "Azure",
                    category    = "IAM",
                    remediation = "Rotate service principal secrets every 90-180 days. Use certificates where possible.",
                    references  = ["CIS Azure 1.14"],
                    compliance  = {"CIS_Azure": ["1.14"], "NIST_800_53": ["IA-5"]},
                    risk_score  = 7,
                    exploitability = 5,
                )
