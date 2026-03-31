"""Storage security analyzer — checks S3, Azure Blob, and GCP Cloud Storage."""

from __future__ import annotations

from typing import Any, Dict, Generator, List

from cloudhunter.utils import Finding, Severity


class StorageAnalyzer:
    """Detects public access, missing encryption, missing logging, etc. on cloud storage."""

    STORAGE_KEYS = {
        "AWS":   "s3_buckets",
        "Azure": "storage_accounts",
        "GCP":   "cloud_storage",
    }

    def __init__(self, config: Dict[str, Any], provider: str) -> None:
        self.config   = config
        self.provider = provider

    def analyze(self) -> List[Finding]:
        findings: List[Finding] = []
        key = self.STORAGE_KEYS.get(self.provider, "")
        buckets = self.config.get(key, [])

        for bucket in buckets:
            findings.extend(self._check_bucket(bucket))

        return findings

    # ------------------------------------------------------------------

    def _check_bucket(self, bucket: Dict[str, Any]) -> Generator[Finding, None, None]:
        name = (
            bucket.get("name")
            or bucket.get("account_name")  # Azure
            or "unknown"
        )
        resource_type = {
            "AWS":   "S3 Bucket",
            "Azure": "Storage Account",
            "GCP":   "Cloud Storage Bucket",
        }.get(self.provider, "Storage")

        # --- Public access ---
        is_public = self._is_public(bucket)
        if is_public:
            severity = Severity.CRITICAL
            yield Finding(
                check_id    = f"{self.provider}-STOR-PUBLIC-{name[:25]}",
                title       = f"{resource_type} '{name}' is publicly accessible",
                severity    = severity,
                description = (
                    f"{resource_type} '{name}' allows public access. "
                    "Any data stored here is readable by unauthenticated users on the internet. "
                    "Publicly exposed cloud storage is one of the most common causes of data breaches."
                ),
                resource    = f"{resource_type}/{name}",
                provider    = self.provider,
                category    = "Storage",
                remediation = (
                    "Disable public access immediately. "
                    "For AWS: enable Block Public Access settings. "
                    "For Azure: set 'Allow Blob Public Access' to Disabled. "
                    "For GCP: remove allUsers/allAuthenticatedUsers ACLs."
                ),
                references  = [
                    "CIS AWS 2.1.5",
                    "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
                ],
                compliance  = {
                    "CIS_AWS":   ["2.1.5"],
                    "CIS_Azure": ["3.7"],
                    "NIST_800_53": ["AC-3", "SC-7"],
                    "SOC2": ["CC6.1"],
                },
                risk_score  = 10,
                exploitability = 10,
            )

        # --- Encryption ---
        encryption = bucket.get("encryption", "none") or "none"
        if encryption.lower() in ("none", ""):
            yield Finding(
                check_id    = f"{self.provider}-STOR-ENCRYPT-{name[:25]}",
                title       = f"{resource_type} '{name}' is not encrypted at rest",
                severity    = Severity.HIGH,
                description = (
                    f"{resource_type} '{name}' has no encryption at rest configured. "
                    "If the physical storage media is accessed, data is readable in plaintext."
                ),
                resource    = f"{resource_type}/{name}",
                provider    = self.provider,
                category    = "Encryption",
                remediation = (
                    "Enable server-side encryption. "
                    "AWS: use SSE-S3 (AES-256) or SSE-KMS. "
                    "Azure: Customer-managed keys via Azure Key Vault. "
                    "GCP: enable CMEK (Customer-Managed Encryption Keys)."
                ),
                references  = ["CIS AWS 2.1.1"],
                compliance  = {
                    "CIS_AWS":   ["2.1.1"],
                    "NIST_800_53": ["SC-28"],
                    "SOC2": ["CC6.7"],
                },
                risk_score  = 7,
                exploitability = 4,
            )

        # --- Versioning ---
        versioning = bucket.get("versioning", bucket.get("versioning_enabled", False))
        if not versioning:
            yield Finding(
                check_id    = f"{self.provider}-STOR-VERSION-{name[:25]}",
                title       = f"{resource_type} '{name}' does not have versioning enabled",
                severity    = Severity.LOW,
                description = (
                    f"{resource_type} '{name}' has versioning disabled. "
                    "Ransomware or accidental deletion cannot be recovered without versioning."
                ),
                resource    = f"{resource_type}/{name}",
                provider    = self.provider,
                category    = "Data Protection",
                remediation = (
                    "Enable versioning on all storage buckets containing important data. "
                    "Combine with MFA Delete for critical buckets."
                ),
                references  = ["CIS AWS 2.1.3"],
                compliance  = {"CIS_AWS": ["2.1.3"], "NIST_800_53": ["CP-9"]},
                risk_score  = 2,
                exploitability = 2,
            )

        # --- Access logging ---
        logging = bucket.get("logging", bucket.get("logging_enabled", False))
        if not logging:
            yield Finding(
                check_id    = f"{self.provider}-STOR-LOGGING-{name[:25]}",
                title       = f"{resource_type} '{name}' does not have access logging enabled",
                severity    = Severity.MEDIUM,
                description = (
                    f"{resource_type} '{name}' access logging is disabled. "
                    "Without logs, data access, exfiltration, or policy changes are not auditable."
                ),
                resource    = f"{resource_type}/{name}",
                provider    = self.provider,
                category    = "Logging",
                remediation = (
                    "Enable server access logging on all buckets. "
                    "Send logs to a dedicated, restricted logging bucket."
                ),
                references  = ["CIS AWS 2.6"],
                compliance  = {
                    "CIS_AWS": ["2.6"],
                    "NIST_800_53": ["AU-2", "AU-12"],
                    "SOC2": ["CC7.2"],
                },
                risk_score  = 4,
                exploitability = 2,
            )

        # --- Azure-specific: HTTPS only ---
        if self.provider == "Azure":
            if not bucket.get("https_only", True):
                yield Finding(
                    check_id    = f"Azure-STOR-HTTPS-{name[:25]}",
                    title       = f"Storage Account '{name}' allows HTTP (unencrypted) connections",
                    severity    = Severity.HIGH,
                    description = (
                        f"Storage Account '{name}' does not enforce HTTPS. "
                        "HTTP connections transmit data in plaintext, enabling eavesdropping."
                    ),
                    resource    = f"Storage Account/{name}",
                    provider    = "Azure",
                    category    = "Encryption",
                    remediation = "Enable 'Secure transfer required' (HTTPS only) on all storage accounts.",
                    references  = ["CIS Azure 3.1"],
                    compliance  = {"CIS_Azure": ["3.1"], "NIST_800_53": ["SC-8"]},
                    risk_score  = 7,
                    exploitability = 6,
                )

            tls = bucket.get("minimum_tls_version", "TLS1_2")
            if tls in ("TLS1_0", "TLS1_1"):
                yield Finding(
                    check_id    = f"Azure-STOR-TLS-{name[:25]}",
                    title       = f"Storage Account '{name}' uses deprecated TLS version ({tls})",
                    severity    = Severity.HIGH,
                    description = (
                        f"Storage Account '{name}' minimum TLS version is {tls}, which has known vulnerabilities. "
                        "TLS 1.0 is vulnerable to POODLE and other protocol attacks."
                    ),
                    resource    = f"Storage Account/{name}",
                    provider    = "Azure",
                    category    = "Encryption",
                    remediation = "Set minimum TLS version to TLS 1.2 on all Azure Storage Accounts.",
                    references  = ["CIS Azure 3.15"],
                    compliance  = {"CIS_Azure": ["3.15"], "NIST_800_53": ["SC-8"]},
                    risk_score  = 7,
                    exploitability = 5,
                )

            # Check container-level public access
            for container in bucket.get("containers", []):
                if container.get("access_level") in ("Container", "Blob"):
                    yield Finding(
                        check_id    = f"Azure-STOR-CONTAINER-{name[:20]}-{container.get('name','')[:15]}",
                        title       = f"Container '{container.get('name')}' in '{name}' is publicly readable",
                        severity    = Severity.CRITICAL,
                        description = (
                            f"Container '{container.get('name')}' has access level '{container.get('access_level')}'. "
                            "All blobs in this container are readable without authentication."
                        ),
                        resource    = f"Storage Account/{name}/Container/{container.get('name')}",
                        provider    = "Azure",
                        category    = "Storage",
                        remediation = "Set container access level to 'Private'. Use SAS tokens for controlled access.",
                        references  = ["CIS Azure 3.7"],
                        compliance  = {"CIS_Azure": ["3.7"], "NIST_800_53": ["AC-3"]},
                        risk_score  = 10,
                        exploitability = 10,
                    )

        # --- GCP-specific ---
        if self.provider == "GCP":
            if not bucket.get("uniform_bucket_access", True):
                yield Finding(
                    check_id    = f"GCP-STOR-UBA-{name[:25]}",
                    title       = f"GCS bucket '{name}' does not use uniform bucket-level access",
                    severity    = Severity.MEDIUM,
                    description = (
                        f"Bucket '{name}' uses legacy ACL access control instead of uniform bucket-level access. "
                        "Object-level ACLs create inconsistent permissions that are difficult to audit."
                    ),
                    resource    = f"Cloud Storage/{name}",
                    provider    = "GCP",
                    category    = "IAM",
                    remediation = "Enable uniform bucket-level access (IAM-only) on all GCS buckets.",
                    references  = ["CIS GCP 5.2"],
                    compliance  = {"CIS_GCP": ["5.2"], "NIST_800_53": ["AC-3"]},
                    risk_score  = 4,
                    exploitability = 4,
                )

    def _is_public(self, bucket: Dict[str, Any]) -> bool:
        """Determine if storage is publicly accessible."""
        if bucket.get("public_access"):
            return True
        if not bucket.get("block_public_acls") and not bucket.get("block_public_policy"):
            policy = bucket.get("bucket_policy", {})
            if policy.get("public_read") or policy.get("authenticated_users_read"):
                return True
        if bucket.get("iam_allUsers"):  # GCP
            return True
        if bucket.get("allow_blob_public_access"):  # Azure
            return True
        return False
