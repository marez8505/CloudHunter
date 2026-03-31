"""Compute security analyzer — checks EC2, Azure VMs, and GCP Compute instances."""

from __future__ import annotations

from typing import Any, Dict, Generator, List

from cloudhunter.utils import Finding, Severity


class ComputeAnalyzer:
    """Checks VM/instance-level security settings."""

    COMPUTE_KEYS = {
        "AWS":   "ec2_instances",
        "Azure": "virtual_machines",
        "GCP":   "compute_instances",
    }

    def __init__(self, config: Dict[str, Any], provider: str) -> None:
        self.config   = config
        self.provider = provider

    def analyze(self) -> List[Finding]:
        findings: List[Finding] = []
        key = self.COMPUTE_KEYS.get(self.provider, "")
        instances = self.config.get(key, [])

        for instance in instances:
            findings.extend(self._check_instance(instance))

        # Check RDS / Cloud SQL (AWS-specific here)
        for db in self.config.get("rds", []):
            findings.extend(self._check_rds(db))

        return findings

    # ------------------------------------------------------------------

    def _check_instance(self, inst: Dict[str, Any]) -> Generator[Finding, None, None]:
        name = inst.get("name") or inst.get("id", "unknown")

        # Public IP exposure
        if inst.get("public_ip"):
            yield Finding(
                check_id    = f"{self.provider}-COMP-PUBLIC-IP-{name[:20]}",
                title       = f"Instance '{name}' has a public IP address",
                severity    = Severity.MEDIUM,
                description = (
                    f"Instance '{name}' has public IP {inst.get('public_ip')}. "
                    "Instances should be in private subnets, accessible via load balancer or VPN only."
                ),
                resource    = f"Instance/{name}",
                provider    = self.provider,
                category    = "Network",
                remediation = (
                    "Move instances to private subnets. "
                    "Use NAT Gateway for outbound internet access. "
                    "Use ALB/NLB for inbound. Use VPN/bastion for admin access."
                ),
                references  = ["AWS Security Best Practices"],
                compliance  = {"NIST_800_53": ["SC-7"]},
                risk_score  = 4,
                exploitability = 4,
            )

        # AWS-specific: EBS encryption
        if self.provider == "AWS":
            for vol in inst.get("ebs_volumes", []):
                if not vol.get("encrypted", True):
                    yield Finding(
                        check_id    = f"AWS-COMP-EBS-{name[:20]}-{vol.get('id','')}",
                        title       = f"EBS volume '{vol.get('id')}' on '{name}' is not encrypted",
                        severity    = Severity.HIGH,
                        description = (
                            f"EBS volume '{vol.get('id')}' ({vol.get('size_gb')}GB) attached to '{name}' "
                            "is unencrypted. Snapshots of unencrypted volumes are also unencrypted, "
                            "and can be shared across accounts if misconfigured."
                        ),
                        resource    = f"EC2/{name}/EBS/{vol.get('id')}",
                        provider    = "AWS",
                        category    = "Encryption",
                        remediation = (
                            "Enable EBS encryption by default in the account settings. "
                            "Create encrypted snapshot from existing volume and replace."
                        ),
                        references  = ["CIS AWS 2.2.1"],
                        compliance  = {"CIS_AWS": ["2.2.1"], "NIST_800_53": ["SC-28"]},
                        risk_score  = 7,
                        exploitability = 4,
                    )

            # IMDSv2
            if not inst.get("imdsv2_required", True):
                yield Finding(
                    check_id    = f"AWS-COMP-IMDS-{name[:20]}",
                    title       = f"EC2 instance '{name}' does not enforce IMDSv2",
                    severity    = Severity.HIGH,
                    description = (
                        f"Instance '{name}' still allows IMDSv1 (token-optional metadata service). "
                        "IMDSv1 is vulnerable to SSRF attacks — a web application vulnerability can "
                        "be used to steal IAM credentials from the metadata service."
                    ),
                    resource    = f"EC2/{name}",
                    provider    = "AWS",
                    category    = "Compute",
                    remediation = (
                        "Set HttpTokens=required on all EC2 instances to enforce IMDSv2. "
                        "This mitigates SSRF-based credential theft attacks."
                    ),
                    references  = [
                        "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html",
                        "CIS AWS 5.6",
                    ],
                    compliance  = {"CIS_AWS": ["5.6"], "NIST_800_53": ["SI-10"]},
                    risk_score  = 7,
                    exploitability = 7,
                )

            # IAM role check — EC2AdminRole is overly permissive
            role = inst.get("iam_role", "")
            if role and "Admin" in role:
                yield Finding(
                    check_id    = f"AWS-COMP-IAM-ROLE-{name[:20]}",
                    title       = f"EC2 instance '{name}' uses admin IAM role '{role}'",
                    severity    = Severity.HIGH,
                    description = (
                        f"Instance '{name}' is attached to IAM role '{role}' which has administrator privileges. "
                        "Any code running on this instance can make calls with full AWS account access."
                    ),
                    resource    = f"EC2/{name}/IAMRole/{role}",
                    provider    = "AWS",
                    category    = "IAM",
                    remediation = (
                        "Create a task-specific IAM role with only the permissions the instance's "
                        "workload actually needs."
                    ),
                    references  = ["AWS IAM Best Practices"],
                    compliance  = {"NIST_800_53": ["AC-6"]},
                    risk_score  = 7,
                    exploitability = 7,
                )

        # Azure-specific checks
        if self.provider == "Azure":
            if not inst.get("os_disk_encrypted", True):
                yield Finding(
                    check_id    = f"Azure-COMP-DISK-ENC-{name[:20]}",
                    title       = f"VM '{name}' OS disk is not encrypted",
                    severity    = Severity.HIGH,
                    description = (
                        f"Azure VM '{name}' OS disk is not encrypted with Azure Disk Encryption or SSE. "
                        "Unencrypted VM disks risk data exposure if snapshots or disks are accessed."
                    ),
                    resource    = f"VM/{name}",
                    provider    = "Azure",
                    category    = "Encryption",
                    remediation = (
                        "Enable Azure Disk Encryption (ADE) using Azure Key Vault keys. "
                        "Or enable SSE with customer-managed keys."
                    ),
                    references  = ["CIS Azure 7.2"],
                    compliance  = {"CIS_Azure": ["7.2"], "NIST_800_53": ["SC-28"]},
                    risk_score  = 7,
                    exploitability = 4,
                )

            if not inst.get("just_in_time_access", True):
                yield Finding(
                    check_id    = f"Azure-COMP-JIT-{name[:20]}",
                    title       = f"VM '{name}' does not use Just-In-Time (JIT) access",
                    severity    = Severity.MEDIUM,
                    description = (
                        f"VM '{name}' does not have JIT access configured. "
                        "Management ports (22/3389) should only be open when explicitly requested."
                    ),
                    resource    = f"VM/{name}",
                    provider    = "Azure",
                    category    = "Network",
                    remediation = "Enable JIT VM access through Microsoft Defender for Cloud.",
                    references  = ["CIS Azure 7.7"],
                    compliance  = {"CIS_Azure": ["7.7"], "NIST_800_53": ["AC-17"]},
                    risk_score  = 4,
                    exploitability = 4,
                )

        # GCP-specific checks
        if self.provider == "GCP":
            if inst.get("full_api_access", False):
                yield Finding(
                    check_id    = f"GCP-COMP-API-{name[:20]}",
                    title       = f"GCE instance '{name}' has full API access scope",
                    severity    = Severity.HIGH,
                    description = (
                        f"Instance '{name}' uses the full cloud-platform API scope. "
                        "This allows the instance to call any GCP API, regardless of the service account's IAM roles."
                    ),
                    resource    = f"Compute Instance/{name}",
                    provider    = "GCP",
                    category    = "IAM",
                    remediation = (
                        "Use minimal API scopes or remove scopes entirely and rely on IAM roles. "
                        "Set scope to 'cloud-platform' only if absolutely necessary with restricted IAM."
                    ),
                    references  = ["CIS GCP 4.2"],
                    compliance  = {"CIS_GCP": ["4.2"], "NIST_800_53": ["AC-6"]},
                    risk_score  = 7,
                    exploitability = 6,
                )

            if inst.get("serial_port_enabled", False):
                yield Finding(
                    check_id    = f"GCP-COMP-SERIAL-{name[:20]}",
                    title       = f"GCE instance '{name}' has serial port access enabled",
                    severity    = Severity.HIGH,
                    description = (
                        f"Instance '{name}' has serial port interactive access enabled. "
                        "Serial port access provides low-level console access that bypasses OS authentication."
                    ),
                    resource    = f"Compute Instance/{name}",
                    provider    = "GCP",
                    category    = "Compute",
                    remediation = "Disable serial port access on all production instances.",
                    references  = ["CIS GCP 4.5"],
                    compliance  = {"CIS_GCP": ["4.5"], "NIST_800_53": ["AC-17"]},
                    risk_score  = 7,
                    exploitability = 5,
                )

            if not inst.get("shielded_vm", False):
                yield Finding(
                    check_id    = f"GCP-COMP-SHIELDED-{name[:20]}",
                    title       = f"GCE instance '{name}' is not a Shielded VM",
                    severity    = Severity.LOW,
                    description = (
                        f"Instance '{name}' does not use Shielded VM features "
                        "(Secure Boot, vTPM, Integrity Monitoring). "
                        "Without these, firmware/boot-level malware is undetectable."
                    ),
                    resource    = f"Compute Instance/{name}",
                    provider    = "GCP",
                    category    = "Compute",
                    remediation = "Use Shielded VM instances with Secure Boot and Integrity Monitoring enabled.",
                    references  = ["CIS GCP 4.8"],
                    compliance  = {"CIS_GCP": ["4.8"], "NIST_800_53": ["SI-7"]},
                    risk_score  = 2,
                    exploitability = 2,
                )

    def _check_rds(self, db: Dict[str, Any]) -> Generator[Finding, None, None]:
        name = db.get("identifier", "unknown")

        if not db.get("encrypted", True):
            yield Finding(
                check_id    = f"AWS-RDS-ENCRYPT-{name[:20]}",
                title       = f"RDS instance '{name}' is not encrypted",
                severity    = Severity.HIGH,
                description = (
                    f"RDS instance '{name}' ({db.get('engine')}) does not have storage encryption enabled. "
                    "Database data at rest, automated backups, snapshots, and replicas are unencrypted."
                ),
                resource    = f"RDS/{name}",
                provider    = "AWS",
                category    = "Encryption",
                remediation = (
                    "Enable RDS encryption (cannot be enabled post-creation). "
                    "Snapshot, restore to new encrypted instance, delete old instance."
                ),
                references  = ["CIS AWS 2.3.1"],
                compliance  = {"CIS_AWS": ["2.3.1"], "NIST_800_53": ["SC-28"]},
                risk_score  = 7,
                exploitability = 4,
            )

        if db.get("publicly_accessible", False):
            yield Finding(
                check_id    = f"AWS-RDS-PUBLIC-{name[:20]}",
                title       = f"RDS instance '{name}' is publicly accessible",
                severity    = Severity.CRITICAL,
                description = (
                    f"RDS instance '{name}' is configured as publicly accessible. "
                    "Combined with permissive security groups, this exposes the database to the internet."
                ),
                resource    = f"RDS/{name}",
                provider    = "AWS",
                category    = "Network",
                remediation = (
                    "Set PubliclyAccessible=false on the RDS instance. "
                    "Move to a private subnet and access via bastion or VPN."
                ),
                references  = ["CIS AWS 2.3.3"],
                compliance  = {"CIS_AWS": ["2.3.3"], "NIST_800_53": ["SC-7"]},
                risk_score  = 10,
                exploitability = 8,
            )

        if db.get("backup_retention_days", 7) < 7:
            yield Finding(
                check_id    = f"AWS-RDS-BACKUP-{name[:20]}",
                title       = f"RDS instance '{name}' has insufficient backup retention ({db.get('backup_retention_days')} days)",
                severity    = Severity.MEDIUM,
                description = (
                    f"RDS '{name}' backup retention is {db.get('backup_retention_days')} day(s). "
                    "Minimum recommended is 7 days for production databases."
                ),
                resource    = f"RDS/{name}",
                provider    = "AWS",
                category    = "Data Protection",
                remediation = "Set backup retention period to at least 7 days (30+ for regulated data).",
                references  = ["CIS AWS 2.3.2"],
                compliance  = {"CIS_AWS": ["2.3.2"], "NIST_800_53": ["CP-9"]},
                risk_score  = 4,
                exploitability = 2,
            )

        if not db.get("deletion_protection", False):
            yield Finding(
                check_id    = f"AWS-RDS-DEL-PROT-{name[:20]}",
                title       = f"RDS instance '{name}' does not have deletion protection enabled",
                severity    = Severity.MEDIUM,
                description = (
                    f"RDS '{name}' can be deleted without enabling deletion protection first. "
                    "Accidental or malicious deletion would result in permanent data loss."
                ),
                resource    = f"RDS/{name}",
                provider    = "AWS",
                category    = "Data Protection",
                remediation = "Enable deletion protection on all production RDS instances.",
                references  = ["AWS RDS Best Practices"],
                compliance  = {"NIST_800_53": ["CP-9"]},
                risk_score  = 4,
                exploitability = 3,
            )
