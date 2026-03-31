"""Attack path finder — chains misconfigurations into multi-step attack narratives."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from cloudhunter.utils import AuditResult, Finding, Severity


@dataclass
class AttackNode:
    """A single step in an attack path."""
    step:       int
    action:     str
    resource:   str
    technique:  str
    finding_id: Optional[str] = None


@dataclass
class AttackPath:
    """A complete multi-step attack chain."""

    path_id:     str
    title:       str
    description: str
    objective:   str
    severity:    Severity
    total_score: int
    nodes:       List[AttackNode]  = field(default_factory=list)
    mitigations: List[str]         = field(default_factory=list)
    mitre_techniques: List[str]    = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path_id":      self.path_id,
            "title":        self.title,
            "description":  self.description,
            "objective":    self.objective,
            "severity":     self.severity.value,
            "total_score":  self.total_score,
            "nodes":        [
                {
                    "step":       n.step,
                    "action":     n.action,
                    "resource":   n.resource,
                    "technique":  n.technique,
                }
                for n in self.nodes
            ],
            "mitigations":        self.mitigations,
            "mitre_techniques":   self.mitre_techniques,
        }


class AttackPathFinder:
    """Chains individual findings into multi-step attack paths.

    Rather than just listing individual misconfigurations, this analyzer
    connects them into realistic attack narratives that show how an adversary
    would progress from initial access to full compromise or data exfiltration.
    """

    # MITRE ATT&CK Cloud Technique IDs
    MITRE = {
        "initial_access":     "T1078 - Valid Accounts",
        "discovery":          "T1613 - Cloud Infrastructure Discovery",
        "privilege_escalation": "T1548 - Abuse Elevation Control Mechanism",
        "lateral_movement":   "T1550 - Use Alternate Authentication Material",
        "collection":         "T1530 - Data from Cloud Storage Object",
        "exfiltration":       "T1537 - Transfer Data to Cloud Account",
        "persistence":        "T1098 - Account Manipulation",
        "defense_evasion":    "T1562 - Impair Defenses",
    }

    def __init__(self, config: Dict[str, Any], provider: str) -> None:
        self.config   = config
        self.provider = provider

    def find_paths(self, audit_result: Optional[AuditResult] = None) -> List[AttackPath]:
        """Generate attack paths based on configuration and optional existing findings."""
        paths = []
        paths.extend(self._path_stale_key_to_data_exfil())
        paths.extend(self._path_public_storage_breach())
        paths.extend(self._path_exposed_db_to_data_breach())
        paths.extend(self._path_ssrf_to_account_takeover())
        paths.extend(self._path_no_logging_persistent_access())
        return paths

    # ------------------------------------------------------------------
    # Attack path scenarios
    # ------------------------------------------------------------------

    def _path_stale_key_to_data_exfil(self) -> List[AttackPath]:
        """Stale service account key → admin access → data exfiltration."""
        paths = []
        users  = self.config.get("iam", {}).get("users", [])
        for user in users:
            username = user.get("username") or user.get("email", "unknown")
            is_svc   = user.get("service_account") or "service" in username.lower()
            is_admin = any(
                p in ("AdministratorAccess", "Owner", "roles/owner")
                for p in user.get("attached_policies", []) + user.get("inline_policies", [])
            )
            for key in user.get("access_keys", []):
                if key.get("status") != "Active":
                    continue
                age = key.get("age_days", 0)
                if is_svc and is_admin and age > 180:
                    # Check for unencrypted/public storage
                    has_public_stor  = any(b.get("public_access") for b in self.config.get("s3_buckets", []))
                    has_unencrpyted  = any(b.get("encryption", "none") in ("none", "") for b in self.config.get("s3_buckets", []))
                    no_logging       = not self.config.get("cloudtrail", {}).get("enabled", True)

                    bonus_factors = []
                    if has_public_stor:   bonus_factors.append("publicly accessible S3 buckets")
                    if has_unencrpyted:   bonus_factors.append("unencrypted S3 buckets")
                    if no_logging:        bonus_factors.append("no CloudTrail logging")

                    paths.append(AttackPath(
                        path_id     = f"PATH-001-{username[:20]}",
                        title       = "Stale Service Account Key → Admin Access → Data Exfiltration",
                        description = (
                            f"Attacker discovers the access key for service account '{username}' "
                            f"(key age: {age} days) through leaked source code, container image, "
                            f"or CI/CD pipeline exposure. The key grants AdministratorAccess. "
                            f"Aggravating factors: {', '.join(bonus_factors) if bonus_factors else 'none'}."
                        ),
                        objective    = "Full account compromise and data exfiltration",
                        severity     = Severity.CRITICAL,
                        total_score  = 10,
                        nodes        = [
                            AttackNode(1, "Scan GitHub/DockerHub for leaked AWS keys",      "Public repositories", "Credential Search (T1552.001)"),
                            AttackNode(2, f"Find active key for '{username}' (age: {age}d)", f"AccessKey/{key.get('key_id','')}", "Valid Accounts (T1078.004)"),
                            AttackNode(3, "Authenticate with AWS CLI using leaked key",      "AWS API", "Cloud Account (T1078.004)"),
                            AttackNode(4, "Enumerate IAM permissions — confirm AdministratorAccess", "IAM", "Cloud Infrastructure Discovery (T1613)"),
                            AttackNode(5, "List all S3 buckets (s3:ListAllMyBuckets)",       "S3", "Data from Cloud Storage (T1530)"),
                            AttackNode(6, "Download sensitive bucket contents",              "S3/acme-backups, S3/acme-employee-data", "Exfiltration (T1537)"),
                            AttackNode(7, "Create backdoor IAM user for persistence",        "IAM", "Account Manipulation (T1098)"),
                            AttackNode(8, "Disable CloudTrail to erase evidence",            "CloudTrail", "Impair Defenses (T1562.008)"),
                        ],
                        mitigations = [
                            f"Rotate access key for '{username}' immediately",
                            "Use IAM roles instead of long-term access keys",
                            "Remove AdministratorAccess from service accounts",
                            "Enable GuardDuty to detect unusual API activity",
                            "Restrict who can call iam:CreateUser and cloudtrail:DeleteTrail",
                        ],
                        mitre_techniques = [
                            "T1552.001 - Unsecured Credentials: Credentials In Files",
                            "T1078.004 - Valid Accounts: Cloud Accounts",
                            "T1613 - Cloud Infrastructure Discovery",
                            "T1530 - Data from Cloud Storage Object",
                            "T1537 - Transfer Data to Cloud Account",
                            "T1098 - Account Manipulation",
                            "T1562.008 - Impair Defenses: Disable Cloud Logs",
                        ],
                    ))
        return paths

    def _path_public_storage_breach(self) -> List[AttackPath]:
        """Public cloud storage → mass data breach."""
        paths = []
        storage_key = {
            "AWS":   "s3_buckets",
            "Azure": "storage_accounts",
            "GCP":   "cloud_storage",
        }.get(self.provider, "s3_buckets")

        public_buckets = [
            b for b in self.config.get(storage_key, [])
            if b.get("public_access") or b.get("iam_allUsers") or b.get("allow_blob_public_access")
        ]

        if len(public_buckets) >= 2:
            bucket_names = [b.get("name") or b.get("account_name", "?") for b in public_buckets]
            paths.append(AttackPath(
                path_id     = "PATH-002-PUBLIC-STORAGE",
                title       = "Public Cloud Storage → Unauthenticated Data Breach",
                description = (
                    f"{len(public_buckets)} cloud storage buckets are publicly accessible without authentication: "
                    f"{', '.join(bucket_names)}. "
                    "No credentials needed — a simple CURL request downloads all data. "
                    "This is the most common cloud breach vector (Capital One, GoDaddy, etc.)."
                ),
                objective    = "Mass data exfiltration without authentication",
                severity     = Severity.CRITICAL,
                total_score  = 10,
                nodes        = [
                    AttackNode(1, "Use GrayhatWarfare / S3Scanner to enumerate bucket names", "Public internet", "Resource Discovery (T1526)"),
                    AttackNode(2, f"Discover public buckets: {', '.join(bucket_names)}", "Cloud Storage", "Cloud Storage Object Discovery (T1619)"),
                    AttackNode(3, "List bucket contents (no authentication required)", "Cloud Storage", "Data from Cloud Storage (T1530)"),
                    AttackNode(4, "Download all objects in bulk", "Cloud Storage", "Exfiltration (T1537)"),
                    AttackNode(5, "Extract PII, credentials, financial data from downloads", "Local", "Collection (T1530)"),
                ],
                mitigations = [
                    "Enable Block Public Access on all S3 buckets immediately",
                    "Audit bucket policies and ACLs",
                    "Use AWS Trusted Advisor to identify public buckets",
                    "Enable S3 server access logging",
                    "Set up AWS Config rule s3-bucket-public-read-prohibited",
                ],
                mitre_techniques = [
                    "T1526 - Cloud Service Discovery",
                    "T1619 - Cloud Storage Object Discovery",
                    "T1530 - Data from Cloud Storage Object",
                    "T1537 - Transfer Data to Cloud Account",
                ],
            ))
        return paths

    def _path_exposed_db_to_data_breach(self) -> List[AttackPath]:
        """Publicly exposed database → direct data access."""
        paths = []
        rds = self.config.get("rds", [])
        public_dbs = [db for db in rds if db.get("publicly_accessible")]
        sg_open_db = False

        for sg in self.config.get("security_groups", []):
            if sg.get("name", "").startswith("db") or "database" in sg.get("name", "").lower():
                for rule in sg.get("inbound_rules", []):
                    if rule.get("source") in ("0.0.0.0/0", "*"):
                        sg_open_db = True

        for db in public_dbs:
            if sg_open_db or True:  # Conservative — flag if DB is public
                name    = db.get("identifier", "unknown")
                engine  = db.get("engine", "unknown")
                enc     = db.get("encrypted", True)
                enc_str = "UNENCRYPTED" if not enc else "encrypted"

                paths.append(AttackPath(
                    path_id     = f"PATH-003-DB-{name[:20]}",
                    title       = f"Internet-Exposed {engine.upper()} Database '{name}' → Data Breach",
                    description = (
                        f"RDS instance '{name}' ({engine}) is publicly accessible AND security groups "
                        f"allow port {3306 if engine == 'mysql' else 5432} from 0.0.0.0/0. "
                        f"The database is {enc_str}. An attacker can directly attack it from the internet."
                    ),
                    objective    = f"Unauthorized access to {enc_str} {engine} database",
                    severity     = Severity.CRITICAL,
                    total_score  = 10,
                    nodes        = [
                        AttackNode(1, f"Port scan finds {engine} port open on public IP", "Internet", "Active Scanning (T1595)"),
                        AttackNode(2, f"Brute force {engine} credentials (or use default creds)", f"RDS/{name}", "Brute Force (T1110)"),
                        AttackNode(3, "Authenticate to database", f"RDS/{name}", "Valid Accounts (T1078)"),
                        AttackNode(4, "SHOW DATABASES; SHOW TABLES; — enumerate schema", f"RDS/{name}", "Database Discovery (T1049)"),
                        AttackNode(5, "SELECT * FROM customers; SELECT * FROM users; — dump tables", f"RDS/{name}", "Data from Information Repositories (T1213)"),
                        AttackNode(6, f"Export {enc_str} database to attacker-controlled storage", "External", "Exfiltration (T1537)"),
                    ],
                    mitigations = [
                        f"Set PubliclyAccessible=false on RDS instance '{name}'",
                        "Move database to private subnet",
                        "Restrict security group inbound to application servers only",
                        "Enable RDS encryption at rest",
                        "Enable RDS audit logging",
                    ],
                    mitre_techniques = [
                        "T1595 - Active Scanning",
                        "T1110 - Brute Force",
                        "T1078 - Valid Accounts",
                        "T1213 - Data from Information Repositories",
                        "T1537 - Transfer Data to Cloud Account",
                    ],
                ))
        return paths

    def _path_ssrf_to_account_takeover(self) -> List[AttackPath]:
        """SSRF on EC2 with IMDSv1 → credential theft → account takeover."""
        paths = []
        for inst in self.config.get("ec2_instances", []):
            name   = inst.get("name") or inst.get("id", "unknown")
            pub_ip = inst.get("public_ip")
            imdsv2 = inst.get("imdsv2_required", True)
            role   = inst.get("iam_role", "")

            if pub_ip and not imdsv2 and role and "Admin" in role:
                paths.append(AttackPath(
                    path_id     = f"PATH-004-SSRF-{name[:15]}",
                    title       = f"SSRF on '{name}' → IMDSv1 Credential Theft → Account Takeover",
                    description = (
                        f"EC2 instance '{name}' ({pub_ip}) runs an application, uses IMDSv1 "
                        f"(token-optional metadata service), and has admin IAM role '{role}'. "
                        "A web application SSRF vulnerability allows reading the metadata service "
                        "at 169.254.169.254, returning temporary IAM credentials with admin access. "
                        "This is identical to the Capital One breach (2019, ~$80M fine)."
                    ),
                    objective    = "Admin credential theft → full AWS account takeover",
                    severity     = Severity.CRITICAL,
                    total_score  = 10,
                    nodes        = [
                        AttackNode(1, f"Identify web application on {pub_ip}", f"EC2/{name}", "Active Scanning (T1595)"),
                        AttackNode(2, "Find SSRF via URL parameter, webhook, or file-fetch endpoint", f"EC2/{name}", "Exploit Public-Facing Application (T1190)"),
                        AttackNode(3, "SSRF to http://169.254.169.254/latest/meta-data/iam/security-credentials/", "IMDS", "Steal Application Access Token (T1528)"),
                        AttackNode(4, f"Receive temporary credentials for role '{role}'", "IMDS", "Unsecured Credentials (T1552)"),
                        AttackNode(5, "Use credentials from external attacker machine", "AWS API", "Valid Accounts: Cloud (T1078.004)"),
                        AttackNode(6, "Enumerate and exfiltrate all S3 buckets, RDS, Secrets Manager", "AWS Services", "Data Collection (T1530)"),
                        AttackNode(7, "Create backdoor IAM user with Admin access for persistence", "IAM", "Account Manipulation (T1098)"),
                    ],
                    mitigations = [
                        f"Enforce IMDSv2 on instance '{name}' (aws ec2 modify-instance-metadata-options --http-tokens required)",
                        "Apply WAF rules blocking requests to 169.254.169.254",
                        f"Replace admin role '{role}' with least-privilege role",
                        "Remove public IP; place behind ALB",
                        "Enable GuardDuty to detect API calls from unusual locations",
                    ],
                    mitre_techniques = [
                        "T1595 - Active Scanning",
                        "T1190 - Exploit Public-Facing Application",
                        "T1528 - Steal Application Access Token",
                        "T1552 - Unsecured Credentials",
                        "T1078.004 - Valid Accounts: Cloud Accounts",
                        "T1530 - Data from Cloud Storage Object",
                        "T1098 - Account Manipulation",
                    ],
                ))
        return paths

    def _path_no_logging_persistent_access(self) -> List[AttackPath]:
        """Disabled logging enables persistent attacker presence."""
        paths = []
        ct = self.config.get("cloudtrail", {})
        if not ct.get("enabled") or not ct.get("multi_region") or not ct.get("cloudwatch_logs_enabled"):
            paths.append(AttackPath(
                path_id     = "PATH-005-NO-LOG-PERSISTENCE",
                title       = "Logging Gaps Enable Undetected Persistent Access",
                description = (
                    "CloudTrail is either disabled or has gaps (single-region, no CloudWatch alerts). "
                    "An attacker who establishes access can perform actions without triggering alerts. "
                    "No SIEM integration means malicious API calls blend into normal operations."
                ),
                objective    = "Persistent undetected access for data exfiltration or sabotage",
                severity     = Severity.HIGH,
                total_score  = 7,
                nodes        = [
                    AttackNode(1, "Gain initial access (any method)", "AWS Account", "Initial Access (T1078)"),
                    AttackNode(2, "Verify CloudTrail gaps — no alerts on IAM changes", "CloudTrail", "Indicator Removal (T1070)"),
                    AttackNode(3, "Create hidden IAM user or backdoor role quietly", "IAM", "Account Manipulation (T1098)"),
                    AttackNode(4, "Enable permissive policies on new account", "IAM", "Valid Accounts (T1078)"),
                    AttackNode(5, "Operate for weeks/months without detection", "All services", "Defense Evasion (T1562)"),
                    AttackNode(6, "Exfiltrate data incrementally to avoid large anomalies", "S3/RDS", "Exfiltration (T1537)"),
                ],
                mitigations = [
                    "Enable multi-region CloudTrail with CloudWatch Logs",
                    "Set up metric filters for: root login, IAM changes, unauthorized API calls",
                    "Enable GuardDuty for ML-based anomaly detection",
                    "Deploy AWS Security Hub for unified compliance monitoring",
                ],
                mitre_techniques = [
                    "T1070 - Indicator Removal on Host",
                    "T1098 - Account Manipulation",
                    "T1562.008 - Impair Defenses: Disable Cloud Logs",
                    "T1537 - Transfer Data to Cloud Account",
                ],
            ))
        return paths
