"""IAM policy analyzer — detects overly permissive access, stale keys, missing MFA, etc."""

from __future__ import annotations

from typing import Any, Dict, Generator, List

from cloudhunter.utils import Finding, Severity

# Ports classified as sensitive (used for network checks too)
SENSITIVE_ACTIONS = {"*", "iam:*", "s3:*", "ec2:*", "lambda:*", "rds:*"}
WILDCARD_ADMIN_POLICIES = {"AdministratorAccess", "Owner", "roles/owner", "roles/editor"}


class IAMAnalyzer:
    """Analyzes IAM configurations across AWS, Azure, and GCP."""

    def __init__(self, config: Dict[str, Any], provider: str) -> None:
        self.config   = config
        self.provider = provider

    def analyze(self) -> List[Finding]:
        findings: List[Finding] = []
        findings.extend(self._check_users())
        findings.extend(self._check_service_accounts())
        findings.extend(self._check_policies())
        findings.extend(self._check_roles())
        findings.extend(self._check_members())
        return findings

    # ------------------------------------------------------------------
    # Users (AWS + Azure)
    # ------------------------------------------------------------------

    def _check_users(self) -> Generator[Finding, None, None]:
        users = self.config.get("iam", {}).get("users", [])
        for user in users:
            username = user.get("username") or user.get("email", "unknown")

            # MFA check
            if not user.get("mfa_enabled", True) and user.get("console_access", True):
                severity = Severity.CRITICAL if self._is_admin(user) else Severity.HIGH
                yield Finding(
                    check_id    = f"{self.provider}-IAM-MFA-{username[:20]}",
                    title       = f"User '{username}' does not have MFA enabled",
                    severity    = severity,
                    description = (
                        f"IAM user '{username}' has console access but no MFA. "
                        "Credential theft or phishing gives full account access without a second factor."
                    ),
                    resource    = f"IAM User/{username}",
                    provider    = self.provider,
                    category    = "IAM",
                    remediation = (
                        "Enable MFA immediately. For admins, require hardware MFA (FIDO2/WebAuthn). "
                        "Use a Conditional Access / SCP to block console access without MFA."
                    ),
                    references  = ["CIS AWS 1.10", "CIS Azure 1.1"],
                    compliance  = {"CIS_AWS": ["1.10"], "NIST_800_53": ["IA-2"], "SOC2": ["CC6.1"]},
                    risk_score  = severity.score,
                    exploitability = 8,
                )

            # Access key checks
            for key in user.get("access_keys", []):
                if key.get("status", "Active") != "Active":
                    continue

                age  = key.get("age_days", 0)
                last = key.get("last_used_days", 0)

                if age > 365:
                    yield Finding(
                        check_id    = f"{self.provider}-IAM-STALE-KEY-{key.get('key_id','')[:12]}",
                        title       = f"Access key for '{username}' is {age} days old (>365)",
                        severity    = Severity.HIGH,
                        description = (
                            f"Access key '{key.get('key_id','')}' for user '{username}' is {age} days old. "
                            "Long-lived keys increase exposure window if leaked."
                        ),
                        resource    = f"IAM User/{username}/AccessKey/{key.get('key_id','')}",
                        provider    = self.provider,
                        category    = "IAM",
                        remediation = "Rotate all access keys older than 90 days. Use IAM roles where possible.",
                        references  = ["CIS AWS 1.14"],
                        compliance  = {"CIS_AWS": ["1.14"], "NIST_800_53": ["IA-5"]},
                        risk_score  = 7,
                        exploitability = 6,
                    )

                if last > 90 and key.get("status") == "Active":
                    yield Finding(
                        check_id    = f"{self.provider}-IAM-UNUSED-KEY-{key.get('key_id','')[:12]}",
                        title       = f"Access key for '{username}' unused for {last} days",
                        severity    = Severity.MEDIUM,
                        description = (
                            f"Access key '{key.get('key_id','')}' for '{username}' has not been used in {last} days. "
                            "Dormant credentials should be disabled or deleted."
                        ),
                        resource    = f"IAM User/{username}/AccessKey/{key.get('key_id','')}",
                        provider    = self.provider,
                        category    = "IAM",
                        remediation = "Disable or delete access keys unused for more than 90 days.",
                        references  = ["CIS AWS 1.12"],
                        compliance  = {"CIS_AWS": ["1.12"], "NIST_800_53": ["AC-2"]},
                        risk_score  = 4,
                        exploitability = 5,
                    )

            # Service account with admin access
            if user.get("service_account") or "service" in username.lower():
                if self._is_admin(user):
                    yield Finding(
                        check_id    = f"{self.provider}-IAM-SVC-ADMIN-{username[:20]}",
                        title       = f"Service account '{username}' has administrator privileges",
                        severity    = Severity.CRITICAL,
                        description = (
                            f"Service account '{username}' is granted admin/owner privileges. "
                            "Service accounts should follow least privilege — they are more likely "
                            "to have their credentials embedded in code or config files."
                        ),
                        resource    = f"IAM User/{username}",
                        provider    = self.provider,
                        category    = "IAM",
                        remediation = (
                            "Replace admin policies on service accounts with task-specific permissions. "
                            "Never grant AdministratorAccess/Owner to automated accounts."
                        ),
                        references  = ["CIS AWS 1.16", "CIS Azure 1.14"],
                        compliance  = {"CIS_AWS": ["1.16"], "NIST_800_53": ["AC-6"], "SOC2": ["CC6.3"]},
                        risk_score  = 10,
                        exploitability = 9,
                    )

            # Former employee / stale users
            last_active = user.get("last_activity_days", 0)
            if last_active > 90:
                yield Finding(
                    check_id    = f"{self.provider}-IAM-STALE-USER-{username[:20]}",
                    title       = f"User '{username}' inactive for {last_active} days",
                    severity    = Severity.MEDIUM,
                    description = (
                        f"User '{username}' has not logged in for {last_active} days. "
                        "Dormant accounts are a risk if the employee has left the organization."
                    ),
                    resource    = f"IAM User/{username}",
                    provider    = self.provider,
                    category    = "IAM",
                    remediation = "Disable or delete accounts inactive for more than 90 days.",
                    references  = ["CIS AWS 1.3"],
                    compliance  = {"CIS_AWS": ["1.3"], "NIST_800_53": ["AC-2"]},
                    risk_score  = 4,
                    exploitability = 4,
                )

    def _is_admin(self, user: Dict[str, Any]) -> bool:
        """Return True if this user has admin-level access."""
        for p in user.get("attached_policies", []) + user.get("inline_policies", []) + user.get("roles", []):
            if p in WILDCARD_ADMIN_POLICIES or "Administrator" in str(p) or "Owner" in str(p):
                return True
        for g in user.get("groups", []):
            if "admin" in g.lower():
                return True
        return False

    # ------------------------------------------------------------------
    # GCP service accounts
    # ------------------------------------------------------------------

    def _check_service_accounts(self) -> Generator[Finding, None, None]:
        sas = self.config.get("iam", {}).get("service_accounts", [])
        for sa in sas:
            email    = sa.get("email", "unknown")
            key_age  = sa.get("key_age_days", 0)
            keys_cnt = sa.get("keys_count", 0)
            roles    = sa.get("roles", [])

            # Admin roles on service accounts
            for role in roles:
                if role in ("roles/owner", "roles/editor") or "admin" in role.lower():
                    severity = Severity.CRITICAL if role == "roles/owner" else Severity.HIGH
                    yield Finding(
                        check_id    = f"GCP-IAM-SA-ROLE-{email[:30]}",
                        title       = f"Service account '{email}' has overly broad role '{role}'",
                        severity    = severity,
                        description = (
                            f"Service account '{email}' holds '{role}'. "
                            "Primitive roles (owner/editor/viewer) grant access across all GCP services. "
                            "Compromise of this SA's key provides broad project access."
                        ),
                        resource    = f"Service Account/{email}",
                        provider    = "GCP",
                        category    = "IAM",
                        remediation = (
                            "Replace primitive roles with granular predefined or custom roles. "
                            "Apply least privilege — grant only what each SA needs."
                        ),
                        references  = ["CIS GCP 1.5"],
                        compliance  = {"CIS_GCP": ["1.5"], "NIST_800_53": ["AC-6"]},
                        risk_score  = severity.score,
                        exploitability = 8,
                    )

            if key_age > 90:
                yield Finding(
                    check_id    = f"GCP-IAM-SA-KEY-AGE-{email[:30]}",
                    title       = f"Service account '{email}' key is {key_age} days old",
                    severity    = Severity.HIGH if key_age > 365 else Severity.MEDIUM,
                    description = (
                        f"Service account '{email}' has a key that is {key_age} days old. "
                        "Old keys increase risk of undetected compromise."
                    ),
                    resource    = f"Service Account/{email}",
                    provider    = "GCP",
                    category    = "IAM",
                    remediation = "Rotate service account keys every 90 days. Prefer Workload Identity Federation.",
                    references  = ["CIS GCP 1.6"],
                    compliance  = {"CIS_GCP": ["1.6"], "NIST_800_53": ["IA-5"]},
                    risk_score  = 7 if key_age > 365 else 4,
                    exploitability = 6,
                )

            if keys_cnt > 1:
                yield Finding(
                    check_id    = f"GCP-IAM-SA-MULTI-KEY-{email[:30]}",
                    title       = f"Service account '{email}' has {keys_cnt} active keys",
                    severity    = Severity.LOW,
                    description = (
                        f"Service account '{email}' has {keys_cnt} active keys. "
                        "Multiple keys increase the attack surface."
                    ),
                    resource    = f"Service Account/{email}",
                    provider    = "GCP",
                    category    = "IAM",
                    remediation = "Consolidate to one active key per service account. Delete unused keys.",
                    references  = ["CIS GCP 1.6"],
                    compliance  = {"CIS_GCP": ["1.6"], "NIST_800_53": ["IA-5"]},
                    risk_score  = 2,
                    exploitability = 3,
                )

    # ------------------------------------------------------------------
    # Policy analysis
    # ------------------------------------------------------------------

    def _check_policies(self) -> Generator[Finding, None, None]:
        policies = self.config.get("iam", {}).get("policies", [])
        for policy in policies:
            name = policy.get("name", "unknown")
            doc  = policy.get("document", {})
            for stmt in doc.get("Statement", []):
                action   = stmt.get("Action", "")
                resource = stmt.get("Resource", "")
                effect   = stmt.get("Effect", "")

                if effect == "Allow" and action == "*" and resource == "*":
                    yield Finding(
                        check_id    = f"{self.provider}-IAM-POLICY-WILDCARD-{name[:20]}",
                        title       = f"Policy '{name}' grants Action:* on Resource:* (full admin)",
                        severity    = Severity.CRITICAL,
                        description = (
                            f"Policy '{name}' uses Action:* on Resource:*. "
                            "This is equivalent to full administrator access and violates least privilege."
                        ),
                        resource    = f"IAM Policy/{name}",
                        provider    = self.provider,
                        category    = "IAM",
                        remediation = (
                            "Replace with granular action-specific policies. "
                            "Enumerate only the exact actions and resources needed."
                        ),
                        references  = ["CIS AWS 1.16", "AWS IAM Best Practices"],
                        compliance  = {"CIS_AWS": ["1.16"], "NIST_800_53": ["AC-6"], "SOC2": ["CC6.3"]},
                        risk_score  = 10,
                        exploitability = 9,
                    )
                elif effect == "Allow" and isinstance(action, str) and action.endswith(":*"):
                    svc = action.split(":")[0]
                    yield Finding(
                        check_id    = f"{self.provider}-IAM-POLICY-SVC-WILDCARD-{name[:20]}",
                        title       = f"Policy '{name}' grants full {svc.upper()} service access",
                        severity    = Severity.HIGH,
                        description = (
                            f"Policy '{name}' grants {action} on {resource}. "
                            f"Full service-level access grants far more privileges than likely needed."
                        ),
                        resource    = f"IAM Policy/{name}",
                        provider    = self.provider,
                        category    = "IAM",
                        remediation = f"Restrict to specific {svc} actions required by the workload.",
                        references  = ["AWS IAM Best Practices"],
                        compliance  = {"NIST_800_53": ["AC-6"]},
                        risk_score  = 7,
                        exploitability = 6,
                    )

    # ------------------------------------------------------------------
    # Role analysis
    # ------------------------------------------------------------------

    def _check_roles(self) -> Generator[Finding, None, None]:
        roles = self.config.get("iam", {}).get("roles", [])
        for role in roles:
            name     = role.get("name", "unknown")
            policies = role.get("attached_policies", [])
            trust    = role.get("trust_policy", {})

            # Cross-account trust
            if trust.get("external_account"):
                if "AdministratorAccess" in policies:
                    yield Finding(
                        check_id    = f"{self.provider}-IAM-CROSS-ACCT-ADMIN-{name[:20]}",
                        title       = f"Role '{name}' grants admin access to external AWS account",
                        severity    = Severity.CRITICAL,
                        description = (
                            f"Role '{name}' trusts external account {trust.get('principal')} "
                            "and grants AdministratorAccess. Cross-account admin trust is extremely dangerous."
                        ),
                        resource    = f"IAM Role/{name}",
                        provider    = self.provider,
                        category    = "IAM",
                        remediation = (
                            "Remove AdministratorAccess from cross-account roles. "
                            "Add an External ID condition and require MFA for role assumption."
                        ),
                        references  = ["AWS IAM Cross-Account Best Practices"],
                        compliance  = {"NIST_800_53": ["AC-3", "AC-6"]},
                        risk_score  = 10,
                        exploitability = 8,
                    )

    # ------------------------------------------------------------------
    # GCP members (allUsers / allAuthenticatedUsers)
    # ------------------------------------------------------------------

    def _check_members(self) -> Generator[Finding, None, None]:
        members = self.config.get("iam", {}).get("members", [])
        for member in members:
            mtype = member.get("type", "")
            roles = member.get("roles", [])
            email = member.get("email", "")

            if mtype == "allUsers":
                for role in roles:
                    yield Finding(
                        check_id    = f"GCP-IAM-ALL-USERS-{role[:20]}",
                        title       = f"IAM binding grants '{role}' to allUsers (public internet)",
                        severity    = Severity.CRITICAL,
                        description = (
                            f"Role '{role}' is granted to 'allUsers', meaning anyone on the public internet "
                            "can perform actions allowed by this role without authentication."
                        ),
                        resource    = "GCP IAM Binding",
                        provider    = "GCP",
                        category    = "IAM",
                        remediation = "Remove allUsers and allAuthenticatedUsers bindings immediately.",
                        references  = ["CIS GCP 1.2"],
                        compliance  = {"CIS_GCP": ["1.2"], "NIST_800_53": ["AC-3"]},
                        risk_score  = 10,
                        exploitability = 10,
                    )

            elif mtype == "allAuthenticatedUsers":
                for role in roles:
                    yield Finding(
                        check_id    = f"GCP-IAM-ALL-AUTH-{role[:20]}",
                        title       = f"IAM binding grants '{role}' to allAuthenticatedUsers",
                        severity    = Severity.CRITICAL,
                        description = (
                            f"Role '{role}' is granted to 'allAuthenticatedUsers' — "
                            "any Google account holder worldwide. "
                            "This is effectively public access for authenticated Google users."
                        ),
                        resource    = "GCP IAM Binding",
                        provider    = "GCP",
                        category    = "IAM",
                        remediation = "Remove allAuthenticatedUsers bindings. Use specific user/SA/group identities.",
                        references  = ["CIS GCP 1.2"],
                        compliance  = {"CIS_GCP": ["1.2"], "NIST_800_53": ["AC-3"]},
                        risk_score  = 10,
                        exploitability = 9,
                    )
