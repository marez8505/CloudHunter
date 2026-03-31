"""Privilege escalation path detection in IAM configurations."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from cloudhunter.utils import Severity


@dataclass
class EscalationPath:
    """A detected privilege escalation path."""

    path_id:     str
    title:       str
    steps:       List[str]
    severity:    Severity
    description: str
    technique:   str
    risk_score:  int
    resources:   List[str]  = field(default_factory=list)
    mitigations: List[str]  = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path_id":     self.path_id,
            "title":       self.title,
            "steps":       self.steps,
            "severity":    self.severity.value,
            "description": self.description,
            "technique":   self.technique,
            "risk_score":  self.risk_score,
            "resources":   self.resources,
            "mitigations": self.mitigations,
        }


class PrivilegeEscalationAnalyzer:
    """Identifies IAM privilege escalation paths.

    Detects chains of permissions that can be combined to escalate privileges,
    even if no single permission is obviously dangerous.
    """

    # IAM escalation techniques (subset based on Rhino Security Labs research)
    ESCALATION_TECHNIQUES = {
        "create_policy_version": {
            "required": ["iam:CreatePolicyVersion"],
            "description": "Create a new policy version with Admin permissions",
        },
        "set_default_policy_version": {
            "required": ["iam:SetDefaultPolicyVersion"],
            "description": "Set an existing high-privilege policy version as default",
        },
        "create_access_key": {
            "required": ["iam:CreateAccessKey"],
            "description": "Create access key for another admin user",
        },
        "create_login_profile": {
            "required": ["iam:CreateLoginProfile"],
            "description": "Create console password for user without one",
        },
        "update_login_profile": {
            "required": ["iam:UpdateLoginProfile"],
            "description": "Update password for another admin user",
        },
        "attach_user_policy": {
            "required": ["iam:AttachUserPolicy"],
            "description": "Attach AdministratorAccess to self",
        },
        "attach_group_policy": {
            "required": ["iam:AttachGroupPolicy"],
            "description": "Attach admin policy to group user is in",
        },
        "put_group_policy": {
            "required": ["iam:PutGroupPolicy"],
            "description": "Overwrite inline group policy to add admin permissions",
        },
        "add_user_to_group": {
            "required": ["iam:AddUserToGroup"],
            "description": "Add self to admin group",
        },
        "update_assume_role_policy": {
            "required": ["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"],
            "description": "Update trust policy of admin role to allow assuming it",
        },
        "pass_role_ec2": {
            "required": ["iam:PassRole", "ec2:RunInstances"],
            "description": "Launch EC2 with admin role, access via SSM/user data",
        },
        "pass_role_lambda": {
            "required": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
            "description": "Create Lambda with admin role to exfiltrate or escalate",
        },
        "glue_development_endpoint": {
            "required": ["iam:PassRole", "glue:CreateDevEndpoint"],
            "description": "Create Glue endpoint with admin role",
        },
    }

    def __init__(self, config: Dict[str, Any], provider: str) -> None:
        self.config   = config
        self.provider = provider

    def find_paths(self) -> List[EscalationPath]:
        """Find all privilege escalation paths in the configuration."""
        paths: List[EscalationPath] = []
        paths.extend(self._check_wildcard_permissions())
        paths.extend(self._check_service_account_admin_with_stale_key())
        paths.extend(self._check_cross_account_trust())
        paths.extend(self._check_ec2_role_escalation())
        paths.extend(self._check_lambda_role_escalation())
        return paths

    # ------------------------------------------------------------------
    # Individual escalation checks
    # ------------------------------------------------------------------

    def _check_wildcard_permissions(self) -> List[EscalationPath]:
        """Detect users/roles with wildcard IAM permissions."""
        paths = []
        policies = self.config.get("iam", {}).get("policies", [])

        for policy in policies:
            name = policy.get("name", "unknown")
            doc  = policy.get("document", {})
            for stmt in doc.get("Statement", []):
                if (stmt.get("Effect") == "Allow" and
                        stmt.get("Action") in ("*", "iam:*") and
                        stmt.get("Resource") == "*"):
                    # Who has this policy?
                    principals = self._find_principals_with_policy(name)
                    if principals:
                        paths.append(EscalationPath(
                            path_id    = f"PRIVESC-001-{name[:20]}",
                            title      = f"Wildcard policy '{name}' enables full privilege escalation",
                            severity   = Severity.CRITICAL,
                            description = (
                                f"Policy '{name}' grants Action:* on Resource:*, giving complete AWS access. "
                                f"The following principals hold this policy: {', '.join(principals)}. "
                                "Any of these principals can create admin users, modify policies, "
                                "and perform any action in the account."
                            ),
                            technique  = "wildcard_all_actions",
                            steps      = [
                                f"Identify that '{', '.join(principals)}' holds policy '{name}'",
                                "Authenticate as one of these principals (via their access keys or role assumption)",
                                "Call iam:CreateUser to create a backdoor admin user",
                                "Call iam:AttachUserPolicy with AdministratorAccess",
                                "Generate access keys for the new user",
                                "Use the new keys for persistent high-privilege access",
                            ],
                            risk_score = 10,
                            resources  = principals,
                            mitigations = [
                                "Remove wildcard policies and replace with least-privilege equivalents",
                                "Require MFA for all IAM actions",
                                "Enable GuardDuty and CloudTrail alerts",
                            ],
                        ))
        return paths

    def _check_service_account_admin_with_stale_key(self) -> List[EscalationPath]:
        """Service account with admin access + old/stale key = high-value target."""
        paths = []
        users = self.config.get("iam", {}).get("users", [])

        for user in users:
            username = user.get("username") or user.get("email", "unknown")
            is_svc   = user.get("service_account") or "service" in username.lower()
            is_admin = self._user_has_admin(user)

            for key in user.get("access_keys", []):
                if key.get("status") != "Active":
                    continue
                age  = key.get("age_days", 0)
                last = key.get("last_used_days", 0)

                if is_svc and is_admin and age > 180:
                    paths.append(EscalationPath(
                        path_id    = f"PRIVESC-002-{username[:20]}",
                        title      = f"Stale admin service account key enables persistent access",
                        severity   = Severity.CRITICAL,
                        description = (
                            f"Service account '{username}' has admin privileges and an access key "
                            f"that is {age} days old (last used {last} days ago). "
                            "Service account keys embedded in code, CI/CD systems, or config files "
                            "are frequently leaked through source code, container images, or log files."
                        ),
                        technique  = "stale_service_account_key",
                        steps      = [
                            f"Discover '{username}' access key '{key.get('key_id','')}' through:",
                            "  - GitHub/GitLab secret scanning (keys in code)",
                            "  - Container image layer inspection",
                            "  - CI/CD pipeline environment variable exposure",
                            "  - Cloud metadata service SSRF (if key on instance)",
                            f"Authenticate with key (age: {age} days, last used: {last} days ago)",
                            "Key still works — not rotated in over 6 months",
                            "List IAM policies to confirm AdministratorAccess",
                            "Create backdoor user or assume other roles",
                            "Exfiltrate data or establish persistence",
                        ],
                        risk_score = 10,
                        resources  = [f"IAM User/{username}", f"AccessKey/{key.get('key_id','')}"],
                        mitigations = [
                            f"Rotate access key for '{username}' immediately",
                            "Replace service account keys with IAM roles (EC2 instance profiles, etc.)",
                            "Remove AdministratorAccess from service accounts",
                            "Enable AWS Config rule: access-keys-rotated",
                        ],
                    ))
        return paths

    def _check_cross_account_trust(self) -> List[EscalationPath]:
        """Detect dangerous cross-account trust relationships."""
        paths = []
        roles = self.config.get("iam", {}).get("roles", [])

        for role in roles:
            name    = role.get("name", "unknown")
            trust   = role.get("trust_policy", {})
            policies = role.get("attached_policies", [])

            if trust.get("external_account") and "AdministratorAccess" in policies:
                ext_acct = trust.get("principal", "unknown")
                paths.append(EscalationPath(
                    path_id    = f"PRIVESC-003-{name[:20]}",
                    title      = f"Cross-account admin role '{name}' trusts external account",
                    severity   = Severity.CRITICAL,
                    description = (
                        f"Role '{name}' trusts external AWS account '{ext_acct}' "
                        "and has AdministratorAccess. Any principal in that external account "
                        "with sts:AssumeRole can gain full admin access to this account."
                    ),
                    technique  = "cross_account_assume_role",
                    steps      = [
                        f"Identify role '{name}' trusts external account '{ext_acct}'",
                        "Compromise a principal in the external account",
                        f"Call sts:AssumeRole on {name}'s ARN",
                        "Receive temporary admin credentials",
                        "Use admin credentials for data access, resource creation, or persistence",
                    ],
                    risk_score = 10,
                    resources  = [f"IAM Role/{name}", f"External Account: {ext_acct}"],
                    mitigations = [
                        "Add ExternalID condition to the trust policy",
                        "Require MFA for role assumption",
                        "Replace AdministratorAccess with scoped permissions",
                        "Audit cross-account trust relationships quarterly",
                    ],
                ))
        return paths

    def _check_ec2_role_escalation(self) -> List[EscalationPath]:
        """Detect EC2 instances with admin roles accessible via public IPs."""
        paths = []
        instances = self.config.get("ec2_instances", [])

        for inst in instances:
            name    = inst.get("name") or inst.get("id", "unknown")
            role    = inst.get("iam_role", "")
            pub_ip  = inst.get("public_ip")
            imdsv2  = inst.get("imdsv2_required", True)

            if role and "Admin" in role and pub_ip and not imdsv2:
                paths.append(EscalationPath(
                    path_id    = f"PRIVESC-004-{name[:20]}",
                    title      = f"EC2 instance '{name}' enables SSRF → admin credential theft",
                    severity   = Severity.CRITICAL,
                    description = (
                        f"EC2 instance '{name}' has: public IP ({pub_ip}), "
                        f"admin IAM role ({role}), and IMDSv1 enabled (no token required). "
                        "A web application vulnerability (SSRF/XXE) can be used to access the "
                        "metadata service at 169.254.169.254 and steal IAM credentials."
                    ),
                    technique  = "ssrf_imds_credential_theft",
                    steps      = [
                        f"Identify web application on instance '{name}' ({pub_ip})",
                        "Find SSRF vulnerability (URL parameter, file inclusion, webhook, etc.)",
                        "Send SSRF request to http://169.254.169.254/latest/meta-data/iam/security-credentials/",
                        f"Retrieve credentials for role '{role}'",
                        "Use credentials from attacker machine to call AWS APIs",
                        "Role has AdministratorAccess — full account compromise",
                    ],
                    risk_score = 10,
                    resources  = [f"EC2/{name}", f"IAM Role/{role}", f"Public IP: {pub_ip}"],
                    mitigations = [
                        "Enforce IMDSv2 (HttpTokens=required) on all EC2 instances",
                        "Replace admin role with least-privilege role",
                        "Move instance behind ALB, remove public IP",
                        "Implement WAF rules to block SSRF patterns",
                    ],
                ))
        return paths

    def _check_lambda_role_escalation(self) -> List[EscalationPath]:
        """Detect Lambda functions with admin roles."""
        paths = []
        roles = self.config.get("iam", {}).get("roles", [])

        for role in roles:
            name     = role.get("name", "unknown")
            trust    = role.get("trust_policy", {})
            policies = role.get("attached_policies", [])

            is_lambda  = "lambda" in str(trust.get("principal", "")).lower()
            is_admin   = any(p in ("AdministratorAccess", "AWSLambdaFullAccess") for p in policies)
            has_s3_full = "AmazonS3FullAccess" in policies

            if is_lambda and (is_admin or has_s3_full):
                paths.append(EscalationPath(
                    path_id    = f"PRIVESC-005-{name[:20]}",
                    title      = f"Lambda role '{name}' has excessive permissions",
                    severity   = Severity.HIGH,
                    description = (
                        f"Lambda execution role '{name}' has {policies}. "
                        "If the Lambda function processes untrusted input (webhooks, S3 events), "
                        "an injection attack could abuse the function's permissions."
                    ),
                    technique  = "lambda_role_abuse",
                    steps      = [
                        f"Identify Lambda function using role '{name}'",
                        "Find code injection or logic flaw in the function",
                        "Inject AWS SDK calls to exfiltrate S3 data or create IAM users",
                        f"Leverage {policies} for data exfiltration or persistence",
                    ],
                    risk_score = 7,
                    resources  = [f"IAM Role/{name}"],
                    mitigations = [
                        "Apply least privilege to Lambda execution roles",
                        "Use AWS Lambda resource-based policies to restrict invocations",
                        "Enable Lambda function code signing",
                    ],
                ))
        return paths

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _user_has_admin(self, user: Dict[str, Any]) -> bool:
        all_policies = (
            user.get("attached_policies", []) +
            user.get("inline_policies", []) +
            user.get("roles", [])
        )
        return any(
            p in ("AdministratorAccess", "Owner", "roles/owner")
            or "Admin" in str(p) or "Owner" in str(p)
            for p in all_policies
        )

    def _find_principals_with_policy(self, policy_name: str) -> List[str]:
        """Find all users/roles that have a given policy."""
        principals = []
        iam = self.config.get("iam", {})

        for user in iam.get("users", []):
            username = user.get("username") or user.get("email", "")
            attached = user.get("attached_policies", []) + user.get("inline_policies", [])
            if policy_name in attached:
                principals.append(f"User:{username}")

        for role in iam.get("roles", []):
            name     = role.get("name", "")
            attached = role.get("attached_policies", [])
            if policy_name in attached:
                principals.append(f"Role:{name}")

        for group in iam.get("groups", []):
            gname    = group.get("name", "")
            attached = group.get("attached_policies", [])
            if policy_name in attached:
                principals.append(f"Group:{gname}")

        return principals
