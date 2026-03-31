"""SOC 2 Trust Services Criteria compliance mapping.

Maps CloudHunter findings to SOC 2 criteria relevant to cloud security.
Covers CC (Common Criteria) controls relevant to IaaS/cloud deployments.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List

from cloudhunter.utils import AuditResult


@dataclass
class SOC2Control:
    """A SOC 2 Trust Services Criterion."""
    control_id:  str
    title:       str
    description: str
    category:    str
    applicable_findings_keywords: List[str]


SOC2_CONTROLS: Dict[str, SOC2Control] = {
    "CC6.1": SOC2Control(
        "CC6.1",
        "Logical and Physical Access Controls — User Authentication",
        "The entity implements logical access security software, infrastructure, and architectures "
        "to restrict access to information assets.",
        "Logical Access",
        ["MFA", "password", "access key", "credential", "authentication"],
    ),
    "CC6.2": SOC2Control(
        "CC6.2",
        "Logical and Physical Access Controls — Access Provisioning",
        "Prior to issuing credentials, entity registers new users and authorizes credentials.",
        "Logical Access",
        ["user provisioning", "access keys", "service account"],
    ),
    "CC6.3": SOC2Control(
        "CC6.3",
        "Logical and Physical Access Controls — Role-Based Access",
        "Entity authorizes access based on job function through role-based access controls.",
        "Logical Access",
        ["AdminAccess", "administrator", "wildcard", "overly permissive", "least privilege"],
    ),
    "CC6.6": SOC2Control(
        "CC6.6",
        "Logical and Physical Access Controls — External Access Boundaries",
        "Logical access security measures restrict access to system boundaries from external sources.",
        "Network",
        ["0.0.0.0/0", "internet", "SSH", "RDP", "public"],
    ),
    "CC6.7": SOC2Control(
        "CC6.7",
        "Logical and Physical Access Controls — Data Encryption",
        "Encryption protects transmissions and stored data from unauthorized access.",
        "Encryption",
        ["encryption", "unencrypted", "KMS", "TLS", "HTTPS"],
    ),
    "CC7.1": SOC2Control(
        "CC7.1",
        "System Operations — Vulnerability and Threat Detection",
        "Entity uses detection tools to identify and monitor vulnerabilities and threats.",
        "Monitoring",
        ["GuardDuty", "Security Hub", "Defender", "monitoring", "alert"],
    ),
    "CC7.2": SOC2Control(
        "CC7.2",
        "System Operations — Security Incident Monitoring",
        "Entity monitors system components for indicators of compromise and unauthorized changes.",
        "Monitoring",
        ["CloudTrail", "Activity Log", "audit log", "logging", "CloudWatch"],
    ),
    "CC7.3": SOC2Control(
        "CC7.3",
        "System Operations — Incident Response",
        "Entity evaluates security events to determine if they are security incidents.",
        "Incident Response",
        ["alert", "notification", "incident", "GuardDuty"],
    ),
    "CC8.1": SOC2Control(
        "CC8.1",
        "Change Management — Infrastructure Changes",
        "Entity authorizes, designs, develops, and implements changes to infrastructure.",
        "Change Management",
        ["Config", "configuration", "change management"],
    ),
    "A1.2": SOC2Control(
        "A1.2",
        "Availability — Backup and Recovery",
        "Entity authorizes, designs, develops, and implements changes to meet availability commitments.",
        "Availability",
        ["backup", "retention", "versioning", "deletion protection"],
    ),
    "PI1.1": SOC2Control(
        "PI1.1",
        "Processing Integrity — Complete and Accurate Processing",
        "Entity obtains or generates data and processes it completely, accurately, and timely.",
        "Data Integrity",
        ["log validation", "integrity", "checksum"],
    ),
    "C1.1": SOC2Control(
        "C1.1",
        "Confidentiality — Identification of Confidential Information",
        "Entity identifies and classifies confidential information.",
        "Confidentiality",
        ["public access", "public bucket", "sensitive", "confidential"],
    ),
    "P4.3": SOC2Control(
        "P4.3",
        "Privacy — Access to Personal Information",
        "Entity restricts access to personal information to authorized individuals.",
        "Privacy",
        ["public", "personal data", "employee", "customer"],
    ),
}


class SOC2Mapper:
    """Maps audit findings to SOC 2 Trust Services Criteria."""

    def __init__(self) -> None:
        self.controls = SOC2_CONTROLS

    def map_findings(self, result: AuditResult) -> Dict[str, Any]:
        """Map findings to SOC 2 criteria."""

        # Find which controls are impacted by findings
        impacted_controls: Dict[str, List[Dict]] = {}

        for finding in result.findings:
            # Direct mapping from finding.compliance["SOC2"]
            for cid in finding.compliance.get("SOC2", []):
                if cid not in impacted_controls:
                    impacted_controls[cid] = []
                impacted_controls[cid].append({
                    "check_id": finding.check_id,
                    "title":    finding.title,
                    "severity": finding.severity.value,
                })

            # Keyword-based mapping as fallback
            desc_lower = (finding.description + finding.title).lower()
            for cid, control in self.controls.items():
                if cid in impacted_controls:
                    continue  # Already mapped
                for keyword in control.applicable_findings_keywords:
                    if keyword.lower() in desc_lower:
                        if cid not in impacted_controls:
                            impacted_controls[cid] = []
                        impacted_controls[cid].append({
                            "check_id": finding.check_id,
                            "title":    finding.title,
                            "severity": finding.severity.value,
                        })
                        break

        # Build compliance report
        total   = len(self.controls)
        failed  = len(impacted_controls)
        passed  = total - failed
        score   = round((passed / total) * 100, 1) if total else 0.0

        # Group by category
        cat_summary: Dict[str, Dict] = {}
        for cid, ctrl in self.controls.items():
            cat = ctrl.category
            if cat not in cat_summary:
                cat_summary[cat] = {"total": 0, "impacted": 0}
            cat_summary[cat]["total"] += 1
            if cid in impacted_controls:
                cat_summary[cat]["impacted"] += 1

        return {
            "framework":         "SOC 2 Trust Services Criteria (Cloud)",
            "total_criteria":    total,
            "passed":            passed,
            "impacted":          failed,
            "compliance_score":  score,
            "impacted_criteria": list(impacted_controls.keys()),
            "by_category":       cat_summary,
            "criteria": {
                cid: {
                    "title":       ctrl.title,
                    "category":    ctrl.category,
                    "description": ctrl.description,
                    "status":      "IMPACTED" if cid in impacted_controls else "PASS",
                    "findings":    impacted_controls.get(cid, []),
                }
                for cid, ctrl in self.controls.items()
            },
        }
