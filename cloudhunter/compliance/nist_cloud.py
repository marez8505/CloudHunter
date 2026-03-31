"""NIST SP 800-53 Cloud Controls compliance mapping.

Maps CloudHunter findings to NIST 800-53 Rev 5 controls applicable to
cloud environments (FedRAMP baseline).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List

from cloudhunter.utils import AuditResult


@dataclass
class NISTControl:
    """A NIST 800-53 control."""
    control_id:   str
    family:       str
    title:        str
    description:  str
    fedramp_low:  bool
    fedramp_mod:  bool
    fedramp_high: bool


NIST_CONTROLS: Dict[str, NISTControl] = {
    # AC - Access Control
    "AC-2":  NISTControl("AC-2",  "Access Control",    "Account Management",
                         "Manages information system accounts including establishing, activating, modifying, reviewing.",
                         True, True, True),
    "AC-3":  NISTControl("AC-3",  "Access Control",    "Access Enforcement",
                         "Enforces approved authorizations for logical access.",
                         True, True, True),
    "AC-6":  NISTControl("AC-6",  "Access Control",    "Least Privilege",
                         "Employs the concept of least privilege for access to resources.",
                         False, True, True),
    "AC-17": NISTControl("AC-17", "Access Control",    "Remote Access",
                         "Establishes usage restrictions and configuration requirements for remote access.",
                         True, True, True),
    # AU - Audit and Accountability
    "AU-2":  NISTControl("AU-2",  "Audit & Accountability", "Audit Events",
                         "Identifies events to be audited across the system.",
                         True, True, True),
    "AU-6":  NISTControl("AU-6",  "Audit & Accountability", "Audit Review and Reporting",
                         "Reviews and analyzes system audit records for indications of inappropriate activity.",
                         True, True, True),
    "AU-9":  NISTControl("AU-9",  "Audit & Accountability", "Protection of Audit Information",
                         "Protects audit information and tools from unauthorized access, modification, and deletion.",
                         True, True, True),
    "AU-11": NISTControl("AU-11", "Audit & Accountability", "Audit Record Retention",
                         "Retains audit records for 3 years to support investigations.",
                         False, True, True),
    "AU-12": NISTControl("AU-12", "Audit & Accountability", "Audit Record Generation",
                         "Provides audit record generation capability for auditable events.",
                         True, True, True),
    # CP - Contingency Planning
    "CP-9":  NISTControl("CP-9",  "Contingency Planning", "Information System Backup",
                         "Conducts backups of information system documentation and user-level information.",
                         True, True, True),
    # IA - Identification and Authentication
    "IA-2":  NISTControl("IA-2",  "Identification & Auth", "Identification and Authentication (Organizational Users)",
                         "Uniquely identifies and authenticates organizational users including multi-factor auth.",
                         True, True, True),
    "IA-5":  NISTControl("IA-5",  "Identification & Auth", "Authenticator Management",
                         "Manages information system authenticators including password policies, key rotation.",
                         True, True, True),
    # SC - System and Communications Protection
    "SC-7":  NISTControl("SC-7",  "System & Comm Protection", "Boundary Protection",
                         "Monitors and controls communications at the external boundary and key internal boundaries.",
                         True, True, True),
    "SC-8":  NISTControl("SC-8",  "System & Comm Protection", "Transmission Confidentiality and Integrity",
                         "Implements cryptographic mechanisms to prevent unauthorized disclosure during transmission.",
                         False, True, True),
    "SC-12": NISTControl("SC-12", "System & Comm Protection", "Cryptographic Key Establishment and Management",
                         "Establishes and manages cryptographic keys for required cryptography.",
                         True, True, True),
    "SC-20": NISTControl("SC-20", "System & Comm Protection", "Secure Name/Address Resolution Service",
                         "Provides additional data origin authentication and integrity verification artifacts.",
                         False, True, True),
    "SC-28": NISTControl("SC-28", "System & Comm Protection", "Protection of Information at Rest",
                         "Protects the confidentiality and integrity of information at rest.",
                         False, True, True),
    # SI - System and Information Integrity
    "SI-4":  NISTControl("SI-4",  "System & Info Integrity", "System Monitoring",
                         "Monitors the system to detect attacks and unauthorized connections.",
                         True, True, True),
    "SI-7":  NISTControl("SI-7",  "System & Info Integrity", "Software, Firmware, and Information Integrity",
                         "Employs integrity verification tools to detect unauthorized changes.",
                         False, True, True),
    "SI-10": NISTControl("SI-10", "System & Info Integrity", "Information Input Validation",
                         "Checks validity of information inputs before processing.",
                         False, False, True),
    # CM - Configuration Management
    "CM-2":  NISTControl("CM-2",  "Configuration Mgmt", "Baseline Configuration",
                         "Develops and maintains baseline configurations of the information system.",
                         True, True, True),
    "CM-6":  NISTControl("CM-6",  "Configuration Mgmt", "Configuration Settings",
                         "Establishes and documents configuration settings for deployed technology products.",
                         True, True, True),
    # IR - Incident Response
    "IR-4":  NISTControl("IR-4",  "Incident Response", "Incident Handling",
                         "Implements incident handling capability including preparation, detection, analysis.",
                         True, True, True),
}


class NISTCloudMapper:
    """Maps audit findings to NIST 800-53 Rev 5 controls."""

    def __init__(self) -> None:
        self.controls = NIST_CONTROLS

    def map_findings(self, result: AuditResult) -> Dict[str, Any]:
        """Map findings to NIST 800-53 controls and compute FedRAMP scores."""

        # Collect impacted controls
        impacted: Dict[str, List[Dict]] = {}

        for finding in result.findings:
            for cid in finding.compliance.get("NIST_800_53", []):
                if cid not in impacted:
                    impacted[cid] = []
                impacted[cid].append({
                    "check_id": finding.check_id,
                    "title":    finding.title,
                    "severity": finding.severity.value,
                })

        # Compute scores per FedRAMP baseline
        total = len(self.controls)
        n_imp = len(impacted)
        n_pass = total - n_imp

        # FedRAMP baselines
        low_controls  = [c for c in self.controls.values() if c.fedramp_low]
        mod_controls  = [c for c in self.controls.values() if c.fedramp_mod]
        high_controls = [c for c in self.controls.values() if c.fedramp_high]

        def baseline_score(baseline_ctrls) -> float:
            if not baseline_ctrls:
                return 100.0
            failed = sum(1 for c in baseline_ctrls if c.control_id in impacted)
            return round(((len(baseline_ctrls) - failed) / len(baseline_ctrls)) * 100, 1)

        # Group by family
        family_summary: Dict[str, Dict] = {}
        for cid, ctrl in self.controls.items():
            fam = ctrl.family
            if fam not in family_summary:
                family_summary[fam] = {"total": 0, "impacted": 0, "controls": []}
            family_summary[fam]["total"] += 1
            family_summary[fam]["controls"].append(cid)
            if cid in impacted:
                family_summary[fam]["impacted"] += 1

        return {
            "framework":            "NIST SP 800-53 Rev 5 (Cloud Controls)",
            "total_controls":       total,
            "passed":               n_pass,
            "impacted":             n_imp,
            "overall_score":        round((n_pass / total) * 100, 1) if total else 0.0,
            "fedramp_low_score":    baseline_score(low_controls),
            "fedramp_moderate_score": baseline_score(mod_controls),
            "fedramp_high_score":   baseline_score(high_controls),
            "impacted_controls":    list(impacted.keys()),
            "by_family":            family_summary,
            "controls": {
                cid: {
                    "title":       ctrl.title,
                    "family":      ctrl.family,
                    "description": ctrl.description,
                    "fedramp_baselines": {
                        "low":  ctrl.fedramp_low,
                        "mod":  ctrl.fedramp_mod,
                        "high": ctrl.fedramp_high,
                    },
                    "status":      "IMPACTED" if cid in impacted else "PASS",
                    "findings":    impacted.get(cid, []),
                }
                for cid, ctrl in self.controls.items()
            },
        }
