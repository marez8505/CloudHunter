"""CloudHunter utilities — shared helpers, data structures, and display functions."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Severity / risk model
# ---------------------------------------------------------------------------

class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"

    @property
    def score(self) -> int:
        return {"CRITICAL": 10, "HIGH": 7, "MEDIUM": 4, "LOW": 2, "INFO": 1}[self.value]

    @property
    def color(self) -> str:
        return {
            "CRITICAL": "\033[91m",
            "HIGH":     "\033[33m",
            "MEDIUM":   "\033[93m",
            "LOW":      "\033[94m",
            "INFO":     "\033[37m",
        }[self.value]

RESET = "\033[0m"
BOLD  = "\033[1m"


# ---------------------------------------------------------------------------
# Finding dataclass
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    """A single security finding produced by a check."""

    check_id:     str
    title:        str
    severity:     Severity
    description:  str
    resource:     str
    provider:     str
    category:     str
    remediation:  str
    references:   List[str]                = field(default_factory=list)
    compliance:   Dict[str, List[str]]     = field(default_factory=dict)
    extra:        Dict[str, Any]           = field(default_factory=dict)
    risk_score:   int                      = 0
    exploitability: int                   = 0

    def __post_init__(self):
        if self.risk_score == 0:
            self.risk_score = self.severity.score

    def to_dict(self) -> Dict[str, Any]:
        return {
            "check_id":      self.check_id,
            "title":         self.title,
            "severity":      self.severity.value,
            "description":   self.description,
            "resource":      self.resource,
            "provider":      self.provider,
            "category":      self.category,
            "remediation":   self.remediation,
            "references":    self.references,
            "compliance":    self.compliance,
            "risk_score":    self.risk_score,
            "exploitability": self.exploitability,
            "extra":         self.extra,
        }


# ---------------------------------------------------------------------------
# AuditResult
# ---------------------------------------------------------------------------

@dataclass
class AuditResult:
    """Aggregated results of a full cloud audit."""

    provider:    str
    config_file: str
    timestamp:   str                = field(default_factory=lambda: datetime.utcnow().isoformat())
    findings:    List[Finding]      = field(default_factory=list)
    metadata:    Dict[str, Any]     = field(default_factory=dict)

    # ---------- helpers ----------

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def by_severity(self, severity: Severity) -> List[Finding]:
        return [f for f in self.findings if f.severity == severity]

    @property
    def critical(self) -> List[Finding]:
        return self.by_severity(Severity.CRITICAL)

    @property
    def high(self) -> List[Finding]:
        return self.by_severity(Severity.HIGH)

    @property
    def medium(self) -> List[Finding]:
        return self.by_severity(Severity.MEDIUM)

    @property
    def low(self) -> List[Finding]:
        return self.by_severity(Severity.LOW)

    @property
    def total_score(self) -> int:
        return sum(f.risk_score for f in self.findings)

    @property
    def security_grade(self) -> str:
        """Letter grade based on total risk score."""
        n = len(self.findings)
        crits = len(self.critical)
        highs = len(self.high)
        if crits >= 5 or (crits >= 2 and highs >= 5):
            return "F"
        if crits >= 2 or highs >= 8:
            return "D"
        if crits == 1 or highs >= 5:
            return "C"
        if highs >= 2 or len(self.medium) >= 8:
            return "B"
        return "A"

    def summary(self) -> Dict[str, Any]:
        counts = {s.value: len(self.by_severity(s)) for s in Severity}
        return {
            "provider":      self.provider,
            "config_file":   self.config_file,
            "timestamp":     self.timestamp,
            "total_findings": len(self.findings),
            "by_severity":   counts,
            "total_score":   self.total_score,
            "security_grade": self.security_grade,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            **self.summary(),
            "metadata": self.metadata,
            "findings": [f.to_dict() for f in self.findings],
        }


# ---------------------------------------------------------------------------
# JSON helpers
# ---------------------------------------------------------------------------

def load_config(path: str) -> Dict[str, Any]:
    """Load and return a cloud environment JSON config."""
    if not os.path.exists(path):
        raise FileNotFoundError(f"Config file not found: {path}")
    with open(path) as fh:
        return json.load(fh)


def save_results(results: Dict[str, Any], output_path: str) -> None:
    """Save audit results as JSON."""
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "w") as fh:
        json.dump(results, fh, indent=2, default=str)


# ---------------------------------------------------------------------------
# Console printing helpers
# ---------------------------------------------------------------------------

def print_banner() -> None:
    banner = r"""
   _____ _                 _ _   _             _
  / ____| |               | | | | |           | |
 | |    | | ___  _   _  __| | |_| |_   _ _ __ | |_ ___ _ __
 | |    | |/ _ \| | | |/ _` |  _  | | | | '_ \| __/ _ \ '__|
 | |____| | (_) | |_| | (_| | | | | |_| | | | | ||  __/ |
  \_____|_|\___/ \__,_|\__,_|_| |_|\__,_|_| |_|\__\___|_|

  Cloud Security Assessment & Misconfiguration Detection
  Author: Edward Marez  |  License: MIT
    """
    print(f"\033[96m{banner}{RESET}")


def print_finding(finding: Finding) -> None:
    color = finding.severity.color
    print(f"  {color}{BOLD}[{finding.severity.value}]{RESET} {finding.title}")
    print(f"           Resource : {finding.resource}")
    print(f"           {finding.description}")
    print(f"           Fix      : {finding.remediation}")
    print()


def print_summary_table(result: AuditResult) -> None:
    s = result.summary()
    grade = s["security_grade"]
    grade_colors = {"A": "\033[92m", "B": "\033[94m", "C": "\033[93m", "D": "\033[33m", "F": "\033[91m"}
    gc = grade_colors.get(grade, "")
    print(f"\n{BOLD}{'─'*60}{RESET}")
    print(f"  Provider    : {BOLD}{result.provider}{RESET}")
    print(f"  Config      : {result.config_file}")
    print(f"  Timestamp   : {result.timestamp}")
    print(f"  Grade       : {gc}{BOLD}{grade}{RESET}")
    print(f"  Risk Score  : {result.total_score}")
    print()
    print(f"  {'Severity':<12} {'Count':>6}")
    print(f"  {'─'*20}")
    for sev in Severity:
        count = len(result.by_severity(sev))
        if count:
            print(f"  {sev.color}{sev.value:<12}{RESET} {count:>6}")
    print(f"  {'─'*20}")
    print(f"  {'TOTAL':<12} {len(result.findings):>6}")
    print(f"{BOLD}{'─'*60}{RESET}\n")
