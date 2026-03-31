"""CloudHunter CLI — main entry point.

Usage:
  python -m cloudhunter <command> [options]

Commands:
  audit         Run full security audit on a cloud config
  iam           Run IAM-only analysis
  storage       Run storage security analysis
  network       Run network security analysis
  compute       Run compute security analysis
  logging       Run logging/monitoring analysis
  attack-paths  Identify attack paths and privilege escalation chains
  compliance    Map findings to a compliance framework (cis|soc2|nist)
  compare       Compare two cloud configs (misconfigured vs secure)
  report        Generate HTML report from saved audit results
  demo          Run full audit demo on all simulated environments
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from cloudhunter.utils import (
    AuditResult,
    Finding,
    Severity,
    load_config,
    print_banner,
    print_finding,
    print_summary_table,
    save_results,
    BOLD,
    RESET,
)
from cloudhunter.providers.aws_auditor   import AWSAuditor
from cloudhunter.providers.azure_auditor import AzureAuditor
from cloudhunter.providers.gcp_auditor   import GCPAuditor
from cloudhunter.analyzers.iam_analyzer       import IAMAnalyzer
from cloudhunter.analyzers.storage_analyzer   import StorageAnalyzer
from cloudhunter.analyzers.network_analyzer   import NetworkAnalyzer
from cloudhunter.analyzers.compute_analyzer   import ComputeAnalyzer
from cloudhunter.analyzers.logging_analyzer   import LoggingAnalyzer
from cloudhunter.analyzers.encryption_analyzer import EncryptionAnalyzer
from cloudhunter.attack_paths.path_finder        import AttackPathFinder
from cloudhunter.attack_paths.privilege_escalation import PrivilegeEscalationAnalyzer
from cloudhunter.compliance.cis_cloud   import CISCloudMapper
from cloudhunter.compliance.soc2_mapper import SOC2Mapper
from cloudhunter.compliance.nist_cloud  import NISTCloudMapper
from cloudhunter.report_generator import ReportGenerator


# ---------------------------------------------------------------------------
# Provider detection
# ---------------------------------------------------------------------------

PROVIDER_MAP = {
    "aws":   AWSAuditor,
    "azure": AzureAuditor,
    "gcp":   GCPAuditor,
}


def _detect_provider(config: Dict[str, Any], hint: Optional[str] = None) -> str:
    if hint:
        return hint.lower()
    p = config.get("provider", "").lower()
    if "aws" in p:   return "aws"
    if "azure" in p: return "azure"
    if "gcp" in p:   return "gcp"
    return "aws"


def _get_auditor(config: Dict[str, Any], provider: str, config_file: str):
    cls = PROVIDER_MAP.get(provider)
    if not cls:
        print(f"[ERROR] Unknown provider: {provider}", file=sys.stderr)
        sys.exit(1)
    return cls(config, config_file)


# ---------------------------------------------------------------------------
# Command implementations
# ---------------------------------------------------------------------------

def cmd_audit(args: argparse.Namespace) -> int:
    """Run a full security audit."""
    config      = load_config(args.config)
    provider    = _detect_provider(config, args.provider)
    auditor     = _get_auditor(config, provider, args.config)

    print(f"\n{BOLD}Running full audit on {provider.upper()} — {args.config}{RESET}\n")
    result = auditor.audit()

    # Print findings
    for finding in sorted(result.findings, key=lambda f: -f.severity.score):
        print_finding(finding)

    print_summary_table(result)

    # Save results
    if args.output:
        save_results(result.to_dict(), args.output)
        print(f"Results saved to: {args.output}\n")

    return 0


def cmd_iam(args: argparse.Namespace) -> int:
    """Run IAM analysis only."""
    config   = load_config(args.config)
    provider = _detect_provider(config, getattr(args, "provider", None))

    print(f"\n{BOLD}IAM Analysis — {provider.upper()} — {args.config}{RESET}\n")
    analyzer = IAMAnalyzer(config, provider.upper())
    findings = analyzer.analyze()

    if not findings:
        print("  No IAM findings.\n")
        return 0

    for f in sorted(findings, key=lambda x: -x.severity.score):
        print_finding(f)

    print(f"  Total IAM findings: {len(findings)}\n")
    return 0


def cmd_storage(args: argparse.Namespace) -> int:
    """Run storage security analysis only."""
    config   = load_config(args.config)
    provider = _detect_provider(config, getattr(args, "provider", None))

    print(f"\n{BOLD}Storage Security Analysis — {provider.upper()} — {args.config}{RESET}\n")
    analyzer = StorageAnalyzer(config, provider.upper())
    findings = analyzer.analyze()

    if not findings:
        print("  No storage findings.\n")
        return 0

    for f in sorted(findings, key=lambda x: -x.severity.score):
        print_finding(f)

    print(f"  Total storage findings: {len(findings)}\n")
    return 0


def cmd_network(args: argparse.Namespace) -> int:
    """Run network security analysis only."""
    config   = load_config(args.config)
    provider = _detect_provider(config, getattr(args, "provider", None))

    print(f"\n{BOLD}Network Security Analysis — {provider.upper()} — {args.config}{RESET}\n")
    analyzer = NetworkAnalyzer(config, provider.upper())
    findings = analyzer.analyze()

    if not findings:
        print("  No network findings.\n")
        return 0

    for f in sorted(findings, key=lambda x: -x.severity.score):
        print_finding(f)

    print(f"  Total network findings: {len(findings)}\n")
    return 0


def cmd_compute(args: argparse.Namespace) -> int:
    """Run compute security analysis only."""
    config   = load_config(args.config)
    provider = _detect_provider(config, getattr(args, "provider", None))

    print(f"\n{BOLD}Compute Security Analysis — {provider.upper()} — {args.config}{RESET}\n")
    analyzer = ComputeAnalyzer(config, provider.upper())
    findings = analyzer.analyze()

    if not findings:
        print("  No compute findings.\n")
        return 0

    for f in sorted(findings, key=lambda x: -x.severity.score):
        print_finding(f)

    print(f"  Total compute findings: {len(findings)}\n")
    return 0


def cmd_attack_paths(args: argparse.Namespace) -> int:
    """Identify attack paths and privilege escalation chains."""
    config   = load_config(args.config)
    provider = _detect_provider(config, getattr(args, "provider", None))

    print(f"\n{BOLD}Attack Path Analysis — {provider.upper()} — {args.config}{RESET}\n")

    # Privilege escalation
    pe_analyzer = PrivilegeEscalationAnalyzer(config, provider.upper())
    pe_paths    = pe_analyzer.find_paths()

    # Attack chain paths
    path_finder = AttackPathFinder(config, provider.upper())
    attack_paths = path_finder.find_paths()

    all_paths = pe_paths + attack_paths
    if not all_paths:
        print("  No attack paths identified.\n")
        return 0

    print(f"  Found {len(all_paths)} attack path(s):\n")
    for idx, path in enumerate(all_paths, 1):
        sev_color = Severity(path.severity.value if hasattr(path, 'severity') else path.get('severity', 'HIGH'))
        p_dict = path.to_dict()
        print(f"  [{idx}] {BOLD}{p_dict['title']}{RESET}")
        print(f"       Severity : {sev_color.color}{sev_color.value}{RESET}")
        print(f"       Objective: {p_dict.get('objective', p_dict.get('technique', ''))}")
        print()
        print(f"       Steps:")
        for step in p_dict.get("steps", p_dict.get("nodes", [])):
            if isinstance(step, str):
                print(f"         → {step}")
            elif isinstance(step, dict):
                print(f"         [{step.get('step','?')}] {step.get('action','')} — {step.get('technique','')}")
        print()
        print(f"       Mitigations:")
        for m in p_dict.get("mitigations", []):
            print(f"         ✓ {m}")
        print(f"\n  {'─'*60}")

    if args.output:
        data = [p.to_dict() for p in all_paths]
        save_results({"attack_paths": data}, args.output)
        print(f"\n  Results saved to: {args.output}")

    return 0


def cmd_compliance(args: argparse.Namespace) -> int:
    """Map findings to compliance framework."""
    config   = load_config(args.config)
    provider = _detect_provider(config, getattr(args, "provider", None))
    framework = args.framework.lower()

    # First run a full audit
    auditor = _get_auditor(config, provider, args.config)
    result  = auditor.audit()

    print(f"\n{BOLD}Compliance Mapping — {framework.upper()} — {provider.upper()}{RESET}\n")

    if framework == "cis":
        mapper      = CISCloudMapper(provider.upper())
        cis_result  = mapper.map_findings(result)
        score       = cis_result["compliance_score"]
        color       = "\033[92m" if score >= 80 else "\033[93m" if score >= 60 else "\033[91m"
        print(f"  Framework : {cis_result['framework']}")
        print(f"  Score     : {color}{score:.1f}%{RESET}")
        print(f"  Passed    : {cis_result['passed']} / {cis_result['total_controls']}")
        print(f"  Level 1   : {cis_result['level1_score']:.1f}%")
        print()
        print(f"  Failed Controls:")
        for cid in cis_result["failed_controls"]:
            ctrl = cis_result["controls"][cid]
            print(f"    [L{ctrl['level']}] {cid}: {ctrl['title']}")

        if args.output:
            save_results(cis_result, args.output)

    elif framework == "soc2":
        mapper      = SOC2Mapper()
        soc2_result = mapper.map_findings(result)
        score       = soc2_result["compliance_score"]
        color       = "\033[92m" if score >= 80 else "\033[93m" if score >= 60 else "\033[91m"
        print(f"  Framework : {soc2_result['framework']}")
        print(f"  Score     : {color}{score:.1f}%{RESET}")
        print(f"  Passed    : {soc2_result['passed']} / {soc2_result['total_criteria']}")
        print()
        print(f"  Impacted Criteria: {', '.join(soc2_result['impacted_criteria'])}")

        if args.output:
            save_results(soc2_result, args.output)

    elif framework == "nist":
        mapper      = NISTCloudMapper()
        nist_result = mapper.map_findings(result)
        score       = nist_result["overall_score"]
        color       = "\033[92m" if score >= 80 else "\033[93m" if score >= 60 else "\033[91m"
        print(f"  Framework : {nist_result['framework']}")
        print(f"  Score     : {color}{score:.1f}%{RESET}")
        print(f"  FedRAMP Low  : {nist_result['fedramp_low_score']:.1f}%")
        print(f"  FedRAMP Mod  : {nist_result['fedramp_moderate_score']:.1f}%")
        print(f"  FedRAMP High : {nist_result['fedramp_high_score']:.1f}%")
        print()
        print(f"  Impacted Controls: {', '.join(nist_result['impacted_controls'])}")

        if args.output:
            save_results(nist_result, args.output)

    else:
        print(f"  [ERROR] Unknown framework: {framework}. Use: cis, soc2, nist", file=sys.stderr)
        return 1

    print()
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    """Compare two cloud configs."""
    config_paths = [c.strip() for c in args.configs.split(",")]
    if len(config_paths) < 2:
        print("[ERROR] Provide at least two config files separated by comma.", file=sys.stderr)
        return 1

    results = []
    for path in config_paths:
        config   = load_config(path)
        provider = _detect_provider(config)
        auditor  = _get_auditor(config, provider, path)
        result   = auditor.audit()
        results.append(result)

    print(f"\n{BOLD}Security Posture Comparison{RESET}\n")
    print(f"  {'Config':<45} {'Grade':>6} {'Critical':>9} {'High':>6} {'Total':>7} {'Score':>7}")
    print(f"  {'─'*80}")
    for r in results:
        g  = r.security_grade
        gc = _grade_color_ansi(g)
        print(f"  {r.config_file:<45} {gc}{g}{RESET}{'':>5} "
              f"{len(r.critical):>9} {len(r.high):>6} {len(r.findings):>7} {r.total_score:>7}")

    best    = min(results, key=lambda x: x.total_score)
    worst   = max(results, key=lambda x: x.total_score)
    improve = worst.total_score - best.total_score

    print(f"\n  Score improvement from '{worst.config_file}' → '{best.config_file}': {improve} points")
    print(f"  Critical findings reduced: {len(worst.critical)} → {len(best.critical)}")

    if args.output:
        comparison_data = {
            "configs": [r.to_dict() for r in results],
            "summary": {
                "most_secure":   best.config_file,
                "least_secure":  worst.config_file,
                "score_delta":   improve,
            }
        }
        save_results(comparison_data, args.output)
        print(f"\n  Results saved to: {args.output}")

    print()
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    """Generate HTML report from saved JSON results."""
    with open(args.input) as fh:
        data = json.load(fh)

    # Support single result or list
    if isinstance(data, list):
        results_data = data
    elif "findings" in data:
        results_data = [data]
    else:
        results_data = [data]

    generator = ReportGenerator(os.path.dirname(args.output) or ".")
    out_file  = os.path.basename(args.output)
    path      = generator.generate_html(
        results    = results_data,
        output_file = out_file,
    )
    print(f"\nHTML report generated: {path}\n")
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    """Run full audit demo on all simulated environments."""
    print_banner()
    print(f"{BOLD}CloudHunter Demo — Full Multi-Cloud Assessment{RESET}\n")
    print("  Auditing 3 cloud environments (AWS, Azure, GCP) + secure AWS baseline...\n")

    # Locate config files relative to this script or cwd
    base    = _find_configs_dir()
    configs = {
        "aws":         os.path.join(base, "aws_environment.json"),
        "azure":       os.path.join(base, "azure_environment.json"),
        "gcp":         os.path.join(base, "gcp_environment.json"),
        "secure_aws":  os.path.join(base, "secure_aws.json"),
    }

    all_results: List[AuditResult] = []
    all_attack_paths = []

    for label, config_path in configs.items():
        if not os.path.exists(config_path):
            print(f"  [WARN] Config not found: {config_path}")
            continue

        config      = load_config(config_path)
        provider    = _detect_provider(config)
        auditor     = _get_auditor(config, provider, config_path)

        print(f"  Auditing {provider.upper()} ({label})...")
        result = auditor.audit()
        all_results.append(result)

        # Print brief summary
        grade = result.security_grade
        gc    = _grade_color_ansi(grade)
        print(f"    Grade: {gc}{grade}{RESET}  |  "
              f"Critical: {len(result.critical)}  |  "
              f"High: {len(result.high)}  |  "
              f"Total: {len(result.findings)}\n")

        # Attack paths for AWS (main demo)
        if provider == "aws" and label != "secure_aws":
            pf   = AttackPathFinder(config, "AWS")
            pe   = PrivilegeEscalationAnalyzer(config, "AWS")
            all_attack_paths = pf.find_paths() + pe.find_paths()

    # Build compliance for main AWS environment
    aws_result = next((r for r in all_results if r.provider == "AWS" and "aws_environment" in r.config_file), None)
    compliance_data = {}
    if aws_result:
        compliance_data = {
            "CIS AWS":   CISCloudMapper("AWS").map_findings(aws_result),
            "SOC 2":     SOC2Mapper().map_findings(aws_result),
            "NIST":      NISTCloudMapper().map_findings(aws_result),
        }

    # Comparison data
    misconfig = next((r for r in all_results if "aws_environment" in r.config_file), None)
    secure    = next((r for r in all_results if "secure_aws" in r.config_file), None)
    comparison = None
    if misconfig and secure:
        comparison = {
            "config1": {
                "label": "aws_environment (misconfigured)",
                "grade": misconfig.security_grade,
                "total_findings": len(misconfig.findings),
                "critical": len(misconfig.critical),
                "high":     len(misconfig.high),
                "risk_score": misconfig.total_score,
            },
            "config2": {
                "label": "secure_aws (baseline)",
                "grade": secure.security_grade,
                "total_findings": len(secure.findings),
                "critical": len(secure.critical),
                "high":     len(secure.high),
                "risk_score": secure.total_score,
            },
            "categories": {},
        }

    # Generate HTML report
    output_dir  = getattr(args, "output_dir", ".")
    report_file = "cloudhunter_demo_report.html"
    generator   = ReportGenerator(output_dir)
    html_path   = generator.generate_html(
        results      = [r.to_dict() for r in all_results],
        attack_paths = [p.to_dict() for p in all_attack_paths],
        compliance   = compliance_data,
        comparison   = comparison,
        output_file  = report_file,
    )

    # Save JSON results
    json_path = os.path.join(output_dir, "cloudhunter_demo_results.json")
    save_results({
        "results":      [r.to_dict() for r in all_results],
        "attack_paths": [p.to_dict() for p in all_attack_paths],
        "compliance":   compliance_data,
    }, json_path)

    print(f"\n{BOLD}Demo Complete!{RESET}")
    print(f"  HTML Report   : {html_path}")
    print(f"  JSON Results  : {json_path}")
    print()
    print(f"  Summary:")
    total_crit = sum(len(r.critical) for r in all_results)
    total_find = sum(len(r.findings) for r in all_results)
    print(f"    Total findings    : {total_find}")
    print(f"    Critical findings : {total_crit}")
    print(f"    Attack paths      : {len(all_attack_paths)}")
    print()
    return 0


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _find_configs_dir() -> str:
    """Find the configs directory relative to current working directory or module."""
    candidates = [
        os.path.join(os.getcwd(), "cloudhunter", "configs"),
        os.path.join(os.path.dirname(__file__), "configs"),
        "cloudhunter/configs",
        "configs",
    ]
    for c in candidates:
        if os.path.isdir(c):
            return c
    return "cloudhunter/configs"


def _grade_color_ansi(grade: str) -> str:
    return {"A": "\033[92m", "B": "\033[94m", "C": "\033[93m", "D": "\033[33m", "F": "\033[91m"}.get(grade, "")


# ---------------------------------------------------------------------------
# CLI parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m cloudhunter",
        description="CloudHunter — Cloud Security Assessment & Misconfiguration Detection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--version", action="version", version="CloudHunter 1.0.0")

    sub = parser.add_subparsers(dest="command", required=True)

    # audit
    p_audit = sub.add_parser("audit", help="Full security audit")
    p_audit.add_argument("--config",   required=True, help="Path to cloud environment JSON config")
    p_audit.add_argument("--provider", choices=["aws","azure","gcp"], help="Cloud provider (auto-detected if omitted)")
    p_audit.add_argument("--output",   help="Save results to JSON file")

    # iam
    p_iam = sub.add_parser("iam", help="IAM analysis only")
    p_iam.add_argument("--config",   required=True)
    p_iam.add_argument("--provider", choices=["aws","azure","gcp"])
    p_iam.add_argument("--output")

    # storage
    p_stor = sub.add_parser("storage", help="Storage security analysis")
    p_stor.add_argument("--config",   required=True)
    p_stor.add_argument("--provider", choices=["aws","azure","gcp"])

    # network
    p_net = sub.add_parser("network", help="Network security analysis")
    p_net.add_argument("--config",   required=True)
    p_net.add_argument("--provider", choices=["aws","azure","gcp"])

    # compute
    p_comp = sub.add_parser("compute", help="Compute security analysis")
    p_comp.add_argument("--config",   required=True)
    p_comp.add_argument("--provider", choices=["aws","azure","gcp"])

    # attack-paths
    p_ap = sub.add_parser("attack-paths", help="Identify attack paths")
    p_ap.add_argument("--config",   required=True)
    p_ap.add_argument("--provider", choices=["aws","azure","gcp"])
    p_ap.add_argument("--output")

    # compliance
    p_cmp = sub.add_parser("compliance", help="Compliance framework mapping")
    p_cmp.add_argument("--config",    required=True)
    p_cmp.add_argument("--provider",  choices=["aws","azure","gcp"])
    p_cmp.add_argument("--framework", choices=["cis","soc2","nist"], default="cis")
    p_cmp.add_argument("--output")

    # compare
    p_cmp2 = sub.add_parser("compare", help="Compare two cloud configurations")
    p_cmp2.add_argument("--configs", required=True, help="Comma-separated config paths")
    p_cmp2.add_argument("--output")

    # report
    p_rep = sub.add_parser("report", help="Generate HTML report from JSON results")
    p_rep.add_argument("--input",  required=True, help="Input JSON results file")
    p_rep.add_argument("--output", default="cloudhunter_report.html", help="Output HTML file")
    p_rep.add_argument("--format", choices=["html"], default="html")

    # demo
    p_demo = sub.add_parser("demo", help="Run full multi-cloud demo")
    p_demo.add_argument("--output-dir", default=".", help="Directory for output files")

    return parser


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

COMMAND_MAP = {
    "audit":        cmd_audit,
    "iam":          cmd_iam,
    "storage":      cmd_storage,
    "network":      cmd_network,
    "compute":      cmd_compute,
    "attack-paths": cmd_attack_paths,
    "compliance":   cmd_compliance,
    "compare":      cmd_compare,
    "report":       cmd_report,
    "demo":         cmd_demo,
}


def main(argv=None) -> int:
    parser = build_parser()
    args   = parser.parse_args(argv)

    if args.command != "demo":
        print_banner()

    handler = COMMAND_MAP.get(args.command)
    if not handler:
        parser.print_help()
        return 1

    try:
        return handler(args)
    except FileNotFoundError as e:
        print(f"\n[ERROR] {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[Interrupted]", file=sys.stderr)
        return 130
    except Exception as e:
        print(f"\n[ERROR] {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
