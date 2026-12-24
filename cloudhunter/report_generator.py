"""CloudHunter report generator — produces executive and technical HTML reports."""

from __future__ import annotations

import json
import os
from datetime import datetime
from html import escape
from typing import Any, Dict, List, Optional

from cloudhunter.utils import AuditResult, Finding, Severity


def _escape_html(value: Any) -> str:
    """Escape untrusted report data before inserting it into HTML."""
    return escape(str(value), quote=True)


def _severity_color(severity: str) -> str:
    return {
        "CRITICAL": "#dc2626",
        "HIGH":     "#ea580c",
        "MEDIUM":   "#d97706",
        "LOW":      "#2563eb",
        "INFO":     "#6b7280",
    }.get(severity, "#6b7280")


def _severity_badge(severity: str) -> str:
    color = _severity_color(severity)
    return f'<span style="background:{color};color:#fff;padding:2px 8px;border-radius:4px;font-size:0.78rem;font-weight:600">{_escape_html(severity)}</span>'


def _grade_color(grade: str) -> str:
    return {"A": "#16a34a", "B": "#2563eb", "C": "#d97706", "D": "#ea580c", "F": "#dc2626"}.get(grade, "#6b7280")


class ReportGenerator:
    """Generates HTML reports from audit results."""

    def __init__(self, output_dir: str = ".") -> None:
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def generate_html(
        self,
        results: List[Dict[str, Any]],
        attack_paths: Optional[List[Dict[str, Any]]] = None,
        compliance: Optional[Dict[str, Any]] = None,
        comparison: Optional[Dict[str, Any]] = None,
        output_file: str = "cloudhunter_report.html",
    ) -> str:
        """Generate a full HTML security report."""
        path = os.path.join(self.output_dir, output_file)
        html = self._build_html(results, attack_paths or [], compliance or {}, comparison)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(html)
        return path

    # ------------------------------------------------------------------
    # HTML construction
    # ------------------------------------------------------------------

    def _build_html(
        self,
        results: List[Dict[str, Any]],
        attack_paths: List[Dict[str, Any]],
        compliance: Dict[str, Any],
        comparison: Optional[Dict[str, Any]],
    ) -> str:
        now = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
        total_findings = sum(r.get("total_findings", 0) for r in results)
        total_critical = sum(r.get("by_severity", {}).get("CRITICAL", 0) for r in results)
        total_high     = sum(r.get("by_severity", {}).get("HIGH", 0) for r in results)

        sections = [
            self._html_head(),
            self._html_header(now),
            self._html_executive_summary(results, total_findings, total_critical, total_high),
            self._html_findings_by_provider(results),
            self._html_attack_paths(attack_paths),
        ]

        if compliance:
            sections.append(self._html_compliance(compliance))

        if comparison:
            sections.append(self._html_comparison(comparison))

        sections.append(self._html_footer())

        return "\n".join(sections)

    def _html_head(self) -> str:
        return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'none'; img-src data:"/>
<title>CloudHunter Security Assessment Report</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
         background: #0f172a; color: #e2e8f0; line-height: 1.6; }
  .container { max-width: 1200px; margin: 0 auto; padding: 2rem; }
  /* Header */
  .report-header { background: linear-gradient(135deg, #0f172a 0%, #1e3a5f 100%);
                   border-bottom: 2px solid #0ea5e9; padding: 3rem 2rem; text-align: center; }
  .report-header h1 { font-size: 2.5rem; font-weight: 800; color: #0ea5e9;
                      letter-spacing: -0.03em; margin-bottom: 0.5rem; }
  .report-header .subtitle { color: #94a3b8; font-size: 1.1rem; }
  .report-header .meta { color: #64748b; font-size: 0.85rem; margin-top: 1rem; }
  /* Sections */
  .section { background: #1e293b; border-radius: 12px; padding: 2rem; margin: 2rem 0;
             border: 1px solid #334155; }
  .section h2 { font-size: 1.4rem; color: #e2e8f0; margin-bottom: 1.5rem;
                border-left: 4px solid #0ea5e9; padding-left: 1rem; }
  .section h3 { font-size: 1.1rem; color: #cbd5e1; margin: 1.5rem 0 1rem; }
  /* Stats grid */
  .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
                gap: 1rem; margin-bottom: 2rem; }
  .stat-card { background: #0f172a; border-radius: 8px; padding: 1.25rem;
               border: 1px solid #334155; text-align: center; }
  .stat-card .value { font-size: 2.2rem; font-weight: 800; margin-bottom: 0.25rem; }
  .stat-card .label { font-size: 0.8rem; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.05em; }
  /* Grade */
  .grade-badge { width: 80px; height: 80px; border-radius: 50%; display: inline-flex;
                 align-items: center; justify-content: center; font-size: 2.5rem; font-weight: 900;
                 margin: 0.5rem; }
  /* Provider cards */
  .provider-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 1.5rem; }
  .provider-card { background: #0f172a; border-radius: 8px; padding: 1.5rem;
                   border: 1px solid #334155; }
  .provider-card h3 { color: #0ea5e9; margin-bottom: 1rem; font-size: 1rem; }
  /* Severity bar */
  .sev-row { display: flex; align-items: center; gap: 0.5rem; margin: 0.4rem 0; }
  .sev-bar-bg { flex: 1; background: #1e293b; border-radius: 4px; height: 8px; overflow: hidden; }
  .sev-bar { height: 100%; border-radius: 4px; }
  .sev-count { min-width: 28px; text-align: right; font-size: 0.85rem; font-weight: 600; }
  /* Findings table */
  .findings-table { width: 100%; border-collapse: collapse; margin-top: 1rem; font-size: 0.88rem; }
  .findings-table th { background: #0f172a; color: #64748b; text-transform: uppercase;
                       font-size: 0.72rem; letter-spacing: 0.05em; padding: 0.6rem 0.75rem;
                       text-align: left; border-bottom: 1px solid #334155; }
  .findings-table td { padding: 0.7rem 0.75rem; border-bottom: 1px solid #1e293b; vertical-align: top; }
  .findings-table tr:hover td { background: #1e293b; }
  /* Attack paths */
  .attack-path { background: #0f172a; border-radius: 8px; padding: 1.5rem; margin: 1rem 0;
                 border-left: 4px solid; }
  .attack-path h4 { color: #e2e8f0; margin-bottom: 0.75rem; }
  .path-step { display: flex; gap: 1rem; margin: 0.5rem 0; font-size: 0.87rem; }
  .step-num { background: #0ea5e9; color: #0f172a; min-width: 24px; height: 24px;
              border-radius: 50%; display: flex; align-items: center; justify-content: center;
              font-weight: 700; font-size: 0.75rem; flex-shrink: 0; }
  /* Compliance */
  .compliance-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; }
  .compliance-card { background: #0f172a; border-radius: 8px; padding: 1.25rem;
                     border: 1px solid #334155; text-align: center; }
  .compliance-score { font-size: 2rem; font-weight: 800; margin-bottom: 0.25rem; }
  .progress-bar { background: #1e293b; border-radius: 4px; height: 10px; overflow: hidden; margin-top: 0.5rem; }
  .progress-fill { height: 100%; border-radius: 4px; background: #0ea5e9; }
  /* Comparison table */
  .cmp-table { width: 100%; border-collapse: collapse; }
  .cmp-table th, .cmp-table td { padding: 0.7rem 1rem; border-bottom: 1px solid #334155; text-align: center; }
  .cmp-table th { background: #0f172a; color: #64748b; font-size: 0.8rem; text-transform: uppercase; }
  .cmp-table td:first-child { text-align: left; color: #94a3b8; }
  .pass { color: #4ade80; }
  .fail { color: #f87171; }
  /* Footer */
  .footer { text-align: center; padding: 2rem; color: #475569; font-size: 0.85rem; }
</style>
</head>
<body>"""

    def _html_header(self, timestamp: str) -> str:
        return f"""
<div class="report-header">
  <h1>&#9729; CloudHunter</h1>
  <div class="subtitle">Cloud Security Assessment Report</div>
  <div class="meta">Generated: {timestamp} &nbsp;|&nbsp; Author: Edward Marez &nbsp;|&nbsp; CloudHunter v1.0.0</div>
</div>
<div class="container">"""

    def _html_executive_summary(
        self, results: List[Dict], total: int, critical: int, high: int
    ) -> str:
        providers = ", ".join(_escape_html(r.get("provider", "")) for r in results)
        avg_grade = self._average_grade(results)
        gc = _grade_color(avg_grade)

        stat_cards = f"""
<div class="stats-grid">
  <div class="stat-card">
    <div class="value" style="color:{gc}">{_escape_html(avg_grade)}</div>
    <div class="label">Security Grade</div>
  </div>
  <div class="stat-card">
    <div class="value" style="color:#dc2626">{critical}</div>
    <div class="label">Critical Findings</div>
  </div>
  <div class="stat-card">
    <div class="value" style="color:#ea580c">{high}</div>
    <div class="label">High Findings</div>
  </div>
  <div class="stat-card">
    <div class="value" style="color:#e2e8f0">{total}</div>
    <div class="label">Total Findings</div>
  </div>
  <div class="stat-card">
    <div class="value" style="color:#0ea5e9">{len(results)}</div>
    <div class="label">Clouds Assessed</div>
  </div>
</div>"""

        return f"""
<div class="section">
  <h2>Executive Summary</h2>
  <p style="color:#94a3b8;margin-bottom:1.5rem">
    CloudHunter assessed <strong style="color:#e2e8f0">{providers}</strong> cloud environments and identified
    <strong style="color:#dc2626">{critical} critical</strong> and
    <strong style="color:#ea580c">{high} high</strong> severity findings out of
    <strong>{total}</strong> total findings.
    Immediate action is required on critical findings.
  </p>
  {stat_cards}
</div>"""

    def _html_findings_by_provider(self, results: List[Dict]) -> str:
        cards = []
        for r in results:
            sev = r.get("by_severity", {})
            grade = r.get("security_grade", "?")
            gc = _grade_color(grade)
            max_count = max(sev.values()) if sev else 1

            bars = ""
            for s, color in [("CRITICAL","#dc2626"),("HIGH","#ea580c"),("MEDIUM","#d97706"),("LOW","#2563eb"),("INFO","#6b7280")]:
                count = sev.get(s, 0)
                width = int((count / max(max_count, 1)) * 100)
                bars += f"""
<div class="sev-row">
  <span style="font-size:0.8rem;color:{color};width:68px">{s}</span>
  <div class="sev-bar-bg"><div class="sev-bar" style="width:{width}%;background:{color}"></div></div>
  <span class="sev-count" style="color:{color}">{count}</span>
</div>"""

            cards.append(f"""
<div class="provider-card">
  <h3>{_escape_html(r.get('provider','?'))} — <span style="color:{gc}">{_escape_html(grade)}</span></h3>
  <div style="color:#64748b;font-size:0.8rem;margin-bottom:1rem">{_escape_html(r.get('config_file',''))}</div>
  {bars}
  <div style="margin-top:1rem;color:#64748b;font-size:0.82rem">
    Total: <strong style="color:#e2e8f0">{_escape_html(r.get('total_findings',0))}</strong>
    &nbsp;|&nbsp; Risk Score: <strong style="color:#e2e8f0">{_escape_html(r.get('total_score',0))}</strong>
  </div>
</div>""")

        all_findings_html = self._html_all_findings_table(results)

        return f"""
<div class="section">
  <h2>Findings by Cloud Provider</h2>
  <div class="provider-grid">{''.join(cards)}</div>
  {all_findings_html}
</div>"""

    def _html_all_findings_table(self, results: List[Dict]) -> str:
        rows = ""
        for r in results:
            provider = _escape_html(r.get("provider", "?"))
            for f in r.get("findings", []):
                sev   = f.get("severity", "INFO")
                badge = _severity_badge(sev)
                rows += f"""
<tr>
  <td>{badge}</td>
  <td style="color:#e2e8f0;font-weight:500">{_escape_html(f.get('title',''))}</td>
  <td style="color:#0ea5e9">{provider}</td>
  <td style="color:#94a3b8;font-size:0.82rem">{_escape_html(f.get('resource',''))}</td>
  <td style="color:#64748b;font-size:0.82rem">{_escape_html(f.get('category',''))}</td>
</tr>"""

        return f"""
<h3>All Findings</h3>
<div style="overflow-x:auto">
<table class="findings-table">
<thead><tr>
  <th>Severity</th>
  <th>Finding</th>
  <th>Provider</th>
  <th>Resource</th>
  <th>Category</th>
</tr></thead>
<tbody>{rows}</tbody>
</table>
</div>"""

    def _html_attack_paths(self, paths: List[Dict]) -> str:
        if not paths:
            return ""

        path_html = []
        for p in paths:
            sev   = p.get("severity", "HIGH")
            color = _severity_color(sev)
            steps = "".join(
                f'<div class="path-step"><div class="step-num">{_escape_html(n["step"])}</div>'
                f'<div><strong style="color:#e2e8f0">{_escape_html(n["action"])}</strong>'
                f'<span style="color:#64748b"> — {_escape_html(n["technique"])}</span></div></div>'
                for n in p.get("nodes", [])
            )
            mitigations = "".join(f'<li style="color:#94a3b8;margin:0.2rem 0">{_escape_html(m)}</li>' for m in p.get("mitigations", []))
            mitre = "".join(f'<span style="background:#1e293b;border:1px solid #334155;padding:2px 6px;border-radius:4px;font-size:0.75rem;margin:2px;display:inline-block;color:#94a3b8">{_escape_html(t)}</span>' for t in p.get("mitre_techniques", []))

            path_html.append(f"""
<div class="attack-path" style="border-left-color:{color}">
  <div style="display:flex;align-items:flex-start;justify-content:space-between;gap:1rem;flex-wrap:wrap">
    <h4>{_escape_html(p.get('title',''))}</h4>
    {_severity_badge(sev)}
  </div>
  <p style="color:#94a3b8;margin:0.75rem 0;font-size:0.9rem">{_escape_html(p.get('description',''))}</p>
  <div style="margin:1rem 0">
    <div style="color:#64748b;font-size:0.8rem;text-transform:uppercase;margin-bottom:0.5rem">Attack Chain</div>
    {steps}
  </div>
  <div style="margin:1rem 0">
    <div style="color:#64748b;font-size:0.8rem;text-transform:uppercase;margin-bottom:0.5rem">Mitigations</div>
    <ul style="padding-left:1.5rem">{mitigations}</ul>
  </div>
  <div style="margin-top:0.75rem">
    <div style="color:#64748b;font-size:0.8rem;text-transform:uppercase;margin-bottom:0.4rem">MITRE ATT&CK</div>
    {mitre}
  </div>
</div>""")

        return f"""
<div class="section">
  <h2>Attack Path Analysis</h2>
  <p style="color:#94a3b8;margin-bottom:1.5rem">
    CloudHunter identified {len(paths)} multi-step attack paths through the detected misconfigurations.
    These paths show how an adversary would chain vulnerabilities for maximum impact.
  </p>
  {''.join(path_html)}
</div>"""

    def _html_compliance(self, compliance: Dict[str, Any]) -> str:
        cards = ""
        for framework, data in compliance.items():
            score = data.get("compliance_score", data.get("overall_score", 0))
            color = "#4ade80" if score >= 80 else "#d97706" if score >= 60 else "#dc2626"
            cards += f"""
<div class="compliance-card">
  <div style="color:#94a3b8;font-size:0.8rem;margin-bottom:0.5rem">{_escape_html(data.get('framework',''))}</div>
  <div class="compliance-score" style="color:{color}">{score:.0f}%</div>
  <div style="color:#64748b;font-size:0.8rem">
    {_escape_html(data.get('passed',0))} / {_escape_html(data.get('total_controls',data.get('total_criteria',0)))} controls passed
  </div>
  <div class="progress-bar">
    <div class="progress-fill" style="width:{score:.0f}%;background:{color}"></div>
  </div>
</div>"""

        return f"""
<div class="section">
  <h2>Compliance Mapping</h2>
  <div class="compliance-grid">{cards}</div>
</div>"""

    def _html_comparison(self, comparison: Dict[str, Any]) -> str:
        rows = ""
        for category, data in comparison.get("categories", {}).items():
            rows += f"""
<tr>
  <td>{_escape_html(category)}</td>
  <td style="color:#dc2626">{_escape_html(data.get('insecure_count',0))} findings</td>
  <td class="pass">{_escape_html(data.get('secure_count',0))} findings</td>
  <td>{_escape_html(data.get('improvement',''))}</td>
</tr>"""

        cfg1 = comparison.get("config1", {})
        cfg2 = comparison.get("config2", {})

        return f"""
<div class="section">
  <h2>Multi-Cloud Security Comparison</h2>
  <table class="cmp-table">
    <thead>
      <tr>
        <th>Metric</th>
        <th style="color:#dc2626">{_escape_html(cfg1.get('label','Misconfigured'))}</th>
        <th style="color:#4ade80">{_escape_html(cfg2.get('label','Secure Baseline'))}</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td>Security Grade</td>
        <td style="color:{_grade_color(cfg1.get('grade','F'))};font-weight:700">{_escape_html(cfg1.get('grade','?'))}</td>
        <td style="color:{_grade_color(cfg2.get('grade','A'))};font-weight:700">{_escape_html(cfg2.get('grade','?'))}</td>
      </tr>
      <tr>
        <td>Total Findings</td>
        <td class="fail">{_escape_html(cfg1.get('total_findings',0))}</td>
        <td class="pass">{_escape_html(cfg2.get('total_findings',0))}</td>
      </tr>
      <tr>
        <td>Critical Findings</td>
        <td class="fail">{_escape_html(cfg1.get('critical',0))}</td>
        <td class="pass">{_escape_html(cfg2.get('critical',0))}</td>
      </tr>
      <tr>
        <td>High Findings</td>
        <td class="fail">{_escape_html(cfg1.get('high',0))}</td>
        <td class="pass">{_escape_html(cfg2.get('high',0))}</td>
      </tr>
      <tr>
        <td>Risk Score</td>
        <td class="fail">{_escape_html(cfg1.get('risk_score',0))}</td>
        <td class="pass">{_escape_html(cfg2.get('risk_score',0))}</td>
      </tr>
      {rows}
    </tbody>
  </table>
</div>"""

    def _html_footer(self) -> str:
        return f"""
</div>
<div class="footer">
  CloudHunter v1.0.0 — Cloud Security Assessment &amp; Misconfiguration Detection<br/>
  Author: Edward Marez &nbsp;|&nbsp; License: MIT &nbsp;|&nbsp;
  Generated {datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")}
</div>
</body>
</html>"""

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _average_grade(self, results: List[Dict]) -> str:
        if not results:
            return "?"
        grades    = [r.get("security_grade", "F") for r in results]
        grade_val = {"A": 5, "B": 4, "C": 3, "D": 2, "F": 1}
        avg       = sum(grade_val.get(g, 1) for g in grades) / len(grades)
        for g, v in sorted(grade_val.items(), key=lambda x: -x[1]):
            if avg >= v:
                return g
        return "F"
