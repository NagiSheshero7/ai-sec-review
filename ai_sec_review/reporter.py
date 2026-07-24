"""Report formatters — terminal, JSON, and Markdown output."""

import json
import sys


SEVERITY_COLORS = {
    "CRITICAL": "\033[1;31m",   # bold red
    "HIGH":     "\033[0;31m",   # red
    "MEDIUM":   "\033[0;33m",   # yellow
    "LOW":      "\033[0;34m",   # blue
    "INFO":     "\033[0;37m",   # gray
}
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"


def _color(severity: str, text: str) -> str:
    c = SEVERITY_COLORS.get(severity, "")
    return f"{c}{text}{RESET}"


def report_terminal(data: dict) -> str:
    """Format findings as colored terminal output."""
    lines = []
    summary = data.get("summary", {})
    findings = data.get("findings", [])

    # Header
    lines.append("")
    lines.append(f"{BOLD}{'='*60}{RESET}")
    lines.append(f"{BOLD}  AI Security Review — Results{RESET}")
    lines.append(f"{BOLD}{'='*60}{RESET}")
    lines.append("")

    # Summary
    s = summary
    lines.append(f"{BOLD}Summary:{RESET}")
    lines.append(f"  Total findings: {s.get('total_findings', 0)}  |  "
                 f"{_color('CRITICAL', f'CRIT: {s.get('critical', 0)}')}  "
                 f"{_color('HIGH', f'HIGH: {s.get('high', 0)}')}  "
                 f"{_color('MEDIUM', f'MED: {s.get('medium', 0)}')}  "
                 f"{_color('LOW', f'LOW: {s.get('low', 0)}')}  "
                 f"{_color('INFO', f'INFO: {s.get('info', 0)}')}")
    lines.append("")

    if s.get("risk_assessment"):
        lines.append(f"{DIM}{s['risk_assessment']}{RESET}")
        lines.append("")

    if "files_reviewed" in data:
        lines.append(f"  Files reviewed: {data['files_reviewed']}")
        lines.append("")

    if not findings:
        lines.append(f"{BOLD}  No security issues found.{RESET}")
        lines.append("")
        return "\n".join(lines)

    # Findings
    for i, f in enumerate(findings, 1):
        sev = f.get("severity", "INFO")
        lines.append(f"{BOLD}── Finding {i} ──{RESET}")
        lines.append(f"  {_color(sev, '[' + sev + ']')} {BOLD}{f.get('title', 'Untitled')}{RESET}")
        if f.get("cwe_id"):
            lines.append(f"  {DIM}CWE: {f['cwe_id']}  |  Class: {f.get('vuln_class', 'N/A')}{RESET}")
        if f.get("location"):
            lines.append(f"  {DIM}Location: {f['location']}{RESET}")
        lines.append("")
        if f.get("description"):
            lines.append(f"  {f['description']}")
            lines.append("")
        if f.get("impact"):
            lines.append(f"  {BOLD}Impact:{RESET} {f['impact']}")
            lines.append("")
        if f.get("remediation"):
            lines.append(f"  {BOLD}Fix:{RESET} {f['remediation']}")
            lines.append("")
        if f.get("code_snippet"):
            lines.append(f"  {DIM}Vulnerable code:{RESET}")
            for cl in f["code_snippet"].strip().split("\n"):
                lines.append(f"    {DIM}{cl}{RESET}")
            lines.append("")

    lines.append(f"{BOLD}{'='*60}{RESET}")
    return "\n".join(lines)


def report_json(data: dict) -> str:
    """Format findings as JSON (for CI/CD pipelines)."""
    return json.dumps(data, indent=2, ensure_ascii=False)


def report_markdown(data: dict) -> str:
    """Format findings as a Markdown report."""
    lines = []
    summary = data.get("summary", {})
    findings = data.get("findings", [])

    lines.append("# AI Security Review Report")
    lines.append("")

    # Summary table
    s = summary
    lines.append("## Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    lines.append(f"| 🔴 Critical | {s.get('critical', 0)} |")
    lines.append(f"| 🔴 High     | {s.get('high', 0)} |")
    lines.append(f"| 🟡 Medium   | {s.get('medium', 0)} |")
    lines.append(f"| 🔵 Low      | {s.get('low', 0)} |")
    lines.append(f"| ⚪ Info     | {s.get('info', 0)} |")
    lines.append(f"| **Total**   | **{s.get('total_findings', 0)}** |")
    lines.append("")

    if s.get("risk_assessment"):
        lines.append(f"> {s['risk_assessment']}")
        lines.append("")

    if "files_reviewed" in data:
        lines.append(f"*{data['files_reviewed']} file(s) reviewed*")
        lines.append("")

    if not findings:
        lines.append("## ✅ No security issues found")
        lines.append("")
        lines.append("The automated review did not identify any security vulnerabilities.")
        return "\n".join(lines)

    # Severity badges
    badge = {
        "CRITICAL": "🔴 CRITICAL", "HIGH": "🔴 HIGH",
        "MEDIUM": "🟡 MEDIUM", "LOW": "🔵 LOW", "INFO": "⚪ INFO"
    }

    lines.append("## Findings")
    lines.append("")

    for i, f in enumerate(findings, 1):
        sev = f.get("severity", "INFO")
        lines.append(f"### {i}. {badge.get(sev, sev)} — {f.get('title', 'Untitled')}")
        lines.append("")
        if f.get("cwe_id") or f.get("vuln_class"):
            meta = []
            if f.get("cwe_id"):
                meta.append(f"CWE: [{f['cwe_id']}](https://cwe.mitre.org/data/definitions/{f['cwe_id'].replace('CWE-','')}.html)")
            if f.get("vuln_class"):
                meta.append(f"Class: `{f['vuln_class']}`")
            lines.append(" | ".join(meta))
            lines.append("")
        if f.get("location"):
            lines.append(f"**Location:** `{f['location']}`")
            lines.append("")
        if f.get("description"):
            lines.append(f"**Description:** {f['description']}")
            lines.append("")
        if f.get("impact"):
            lines.append(f"**Impact:** {f['impact']}")
            lines.append("")
        if f.get("remediation"):
            lines.append(f"**Remediation:** {f['remediation']}")
            lines.append("")
        if f.get("code_snippet"):
            lines.append("**Vulnerable Code:**")
            lines.append("")
            lang = f.get("vuln_class", "").lower() or "text"
            lines.append(f"```{lang}")
            lines.append(f["code_snippet"].strip())
            lines.append("```")
            lines.append("")

        lines.append("---")
        lines.append("")

    # Footer
    lines.append("---")
    lines.append("")
    lines.append("*Report generated by [ai-sec-review](https://github.com/NagiSheshero7/ai-sec-review) — AI-augmented security code review tool*")
    return "\n".join(lines)


def report_threat_model_terminal(data: dict) -> str:
    """Format threat model as colored terminal output."""
    lines = []
    lines.append("")
    lines.append(f"{BOLD}{'='*60}{RESET}")
    lines.append(f"{BOLD}  STRIDE Threat Model{RESET}")
    lines.append(f"{BOLD}{'='*60}{RESET}")
    lines.append("")

    if data.get("data_flow_summary"):
        lines.append(f"{BOLD}Data Flow Summary:{RESET}")
        lines.append(f"  {data['data_flow_summary']}")
        lines.append("")

    boundaries = data.get("trust_boundaries", [])
    if boundaries:
        lines.append(f"{BOLD}Trust Boundaries ({len(boundaries)}):{RESET}")
        for tb in boundaries:
            risk = tb.get("risk_level", "N/A")
            lines.append(f"  {_color(risk, '[' + risk + ']')} {tb.get('name', '?')} — between {tb.get('between', '?')}")
        lines.append("")

    threats = data.get("threats", [])
    if threats:
        lines.append(f"{BOLD}Threats ({len(threats)}):{RESET}")
        lines.append("")
        for t in threats:
            sev = "HIGH" if t.get("impact") == "HIGH" or t.get("likelihood") == "HIGH" else "MEDIUM"
            lines.append(f"  {_color(sev, '[' + t.get('id', '?') + ']')} {BOLD}{t.get('threat', 'Untitled')}{RESET}")
            lines.append(f"  {DIM}STRIDE: {t.get('stride_category', 'N/A')}  |  Likelihood: {t.get('likelihood', 'N/A')}  |  Impact: {t.get('impact', 'N/A')}{RESET}")
            if t.get("description"):
                lines.append(f"  {t['description']}")
            if t.get("mitigation"):
                lines.append(f"  {BOLD}Mitigation:{RESET} {t['mitigation']}")
            lines.append("")

    if data.get("overall_risk"):
        lines.append(f"{BOLD}Overall Risk:{RESET} {data['overall_risk']}")
        lines.append("")

    lines.append(f"{BOLD}{'='*60}{RESET}")
    return "\n".join(lines)


def report_threat_model_markdown(data: dict) -> str:
    """Format threat model as Markdown."""
    lines = []
    lines.append("# STRIDE Threat Model Report")
    lines.append("")

    if data.get("data_flow_summary"):
        lines.append("## Data Flow Summary")
        lines.append("")
        lines.append(data["data_flow_summary"])
        lines.append("")

    boundaries = data.get("trust_boundaries", [])
    if boundaries:
        lines.append("## Trust Boundaries")
        lines.append("")
        lines.append("| Risk | Name | Between |")
        lines.append("|------|------|---------|")
        for tb in boundaries:
            lines.append(f"| {tb.get('risk_level', 'N/A')} | {tb.get('name', '?')} | {tb.get('between', '?')} |")
        lines.append("")

    threats = data.get("threats", [])
    if threats:
        lines.append(f"## Threats ({len(threats)})")
        lines.append("")
        for t in threats:
            lines.append(f"### {t.get('id', '?')}: {t.get('threat', 'Untitled')}")
            lines.append("")
            lines.append(f"- **Category:** {t.get('stride_category', 'N/A')}")
            lines.append(f"- **Likelihood:** {t.get('likelihood', 'N/A')}")
            lines.append(f"- **Impact:** {t.get('impact', 'N/A')}")
            if t.get("description"):
                lines.append(f"- **Description:** {t['description']}")
            if t.get("mitigation"):
                lines.append(f"- **Mitigation:** {t['mitigation']}")
            lines.append("")

    if data.get("overall_risk"):
        lines.append("## Overall Risk")
        lines.append("")
        lines.append(data["overall_risk"])
        lines.append("")

    lines.append("---")
    lines.append("*Report generated by [ai-sec-review](https://github.com/NagiSheshero7/ai-sec-review)*")
    return "\n".join(lines)


def is_threat_model(data: dict) -> bool:
    """Detect if data is a threat model (vs security review findings)."""
    return "threats" in data and "data_flow_summary" in data and "findings" not in data


def report(data: dict, fmt: str = "terminal") -> str:
    """Dispatch to the appropriate formatter.

    Args:
        data: Findings dict from reviewer or threat_model.
        fmt: 'terminal', 'json', or 'markdown'.

    Returns:
        Formatted string ready for output.
    """
    if fmt == "json":
        return report_json(data)

    if is_threat_model(data):
        if fmt == "markdown":
            return report_threat_model_markdown(data)
        return report_threat_model_terminal(data)

    if fmt == "markdown":
        return report_markdown(data)
    return report_terminal(data)
