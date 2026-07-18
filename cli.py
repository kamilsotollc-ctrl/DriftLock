"""
Report Generator
===================
Turns analyzer findings into a client-ready Markdown security assessment report.
"""

from datetime import datetime
from src.rules import Finding
from src.analyzer import summarize


def generate_markdown_report(findings: list[Finding], account_name: str = "AWS Account") -> str:
    summary = summarize(findings)

    lines = []
    lines.append("# Cloud IAM & Storage Misconfiguration Assessment")
    lines.append("")
    lines.append(f"**Account/Target:** {account_name}  ")
    lines.append(f"**Date:** {datetime.now().strftime('%Y-%m-%d')}  ")
    lines.append("**Framework reference:** CIS AWS Foundations Benchmark, AWS Well-Architected Security Pillar")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## Executive Summary")
    lines.append("")
    lines.append(
        f"This assessment identified **{summary['total_findings']} finding(s)** across IAM "
        f"policies, role trust relationships, user MFA/key hygiene, and S3 bucket exposure."
    )
    lines.append("")

    if summary["by_severity"]:
        lines.append("| Severity | Count |")
        lines.append("|---|---|")
        for sev in ["Critical", "High", "Medium", "Low"]:
            if sev in summary["by_severity"]:
                lines.append(f"| {sev} | {summary['by_severity'][sev]} |")
        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("## Findings")
    lines.append("")

    if not findings:
        lines.append("No misconfigurations detected by this rule set. ✅")
    else:
        for i, f in enumerate(findings, 1):
            lines.append(f"### Finding {i}: {f.rule_id} — {f.title}")
            lines.append("")
            lines.append(f"**Severity:** {f.severity}")
            lines.append("")
            lines.append(f"**Resource:** `{f.resource}`")
            lines.append("")
            lines.append(f"**Evidence:** {f.evidence}")
            lines.append("")
            lines.append(f"**Recommendation:** {f.recommendation}")
            lines.append("")
            lines.append("---")
            lines.append("")

    lines.append("## Methodology")
    lines.append("")
    lines.append(
        "This scan is a static, rule-based analysis of an exported IAM/S3 configuration "
        "snapshot — it does not require live write access to the account. Rules check for "
        "wildcard IAM grants, overly permissive role trust policies, public S3 exposure, "
        "missing encryption, absent MFA on privileged users, and stale access keys."
    )
    lines.append("")
    lines.append(
        "**Limitations:** This is a configuration-state assessment, not a runtime penetration "
        "test. It does not evaluate actual least-privilege usage (compare against CloudTrail "
        "with IAM Access Analyzer for that), and rules are intentionally conservative "
        "starting points, not a complete CIS benchmark implementation."
    )
    lines.append("")

    return "\n".join(lines)
