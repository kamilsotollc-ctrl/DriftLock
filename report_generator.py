"""
Analyzer
==========
Loads an AWS account configuration snapshot (from json/live export) and
runs the full rule library against it.
"""

import json
from src.rules import ALL_RULES, Finding

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def load_config(path: str) -> dict:
    with open(path) as f:
        return json.load(f)


def analyze(config: dict) -> list[Finding]:
    findings: list[Finding] = []
    for rule in ALL_RULES:
        findings.extend(rule(config))
    return sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 9))


def summarize(findings: list[Finding]) -> dict:
    by_severity: dict[str, int] = {}
    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
    return {
        "total_findings": len(findings),
        "by_severity": by_severity,
    }
