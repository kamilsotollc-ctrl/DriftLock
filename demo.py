"""
Demo: run DriftLock against a mock vulnerable AWS account and a mock
hardened one, and generate comparison reports.

Usage:
    python demo.py
"""

from src.analyzer import load_config, analyze, summarize
from src.report_generator import generate_markdown_report


def run_scan(config_path: str, out_path: str, label: str):
    print(f"Scanning {label} ({config_path}) ...")
    config = load_config(config_path)
    findings = analyze(config)
    summary = summarize(findings)
    print(f"  -> {summary['total_findings']} finding(s): {summary['by_severity']}")

    report = generate_markdown_report(findings, account_name=config.get("account_name", label))
    with open(out_path, "w") as f:
        f.write(report)
    print(f"  -> Report written to {out_path}")


def main():
    run_scan(
        "data/sample_vulnerable_account.json",
        "reports/demo_vulnerable_report.md",
        "Vulnerable Demo Account",
    )
    print()
    run_scan(
        "data/sample_hardened_account.json",
        "reports/demo_hardened_report.md",
        "Hardened Demo Account",
    )


if __name__ == "__main__":
    main()
