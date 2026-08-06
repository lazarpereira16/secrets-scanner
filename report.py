"""
report.py

Formats scan findings for display: a readable console report, or JSON
for piping into other tools (e.g. a CI pipeline that fails the build on
any "critical" finding).
"""

import json

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def sort_findings(findings: list) -> list:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f["severity"], 99), f.get("source", "")))


def print_console_report(findings: list, scan_label: str):
    findings = sort_findings(findings)

    print(f"\n{'='*70}")
    print(f"SECRETS SCAN: {scan_label}")
    print(f"{'='*70}")

    if not findings:
        print("No secrets found.")
        print(f"{'='*70}\n")
        return

    by_severity = {}
    for f in findings:
        by_severity.setdefault(f["severity"], 0)
        by_severity[f["severity"]] += 1

    summary = ", ".join(f"{count} {sev}" for sev, count in
                         sorted(by_severity.items(), key=lambda x: SEVERITY_ORDER.get(x[0], 99)))
    print(f"Found {len(findings)} potential secret(s): {summary}\n")

    for f in findings:
        location = f.get("source", "unknown")
        line = f.get("line_number", "?")
        print(f"[{f['severity'].upper():8s}] {f['rule']}")
        print(f"           Location: {location} (line {line})")
        print(f"           Method:   {f['detection_method']}")
        print(f"           Preview:  {f['line_preview']}")
        print()

    print(f"{'='*70}")
    print("Values above are masked by default. Use --reveal to see full values")
    print("(only do this on your own machine, never in shared logs/CI output).")
    print("To suppress a confirmed false positive: python3 cli.py baseline-add <value>")
    print(f"{'='*70}\n")


def write_json_report(findings: list, output_path: str, scan_label: str):
    findings = sort_findings(findings)
    report = {
        "scan_label": scan_label,
        "total_findings": len(findings),
        "findings": findings,
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
