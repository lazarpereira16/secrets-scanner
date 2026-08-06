"""
cli.py

Usage:
    python3 cli.py scan <directory>                  # scan current files only
    python3 cli.py scan-history <directory>           # scan full git history only
    python3 cli.py scan-all <directory>                # both (recommended)
    python3 cli.py scan-all <directory> --json out.json
    python3 cli.py scan-all <directory> --reveal       # show full secret values, not masked
    python3 cli.py baseline-add <directory> <value>    # suppress a known false positive
"""

import argparse
import os
import sys

from file_scanner import scan_directory
from git_history_scanner import scan_git_history
from baseline import load_baseline, filter_baselined, add_to_baseline
from report import print_console_report, write_json_report
from scanner import mask_secret


def cmd_scan(args):
    findings = scan_directory(args.directory)
    findings = filter_baselined(findings, load_baseline(args.directory))
    _output(findings, f"working tree ({args.directory})", args)


def cmd_scan_history(args):
    try:
        findings = scan_git_history(args.directory, max_commits=args.max_commits)
    except (ValueError, RuntimeError) as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    findings = filter_baselined(findings, load_baseline(args.directory))
    _output(findings, f"git history ({args.directory})", args)


def cmd_scan_all(args):
    findings = scan_directory(args.directory)
    try:
        findings += scan_git_history(args.directory, max_commits=args.max_commits)
    except (ValueError, RuntimeError) as e:
        print(f"Warning: git history scan skipped: {e}", file=sys.stderr)
    findings = filter_baselined(findings, load_baseline(args.directory))
    _output(findings, f"working tree + git history ({args.directory})", args)


def cmd_baseline_add(args):
    add_to_baseline(args.directory, args.value, reason=args.reason or "")
    print(f"Added to baseline: {mask_secret(args.value)}")
    print(f"Stored as a SHA-256 hash in {args.directory}/.secrets_baseline.json "
          f"-- the actual value is never written to disk by this command.")


def _output(findings, label, args):
    if args.reveal and not args.json:
        # Extra friction on --reveal in console mode: this is the one flag
        # that puts real secret values in your terminal scrollback.
        print("WARNING: --reveal shows full secret values below. Make sure this "
              "terminal isn't being screen-shared or logged.", file=sys.stderr)

    if args.reveal:
        for f in findings:
            f["line_preview"] = f["line_preview"].replace(
                mask_secret(f["matched_value"]), f["matched_value"]
            )

    if args.json:
        write_json_report(findings, args.json, label)
        print(f"Wrote {len(findings)} finding(s) to {args.json}")
    else:
        print_console_report(findings, label)

    if args.fail_on_critical and any(f["severity"] == "critical" for f in findings):
        sys.exit(1)  # useful as a CI gate: fail the build on critical findings


def main():
    parser = argparse.ArgumentParser(description="Scan a repo for accidentally committed secrets")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common_args(p):
        p.add_argument("directory", help="Path to the git repository to scan")
        p.add_argument("--json", metavar="PATH", help="Write results as JSON to this path instead of printing")
        p.add_argument("--reveal", action="store_true", help="Show full secret values (default: masked)")
        p.add_argument("--fail-on-critical", action="store_true",
                        help="Exit with status 1 if any critical-severity finding exists (for CI)")
        p.add_argument("--max-commits", type=int, default=None,
                        help="Limit history scan to the N most recent commits (default: all)")

    p_scan = sub.add_parser("scan", help="Scan current working tree files only")
    add_common_args(p_scan)
    p_scan.set_defaults(func=cmd_scan)

    p_hist = sub.add_parser("scan-history", help="Scan git commit history only")
    add_common_args(p_hist)
    p_hist.set_defaults(func=cmd_scan_history)

    p_all = sub.add_parser("scan-all", help="Scan both working tree and git history (recommended)")
    add_common_args(p_all)
    p_all.set_defaults(func=cmd_scan_all)

    p_baseline = sub.add_parser("baseline-add", help="Suppress a confirmed false positive")
    p_baseline.add_argument("directory", help="Path to the git repository")
    p_baseline.add_argument("value", help="The exact secret value to suppress")
    p_baseline.add_argument("--reason", help="Why this is a false positive (stored alongside the hash)")
    p_baseline.set_defaults(func=cmd_baseline_add)

    args = parser.parse_args()

    if not os.path.isdir(args.directory):
        print(f"Error: {args.directory} is not a directory", file=sys.stderr)
        sys.exit(1)

    args.func(args)


if __name__ == "__main__":
    main()
