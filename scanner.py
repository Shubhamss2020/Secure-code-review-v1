#!/usr/bin/env python3
"""
🛡️ Source Code Security Scanner
Multi-engine vulnerability detector: AST analysis, regex patterns, entropy-based secret detection.
"""

import argparse
import sys
import os
from pathlib import Path

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.engine import ScanEngine
from reporters.html_reporter import HTMLReporter
from reporters.console_reporter import ConsoleReporter
from reporters.json_reporter import JSONReporter
from core.models import Severity


def parse_args():
    parser = argparse.ArgumentParser(
        prog="scanner",
        description="🛡️  Source Code Security Scanner — Find vulnerabilities in your codebase",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan a project → HTML report (default)
  python scanner.py --path ./myproject

  # Only show HIGH and CRITICAL
  python scanner.py --path ./myproject --severity HIGH

  # JSON output for CI/CD
  python scanner.py --path ./myproject --format json --output findings.json

  # Exclude vendor and test directories
  python scanner.py --path ./myproject --exclude "vendor,tests,node_modules"

  # Scan only Python files
  python scanner.py --path ./myproject --include-ext py

  # Console output (no file)
  python scanner.py --path ./myproject --format console
""",
    )

    parser.add_argument(
        "--path", "-p",
        required=True,
        help="Path to the source code directory or file to scan",
    )
    parser.add_argument(
        "--output", "-o",
        default="security_report.html",
        help="Output file path (default: security_report.html)",
    )
    parser.add_argument(
        "--format", "-f",
        choices=["html", "json", "console"],
        default="html",
        help="Output format: html | json | console (default: html)",
    )
    parser.add_argument(
        "--severity", "-s",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        default="INFO",
        help="Minimum severity to report (default: INFO — report everything)",
    )
    parser.add_argument(
        "--exclude", "-e",
        default="",
        help="Comma-separated directories/files to exclude (e.g. 'tests,vendor,node_modules')",
    )
    parser.add_argument(
        "--include-ext",
        default="",
        help="Comma-separated file extensions to include (e.g. 'py,js,java'). Default: all supported.",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Show each file as it is scanned",
    )

    return parser.parse_args()


def print_banner():
    print("""
\033[38;5;99m╔══════════════════════════════════════════════════════╗
║  🛡️   Source Code Security Scanner                    ║
║       AST + Regex + Entropy — Multi-Engine Analysis   ║
╚══════════════════════════════════════════════════════╝\033[0m""")


def main():
    args = parse_args()
    print_banner()

    scan_path = Path(args.path).resolve()
    if not scan_path.exists():
        print(f"\n\033[91m❌ Error: Path does not exist: {scan_path}\033[0m")
        sys.exit(1)

    excluded = [x.strip() for x in args.exclude.split(",") if x.strip()]
    include_ext = [x.strip().lstrip(".") for x in args.include_ext.split(",") if x.strip()]

    print(f"\n  📁 Target   : \033[1m{scan_path}\033[0m")
    print(f"  🎯 Min Sev  : \033[1m{args.severity}\033[0m")
    print(f"  📤 Output   : \033[1m{args.format.upper()}\033[0m → {args.output if args.format != 'console' else 'stdout'}")
    if excluded:
        print(f"  ⛔ Exclude  : {', '.join(excluded)}")
    if include_ext:
        print(f"  📎 Ext Filter: {', '.join(include_ext)}")
    print()

    # ── Run scanner ──────────────────────────────────────────────────────────
    engine = ScanEngine(
        scan_path=scan_path,
        excluded_dirs=excluded,
        include_extensions=include_ext,
        min_severity=args.severity,
        verbose=args.verbose,
    )

    findings = engine.scan()

    # ── Generate report ──────────────────────────────────────────────────────
    if args.format == "html":
        reporter = HTMLReporter(findings, scan_path)
        report_path = reporter.generate(args.output)
        print(f"\n  ✅ HTML report saved: \033[1;92m{report_path}\033[0m")
        print(f"     Open in browser: file:///{report_path}")

    elif args.format == "json":
        reporter = JSONReporter(findings)
        report_path = reporter.generate(args.output)
        print(f"\n  ✅ JSON report saved: \033[1;92m{report_path}\033[0m")

    else:
        reporter = ConsoleReporter(findings)
        reporter.print_report()

    # ── Summary ──────────────────────────────────────────────────────────────
    if args.format != "console":
        print(f"\n  {'─'*46}")
        print(f"  {'Severity':<12} {'Count':>6}")
        print(f"  {'─'*46}")
        colors = {
            "CRITICAL": "\033[91m", "HIGH": "\033[38;5;208m",
            "MEDIUM": "\033[93m", "LOW": "\033[94m", "INFO": "\033[90m",
        }
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            count = sum(1 for f in findings if f.severity.value == sev)
            c = colors[sev]
            print(f"  {c}{sev:<12}\033[0m {count:>6}")
        print(f"  {'─'*46}")
        print(f"  {'TOTAL':<12} {len(findings):>6}")
        print(f"  {'─'*46}\n")

    # Exit with code 1 if CRITICAL or HIGH findings found (useful for CI/CD)
    critical_high = sum(1 for f in findings if f.severity.value in ("CRITICAL", "HIGH"))
    sys.exit(1 if critical_high > 0 else 0)


if __name__ == "__main__":
    main()
