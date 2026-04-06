"""Console reporter with colored output."""

from typing import List
from core.models import Finding, Severity

# ANSI color codes
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[91m"
ORANGE = "\033[38;5;208m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
GRAY = "\033[90m"
GREEN = "\033[92m"
CYAN = "\033[96m"

SEV_COLORS = {
    "CRITICAL": RED,
    "HIGH": ORANGE,
    "MEDIUM": YELLOW,
    "LOW": BLUE,
    "INFO": GRAY,
}


class ConsoleReporter:
    def __init__(self, findings: List[Finding]):
        self.findings = findings

    def print_report(self):
        print(f"\n{BOLD}{'═'*70}{RESET}")
        print(f"{BOLD}{CYAN}  🛡️  SECURITY SCAN FINDINGS{RESET}")
        print(f"{BOLD}{'═'*70}{RESET}\n")

        if not self.findings:
            print(f"{GREEN}  ✅ No vulnerabilities found!{RESET}\n")
            return

        for f in self.findings:
            color = SEV_COLORS.get(f.severity.value, GRAY)
            sev_label = f"[{f.severity.value}]"
            print(f"{BOLD}{color}{sev_label:12s}{RESET} {BOLD}{f.title}{RESET}")
            print(f"  {DIM}Rule:{RESET}     {f.rule_id}")
            print(f"  {DIM}File:{RESET}     {f.file_path}:{f.line_number}")
            print(f"  {DIM}Category:{RESET} {f.category}")
            if f.cwe_id:
                print(f"  {DIM}CWE:{RESET}      {f.cwe_id}")
            if f.code_snippet:
                print(f"  {DIM}Code:{RESET}     {CYAN}{f.code_snippet[:100]}{RESET}")
            print(f"  {DIM}Fix:{RESET}      {f.remediation[:120]}")
            print()

        # Summary
        print(f"{BOLD}{'─'*70}{RESET}")
        print(f"{BOLD}  SUMMARY{RESET}")
        print(f"{'─'*70}")
        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
            count = sum(1 for f in self.findings if f.severity == sev)
            if count:
                color = SEV_COLORS.get(sev.value, GRAY)
                print(f"  {color}{sev.value:10s}{RESET}: {BOLD}{count}{RESET}")
        print(f"  {'TOTAL':10s}: {BOLD}{len(self.findings)}{RESET}")
        print(f"{BOLD}{'═'*70}{RESET}\n")
