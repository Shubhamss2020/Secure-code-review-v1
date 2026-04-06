"""
Scan Engine — orchestrates file discovery and dispatches to analyzers.
"""

import os
import sys
from pathlib import Path
from typing import List, Optional

from core.models import Finding, Severity

# ── Supported extensions per language ────────────────────────────────────────
PYTHON_EXTS = {".py", ".pyw"}
JS_EXTS = {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}
JAVA_EXTS = {".java"}
PHP_EXTS = {".php", ".php3", ".php4", ".php5", ".phtml"}
C_EXTS = {".c", ".cpp", ".cc", ".cxx", ".h", ".hpp"}
CSHARP_EXTS = {".cs"}
RUBY_EXTS = {".rb", ".erb"}
GO_EXTS = {".go"}
KOTLIN_EXTS = {".kt", ".kts"}
SWIFT_EXTS = {".swift"}

ALL_SUPPORTED_EXTS = (
    PYTHON_EXTS
    | JS_EXTS
    | JAVA_EXTS
    | PHP_EXTS
    | C_EXTS
    | CSHARP_EXTS
    | RUBY_EXTS
    | GO_EXTS
    | KOTLIN_EXTS
    | SWIFT_EXTS
)

# Directories to always skip
DEFAULT_EXCLUDE_DIRS = {
    "node_modules", ".git", "__pycache__", ".venv", "venv", "env",
    "dist", "build", "target", "bin", "obj", ".idea", ".vscode",
    "vendor", "third_party", ".tox", ".pytest_cache", "migrations",
    "coverage", "htmlcov", ".mypy_cache",
}

# Binary extensions to skip
BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".svg",
    ".mp3", ".mp4", ".wav", ".avi", ".mov",
    ".zip", ".tar", ".gz", ".bz2", ".7z", ".rar",
    ".exe", ".dll", ".so", ".dylib", ".bin",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx",
    ".pyc", ".pyo", ".class",
    ".woff", ".woff2", ".ttf", ".eot",
    ".db", ".sqlite", ".sqlite3",
}

MAX_FILE_SIZE_MB = 5  # skip files larger than this


class ScanEngine:
    def __init__(
        self,
        scan_path: Path,
        excluded_dirs: Optional[List[str]] = None,
        include_extensions: Optional[List[str]] = None,
        min_severity: str = "INFO",
        verbose: bool = False,
    ):
        self.scan_path = scan_path
        self.excluded_dirs = DEFAULT_EXCLUDE_DIRS | set(excluded_dirs or [])
        self.include_extensions = (
            {"." + e.lstrip(".") for e in include_extensions}
            if include_extensions
            else None
        )
        self.min_severity = Severity.from_string(min_severity)
        self.verbose = verbose
        self.files_scanned = 0
        self.files_skipped = 0

    # ── Public API ────────────────────────────────────────────────────────────

    def scan(self) -> List[Finding]:
        from analyzers.python_analyzer import PythonAnalyzer
        from analyzers.generic_analyzer import GenericAnalyzer
        from analyzers.secret_scanner import SecretScanner

        python_analyzer = PythonAnalyzer()
        generic_analyzer = GenericAnalyzer()
        secret_scanner = SecretScanner()

        all_findings: List[Finding] = []

        files = self._discover_files()
        total = len(files)

        for idx, file_path in enumerate(files, 1):
            if self.verbose:
                print(f"  [{idx}/{total}] {file_path}", end="\r", flush=True)
            else:
                pct = int((idx / total) * 40)
                bar = "█" * pct + "░" * (40 - pct)
                print(f"\r  [{bar}] {idx}/{total} files", end="", flush=True)

            source = self._read_file(file_path)
            if source is None:
                continue

            self.files_scanned += 1
            ext = Path(file_path).suffix.lower()
            findings: List[Finding] = []

            # Python: use AST-based analyzer
            if ext in PYTHON_EXTS:
                findings.extend(python_analyzer.analyze(file_path, source))

            # All supported files: generic regex analyzer
            findings.extend(generic_analyzer.analyze(file_path, source, ext))

            # All files: secret scanner
            findings.extend(secret_scanner.analyze(file_path, source))

            all_findings.extend(findings)

        print()  # newline after progress bar

        # Filter by minimum severity
        all_findings = [
            f for f in all_findings
            if f.severity.priority() <= self.min_severity.priority()
        ]

        # Deduplicate (same file + line + rule)
        all_findings = self._deduplicate(all_findings)

        # Sort: by severity priority, then file, then line
        all_findings.sort(key=lambda f: (f.severity.priority(), f.file_path, f.line_number))

        print(f"\n  ✅ Scanned {self.files_scanned} files, found {len(all_findings)} findings")
        return all_findings

    # ── File Discovery ────────────────────────────────────────────────────────

    def _discover_files(self) -> List[str]:
        files = []

        if self.scan_path.is_file():
            return [str(self.scan_path)]

        for root, dirs, filenames in os.walk(self.scan_path):
            # Prune excluded directories in-place (prevents os.walk from descending)
            dirs[:] = [
                d for d in dirs
                if d not in self.excluded_dirs and not d.startswith(".")
            ]

            for filename in filenames:
                file_path = os.path.join(root, filename)
                ext = os.path.splitext(filename)[1].lower()

                if ext in BINARY_EXTS:
                    self.files_skipped += 1
                    continue

                if self.include_extensions:
                    if ext not in self.include_extensions:
                        self.files_skipped += 1
                        continue
                elif ext not in ALL_SUPPORTED_EXTS:
                    self.files_skipped += 1
                    continue

                files.append(file_path)

        return files

    def _read_file(self, file_path: str) -> Optional[str]:
        try:
            size_mb = os.path.getsize(file_path) / (1024 * 1024)
            if size_mb > MAX_FILE_SIZE_MB:
                self.files_skipped += 1
                return None
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                return f.read()
        except (OSError, IOError):
            self.files_skipped += 1
            return None

    def _deduplicate(self, findings: List[Finding]) -> List[Finding]:
        seen = set()
        unique = []
        for f in findings:
            key = (f.file_path, f.line_number, f.rule_id)
            if key not in seen:
                seen.add(key)
                unique.append(f)
        return unique
