"""
Data models for the security scanner.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Optional


class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    def priority(self) -> int:
        return {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}[self.value]

    def color(self) -> str:
        return {
            "CRITICAL": "#dc2626",
            "HIGH": "#f97316",
            "MEDIUM": "#f59e0b",
            "LOW": "#3b82f6",
            "INFO": "#6b7280",
        }[self.value]

    def bg_color(self) -> str:
        return {
            "CRITICAL": "rgba(220,38,38,0.15)",
            "HIGH": "rgba(249,115,22,0.15)",
            "MEDIUM": "rgba(245,158,11,0.15)",
            "LOW": "rgba(59,130,246,0.15)",
            "INFO": "rgba(107,114,128,0.15)",
        }[self.value]

    def emoji(self) -> str:
        return {
            "CRITICAL": "🔴",
            "HIGH": "🟠",
            "MEDIUM": "🟡",
            "LOW": "🔵",
            "INFO": "⚪",
        }[self.value]

    @classmethod
    def from_string(cls, s: str) -> "Severity":
        return cls[s.upper()]


@dataclass
class Finding:
    rule_id: str
    title: str
    description: str
    severity: Severity
    file_path: str
    line_number: int
    code_snippet: str
    remediation: str
    category: str
    cwe_id: Optional[str] = None
    owasp_category: Optional[str] = None
    confidence: str = "MEDIUM"  # HIGH, MEDIUM, LOW
    analyzer: str = "generic"

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "file_path": str(self.file_path),
            "line_number": self.line_number,
            "code_snippet": self.code_snippet,
            "remediation": self.remediation,
            "category": self.category,
            "cwe_id": self.cwe_id,
            "owasp_category": self.owasp_category,
            "analyzer": self.analyzer,
        }
