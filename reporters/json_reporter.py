"""JSON reporter for CI/CD integration."""

import json
from datetime import datetime
from pathlib import Path
from typing import List

from core.models import Finding


class JSONReporter:
    def __init__(self, findings: List[Finding]):
        self.findings = findings

    def generate(self, output_path: str) -> str:
        data = {
            "generated_at": datetime.now().isoformat(),
            "total": len(self.findings),
            "summary": {
                "CRITICAL": sum(1 for f in self.findings if f.severity.value == "CRITICAL"),
                "HIGH": sum(1 for f in self.findings if f.severity.value == "HIGH"),
                "MEDIUM": sum(1 for f in self.findings if f.severity.value == "MEDIUM"),
                "LOW": sum(1 for f in self.findings if f.severity.value == "LOW"),
                "INFO": sum(1 for f in self.findings if f.severity.value == "INFO"),
            },
            "findings": [f.to_dict() for f in self.findings],
        }
        with open(output_path, "w", encoding="utf-8") as fp:
            json.dump(data, fp, indent=2)
        return str(Path(output_path).resolve())
