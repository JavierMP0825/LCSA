from __future__ import annotations

from typing import Any


SEVERITY_ORDER = {"informativo": 0, "bajo": 1, "medio": 2, "alto": 3, "crítico": 4}


def normalize_severity(value: str) -> str:
    return value if value in SEVERITY_ORDER else "informativo"


def risk_summary(findings: list[dict[str, Any]]) -> dict[str, int]:
    summary = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        severity = normalize_severity(str(finding.get("severity", "informativo")))
        summary[severity] += 1
    return summary
