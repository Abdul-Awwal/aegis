"""
Finding model, severity, and OWASP/CWE taxonomy.
"""

from __future__ import annotations

import datetime as _dt
import enum
import hashlib
from dataclasses import dataclass, field, asdict
from typing import Any


class Severity(enum.IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.capitalize()

    @classmethod
    def from_cvss(cls, score: float) -> "Severity":
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.INFO


# OWASP Top 10 (2021) category identifiers used across modules.
OWASP_2021 = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery (SSRF)",
    "NET": "Network / Transport Security (non-OWASP)",
    "API": "API Security",
    "CLOUD": "Cloud Configuration",
}

# OWASP Top 10 for LLM Applications (2025) — used by the `llm` module.
OWASP_LLM = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}

# Merged lookup so Finding.owasp_name resolves any taxonomy code.
_OWASP_ALL = {**OWASP_2021, **OWASP_LLM}


@dataclass
class Finding:
    title: str
    severity: Severity
    target: str
    owasp: str  # e.g. "A05"
    description: str
    evidence: str = ""
    remediation: str = ""
    cwe: str = ""
    references: list[str] = field(default_factory=list)
    confidence: str = "firm"  # tentative | firm | certain
    module: str = ""
    discovered_at: str = field(
        default_factory=lambda: _dt.datetime.now(_dt.timezone.utc).isoformat()
    )

    @property
    def owasp_name(self) -> str:
        return _OWASP_ALL.get(self.owasp, self.owasp)

    @property
    def fingerprint(self) -> str:
        raw = f"{self.module}|{self.title}|{self.target}|{self.owasp}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.label
        d["severity_rank"] = int(self.severity)
        d["owasp_name"] = self.owasp_name
        d["fingerprint"] = self.fingerprint
        return d


class FindingCollector:
    """Deduplicating sink for findings produced during a scan."""

    def __init__(self) -> None:
        self._by_fp: dict[str, Finding] = {}

    def add(self, finding: Finding) -> None:
        self._by_fp.setdefault(finding.fingerprint, finding)

    def extend(self, findings: list[Finding]) -> None:
        for f in findings:
            self.add(f)

    @property
    def findings(self) -> list[Finding]:
        return sorted(
            self._by_fp.values(),
            key=lambda f: (-int(f.severity), f.owasp, f.title),
        )

    def counts(self) -> dict[str, int]:
        c = {s.label: 0 for s in Severity}
        for f in self._by_fp.values():
            c[f.severity.label] += 1
        return c

    def __len__(self) -> int:
        return len(self._by_fp)
