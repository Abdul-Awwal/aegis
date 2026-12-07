"""
A04 & A09 — coverage notes.

These OWASP Top 10 categories cannot be meaningfully verified by remote
scanning: Insecure Design is a design/threat-model concern, and Logging &
Monitoring failures aren't externally observable. Rather than silently skip
them, AEGIS emits an explicit note so the engagement report addresses all ten
categories and flags what needs manual or config review.
"""

from __future__ import annotations

from . import BaseModule, register
from ..core.findings import Finding, Severity


@register
class CoverageModule(BaseModule):
    name = "coverage"
    description = "Notes OWASP categories needing manual review (A04, A09)"
    active = False

    def run(self, target: str) -> list[Finding]:
        return [
            Finding(
                title="A04 Insecure Design — manual review required",
                severity=Severity.INFO,
                target=target,
                owasp="A04",
                cwe="CWE-657",
                description="Insecure design (missing rate limiting, weak workflow "
                "trust assumptions, unhandled abuse cases) is a design-level issue "
                "not detectable by scanning. Review the threat model, business "
                "logic, and abuse cases with the owner.",
                remediation="Threat-model key flows; add rate limiting and "
                "abuse-case tests; apply secure-design patterns.",
                module=self.name,
            ),
            Finding(
                title="A09 Security Logging & Monitoring — manual review required",
                severity=Severity.INFO,
                target=target,
                owasp="A09",
                cwe="CWE-778",
                description="Logging and monitoring gaps are not remotely "
                "observable. Confirm that authentication failures, access-control "
                "failures, and input-validation failures are logged, alerted, and "
                "tamper-resistant.",
                remediation="Centralize logs; alert on security-relevant events; "
                "ensure logs are retained and protected.",
                module=self.name,
            ),
        ]
