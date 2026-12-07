"""
A08 — Software & Data Integrity Failures.

Checks for third-party scripts loaded without Subresource Integrity (SRI),
mixed-content script loads, and missing integrity on external resources.
"""

from __future__ import annotations

import re

from . import BaseModule, register
from ..core.findings import Finding, Severity

SCRIPT_RE = re.compile(r"<script\b[^>]*>", re.I)
SRC_RE = re.compile(r'src=["\']([^"\']+)["\']', re.I)
INTEGRITY_RE = re.compile(r"\bintegrity=", re.I)


@register
class IntegrityModule(BaseModule):
    name = "integrity"
    description = "Subresource Integrity (SRI) and mixed-content checks"
    active = False

    def run(self, target: str) -> list[Finding]:
        resp = self.http.request(target)
        if resp.status == 0:
            return []
        findings: list[Finding] = []
        page_https = target.startswith("https://")
        external_no_sri = []
        mixed = []

        for tag in SCRIPT_RE.findall(resp.text):
            src_m = SRC_RE.search(tag)
            if not src_m:
                continue
            src = src_m.group(1)
            is_external = src.startswith(("http://", "https://", "//"))
            if is_external and not INTEGRITY_RE.search(tag):
                external_no_sri.append(src)
            if page_https and src.startswith("http://"):
                mixed.append(src)

        if external_no_sri:
            findings.append(
                Finding(
                    title="External scripts loaded without Subresource Integrity",
                    severity=Severity.MEDIUM,
                    target=target,
                    owasp="A08",
                    cwe="CWE-494",
                    description="Third-party scripts are included without an "
                    "integrity hash; a compromised CDN could inject malicious code.",
                    evidence="; ".join(external_no_sri[:5])[:300],
                    remediation="Add integrity + crossorigin attributes (SRI) to "
                    "all external <script>/<link> resources, or self-host.",
                    module=self.name,
                )
            )
        if mixed:
            findings.append(
                Finding(
                    title="Mixed content: HTTP script on an HTTPS page",
                    severity=Severity.HIGH,
                    target=target,
                    owasp="A08",
                    cwe="CWE-311",
                    description="Scripts loaded over cleartext on a secure page can "
                    "be modified in transit, undermining the whole page.",
                    evidence="; ".join(mixed[:5])[:300],
                    remediation="Load all subresources over HTTPS.",
                    module=self.name,
                    confidence="certain",
                )
            )
        return findings
