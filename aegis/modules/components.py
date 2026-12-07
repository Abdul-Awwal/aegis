"""
A06 — Vulnerable and Outdated Components.

Fingerprints server/framework/library versions from headers and HTML, then
flags end-of-life or version-disclosing technology. (Offline heuristic: it
does not query a live CVE feed — it points the tester at what to verify.)
"""

from __future__ import annotations

import re

from . import BaseModule, register
from ..core.findings import Finding, Severity

# Minimal built-in knowledge base of EOL / notably-old markers.
EOL_HINTS = {
    "php/5": "PHP 5.x is end-of-life (no security fixes since 2019).",
    "php/7.0": "PHP 7.0 is end-of-life.",
    "php/7.1": "PHP 7.1 is end-of-life.",
    "openssl/1.0": "OpenSSL 1.0.x is end-of-life.",
    "apache/2.2": "Apache httpd 2.2 is end-of-life.",
    "nginx/1.1": "Very old nginx 1.1x branch.",
    "jquery/1.": "jQuery 1.x has known XSS issues; upgrade to 3.x.",
    "jquery/2.": "jQuery 2.x is unsupported.",
    "bootstrap/3": "Bootstrap 3 is end-of-life.",
}

VERSION_RE = re.compile(r"([a-zA-Z][\w\-]*)[/ ]v?(\d+\.\d+(?:\.\d+)?)")
JS_LIB_RE = re.compile(
    r'(?:/|\b)(jquery|angular|react|vue|bootstrap|lodash)[.\-]'
    r'(?:min\.)?(?:js)?v?(\d+\.\d+(?:\.\d+)?)',
    re.I,
)


@register
class ComponentsModule(BaseModule):
    name = "components"
    description = "Software/library version fingerprinting and EOL detection"
    active = False

    def run(self, target: str) -> list[Finding]:
        resp = self.http.request(target)
        if resp.status == 0:
            return []
        findings: list[Finding] = []
        fingerprints: list[str] = []

        for h in ("Server", "X-Powered-By", "X-AspNet-Version"):
            val = resp.header(h)
            if val:
                fingerprints.append(val)

        body = resp.text[:200_000]
        for m in JS_LIB_RE.finditer(body):
            fingerprints.append(f"{m.group(1).lower()}/{m.group(2)}")

        seen = set()
        for fp in fingerprints:
            low = fp.lower()
            for marker, note in EOL_HINTS.items():
                if marker in low and marker not in seen:
                    seen.add(marker)
                    findings.append(
                        Finding(
                            title=f"Outdated/EOL component detected: {fp}",
                            severity=Severity.MEDIUM,
                            target=target,
                            owasp="A06",
                            cwe="CWE-1104",
                            description=note,
                            evidence=f"Fingerprint: {fp}",
                            remediation="Upgrade to a supported release and track "
                            "CVEs for this component.",
                            module=self.name,
                            confidence="tentative",
                        )
                    )

        if fingerprints:
            findings.append(
                Finding(
                    title="Technology fingerprint collected",
                    severity=Severity.INFO,
                    target=target,
                    owasp="A06",
                    cwe="CWE-200",
                    description="Versioned technology was inferred from the "
                    "response. Cross-reference each against a CVE database.",
                    evidence="; ".join(sorted(set(fingerprints)))[:400],
                    remediation="Minimize version disclosure; patch components.",
                    module=self.name,
                    confidence="firm",
                )
            )
        return findings
