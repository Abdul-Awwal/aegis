"""
A10 — Server-Side Request Forgery (SSRF) surface detection.

Detection-only: identifies parameters that look like they fetch a URL
server-side (url=, redirect=, next=, image=, callback=...) and flags them
for manual SSRF testing. It does NOT point the server at internal metadata
endpoints or attempt to reach cloud credentials — that would be intrusive and
is left to the human tester to perform deliberately within RoE.
"""

from __future__ import annotations

from urllib.parse import urlparse, parse_qsl

from . import BaseModule, register
from ..core.findings import Finding, Severity

SSRF_PARAM_NAMES = {
    "url", "uri", "link", "redirect", "redirect_uri", "next", "dest",
    "destination", "image", "img", "fetch", "feed", "callback", "webhook",
    "proxy", "target", "domain", "host", "site", "open",
}


@register
class SSRFModule(BaseModule):
    name = "ssrf"
    description = "Detects URL-fetching parameters (SSRF surface)"
    active = False

    def run(self, target: str) -> list[Finding]:
        parsed = urlparse(target)
        params = dict(parse_qsl(parsed.query))
        findings: list[Finding] = []
        for name in params:
            if name.lower() in SSRF_PARAM_NAMES:
                findings.append(
                    Finding(
                        title=f"Potential SSRF surface: parameter '{name}'",
                        severity=Severity.MEDIUM,
                        target=target,
                        owasp="A10",
                        cwe="CWE-918",
                        description="A parameter whose name suggests the server "
                        "fetches a URL was found. Manually test whether it can be "
                        "pointed at internal/metadata addresses, under RoE.",
                        evidence=f"{name}={params[name][:60]}",
                        remediation="Enforce an allowlist of destinations; block "
                        "link-local/metadata ranges (169.254.169.254, RFC1918); "
                        "resolve-then-validate before fetching.",
                        references=[
                            "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/"
                        ],
                        module=self.name,
                        confidence="tentative",
                    )
                )
        return findings
