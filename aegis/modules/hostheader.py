"""
A01 — Host header injection.

Sends a spoofed Host / X-Forwarded-Host and checks whether the value is
reflected in a redirect Location or in page content. Reflected Host values
enable password-reset-link poisoning, web-cache poisoning, and routing to
attacker infrastructure. Benign (two extra requests).
"""

from __future__ import annotations

from urllib.parse import urlparse

from . import BaseModule, register
from ..core.findings import Finding, Severity
from ..core.util import origin

CANARY = "aegis-host-injection.example"


@register
class HostHeaderModule(BaseModule):
    name = "hostheader"
    description = "Host / X-Forwarded-Host header injection surface"
    active = True

    def run(self, target: str) -> list[Finding]:
        base = origin(target)
        for hname in ("Host", "X-Forwarded-Host"):
            try:
                resp = self.http.request(base + "/", headers={hname: CANARY})
            except Exception:  # noqa: BLE001
                continue
            if resp.status == 0:
                continue
            loc = resp.header("Location", "")
            in_loc = CANARY in loc
            in_body = CANARY in resp.text[:60000]
            if in_loc or in_body:
                where = "Location header" if in_loc else "response body"
                return [
                    Finding(
                        title=f"Host header reflected via '{hname}'",
                        severity=Severity.MEDIUM,
                        target=base,
                        owasp="A01",
                        cwe="CWE-644",
                        description=f"A spoofed {hname} value was reflected in the "
                        f"{where}. Attacker-controlled Host values enable "
                        "password-reset poisoning, cache poisoning, and SSRF-style "
                        "routing.",
                        evidence=f"Injected '{CANARY}' reflected in {where}.",
                        remediation="Validate the Host header against an allowlist "
                        "of expected domains (Django ALLOWED_HOSTS); never build "
                        "absolute URLs or email links from the request Host.",
                        module=self.name,
                        confidence="tentative",
                    )
                ]
        return []
