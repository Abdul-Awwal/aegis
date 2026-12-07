"""
A01 — Open Redirect.

Tests redirect-style parameters by pointing them at an attacker-controlled
canary host and checking whether the server's Location header follows. The
redirect is NOT followed (so nothing leaves scope); only the Location header is
inspected. Gated behind allow_active_injection_probes since it sends crafted
parameter values.
"""

from __future__ import annotations

from urllib.parse import urlencode, urlparse, parse_qsl, urlunparse

from . import BaseModule, register
from ..core.findings import Finding, Severity

REDIRECT_PARAMS = {
    "next", "redirect", "redirect_uri", "redirect_url", "redirecturl", "url",
    "return", "returnurl", "return_url", "returnto", "dest", "destination",
    "continue", "goto", "target", "to", "u", "r", "out", "link", "forward",
    "callback", "checkout_url", "image_url",
}
CANARY_HOST = "aegis-redirect.example"
_REDIRECT_CODES = {301, 302, 303, 307, 308}


@register
class OpenRedirectModule(BaseModule):
    name = "redirect"
    description = "Open redirect on url/next-style parameters (active)"
    active = True

    def run(self, target: str) -> list[Finding]:
        if not self.scope.roe.allow_active_injection_probes:
            return []
        parsed = urlparse(target)
        params = parse_qsl(parsed.query)
        payloads = [f"https://{CANARY_HOST}/", f"//{CANARY_HOST}/"]
        findings: list[Finding] = []

        candidates = [i for i, (k, _) in enumerate(params)
                      if k.lower() in REDIRECT_PARAMS]
        if candidates:
            for i in candidates:
                name = params[i][0]
                if self._probe_existing(parsed, params, i, payloads, name, findings):
                    continue
        else:
            # No redirect-looking parameter present; try injecting common ones.
            for name in ("next", "redirect", "url", "return"):
                extra = params + [(name, payloads[0])]
                url = urlunparse(parsed._replace(query=urlencode(extra)))
                f = self._check(url, name)
                if f:
                    findings.append(f)
                    break
        return findings

    def _probe_existing(self, parsed, params, idx, payloads, name, findings) -> bool:
        for pl in payloads:
            new = list(params)
            new[idx] = (params[idx][0], pl)
            url = urlunparse(parsed._replace(query=urlencode(new)))
            f = self._check(url, name)
            if f:
                findings.append(f)
                return True
        return False

    def _check(self, url: str, name: str):
        try:
            resp = self.http.request(url, allow_redirects=False)
        except Exception:  # noqa: BLE001
            return None
        if resp.status not in _REDIRECT_CODES:
            return None
        loc = resp.header("Location", "")
        netloc = urlparse(loc).netloc
        if netloc == CANARY_HOST or loc.startswith(f"//{CANARY_HOST}") \
                or loc.startswith(f"https://{CANARY_HOST}"):
            return Finding(
                title=f"Open redirect via parameter '{name}'",
                severity=Severity.MEDIUM,
                target=url,
                owasp="A01",
                cwe="CWE-601",
                description="A redirect parameter sent the client to an "
                "attacker-controlled host. Open redirects enable convincing "
                "phishing and can be chained to steal OAuth tokens.",
                evidence=f"HTTP {resp.status}; Location: {loc[:120]}",
                remediation="Allowlist redirect destinations; reject absolute and "
                "protocol-relative URLs to external hosts.",
                references=["https://cwe.mitre.org/data/definitions/601.html"],
                module=self.name,
                confidence="firm",
            )
        return None
