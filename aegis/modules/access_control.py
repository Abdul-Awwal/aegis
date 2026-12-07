"""
A01 — Broken Access Control.

Detects path-traversal reflection, unauthenticated reachability of
admin-ish endpoints, and missing authorization on sensitive paths. All
detection-only — it flags reachable surfaces for the tester to validate,
it does not pivot or escalate.
"""

from __future__ import annotations

from . import BaseModule, register
from ..core.findings import Finding, Severity
from ..core.util import origin, calibrate_soft404, is_soft404

ADMIN_PATHS = [
    "/admin", "/admin/", "/administrator", "/manage", "/dashboard",
    "/console", "/.git/HEAD", "/api/internal", "/debug", "/metrics",
]

TRAVERSAL_PROBE = "/..%2f..%2f..%2fetc%2fpasswd"


@register
class AccessControlModule(BaseModule):
    name = "access_control"
    description = "Unauthenticated admin surfaces, path traversal indicators"
    active = True

    def run(self, target: str) -> list[Finding]:
        base = origin(target)  # admin paths live at the web root
        findings: list[Finding] = []
        baseline = calibrate_soft404(self.http, base)

        for p in ADMIN_PATHS:
            url = base + p
            try:
                resp = self.http.request(url)
            except Exception:  # noqa: BLE001
                continue
            if resp.status in (200, 301, 302) and resp.status != 401 \
                    and resp.status != 403:
                if is_soft404(resp, baseline):
                    continue  # generic catch-all page, not a real endpoint
                body = resp.text.lower()
                looks_admin = any(w in body for w in
                                  ("login", "admin", "dashboard", "console",
                                   "username", "password"))
                if looks_admin or p in ("/.git/HEAD", "/metrics", "/debug"):
                    findings.append(
                        Finding(
                            title=f"Reachable sensitive endpoint: {p}",
                            severity=Severity.MEDIUM,
                            target=url,
                            owasp="A01",
                            cwe="CWE-284",
                            description="An administrative or internal endpoint "
                            "responded without requiring authentication at the "
                            "gateway. Verify whether access control is enforced "
                            "server-side.",
                            evidence=f"HTTP {resp.status} at {p}.",
                            remediation="Require authentication/authorization on "
                            "all admin and internal endpoints; deny by default.",
                            module=self.name,
                            confidence="tentative",
                        )
                    )

        findings.extend(self._traversal(base))
        return findings

    def _traversal(self, base) -> list[Finding]:
        url = base + TRAVERSAL_PROBE
        try:
            resp = self.http.request(url)
        except Exception:  # noqa: BLE001
            return []
        if resp.status == 200 and "root:x:0:0" in resp.text:
            return [
                Finding(
                    title="Path traversal — /etc/passwd disclosed",
                    severity=Severity.CRITICAL,
                    target=url,
                    owasp="A01",
                    cwe="CWE-22",
                    description="A directory-traversal sequence returned the "
                    "contents of /etc/passwd, confirming arbitrary file read.",
                    evidence="Response contains 'root:x:0:0'.",
                    remediation="Canonicalize and validate file paths; never pass "
                    "user input to filesystem APIs; use an allowlist.",
                    module=self.name,
                    confidence="certain",
                )
            ]
        return []
