"""
A05 — Security Misconfiguration: HTTP security headers & cookie flags.
"""

from __future__ import annotations

from . import BaseModule, register
from ..core.findings import Finding, Severity


@register
class HeadersModule(BaseModule):
    name = "headers"
    description = "Security response headers and cookie attribute checks"
    active = False

    CHECKS = [
        (
            "Strict-Transport-Security",
            Severity.MEDIUM,
            "CWE-319",
            "HSTS not set — connections may be downgraded to cleartext.",
            "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
        ),
        (
            "Content-Security-Policy",
            Severity.MEDIUM,
            "CWE-1021",
            "No Content-Security-Policy — weakens defense against XSS/clickjacking.",
            "Define a restrictive CSP; avoid 'unsafe-inline'/'unsafe-eval'.",
        ),
        (
            "X-Content-Type-Options",
            Severity.LOW,
            "CWE-430",
            "Missing X-Content-Type-Options — MIME sniffing possible.",
            "Add 'X-Content-Type-Options: nosniff'.",
        ),
        (
            "X-Frame-Options",
            Severity.LOW,
            "CWE-1021",
            "Missing X-Frame-Options / frame-ancestors — clickjacking risk.",
            "Add 'X-Frame-Options: DENY' or a CSP frame-ancestors directive.",
        ),
        (
            "Referrer-Policy",
            Severity.INFO,
            "CWE-200",
            "No Referrer-Policy — referrers may leak to third parties.",
            "Add 'Referrer-Policy: strict-origin-when-cross-origin'.",
        ),
    ]

    LEAKY_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"]

    def run(self, target: str) -> list[Finding]:
        resp = self.http.request(target)
        if resp.status == 0:
            return []
        findings: list[Finding] = []

        for name, sev, cwe, desc, fix in self.CHECKS:
            if not resp.header(name):
                findings.append(
                    Finding(
                        title=f"Missing security header: {name}",
                        severity=sev,
                        target=target,
                        owasp="A05",
                        cwe=cwe,
                        description=desc,
                        evidence=f"HTTP {resp.status}; header absent.",
                        remediation=fix,
                        module=self.name,
                        confidence="certain",
                    )
                )

        for h in self.LEAKY_HEADERS:
            val = resp.header(h)
            if val:
                findings.append(
                    Finding(
                        title=f"Information disclosure via '{h}' header",
                        severity=Severity.LOW,
                        target=target,
                        owasp="A05",
                        cwe="CWE-200",
                        description=f"The '{h}' header exposes software/version "
                        "details useful to an attacker for targeting known CVEs.",
                        evidence=f"{h}: {val}",
                        remediation=f"Suppress or genericize the '{h}' header.",
                        module=self.name,
                        confidence="certain",
                    )
                )

        findings.extend(self._check_cookies(target, resp))
        findings.extend(self._check_cache(target, resp))
        return findings

    def _check_cache(self, target, resp) -> list[Finding]:
        # Only meaningful for authenticated responses (session headers present).
        if not getattr(self.http, "session_headers", None):
            return []
        cc = resp.header("Cache-Control", "").lower()
        if "no-store" in cc or "private" in cc or "no-cache" in cc:
            return []
        return [
            Finding(
                title="Authenticated response is cacheable (no Cache-Control: no-store)",
                severity=Severity.LOW,
                target=target,
                owasp="A05",
                cwe="CWE-525",
                description="An authenticated response did not set a restrictive "
                "Cache-Control. Sensitive content may be stored by the browser or a "
                "shared/CDN cache and served to another user.",
                evidence=f"Cache-Control: {resp.header('Cache-Control') or '(absent)'}",
                remediation="Set 'Cache-Control: no-store' (or private, no-cache) on "
                "authenticated or sensitive responses.",
                module=self.name,
            )
        ]

    def _check_cookies(self, target, resp) -> list[Finding]:
        out: list[Finding] = []
        for k, v in resp.headers.items():
            if k.lower() != "set-cookie":
                continue
            low = v.lower()
            name = v.split("=", 1)[0]
            missing = []
            if "httponly" not in low:
                missing.append("HttpOnly")
            if "secure" not in low:
                missing.append("Secure")
            if "samesite" not in low:
                missing.append("SameSite")
            if missing:
                out.append(
                    Finding(
                        title=f"Cookie '{name}' missing attributes: "
                        + ", ".join(missing),
                        severity=Severity.MEDIUM if "HttpOnly" in missing
                        else Severity.LOW,
                        target=target,
                        owasp="A05",
                        cwe="CWE-1004",
                        description="Session/auth cookies without HttpOnly, Secure, "
                        "and SameSite are exposed to theft and CSRF.",
                        evidence=v[:120],
                        remediation="Set HttpOnly; Secure; SameSite=Lax/Strict on "
                        "all sensitive cookies.",
                        module=self.name,
                        confidence="firm",
                    )
                )
        return out
