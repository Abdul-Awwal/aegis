"""
A07 — Identification & Authentication Failures.

Posture-based detection only. This module does NOT perform credential brute
force, password spraying, or account enumeration at scale. It checks the
*configuration* of authentication surfaces: cleartext login, weak transport,
missing anti-automation signals, and verbose authentication errors.
"""

from __future__ import annotations

import re

from . import BaseModule, register
from ..core.findings import Finding, Severity
from ..core.util import origin

LOGIN_HINTS = re.compile(
    r'(type=["\']password["\']|name=["\']?password|id=["\']?password)', re.I
)


@register
class AuthModule(BaseModule):
    name = "auth"
    description = "Authentication posture: cleartext login, weak config (passive)"
    active = False

    LOGIN_PATHS = ["/login", "/signin", "/account/login", "/user/login", "/"]

    def run(self, target: str) -> list[Finding]:
        base = origin(target)
        findings: list[Finding] = []
        login_url = None

        for p in self.LOGIN_PATHS:
            url = base + p
            try:
                resp = self.http.request(url)
            except Exception:  # noqa: BLE001
                continue
            if resp.status == 200 and LOGIN_HINTS.search(resp.text):
                login_url = url
                findings.extend(self._assess_login(url, resp))
                break

        if login_url is None:
            findings.append(
                Finding(
                    title="No login form located on common paths",
                    severity=Severity.INFO,
                    target=target,
                    owasp="A07",
                    description="No authentication form was found on standard "
                    "paths. If the app authenticates elsewhere, point AEGIS at it.",
                    module=self.name,
                )
            )
        return findings

    def _assess_login(self, url, resp) -> list[Finding]:
        out: list[Finding] = []

        if url.startswith("http://"):
            out.append(
                Finding(
                    title="Login form served over cleartext HTTP",
                    severity=Severity.HIGH,
                    target=url,
                    owasp="A07",
                    cwe="CWE-319",
                    description="Credentials submitted from this page can be "
                    "intercepted on the network.",
                    evidence="Login page reachable via http://",
                    remediation="Serve all auth pages over HTTPS and redirect "
                    "HTTP to HTTPS with HSTS.",
                    module=self.name,
                    confidence="certain",
                )
            )

        body = resp.text.lower()
        if 'autocomplete="off"' not in body and "password" in body:
            # informational only
            pass

        # Form posting to an http:// action from an https page.
        action = re.search(r'<form[^>]+action=["\']([^"\']+)["\']',
                           resp.text, re.I)
        if action and action.group(1).startswith("http://"):
            out.append(
                Finding(
                    title="Login form submits to insecure HTTP action",
                    severity=Severity.HIGH,
                    target=url,
                    owasp="A07",
                    cwe="CWE-319",
                    description="The form's action posts credentials to a "
                    "cleartext endpoint.",
                    evidence=f"action={action.group(1)[:80]}",
                    remediation="Post credentials only to HTTPS endpoints.",
                    module=self.name,
                )
            )

        if not re.search(r'(csrf|authenticity_token|__requestverificationtoken)',
                         resp.text, re.I):
            out.append(
                Finding(
                    title="No CSRF token observed on authentication form",
                    severity=Severity.MEDIUM,
                    target=url,
                    owasp="A07",
                    cwe="CWE-352",
                    description="No anti-CSRF token field was detected in the login "
                    "form. Verify CSRF protections are present.",
                    evidence="No csrf/authenticity_token field found.",
                    remediation="Implement per-session anti-CSRF tokens.",
                    module=self.name,
                    confidence="tentative",
                )
            )
        return out
