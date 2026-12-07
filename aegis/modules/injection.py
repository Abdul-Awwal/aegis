"""
A03 — Injection (SQLi / reflected XSS / command-injection indicators).

SAFETY MODEL
------------
* Only runs when the scope sets rules_of_engagement.allow_active_injection_probes.
* Uses *benign, detection-oriented* payloads: a single quote to surface SQL
  error strings, a uniquely-tagged marker to detect unencoded reflection, and
  a harmless `;echo` style token to spot command-exec reflection. It never runs
  destructive statements (no DROP/DELETE/sleep-based DoS), never chains OS
  commands that act, and never attempts to extract data.
* It reports *indicators* for a human to confirm — it is not an exploiter.
"""

from __future__ import annotations

import random
import re
import uuid
from urllib.parse import urlencode, urlparse, parse_qsl, urlunparse, quote

from . import BaseModule, register
from ..core.findings import Finding, Severity

SQL_ERROR_SIGNS = [
    r"you have an error in your sql syntax",
    r"warning:\s+mysql",
    r"unclosed quotation mark after the character string",
    r"pg_query\(\):",
    r"sqlite3?\.operationalerror",
    r"ora-\d{5}",
    r"odbc sql server driver",
]
SQL_ERROR_RE = re.compile("|".join(SQL_ERROR_SIGNS), re.I)


@register
class InjectionModule(BaseModule):
    name = "injection"
    description = "SQLi/XSS/command-injection indicator detection (active)"
    active = True

    def run(self, target: str) -> list[Finding]:
        if not self.scope.roe.allow_active_injection_probes:
            return [
                Finding(
                    title="Injection probing skipped (not authorized by RoE)",
                    severity=Severity.INFO,
                    target=target,
                    owasp="A03",
                    description="Active injection probes are disabled in the scope "
                    "rules of engagement. Enable allow_active_injection_probes to "
                    "run these checks.",
                    module=self.name,
                )
            ]

        parsed = urlparse(target)
        params = parse_qsl(parsed.query)
        if not params:
            # Nothing to inject into; try a common reflective param non-destructively.
            params = [("q", "test")]

        findings: list[Finding] = []
        findings.extend(self._test_sql(parsed, params, target))
        findings.extend(self._test_xss(parsed, params, target))
        findings.extend(self._test_cmd(parsed, params, target))
        findings.extend(self._test_crlf(parsed, params, target))
        return findings

    def _mutate(self, parsed, params, idx, value):
        new = list(params)
        new[idx] = (params[idx][0], value)
        return urlunparse(parsed._replace(query=urlencode(new)))

    def _test_sql(self, parsed, params, target) -> list[Finding]:
        out: list[Finding] = []
        for i, (k, _v) in enumerate(params):
            url = self._mutate(parsed, params, i, _v + "'")
            try:
                resp = self.http.request(url)
            except Exception:  # noqa: BLE001
                continue
            if resp.status and SQL_ERROR_RE.search(resp.text):
                out.append(
                    Finding(
                        title=f"Possible SQL injection in parameter '{k}'",
                        severity=Severity.HIGH,
                        target=url,
                        owasp="A03",
                        cwe="CWE-89",
                        description="A single-quote probe triggered a database "
                        "error string, indicating unsanitized input reaches a SQL "
                        "query. Confirm manually before exploitation.",
                        evidence=_snippet(resp.text, SQL_ERROR_RE),
                        remediation="Use parameterized queries / prepared "
                        "statements; never concatenate input into SQL.",
                        module=self.name,
                        confidence="tentative",
                    )
                )
        return out

    def _test_xss(self, parsed, params, target) -> list[Finding]:
        out: list[Finding] = []
        marker = f"aegisXSS{uuid.uuid4().hex[:8]}"
        payload = f"<{marker}>"
        for i, (k, _v) in enumerate(params):
            url = self._mutate(parsed, params, i, payload)
            try:
                resp = self.http.request(url)
            except Exception:  # noqa: BLE001
                continue
            # Unencoded reflection of our angle-bracket marker = injection point.
            if resp.status and payload in resp.text:
                out.append(
                    Finding(
                        title=f"Reflected input without encoding in '{k}' (XSS)",
                        severity=Severity.HIGH,
                        target=url,
                        owasp="A03",
                        cwe="CWE-79",
                        description="A unique marker containing angle brackets was "
                        "reflected unencoded in the response, a strong indicator of "
                        "reflected cross-site scripting.",
                        evidence=f"Marker '{payload}' reflected verbatim.",
                        remediation="Context-aware output encoding; set a strict "
                        "CSP; validate input.",
                        module=self.name,
                        confidence="firm",
                    )
                )
        return out


    def _test_cmd(self, parsed, params, target) -> list[Finding]:
        """Command-injection via benign arithmetic command substitution.

        Payload `$(expr A \\* B)` evaluates to A*B only if a shell executes it.
        The product appears in the response ONLY on execution; on mere reflection
        the literal 'expr A' appears instead. That distinguishes the two.
        """
        out: list[Finding] = []
        for i, (k, _v) in enumerate(params):
            a, b = random.randint(211, 499), random.randint(211, 499)
            product = str(a * b)
            payload = f"$(expr {a} \\* {b})"
            url = self._mutate(parsed, params, i, payload)
            try:
                resp = self.http.request(url)
            except Exception:  # noqa: BLE001
                continue
            if not resp.status:
                continue
            executed = product in resp.text and f"expr {a}" not in resp.text
            if executed:
                out.append(
                    Finding(
                        title=f"Possible OS command injection in parameter '{k}'",
                        severity=Severity.CRITICAL,
                        target=url,
                        owasp="A03",
                        cwe="CWE-78",
                        description="A benign arithmetic command-substitution probe "
                        f"evaluated server-side ({a}*{b} returned {product}), a "
                        "strong indicator that input reaches an OS shell. Confirm "
                        "carefully and do NOT run destructive commands.",
                        evidence=f"Computed value {product} present; literal payload "
                        "absent (indicates execution, not reflection).",
                        remediation="Never pass user input to a shell; use native "
                        "APIs with argument arrays; apply strict allowlists.",
                        module=self.name,
                        confidence="tentative",
                    )
                )
        return out

    def _test_crlf(self, parsed, params, target) -> list[Finding]:
        """CRLF / HTTP response-header injection via an encoded newline payload."""
        out: list[Finding] = []
        canary = f"aegiscrlf{uuid.uuid4().hex[:6]}"
        # Pre-encoded CRLF so urllib sends the request line cleanly; the server
        # decodes it and, if vulnerable, writes our header into the response.
        raw_payload = f"x%0d%0aX-Aegis-CRLF:%20{canary}"
        for i, (k, _v) in enumerate(params):
            url = self._raw_mutate(parsed, params, i, raw_payload)
            try:
                resp = self.http.request(url)
            except Exception:  # noqa: BLE001
                continue
            if canary in resp.header("X-Aegis-CRLF"):
                out.append(
                    Finding(
                        title=f"CRLF / HTTP response-header injection in '{k}'",
                        severity=Severity.HIGH,
                        target=url,
                        owasp="A03",
                        cwe="CWE-113",
                        description="An encoded CRLF in the parameter caused a new "
                        "response header to appear, confirming header injection "
                        "(can lead to response splitting, cache poisoning, XSS).",
                        evidence=f"Injected header 'X-Aegis-CRLF: {canary}' observed.",
                        remediation="Strip/encode CR and LF in any value written to "
                        "response headers; use framework APIs that reject them.",
                        module=self.name,
                        confidence="firm",
                    )
                )
        return out

    def _raw_mutate(self, parsed, params, idx, raw_value):
        """Rebuild the query with one param set to a raw (already-encoded) value."""
        pairs = []
        for j, (k, v) in enumerate(params):
            pairs.append(f"{k}={raw_value}" if j == idx else f"{k}={quote(v)}")
        return urlunparse(parsed._replace(query="&".join(pairs)))


def _snippet(text: str, rx: re.Pattern) -> str:
    m = rx.search(text)
    if not m:
        return ""
    start = max(0, m.start() - 40)
    return text[start : m.end() + 40].replace("\n", " ").strip()[:160]
