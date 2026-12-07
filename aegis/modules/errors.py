"""
A05 — Security Misconfiguration: verbose errors & framework debug pages.

Sends a few benign requests likely to surface an unhandled error or a debug
page (Django/Flask/Laravel), then looks for debug/stack-trace markers. For a
Django site this is especially valuable: with DEBUG=True even a 404 page leaks
the URL configuration and settings.
"""

from __future__ import annotations

import uuid

from . import BaseModule, register
from ..core.findings import Finding, Severity
from ..core.util import origin

# marker (lowercase) -> (title, severity)
DEBUG_MARKERS = [
    ("you're seeing this error because you have debug = true",
     "Django DEBUG mode enabled", Severity.HIGH),
    ("using the urlconf defined in",
     "Django debug 404 leaks URL configuration", Severity.MEDIUM),
    ("werkzeug debugger", "Flask/Werkzeug interactive debugger exposed", Severity.HIGH),
    ("traceback (most recent call last)", "Python stack trace disclosed",
     Severity.MEDIUM),
    ("whoops, looks like something went wrong", "Laravel debug page exposed",
     Severity.HIGH),
    ("exception value:", "Framework debug/exception page disclosed",
     Severity.MEDIUM),
    ("/site-packages/", "Server filesystem paths disclosed in error",
     Severity.MEDIUM),
    ("stack trace:", "Stack trace disclosed", Severity.MEDIUM),
]


@register
class ErrorsModule(BaseModule):
    name = "errors"
    description = "Verbose error pages / debug mode (Django, Flask, Laravel)"
    active = True

    def run(self, target: str) -> list[Finding]:
        base = origin(target)
        probes = [
            f"{base}/aegis-nonexistent-{uuid.uuid4().hex[:10]}",  # Django debug 404
            f"{base}/?id[]=1&id[]=2",                              # type confusion
            f"{base}/%c0%ae%c0%ae",                                # bad encoding
        ]
        findings: list[Finding] = []
        seen: set[str] = set()

        for url in probes:
            try:
                resp = self.http.request(url)
            except Exception:  # noqa: BLE001
                continue
            if resp.status == 0:
                continue
            low = resp.text.lower()
            for marker, title, sev in DEBUG_MARKERS:
                if marker in low and title not in seen:
                    seen.add(title)
                    findings.append(
                        Finding(
                            title=title,
                            severity=sev,
                            target=url,
                            owasp="A05",
                            cwe="CWE-215",
                            description="The application returned a verbose error or "
                            "debug page leaking stack traces, file paths, or "
                            "configuration. In production this is an information leak "
                            "and usually means debug mode is enabled.",
                            evidence=_evidence(resp.text, marker),
                            remediation="Disable debug in production (Django "
                            "DEBUG=False, Flask debug=False, Laravel APP_DEBUG=false); "
                            "serve generic error pages; log details server-side only.",
                            module=self.name,
                            confidence="firm",
                        )
                    )
        return findings


def _evidence(text: str, marker: str) -> str:
    i = text.lower().find(marker)
    return text[max(0, i - 20): i + 110].replace("\n", " ").strip()[:160]
