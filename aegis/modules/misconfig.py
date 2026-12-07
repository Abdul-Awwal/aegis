"""
A05 — Security Misconfiguration: exposed sensitive paths, directory listing,
verbose errors, and dangerous HTTP methods. Non-destructive probing of a
curated wordlist of *commonly exposed* files.
"""

from __future__ import annotations

from . import BaseModule, register
from ..core.findings import Finding, Severity
from ..core.util import origin, calibrate_soft404, is_soft404

SENSITIVE_PATHS = [
    ("/.git/config", Severity.HIGH, "Exposed git repository configuration"),
    ("/.env", Severity.CRITICAL, "Exposed environment file (likely secrets)"),
    ("/.aws/credentials", Severity.CRITICAL, "Exposed AWS credentials file"),
    ("/config.php.bak", Severity.HIGH, "Backup of configuration file"),
    ("/wp-config.php.bak", Severity.HIGH, "Exposed WordPress config backup"),
    ("/phpinfo.php", Severity.MEDIUM, "phpinfo() page discloses environment"),
    ("/server-status", Severity.MEDIUM, "Apache server-status exposed"),
    ("/actuator/health", Severity.LOW, "Spring Boot actuator reachable"),
    ("/actuator/env", Severity.HIGH, "Spring actuator env (may leak secrets)"),
    ("/.DS_Store", Severity.LOW, "macOS .DS_Store reveals directory structure"),
    ("/swagger-ui/index.html", Severity.INFO, "API documentation exposed"),
    ("/.well-known/security.txt", Severity.INFO, "security.txt present (good)"),
    ("/backup.zip", Severity.HIGH, "Exposed backup archive"),
    ("/robots.txt", Severity.INFO, "robots.txt (reconnaissance value)"),
]


@register
class MisconfigModule(BaseModule):
    name = "misconfig"
    description = "Exposed files, directory listing, verbose errors, HTTP methods"
    active = True  # it requests extra paths

    def run(self, target: str) -> list[Finding]:
        base = origin(target)  # probe paths at the web root, not the target's path/query
        findings: list[Finding] = []

        # Calibrate against the server's "unknown path" behavior first.
        baseline = calibrate_soft404(self.http, base)
        if baseline and baseline["status"] == 200:
            findings.append(
                Finding(
                    title="Server returns HTTP 200 for unknown paths (soft-404)",
                    severity=Severity.INFO,
                    target=base,
                    owasp="A05",
                    cwe="CWE-392",
                    description="A random nonexistent path returned HTTP 200 instead "
                    "of 404. File-exposure checks are calibrated against this so "
                    "generic pages are not misreported as exposed files.",
                    evidence=f"Baseline: HTTP 200, {baseline['size']} bytes.",
                    remediation="Return proper 404 for unknown resources so missing "
                    "content is distinguishable from present content.",
                    module=self.name,
                    confidence="certain",
                )
            )

        for path, sev, desc in SENSITIVE_PATHS:
            url = base + path
            try:
                resp = self.http.request(url)
            except Exception:  # noqa: BLE001 - scope errors already handled upstream
                continue
            if resp.status == 200 and not is_soft404(resp, baseline) \
                    and self._looks_real(path, resp):
                # security.txt / robots.txt presence is informational, not a flaw
                is_good = path.endswith("security.txt")
                findings.append(
                    Finding(
                        title=("Present: " if is_good else "Exposed resource: ")
                        + path,
                        severity=Severity.INFO if is_good else sev,
                        target=url,
                        owasp="A05",
                        cwe="CWE-538",
                        description=desc,
                        evidence=f"HTTP 200, {len(resp.body)} bytes.",
                        remediation="Remove the file from the web root or block "
                        "access; rotate any exposed secrets immediately.",
                        module=self.name,
                        confidence="firm",
                    )
                )

        findings.extend(self._check_methods(base))
        findings.extend(self._check_dir_listing(base))
        return findings

    def _looks_real(self, path, resp) -> bool:
        # Guard against catch-all 200 pages: sensitive files shouldn't be HTML.
        ctype = resp.header("Content-Type", "").lower()
        if path.endswith((".env", ".config", "credentials")) and "html" in ctype:
            return False
        return len(resp.body) > 0

    def _check_methods(self, base) -> list[Finding]:
        try:
            resp = self.http.request(base + "/", method="OPTIONS")
        except Exception:  # noqa: BLE001
            return []
        allow = resp.header("Allow", "")
        risky = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT")
                 if m in allow.upper()]
        if risky:
            return [
                Finding(
                    title="Dangerous HTTP methods enabled",
                    severity=Severity.MEDIUM,
                    target=base,
                    owasp="A05",
                    cwe="CWE-650",
                    description="The server advertises write/debug HTTP methods "
                    "that are rarely needed and expand attack surface.",
                    evidence=f"Allow: {allow}",
                    remediation="Disable PUT/DELETE/TRACE/CONNECT unless required.",
                    module=self.name,
                )
            ]
        return []

    def _check_dir_listing(self, target) -> list[Finding]:
        try:
            resp = self.http.request(target.rstrip("/") + "/")
        except Exception:  # noqa: BLE001
            return []
        body = resp.text.lower()
        if resp.status == 200 and ("index of /" in body or "<title>directory listing"
                                   in body):
            return [
                Finding(
                    title="Directory listing enabled",
                    severity=Severity.MEDIUM,
                    target=target,
                    owasp="A05",
                    cwe="CWE-548",
                    description="Auto-generated directory index exposes file names.",
                    evidence="Response contains 'Index of /'.",
                    remediation="Disable automatic directory indexing.",
                    module=self.name,
                )
            ]
        return []
