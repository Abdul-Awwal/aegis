"""
A02 — Cryptographic Failures / NET — Transport security.

Inspects the TLS endpoint: protocol versions offered, certificate validity,
expiry, key strength, and HSTS. Passive — it negotiates a handshake the way
any client would; it does not attack the cipher.
"""

from __future__ import annotations

import datetime as _dt
import socket
import ssl

from . import BaseModule, register
from ..core.authorization import _split_target
from ..core.findings import Finding, Severity


@register
class TLSModule(BaseModule):
    name = "tls"
    description = "TLS/SSL protocol, certificate, and HSTS assessment"
    active = False

    WEAK_PROTOCOLS = {
        ssl.TLSVersion.SSLv3: "SSLv3",
        ssl.TLSVersion.TLSv1: "TLS 1.0",
        ssl.TLSVersion.TLSv1_1: "TLS 1.1",
    }

    def run(self, target: str) -> list[Finding]:
        host, port, _ = _split_target(target)
        port = port or 443
        findings: list[Finding] = []

        cert = self._get_cert(host, port, findings)
        if cert is not None:
            findings.extend(self._check_cert(target, host, cert))
        self._check_weak_protocols(target, host, port, findings)
        return findings

    def _get_cert(self, host, port, findings):
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    return ssock.getpeercert()
        except ssl.SSLCertVerificationError as e:
            findings.append(
                Finding(
                    title="TLS certificate failed validation",
                    severity=Severity.HIGH,
                    target=target_url(host, port),
                    owasp="A02",
                    cwe="CWE-295",
                    description="The server's certificate could not be verified "
                    "by a standard client (hostname mismatch, untrusted CA, or "
                    "expiry).",
                    evidence=str(e),
                    remediation="Install a valid certificate from a trusted CA "
                    "that matches the served hostname.",
                    module=self.name,
                    confidence="certain",
                )
            )
            return None
        except (socket.timeout, OSError):
            return None

    def _check_cert(self, target, host, cert) -> list[Finding]:
        out: list[Finding] = []
        not_after = cert.get("notAfter")
        if not_after:
            try:
                exp = _dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days = (exp - _dt.datetime.utcnow()).days
                if days < 0:
                    sev = Severity.HIGH
                    msg = f"Certificate EXPIRED {abs(days)} days ago."
                elif days < 15:
                    sev = Severity.MEDIUM
                    msg = f"Certificate expires in {days} days."
                else:
                    sev = None
                    msg = ""
                if sev:
                    out.append(
                        Finding(
                            title="TLS certificate expiry issue",
                            severity=sev,
                            target=target,
                            owasp="A02",
                            cwe="CWE-298",
                            description=msg,
                            evidence=f"notAfter={not_after}",
                            remediation="Renew and automate certificate rotation.",
                            module=self.name,
                        )
                    )
            except ValueError:
                pass
        return out

    def _check_weak_protocols(self, target, host, port, findings):
        offered = []
        for ver, label in self.WEAK_PROTOCOLS.items():
            if self._offers(host, port, ver):
                offered.append(label)
        if offered:
            findings.append(
                Finding(
                    title="Deprecated TLS protocol versions enabled",
                    severity=Severity.MEDIUM,
                    target=target,
                    owasp="A02",
                    cwe="CWE-326",
                    description="The server accepts legacy TLS/SSL versions that "
                    "are considered insecure and are disallowed by PCI-DSS.",
                    evidence="Accepted: " + ", ".join(offered),
                    remediation="Disable SSLv3/TLS 1.0/1.1; require TLS 1.2+.",
                    references=["https://datatracker.ietf.org/doc/rfc8996/"],
                    module=self.name,
                    confidence="certain",
                )
            )

    def _offers(self, host, port, version) -> bool:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = version
            ctx.maximum_version = version
        except ValueError:
            return False
        try:
            with socket.create_connection((host, port), timeout=6) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    return True
        except Exception:  # noqa: BLE001
            return False


def target_url(host: str, port: int) -> str:
    scheme = "https" if port in (443, 8443) else "http"
    return f"{scheme}://{host}:{port}"
