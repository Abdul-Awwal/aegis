"""
NET — Network / service exposure (non-web-app surface).

A light, scope-gated TCP connect scan of the authorized ports plus a small
set of commonly sensitive service ports. Connect-scan only (full TCP
handshake, no raw sockets / SYN tricks), rate-limited, and strictly limited
to in-scope hosts. Flags exposed management/database services.
"""

from __future__ import annotations

import socket

from . import BaseModule, register
from ..core.authorization import _split_target
from ..core.findings import Finding, Severity

# port -> (service, severity-if-exposed, note)
NOTABLE_PORTS = {
    21: ("FTP", Severity.MEDIUM, "Cleartext file transfer."),
    22: ("SSH", Severity.INFO, "Remote admin; ensure key-only auth."),
    23: ("Telnet", Severity.HIGH, "Cleartext remote shell — should not be open."),
    25: ("SMTP", Severity.INFO, "Mail transfer."),
    445: ("SMB", Severity.HIGH, "SMB exposed to the network."),
    1433: ("MSSQL", Severity.HIGH, "Database port exposed."),
    3306: ("MySQL", Severity.HIGH, "Database port exposed."),
    3389: ("RDP", Severity.HIGH, "Remote Desktop exposed to the network."),
    5432: ("PostgreSQL", Severity.HIGH, "Database port exposed."),
    6379: ("Redis", Severity.CRITICAL, "Redis often unauthenticated by default."),
    9200: ("Elasticsearch", Severity.HIGH, "Search DB; often no auth."),
    27017: ("MongoDB", Severity.HIGH, "Database port exposed."),
    11211: ("Memcached", Severity.HIGH, "Amplification/data exposure risk."),
}


@register
class NetworkModule(BaseModule):
    name = "network"
    description = "TCP connect scan of authorized + notable service ports"
    active = True

    def run(self, target: str) -> list[Finding]:
        host, _port, _ = _split_target(target)
        findings: list[Finding] = []

        # Only scan ports the engagement authorized; if none specified, limit
        # to the notable set to stay conservative.
        ports = sorted(self.scope.ports) if self.scope.ports \
            else sorted(NOTABLE_PORTS)

        for port in ports:
            # Respect scope + rate limit via the shared limiter.
            if not self.scope.port_in_scope(port):
                continue
            self.http.limiter.wait()
            if self._open(host, port):
                svc, sev, note = NOTABLE_PORTS.get(
                    port, ("unknown", Severity.INFO, "Open port.")
                )
                findings.append(
                    Finding(
                        title=f"Open port {port}/tcp ({svc})",
                        severity=sev,
                        target=f"{host}:{port}",
                        owasp="NET",
                        cwe="CWE-668",
                        description=f"Port {port} ({svc}) accepted a TCP connection. "
                        + note,
                        evidence="TCP connect succeeded.",
                        remediation="Restrict exposure with a firewall/security "
                        "group; expose only what is required; require auth + TLS.",
                        module=self.name,
                        confidence="certain",
                    )
                )
        return findings

    def _open(self, host, port) -> bool:
        try:
            with socket.create_connection((host, port), timeout=4):
                return True
        except (socket.timeout, ConnectionRefusedError, OSError):
            return False
