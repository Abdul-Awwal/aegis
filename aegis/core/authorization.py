"""
Authorization & scope enforcement.
==================================

The single most important module in the framework. Every network-touching
action must pass through `Scope.assert_in_scope()`. A target that is not
explicitly authorized raises `OutOfScopeError` and the engine aborts.

Scope files are YAML-free (stdlib only): a simple, auditable JSON document.

Example scope.json
------------------
{
  "engagement": "ACME Corp Q4 2027 External Assessment",
  "authorized_by": "Jane Rivera, CISO, ACME Corp",
  "authorization_reference": "SOW-2027-114 / email 2027-01-12",
  "tester": "Ibk",
  "valid_from": "2027-01-15",
  "valid_until": "2027-02-15",
  "rules_of_engagement": {
    "max_requests_per_second": 5,
    "allow_active_injection_probes": true,
    "allow_intrusive_checks": false
  },
  "in_scope": {
    "hosts": ["app.acme-staging.example", "api.acme-staging.example"],
    "ip_cidrs": ["203.0.113.0/28"],
    "ports": [80, 443, 8443]
  },
  "out_of_scope": {
    "hosts": ["admin.acme.example"],
    "paths": ["/billing", "/export"]
  }
}
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import json
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


class AuthorizationError(Exception):
    """Base class for all scope/authorization problems."""


class OutOfScopeError(AuthorizationError):
    """Raised when a target is not covered by the signed scope."""


class ScopeExpiredError(AuthorizationError):
    """Raised when the engagement window has not started or has ended."""


@dataclass
class RulesOfEngagement:
    max_requests_per_second: float = 5.0
    allow_active_injection_probes: bool = False
    allow_intrusive_checks: bool = False
    max_concurrent: int = 4
    user_agent: str = "AEGIS/1.0 (authorized-security-assessment)"

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RulesOfEngagement":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in (d or {}).items() if k in known})


@dataclass
class Scope:
    engagement: str
    authorized_by: str
    authorization_reference: str
    tester: str
    valid_from: _dt.date
    valid_until: _dt.date
    roe: RulesOfEngagement
    hosts: set[str] = field(default_factory=set)
    ip_networks: list[ipaddress._BaseNetwork] = field(default_factory=list)
    ports: set[int] = field(default_factory=set)
    oos_hosts: set[str] = field(default_factory=set)
    oos_paths: list[str] = field(default_factory=list)
    llm: dict[str, Any] | None = None
    session_headers: dict[str, str] | None = None
    _dns_cache: dict[str, list[str]] = field(default_factory=dict)

    # ---- loading -------------------------------------------------------
    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        path = Path(path)
        if not path.exists():
            raise AuthorizationError(f"Scope file not found: {path}")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            raise AuthorizationError(f"Scope file is not valid JSON: {e}") from e

        required = [
            "engagement",
            "authorized_by",
            "authorization_reference",
            "tester",
            "valid_from",
            "valid_until",
            "in_scope",
        ]
        missing = [r for r in required if r not in data]
        if missing:
            raise AuthorizationError(
                "Scope file is missing required fields: " + ", ".join(missing)
            )

        in_scope = data.get("in_scope", {})
        out_scope = data.get("out_of_scope", {})

        nets: list[ipaddress._BaseNetwork] = []
        for cidr in in_scope.get("ip_cidrs", []):
            try:
                nets.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError as e:
                raise AuthorizationError(f"Invalid CIDR in scope: {cidr} ({e})") from e

        return cls(
            engagement=data["engagement"],
            authorized_by=data["authorized_by"],
            authorization_reference=data["authorization_reference"],
            tester=data["tester"],
            valid_from=_parse_date(data["valid_from"]),
            valid_until=_parse_date(data["valid_until"]),
            roe=RulesOfEngagement.from_dict(data.get("rules_of_engagement", {})),
            hosts={h.lower().strip() for h in in_scope.get("hosts", [])},
            ip_networks=nets,
            ports={int(p) for p in in_scope.get("ports", [])},
            oos_hosts={h.lower().strip() for h in out_scope.get("hosts", [])},
            oos_paths=list(out_scope.get("paths", [])),
            llm=data.get("llm"),
            session_headers=data.get("session_headers"),
        )

    # ---- validation ----------------------------------------------------
    def assert_window_valid(self, now: _dt.date | None = None) -> None:
        now = now or _dt.date.today()
        if now < self.valid_from:
            raise ScopeExpiredError(
                f"Engagement window has not started (valid from {self.valid_from})."
            )
        if now > self.valid_until:
            raise ScopeExpiredError(
                f"Engagement window has ended (valid until {self.valid_until})."
            )

    def _resolve(self, host: str) -> list[str]:
        if host in self._dns_cache:
            return self._dns_cache[host]
        addrs: list[str] = []
        try:
            for info in socket.getaddrinfo(host, None):
                ip = info[4][0]
                if ip not in addrs:
                    addrs.append(ip)
        except socket.gaierror:
            pass
        self._dns_cache[host] = addrs
        return addrs

    def host_in_scope(self, host: str) -> bool:
        host = host.lower().strip()
        if host in self.oos_hosts:
            return False
        if host in self.hosts:
            return True
        # Allow wildcard entries like "*.acme-staging.example"
        for entry in self.hosts:
            if entry.startswith("*.") and host.endswith(entry[1:]):
                return True
        # Fall back to IP-range membership via DNS resolution.
        if self.ip_networks:
            for ip in self._resolve(host):
                try:
                    addr = ipaddress.ip_address(ip)
                except ValueError:
                    continue
                if any(addr in net for net in self.ip_networks):
                    return True
        return False

    def path_in_scope(self, path: str) -> bool:
        return not any(path.startswith(p) for p in self.oos_paths)

    def port_in_scope(self, port: int) -> bool:
        return (not self.ports) or (port in self.ports)

    def assert_in_scope(self, target: str) -> None:
        """Raise unless `target` (URL or host[:port]) is authorized."""
        self.assert_window_valid()
        host, port, path = _split_target(target)
        if not self.host_in_scope(host):
            raise OutOfScopeError(
                f"Host '{host}' is NOT in the authorized scope for "
                f"'{self.engagement}'. Refusing to proceed."
            )
        if port is not None and not self.port_in_scope(port):
            raise OutOfScopeError(
                f"Port {port} on '{host}' is not in the authorized port list."
            )
        if path and not self.path_in_scope(path):
            raise OutOfScopeError(
                f"Path '{path}' on '{host}' is explicitly out of scope."
            )

    def banner(self) -> str:
        return (
            f"Engagement : {self.engagement}\n"
            f"Authorized : {self.authorized_by}\n"
            f"Reference  : {self.authorization_reference}\n"
            f"Tester     : {self.tester}\n"
            f"Window     : {self.valid_from} -> {self.valid_until}\n"
            f"Rate limit : {self.roe.max_requests_per_second} req/s\n"
            f"Active probes : {self.roe.allow_active_injection_probes} | "
            f"Intrusive : {self.roe.allow_intrusive_checks}\n"
            f"Authenticated : {'yes (' + ', '.join(sorted(self.session_headers)) + ')' if self.session_headers else 'no'}"
        )


# ---- helpers -----------------------------------------------------------
def _parse_date(value: str) -> _dt.date:
    try:
        return _dt.date.fromisoformat(value)
    except (ValueError, TypeError) as e:
        raise AuthorizationError(f"Invalid date '{value}' (use YYYY-MM-DD).") from e


def _split_target(target: str) -> tuple[str, int | None, str]:
    """Return (host, port, path) from a URL or host[:port] string."""
    if "://" in target:
        u = urlparse(target)
        host = (u.hostname or "").lower()
        port = u.port or (443 if u.scheme == "https" else 80)
        return host, port, u.path or "/"
    if ":" in target and target.count(":") == 1:
        host, _, p = target.partition(":")
        try:
            return host.lower(), int(p), ""
        except ValueError:
            return target.lower(), None, ""
    return target.lower(), None, ""
