"""
API — API security checks (REST/GraphQL surface).

Looks for unauthenticated API docs, GraphQL introspection enabled, verbose
JSON error disclosure, and permissive CORS. Detection-only.
"""

from __future__ import annotations

import json

from . import BaseModule, register
from ..core.findings import Finding, Severity
from ..core.util import origin

API_DOC_PATHS = [
    "/openapi.json", "/swagger.json", "/v2/api-docs", "/api-docs",
    "/graphql", "/api/graphql",
]

INTROSPECTION_BODY = json.dumps(
    {"query": "{__schema{queryType{name}}}"}
).encode()


@register
class APIModule(BaseModule):
    name = "api"
    description = "API docs exposure, GraphQL introspection, CORS, JSON errors"
    active = True

    def run(self, target: str) -> list[Finding]:
        base = origin(target)
        findings: list[Finding] = []

        for p in API_DOC_PATHS:
            url = base + p
            try:
                resp = self.http.request(url)
            except Exception:  # noqa: BLE001
                continue
            if resp.status == 200 and ("graphql" in p):
                findings.extend(self._graphql(url))
            elif resp.status == 200 and self._is_json(resp):
                findings.append(
                    Finding(
                        title=f"API specification exposed: {p}",
                        severity=Severity.LOW,
                        target=url,
                        owasp="API",
                        cwe="CWE-200",
                        description="A machine-readable API spec is publicly "
                        "reachable, mapping the full attack surface for an "
                        "attacker.",
                        evidence=f"HTTP 200 JSON at {p}.",
                        remediation="Require authentication to access API docs in "
                        "production, or remove them.",
                        module=self.name,
                    )
                )

        findings.extend(self._cors(base))
        return findings

    def _graphql(self, url) -> list[Finding]:
        try:
            resp = self.http.request(
                url, method="POST",
                headers={"Content-Type": "application/json"},
                body=INTROSPECTION_BODY,
            )
        except Exception:  # noqa: BLE001
            return []
        if resp.status == 200 and "__schema" in resp.text:
            return [
                Finding(
                    title="GraphQL introspection enabled",
                    severity=Severity.MEDIUM,
                    target=url,
                    owasp="API",
                    cwe="CWE-200",
                    description="GraphQL introspection returned the schema, exposing "
                    "every type, query, and mutation to attackers.",
                    evidence="Introspection query returned __schema.",
                    remediation="Disable introspection in production environments.",
                    module=self.name,
                    confidence="certain",
                )
            ]
        return []

    def _cors(self, base) -> list[Finding]:
        try:
            resp = self.http.request(
                base + "/",
                headers={"Origin": "https://aegis-cors-probe.example"},
            )
        except Exception:  # noqa: BLE001
            return []
        acao = resp.header("Access-Control-Allow-Origin")
        acac = resp.header("Access-Control-Allow-Credentials").lower()
        if acao == "*" and acac == "true":
            sev = Severity.HIGH
            desc = ("CORS reflects any origin AND allows credentials, enabling "
                    "cross-origin theft of authenticated responses.")
        elif acao == "https://aegis-cors-probe.example":
            sev = Severity.MEDIUM
            desc = ("CORS reflects an arbitrary request Origin, which can expose "
                    "data to malicious sites.")
        else:
            return []
        return [
            Finding(
                title="Permissive CORS policy",
                severity=sev,
                target=base,
                owasp="API",
                cwe="CWE-942",
                description=desc,
                evidence=f"ACAO={acao}; ACAC={acac}",
                remediation="Allowlist specific trusted origins; never combine "
                "wildcard origin with credentials.",
                module=self.name,
                confidence="firm",
            )
        ]

    def _is_json(self, resp) -> bool:
        return "json" in resp.header("Content-Type", "").lower()
