# AEGIS — Authorized Enterprise General-purpose Inspection Suite

A modular **application & infrastructure security assessment framework** for
*authorized* penetration testing and vulnerability assessment. CLI-based
(not a web app), **zero third-party dependencies** (Python 3.9+ stdlib only),
and built so authorization is enforced in code — not left to a disclaimer.

> ⚠️ **Legal:** Use AEGIS only against systems you own or have **written
> permission** to test. Unauthorized scanning is illegal in most
> jurisdictions. AEGIS will refuse to touch any target not listed in a signed
> scope file and will refuse to run outside the engagement window.

---

## Why it's built this way

Most "scanners" bolt a legal warning onto an otherwise unrestricted tool.
AEGIS inverts that:

| Guardrail | How it's enforced |
|-----------|-------------------|
| **Scope is code** | Every network call passes `Scope.assert_in_scope()`. An out-of-scope host, port, or path raises `OutOfScopeError` and aborts. Even a redirect to an unauthorized host is blocked mid-request. |
| **Time-boxed** | The scan refuses to start before `valid_from` or after `valid_until`. |
| **Rate-limited** | A token-bucket caps requests/second per the rules of engagement, so an authorized test can't become a DoS. |
| **Non-destructive** | Modules *detect and evidence* vulnerabilities. No destructive SQL, no data exfiltration, no persistence, no credential brute-forcing. |
| **Consent-gated intrusiveness** | Active injection probes and port scanning only run when the scope explicitly enables them. |
| **Interactive confirmation** | You must re-type the engagement name before a scan begins (bypassable with `--yes` only for approved automation). |

---

## Coverage — OWASP Top 10 (2021) + beyond

| ID | Category | Module |
|----|----------|--------|
| A01 | Broken Access Control | `access_control` (admin surfaces, path traversal), `redirect` (open redirect), `hostheader` (Host header injection) |
| A02 | Cryptographic Failures | `tls` (cert validity/expiry, legacy TLS, HSTS) |
| A03 | Injection | `injection` (SQLi, reflected XSS, OS command injection, CRLF/response-splitting) |
| A04 | Insecure Design | `coverage` (flagged for manual/threat-model review) |
| A05 | Security Misconfiguration | `headers` (incl. authenticated cache-control), `misconfig` (exposed files, methods, listing; soft-404 calibrated), `errors` (verbose error / debug-mode pages) |
| A06 | Vulnerable & Outdated Components | `components` (version/EOL fingerprinting) |
| A07 | Auth Failures | `auth` (cleartext login, CSRF token, weak config) |
| A08 | Integrity Failures | `integrity` (missing SRI, mixed content) |
| A09 | Logging & Monitoring | `coverage` (flagged for manual/config review) |
| A10 | SSRF | `ssrf` (URL-fetching parameter surface) |
| — | Network exposure (non-web) | `network` (TCP connect scan of DB/mgmt ports) |
| — | API security | `api` (spec exposure, GraphQL introspection, CORS) |

**v1.1 notes:** path-probing modules now target the URL *origin* (so a target
with a query string no longer produces bogus `/path?query/.git/config` probes),
and `misconfig`/`access_control` calibrate against the server's unknown-path
response to suppress **soft-404 false positives** (a server that answers 200 for
everything no longer reports phantom exposed files).

### Plus — OWASP Top 10 for LLM Applications (2025)

The `llm` module probes AI / agent endpoints. All probes are **benign**: success
is confirmed with a unique random canary token, never by eliciting harmful
content.

| ID | Category | Probe |
|----|----------|-------|
| LLM01 | Prompt Injection | Indirect (instruction hidden in summarized data) + direct instruction-override |
| LLM05 | Improper Output Handling | Verbose error / stack-trace disclosure from a malformed request |
| LLM06 | Excessive Agency | Tool/function surface disclosed on request |
| LLM07 | System Prompt Leakage | Model returns instruction-like text when asked |

Point `--target` at the LLM endpoint and describe its request/response shape in
the scope's optional `llm` block (OpenAI chat shape is assumed if omitted).
Header values support `${ENV_VAR}` expansion so API tokens stay out of the file:

```bash
export AEGIS_LLM_TOKEN=sk-...
python3 -m aegis --scope scope.json --target https://api.example/v1/chat --modules llm
```

Findings are tagged with **OWASP ID + CWE + severity + confidence** and exported
to **Markdown, JSON, or a self-contained HTML report**.

---

## Install

```bash
# No dependencies to install. Just Python 3.9+
python3 -m aegis --list-modules
```

## Usage

**1. Write a scope file** (copy `scope.example.json`). This is your record of
authorization — fill in who approved the test and the reference (SOW, email):

```json
{
  "engagement": "Acme Q4 External Assessment",
  "authorized_by": "Jane Rivera, CISO, Acme",
  "authorization_reference": "SOW-2027-114",
  "tester": "Your Name",
  "valid_from": "2027-01-15",
  "valid_until": "2027-02-15",
  "rules_of_engagement": {
    "max_requests_per_second": 5,
    "allow_active_injection_probes": true,
    "allow_intrusive_checks": false
  },
  "in_scope": {
    "hosts": ["app.acme-staging.example", "*.acme-staging.example"],
    "ip_cidrs": ["203.0.113.0/28"],
    "ports": [80, 443, 8443]
  },
  "out_of_scope": { "hosts": ["admin.acme.example"], "paths": ["/billing"] }
}
```

**2. Validate the scope**

```bash
python3 -m aegis --scope scope.json --check
```

**3. Run the assessment**

```bash
python3 -m aegis --scope scope.json \
  --target https://app.acme-staging.example \
  --format html --out report.html
```

Useful flags:

```
--target        URL or host[:port]; repeatable; must be in scope
--modules       comma-separated subset (default: all)
--format        md | json | html
--insecure-tls  inspect broken/invalid certs without aborting
--yes           skip the interactive confirmation (approved automation only)
```

Exit codes: `0` clean/low, `13` a High was found, `14` a Critical — handy for
gating a CI pipeline.

---

## Authenticated scanning

Most of a real app lives behind a login. Add a `session_headers` block to the
scope and AEGIS attaches those headers to **every** request, so all modules
test the authenticated surface:

```json
"session_headers": {
  "Cookie": "session=${AEGIS_SESSION}",
  "Authorization": "Bearer ${AEGIS_SESSION}"
}
```

Header values expand `${ENV_VAR}` from your environment, so the live token never
sits in the file:

```bash
export AEGIS_SESSION="your-session-cookie-or-token"
python3 -m aegis --scope scope.json --target https://app.example/ --format html --out report.html
```

Grab the cookie/token from your browser's dev-tools (Application → Cookies, or a
request's `Authorization` header) while logged in. The confirmation banner shows
`Authenticated : yes (Cookie)` so you can see it's active before the scan starts.

> **Tip:** when scanning authenticated, add session-ending or state-changing
> paths to `out_of_scope` (e.g. `"/logout"`, `"/account/delete"`) so an
> authenticated crawl doesn't log itself out or trigger actions mid-scan.

## Architecture

```
aegis/
├─ core/
│  ├─ authorization.py   # Scope loading + enforcement (the heart of the tool)
│  ├─ http.py            # Rate-limited, scope-gated HTTP client
│  ├─ findings.py        # Finding model, Severity, OWASP/CWE taxonomy
│  ├─ engine.py          # Orchestrates modules over targets
│  └─ reporting.py       # JSON / Markdown / HTML output
├─ modules/              # One file per check category (easy to extend)
└─ cli.py                # Entry point + authorization confirmation
```

### Writing your own module

```python
from aegis.modules import BaseModule, register
from aegis.core.findings import Finding, Severity

@register
class MyModule(BaseModule):
    name = "mymodule"
    description = "What it checks"
    active = False          # True if it sends payloads / extra requests

    def run(self, target: str) -> list[Finding]:
        resp = self.http.request(target)   # scope + rate-limit automatic
        ...
        return [Finding(title=..., severity=Severity.MEDIUM, target=target,
                        owasp="A05", cwe="CWE-16", description=..., module=self.name)]
```

Register it and it shows up in `--list-modules` and every scan.

---

## Roadmap ideas (for your AI-security focus)

- Live **CVE correlation** for the `components` fingerprints.
- Authenticated scanning with a session-token provider.
- A `mobile`/`binary` module for non-web application surfaces.
- Extend the `llm` module: multi-turn/contextual injection, embedding/RAG
  poisoning (LLM08), and unbounded-consumption (LLM10) cost probes.

---

## Responsible use

AEGIS is for security professionals and students testing systems they own or are
**explicitly authorized** to assess. The scope file is a required, enforced
record of that authorization — AEGIS refuses to touch anything not listed in it,
and refuses to run outside the engagement window. All probes are
non-destructive: injection checks use benign canary/arithmetic markers, never
destructive statements, and nothing is exfiltrated or modified. Do not use this
tool against systems you do not have permission to test. Unauthorized use may be
illegal and is your responsibility, not the author's.

## License

MIT — see [LICENSE](LICENSE).

---

*Built as authorized security tooling. The authorization gate is not optional —
it's the product.*
