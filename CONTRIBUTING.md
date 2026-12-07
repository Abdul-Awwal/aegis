# Contributing to AEGIS

Thanks for your interest in improving AEGIS. This is authorized-security tooling,
so contributions are held to two non-negotiable principles in addition to the
usual quality bar. Please read the ground rules before opening a pull request.

## Ground rules (non-negotiable)

1. **Non-destructive only.** Modules *detect and evidence* vulnerabilities; they
   never weaponize them. No destructive SQL (`DROP`/`DELETE`/`UPDATE`), no
   credential brute-forcing or password spraying, no data exfiltration, no
   persistence, no denial-of-service (including time-based/sleep payloads). When
   a check needs an active probe, it must use a **benign canary or arithmetic
   marker** to confirm the issue — see the `injection` and `llm` modules for the
   pattern.
2. **Authorization stays enforced in code.** Every network-touching action must
   go through the scope-gated, rate-limited `self.http` client. Never bypass
   `Scope.assert_in_scope()` or open raw sockets to a host without checking scope
   first (`tls` and `network` show how to scope-check a non-HTTP probe).

A contribution that could turn AEGIS into an attack tool rather than an
assessment tool will not be merged, however useful it might seem.

## Development setup

No dependencies to install — AEGIS is **Python 3.9+ standard library only**, and
contributions must keep it that way (a third-party import will be rejected).

```bash
git clone https://github.com/Abdul-Awwal/aegis
cd aegis
python3 -m aegis --list-modules     # should list every module, including yours
```

## Testing your change

There is no network access to third-party sites in CI, so test locally against a
small mock server you write for the behavior you're detecting. Example pattern:

```bash
# term 1: a tiny mock exhibiting the vuln you detect
python3 mock_server.py        # e.g. http.server returning the vulnerable response

# term 2: a local scope authorizing 127.0.0.1, then run just your module
python3 -m aegis --scope local-scope.json --target http://127.0.0.1:PORT/ \
  --modules yourmodule --format json --yes
```

Confirm that: (a) your module fires on the vulnerable case, (b) it does **not**
fire on a safe/soft-404 case (false-positive discipline matters — see how
`misconfig` calibrates against the server's unknown-path response), and (c)
`python3 -m aegis --list-modules` shows your module with the right active/passive
flag.

## Adding a new module

Each module is one file in `aegis/modules/` that subclasses `BaseModule`,
registers itself, and returns a list of `Finding` objects.

```python
"""A0X — Short category name. What this module checks."""
from __future__ import annotations

from . import BaseModule, register
from ..core.findings import Finding, Severity

@register
class MyModule(BaseModule):
    name = "mymodule"                     # short id used in --modules
    description = "What it checks (shown in --list-modules)"
    active = False                        # True if it sends payloads / extra requests

    def run(self, target: str) -> list[Finding]:
        resp = self.http.request(target)  # scope-gating + rate-limiting are automatic
        if resp.status == 0:
            return []
        findings: list[Finding] = []
        if self._is_vulnerable(resp):
            findings.append(Finding(
                title="Concise, specific finding title",
                severity=Severity.MEDIUM,
                target=target,
                owasp="A05",              # OWASP Top 10 (2021) or LLMxx / NET / API
                cwe="CWE-16",
                description="What the issue is and why it matters.",
                evidence="The concrete observation that proves it.",
                remediation="How to fix it.",
                module=self.name,
                confidence="firm",        # tentative | firm | certain
            ))
        return findings
```

Then register the file so it loads: add its name to the import list at the bottom
of `aegis/modules/__init__.py`.

### Module checklist

- [ ] Maps each finding to an OWASP category **and** a CWE id.
- [ ] Uses `self.http.request(...)` for all HTTP (never `urllib`/`requests`
      directly) so scope and rate limits are honored.
- [ ] Sets `active = True` if it sends payloads or extra requests; gate truly
      intrusive probes behind `self.scope.roe.allow_active_injection_probes`
      (see `injection`, `redirect`, `llm`).
- [ ] Calibrates confidence honestly: `certain` only when the evidence is
      unambiguous; `tentative` for heuristic/probabilistic signals.
- [ ] Guards against false positives (soft-404s, catch-all 200 pages, reflection
      vs. execution).
- [ ] Tested against a local mock for both the vulnerable and the safe case.

## Finding quality

A good finding is **specific, evidenced, and actionable**. Prefer a short report
of confirmed issues over a long list of maybes. If a signal is probabilistic
(LLM output, timing), say so in the description and mark it `tentative` — don't
inflate severity or confidence.

## Pull requests

1. Branch from `main`: `git checkout -b feat/mymodule`.
2. Keep commits focused; write clear messages (what and why).
3. Make sure `python3 -m aegis --list-modules` runs clean and your local tests
   pass.
4. Open a PR describing the check, the OWASP/CWE mapping, and how you tested it.

## Reporting security issues

If you find a security issue in AEGIS itself (as opposed to a check to add),
please open an issue describing it, or contact the maintainer directly rather
than posting exploit details publicly.

## Code of conduct

Be respectful and constructive. This project exists to help people secure systems
they're responsible for — keep contributions in that spirit.
