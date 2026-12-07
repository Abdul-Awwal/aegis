"""
Report generation: JSON, Markdown, and a self-contained HTML report.
"""

from __future__ import annotations

import datetime as _dt
import html
import json

from .engine import ScanResult
from .findings import Severity, OWASP_2021

SEV_COLORS = {
    "Critical": "#b00020",
    "High": "#d84315",
    "Medium": "#f9a825",
    "Low": "#558b2f",
    "Info": "#546e7a",
}


def to_json(result: ScanResult) -> str:
    return json.dumps(
        {
            "engagement": result.scope.engagement,
            "authorized_by": result.scope.authorized_by,
            "authorization_reference": result.scope.authorization_reference,
            "tester": result.scope.tester,
            "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
            "targets": result.targets,
            "modules_run": result.modules_run,
            "requests_sent": result.requests_sent,
            "duration_seconds": round(result.duration, 2),
            "summary": result.collector.counts(),
            "errors": result.errors,
            "findings": [f.to_dict() for f in result.findings],
        },
        indent=2,
    )


def to_markdown(result: ScanResult) -> str:
    counts = result.collector.counts()
    lines = [
        f"# AEGIS Assessment Report — {result.scope.engagement}",
        "",
        f"**Authorized by:** {result.scope.authorized_by}  ",
        f"**Authorization ref:** {result.scope.authorization_reference}  ",
        f"**Tester:** {result.scope.tester}  ",
        f"**Generated:** {_dt.datetime.now(_dt.timezone.utc):%Y-%m-%d %H:%M UTC}  ",
        f"**Targets:** {', '.join(result.targets)}  ",
        f"**Requests sent:** {result.requests_sent} | "
        f"**Duration:** {result.duration:.1f}s",
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "|----------|-------|",
    ]
    for sev in reversed(Severity):
        lines.append(f"| {sev.label} | {counts[sev.label]} |")
    lines += ["", "## Findings", ""]

    if not result.findings:
        lines.append("_No findings produced._")
    for i, f in enumerate(result.findings, 1):
        lines += [
            f"### {i}. [{f.severity.label}] {f.title}",
            "",
            f"- **OWASP:** {f.owasp} — {f.owasp_name}",
            f"- **CWE:** {f.cwe or 'n/a'}",
            f"- **Target:** `{f.target}`",
            f"- **Confidence:** {f.confidence}",
            f"- **Module:** {f.module}",
            "",
            f"{f.description}",
            "",
        ]
        if f.evidence:
            lines += ["**Evidence:**", "", f"```\n{f.evidence}\n```", ""]
        if f.remediation:
            lines += [f"**Remediation:** {f.remediation}", ""]
        if f.references:
            lines += ["**References:** " + ", ".join(f.references), ""]

    if result.errors:
        lines += ["## Scan Notes / Errors", ""]
        lines += [f"- {html.escape(e)}" for e in result.errors]
    return "\n".join(lines)


def to_html(result: ScanResult) -> str:
    counts = result.collector.counts()
    rows = []
    for f in result.findings:
        color = SEV_COLORS.get(f.severity.label, "#666")
        rows.append(
            f"""
      <div class="finding">
        <div class="sev" style="background:{color}">{f.severity.label}</div>
        <div class="body">
          <h3>{html.escape(f.title)}</h3>
          <div class="meta">
            <span>{f.owasp} · {html.escape(f.owasp_name)}</span>
            <span>{html.escape(f.cwe or '')}</span>
            <span>{html.escape(f.confidence)}</span>
            <span class="tgt">{html.escape(f.target)}</span>
          </div>
          <p>{html.escape(f.description)}</p>
          {_evidence_html(f.evidence)}
          {('<p class="rem"><b>Remediation:</b> ' + html.escape(f.remediation) + '</p>') if f.remediation else ''}
        </div>
      </div>"""
        )

    summary_cells = "".join(
        f'<div class="card" style="border-top:4px solid {SEV_COLORS[s.label]}">'
        f'<div class="n">{counts[s.label]}</div><div class="l">{s.label}</div></div>'
        for s in reversed(Severity)
    )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AEGIS Report — {html.escape(result.scope.engagement)}</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin:0;
          background:#0f1115; color:#e6e6e6; }}
  header {{ padding:28px 32px; background:#161a22; border-bottom:1px solid #262b36;}}
  header h1 {{ margin:0 0 6px; font-size:20px; }}
  header .sub {{ color:#9aa4b2; font-size:13px; line-height:1.7; }}
  .wrap {{ max-width:960px; margin:0 auto; padding:24px 20px 60px; }}
  .summary {{ display:flex; gap:12px; flex-wrap:wrap; margin:18px 0 28px; }}
  .card {{ background:#161a22; border-radius:10px; padding:16px 22px; min-width:96px;
           text-align:center; }}
  .card .n {{ font-size:28px; font-weight:700; }}
  .card .l {{ color:#9aa4b2; font-size:12px; text-transform:uppercase;
              letter-spacing:.5px; }}
  .finding {{ display:flex; background:#161a22; border-radius:10px; overflow:hidden;
              margin-bottom:14px; border:1px solid #232834; }}
  .sev {{ writing-mode:vertical-rl; transform:rotate(180deg); color:#fff;
          font-weight:700; font-size:12px; padding:10px 8px; letter-spacing:1px;
          display:flex; align-items:center; justify-content:center; }}
  .body {{ padding:16px 20px; flex:1; }}
  .body h3 {{ margin:0 0 8px; font-size:16px; }}
  .meta {{ display:flex; gap:14px; flex-wrap:wrap; font-size:12px; color:#9aa4b2;
           margin-bottom:10px; }}
  .meta .tgt {{ font-family:ui-monospace,monospace; color:#7fb3ff; }}
  pre {{ background:#0b0d11; padding:10px 12px; border-radius:8px; overflow:auto;
         font-size:12px; color:#c3f3c0; }}
  .rem {{ font-size:14px; }}
  footer {{ color:#6b7280; font-size:12px; text-align:center; padding:20px; }}
</style></head>
<body>
<header>
  <h1>AEGIS Security Assessment — {html.escape(result.scope.engagement)}</h1>
  <div class="sub">
    Authorized by {html.escape(result.scope.authorized_by)} ·
    Ref {html.escape(result.scope.authorization_reference)}<br>
    Tester {html.escape(result.scope.tester)} ·
    Generated {_dt.datetime.now(_dt.timezone.utc):%Y-%m-%d %H:%M UTC} ·
    {result.requests_sent} requests · {result.duration:.1f}s<br>
    Targets: {html.escape(', '.join(result.targets))}
  </div>
</header>
<div class="wrap">
  <div class="summary">{summary_cells}</div>
  {''.join(rows) if rows else '<p>No findings produced.</p>'}
</div>
<footer>Generated by AEGIS v1.0 — authorized assessment tooling.
For the scoped engagement only.</footer>
</body></html>"""


def _evidence_html(evidence: str) -> str:
    if not evidence:
        return ""
    return f"<pre>{html.escape(evidence)}</pre>"
