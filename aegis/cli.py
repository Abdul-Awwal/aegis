"""
AEGIS command-line interface.

Usage
-----
  python -m aegis --scope scope.json --target https://app.example \\
      --format html --out report.html

  python -m aegis --list-modules
  python -m aegis --scope scope.json --check         # validate scope only
"""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .core.authorization import Scope, AuthorizationError
from .core.engine import Engine
from .core import reporting
from .modules import all_modules

BANNER = r"""
    _    _____ ____ ___ ____
   / \  | ____/ ___|_ _/ ___|   Authorized Enterprise
  / _ \ |  _|| |  _ | |\___ \   General-purpose
 / ___ \| |__| |_| || | ___) |  Inspection Suite
/_/   \_\_____\____|___|____/   v%s
""" % __version__


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="aegis",
        description="Authorized application & infrastructure security assessment.",
        epilog="Use only against systems you own or are explicitly authorized "
        "to test. Unauthorized scanning may be illegal.",
    )
    p.add_argument("--scope", help="Path to the signed JSON scope file.")
    p.add_argument("--target", action="append", default=[],
                   help="Target URL or host[:port]. Repeatable. Must be in scope.")
    p.add_argument("--modules", help="Comma-separated module names (default: all).")
    p.add_argument("--list-modules", action="store_true",
                   help="List available modules and exit.")
    p.add_argument("--check", action="store_true",
                   help="Validate the scope file and print the banner, then exit.")
    p.add_argument("--format", choices=["json", "md", "html"], default="md")
    p.add_argument("--out", help="Write the report to this file (else stdout).")
    p.add_argument("--insecure-tls", action="store_true",
                   help="Do not verify TLS certs (for inspecting broken certs).")
    p.add_argument("--yes", action="store_true",
                   help="Skip the interactive authorization confirmation "
                   "(for use only in approved automation).")
    p.add_argument("--version", action="version", version=f"AEGIS {__version__}")
    return p


def list_modules() -> None:
    print(BANNER)
    print("Available modules:\n")
    for cls in all_modules():
        tag = "ACTIVE" if cls.active else "passive"
        print(f"  {cls.name:<16} [{tag:<7}] {cls.description}")
    print()


def confirm_authorization(scope: Scope, assume_yes: bool) -> bool:
    # All confirmation UI goes to stderr so stdout stays reserved for the report.
    def err(msg=""):
        print(msg, file=sys.stderr)

    err(BANNER)
    err("=" * 68)
    err(scope.banner())
    err("=" * 68)
    err(
        "\nBy proceeding you confirm you have WRITTEN AUTHORIZATION to test the\n"
        "targets above, that they are within the scope shown, and that you\n"
        "accept responsibility for conducting this assessment lawfully.\n"
    )
    if assume_yes:
        err("[--yes supplied: proceeding under recorded authorization]")
        return True
    try:
        # Prompt on stderr; read the answer from stdin.
        sys.stderr.write("Type the engagement name to confirm and continue: ")
        sys.stderr.flush()
        ans = input().strip()
    except (EOFError, KeyboardInterrupt):
        return False
    if ans != scope.engagement:
        err("Confirmation did not match the engagement name. Aborting.")
        return False
    return True


def _progress(kind: str, target: str, info: str) -> None:
    if kind == "module":
        print(f"  [*] {target} :: {info}", file=sys.stderr)
    elif kind == "skip":
        print(f"  [!] SKIP {target}: {info}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.list_modules:
        list_modules()
        return 0

    if not args.scope:
        print("error: --scope is required (path to signed scope file).",
              file=sys.stderr)
        return 2

    try:
        scope = Scope.load(args.scope)
        scope.assert_window_valid()
    except AuthorizationError as e:
        print(f"Authorization error: {e}", file=sys.stderr)
        return 3

    if args.check:
        print(BANNER)
        print(scope.banner())
        print("\nScope file is valid and the engagement window is active.")
        return 0

    if not args.target:
        print("error: at least one --target is required.", file=sys.stderr)
        return 2

    if not confirm_authorization(scope, args.yes):
        print("Authorization not confirmed. Exiting without scanning.")
        return 1

    selected = [m.strip() for m in args.modules.split(",")] if args.modules else None

    print("\n[+] Starting assessment...\n", file=sys.stderr)
    engine = Engine(
        scope,
        selected_modules=selected,
        verify_tls=not args.insecure_tls,
        progress=_progress,
    )
    result = engine.scan(args.target)

    if args.format == "json":
        report = reporting.to_json(result)
    elif args.format == "html":
        report = reporting.to_html(result)
    else:
        report = reporting.to_markdown(result)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(report)
        counts = result.collector.counts()
        print(f"\n[+] Done. {len(result.findings)} findings "
              f"(C:{counts['Critical']} H:{counts['High']} M:{counts['Medium']} "
              f"L:{counts['Low']} I:{counts['Info']}). "
              f"Report -> {args.out}", file=sys.stderr)
    else:
        print(report)

    # Exit code reflects worst finding — handy for CI gating.
    worst = max((int(f.severity) for f in result.findings), default=0)
    return 0 if worst < 3 else 10 + worst  # High=13, Critical=14


if __name__ == "__main__":
    raise SystemExit(main())
