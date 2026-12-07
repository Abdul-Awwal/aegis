"""
AEGIS — Authorized Enterprise General-purpose Inspection Suite
================================================================

A modular application & infrastructure security assessment framework for
*authorized* penetration testing and vulnerability assessment.

Design principles
------------------
1. Authorization is enforced in code, not assumed. Nothing is scanned
   unless it appears in a signed scope file (see aegis.core.authorization).
2. Non-destructive by default. Modules detect and evidence vulnerabilities;
   they do not weaponize, exfiltrate, persist, or damage.
3. Findings map to a recognized standard (OWASP Top 10 2021 + CWE) so the
   output is actionable and report-ready.
4. Everything is rate-limited and scope-gated so an authorized test cannot
   accidentally become a denial-of-service.

This tool is for security professionals testing systems they own or have
written permission to assess. Unauthorized use may be illegal.
"""

__version__ = "1.1.0"
__all__ = ["__version__"]
