"""
Shared helpers used across modules.
"""

from __future__ import annotations

import uuid
from urllib.parse import urlparse


def origin(target: str) -> str:
    """Reduce any URL/host to its scheme://host[:port] origin.

    Path-probing modules must append their wordlist paths to the *origin*, not
    to the full target URL. Appending to a URL that carries a path or query
    string produces invalid probe URLs (e.g. '/search?q=x/.git/config'), which
    the server answers with its normal page — the classic false-positive source.
    """
    t = target if "://" in target else "https://" + target
    u = urlparse(t)
    scheme = u.scheme or "https"
    netloc = u.netloc or u.path.split("/", 1)[0]
    return f"{scheme}://{netloc}"


def calibrate_soft404(http, base: str):
    """Request a path that cannot exist and capture the server's response shape.

    Many servers (and CDNs/SPAs) answer unknown paths with HTTP 200 and a
    generic page instead of a 404 — a 'soft 404'. Capturing that baseline lets
    path-probing modules discard wordlist hits that merely return the same
    generic page. Returns {status, size} or None if the probe failed.
    """
    probe = f"{base.rstrip('/')}/aegis-nonexistent-{uuid.uuid4().hex[:12]}"
    try:
        r = http.request(probe)
    except Exception:  # noqa: BLE001 — scope errors handled upstream
        return None
    if r.status == 0:
        return None
    return {"status": r.status, "size": len(r.body)}


def is_soft404(resp, baseline) -> bool:
    """True if `resp` looks like the soft-404 baseline (same status, ~same size)."""
    if not baseline:
        return False
    if resp.status != baseline["status"]:
        return False
    base_size = baseline["size"]
    cur = len(resp.body)
    if cur == base_size:
        return True
    tol = max(128, int(base_size * 0.03))  # tolerate per-request token/nonce drift
    return abs(cur - base_size) <= tol
