"""
Safe, rate-limited HTTP client (stdlib only).
==============================================

Every outbound request is:
  * gated through the Scope (so an out-of-scope redirect cannot drag the
    scan to an unauthorized host),
  * rate-limited per the rules of engagement (token-bucket),
  * bounded in size and time so the tool can never become a DoS,
  * non-following of cross-host redirects by default.
"""

from __future__ import annotations

import os
import re
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlparse

from .authorization import Scope, OutOfScopeError

_ENV_RE = re.compile(r"\$\{([A-Z0-9_]+)\}")


def _expand_env(value: str) -> str:
    """Expand ${VAR} from the environment so tokens stay out of the scope file."""
    return _ENV_RE.sub(lambda m: os.environ.get(m.group(1), ""), value)


@dataclass
class Response:
    url: str
    status: int
    headers: dict[str, str]
    body: bytes
    elapsed: float
    final_url: str

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def header(self, name: str, default: str = "") -> str:
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return default


class _RateLimiter:
    """Simple thread-safe token bucket."""

    def __init__(self, rate_per_sec: float) -> None:
        self.rate = max(0.1, rate_per_sec)
        self._lock = threading.Lock()
        self._next = time.monotonic()

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            interval = 1.0 / self.rate
            if self._next <= now:
                self._next = now + interval
                return
            sleep_for = self._next - now
            self._next += interval
        time.sleep(sleep_for)


class SafeHTTPClient:
    MAX_BODY = 2_000_000  # 2 MB cap — we only need headers/snippets
    TIMEOUT = 15

    def __init__(self, scope: Scope, verify_tls: bool = True) -> None:
        self.scope = scope
        self.limiter = _RateLimiter(scope.roe.max_requests_per_second)
        self.ua = scope.roe.user_agent
        self._ctx = ssl.create_default_context()
        if not verify_tls:
            # Only used by the TLS module to inspect weak/invalid certs.
            self._ctx.check_hostname = False
            self._ctx.verify_mode = ssl.CERT_NONE
        self.request_count = 0
        # Authenticated-scan headers applied to EVERY request (cookie/token).
        self.session_headers: dict[str, str] = {
            k: _expand_env(str(v))
            for k, v in (scope.session_headers or {}).items()
        }

    def request(
        self,
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        allow_redirects: bool = False,
    ) -> Response:
        # Scope gate — the whole point.
        self.scope.assert_in_scope(url)

        self.limiter.wait()
        self.request_count += 1

        hdrs = {"User-Agent": self.ua, "Accept": "*/*", "Connection": "close"}
        # Session/auth headers apply to all requests; an explicit per-call
        # header (e.g. a module's Content-Type) still takes precedence.
        hdrs.update(self.session_headers)
        hdrs.update(headers or {})

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, hdrs2, newurl):  # noqa
                return None

        handlers: list[urllib.request.BaseHandler] = [
            urllib.request.HTTPSHandler(context=self._ctx)
        ]
        if not allow_redirects:
            handlers.append(_NoRedirect())
        opener = urllib.request.build_opener(*handlers)

        req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
        start = time.monotonic()
        try:
            with opener.open(req, timeout=self.TIMEOUT) as resp:
                raw = resp.read(self.MAX_BODY)
                final = resp.geturl()
                # If a redirect was followed, re-check scope on the landing host.
                if allow_redirects and _host(final) != _host(url):
                    self.scope.assert_in_scope(final)
                return Response(
                    url=url,
                    status=resp.status,
                    headers=dict(resp.headers.items()),
                    body=raw,
                    elapsed=time.monotonic() - start,
                    final_url=final,
                )
        except urllib.error.HTTPError as e:
            raw = e.read(self.MAX_BODY) if hasattr(e, "read") else b""
            return Response(
                url=url,
                status=e.code,
                headers=dict(e.headers.items()) if e.headers else {},
                body=raw,
                elapsed=time.monotonic() - start,
                final_url=url,
            )
        except OutOfScopeError:
            raise
        except Exception as e:  # noqa: BLE001 — network errors are expected
            return Response(
                url=url,
                status=0,
                headers={"x-aegis-error": type(e).__name__},
                body=str(e).encode(),
                elapsed=time.monotonic() - start,
                final_url=url,
            )


def _host(url: str) -> str:
    return (urlparse(url).hostname or "").lower()
