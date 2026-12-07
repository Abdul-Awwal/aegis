"""
Check modules. Each module subclasses `BaseModule` and implements `run()`,
returning a list of Findings. The engine discovers every registered module.
"""

from __future__ import annotations

import abc

from ..core.authorization import Scope
from ..core.findings import Finding
from ..core.http import SafeHTTPClient

_REGISTRY: list[type["BaseModule"]] = []


def register(cls: type["BaseModule"]) -> type["BaseModule"]:
    _REGISTRY.append(cls)
    return cls


def all_modules() -> list[type["BaseModule"]]:
    return list(_REGISTRY)


class BaseModule(abc.ABC):
    #: short id, e.g. "headers"
    name: str = "base"
    #: human description shown in --list-modules
    description: str = ""
    #: True if the module sends active/intrusive probes (payloads).
    active: bool = False

    def __init__(self, scope: Scope, http: SafeHTTPClient) -> None:
        self.scope = scope
        self.http = http

    @abc.abstractmethod
    def run(self, target: str) -> list[Finding]:
        """Assess a single in-scope target (base URL), return findings."""
        raise NotImplementedError


# Import side-effect: register built-in modules.
from . import (  # noqa: E402,F401
    tls,
    headers,
    misconfig,
    components,
    injection,
    access_control,
    auth,
    ssrf,
    integrity,
    network,
    api,
    llm,
    redirect,
    errors,
    hostheader,
    coverage,
)
