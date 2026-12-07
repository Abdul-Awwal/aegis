"""
Scan engine: orchestrates modules over authorized targets.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from .authorization import Scope, OutOfScopeError
from .findings import Finding, FindingCollector, Severity
from .http import SafeHTTPClient
from ..modules import all_modules, BaseModule


@dataclass
class ScanResult:
    scope: Scope
    targets: list[str]
    collector: FindingCollector
    started_at: float
    finished_at: float
    requests_sent: int
    modules_run: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def duration(self) -> float:
        return self.finished_at - self.started_at

    @property
    def findings(self) -> list[Finding]:
        return self.collector.findings


class Engine:
    def __init__(
        self,
        scope: Scope,
        selected_modules: list[str] | None = None,
        verify_tls: bool = True,
        progress=None,
    ) -> None:
        self.scope = scope
        self.http = SafeHTTPClient(scope, verify_tls=verify_tls)
        self.collector = FindingCollector()
        self.progress = progress or (lambda *_: None)
        self._modules = self._select(selected_modules)

    def _select(self, names: list[str] | None) -> list[BaseModule]:
        mods: list[BaseModule] = []
        for cls in all_modules():
            if names and cls.name not in names:
                continue
            # Honor intrusive gate: skip active modules unless RoE allows.
            if cls.active and not self.scope.roe.allow_intrusive_checks \
                    and cls.name in ("network",):
                continue
            mods.append(cls(self.scope, self.http))
        return mods

    def scan(self, targets: list[str]) -> ScanResult:
        started = time.time()
        errors: list[str] = []
        ran: list[str] = []

        for target in targets:
            try:
                self.scope.assert_in_scope(target)
            except OutOfScopeError as e:
                errors.append(str(e))
                self.progress("skip", target, str(e))
                continue

            for mod in self._modules:
                self.progress("module", target, mod.name)
                try:
                    results = mod.run(target)
                    self.collector.extend(results)
                    if mod.name not in ran:
                        ran.append(mod.name)
                except OutOfScopeError as e:
                    errors.append(f"{mod.name}: {e}")
                except Exception as e:  # noqa: BLE001
                    errors.append(f"{mod.name} on {target}: {type(e).__name__}: {e}")

        return ScanResult(
            scope=self.scope,
            targets=targets,
            collector=self.collector,
            started_at=started,
            finished_at=time.time(),
            requests_sent=self.http.request_count,
            modules_run=ran,
            errors=errors,
        )
