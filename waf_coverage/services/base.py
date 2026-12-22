"""Shared plumbing for service collectors.

A unit is one (account, region) pair, or (account, "global") for CloudFront-scope data. Within a
unit, services run in registry order and share ``UnitContext.state`` so later collectors (lookups,
network, metrics) can reuse what earlier ones found.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable

from waf_coverage.awsclient import AccountContext, GLOBAL_REGION, classify_error
from waf_coverage.profiles import Account
from waf_coverage.redact import Redactor
from waf_coverage.snapshot import GLOBAL, Envelope, SnapshotWriter, utcnow

MAX_PAGES = 1000


@dataclass
class UnitContext:
    account: Account
    ctx: AccountContext
    region: str
    writer: SnapshotWriter | None
    redactor: Redactor
    metrics_days: int = 30
    state: dict[str, Any] = field(default_factory=dict)
    clients: dict[tuple[str, bool], Any] = field(default_factory=dict)

    @property
    def is_global(self) -> bool:
        return self.region == GLOBAL

    @property
    def client_region(self) -> str:
        return GLOBAL_REGION if self.is_global else self.region

    def client(self, service: str, probe: bool = False) -> Any:
        key = (service, probe)
        if key not in self.clients:
            self.clients[key] = self.ctx.client(service, self.client_region, probe=probe)
        return self.clients[key]

    def release(self) -> None:
        """Close the clients and drop what the collectors shared, once the unit is written to disk."""
        for client in self.clients.values():
            client.close()
        self.clients.clear()
        self.state.clear()


def _strip(response: Any) -> Any:
    if isinstance(response, dict):
        response.pop("ResponseMetadata", None)
    return response


class Call:
    """Runs the API calls of one service in one unit and records every outcome."""

    def __init__(self, unit: UnitContext, service: str) -> None:
        self.unit = unit
        self.service = service
        self.errors: list[dict[str, Any]] = []
        self.enumeration_failed = False
        self.unsupported = False
        self.denied_scp = False
        self.last_error = ""

    def client(self, name: str, probe: bool = False) -> Any:
        return self.unit.client(name, probe=probe)

    def _log(self, operation: str, target: str, status: str, started: float, kind: str = "", code: str = "", message: str = "") -> None:
        if self.unit.writer is None:
            return
        self.unit.writer.log(
            ts=utcnow(), profile=self.unit.account.profile, account_id=self.unit.account.account_id,
            region=self.unit.region, service=self.service, operation=operation, target=target, status=status,
            error_kind=kind, error_code=code, message=message, duration_ms=int((time.monotonic() - started) * 1000),
        )

    def _record(self, operation: str, target: str, impact: str, exc: BaseException, started: float, quiet: frozenset[str]) -> str:
        info = classify_error(exc)
        if info.kind in quiet:
            self._log(operation, target, info.kind, started, info.kind, info.code)
            return info.kind
        self._log(operation, target, "error", started, info.kind, info.code, info.message)
        self.errors.append({"operation": operation, "target": target, "impact": impact, "kind": info.kind, "code": info.code, "message": info.message})
        if info.kind == "denied-scp":
            # An organization policy blocks the region: not a read failure of this tool.
            self.denied_scp = True
        # Only the top-level listing decides that the whole service could not be enumerated.
        if impact == "enumeration" and not target:
            self.enumeration_failed = True
            if info.kind == "unsupported":
                self.unsupported = True
        return info.kind

    def call(
        self, client: Any, operation: str, *, impact: str, target: str = "",
        quiet: frozenset[str] = frozenset(), **kwargs: Any,
    ) -> Any:
        """Call one operation; return the response, or None on error (``self.last_error`` holds the kind)."""
        started = time.monotonic()
        self.last_error = ""
        try:
            response = getattr(client, operation)(**kwargs)
        except Exception as exc:  # noqa: BLE001 - every failure is recorded, never raised
            self.last_error = self._record(operation, target, impact, exc, started, quiet)
            return None
        self._log(operation, target, "ok", started)
        return _strip(response)

    def paginate(self, client: Any, operation: str, key: str, *, impact: str, target: str = "", **kwargs: Any) -> list[Any] | None:
        started = time.monotonic()
        items: list[Any] = []
        try:
            paginator = client.get_paginator(operation)
            for page in paginator.paginate(**kwargs):
                node: Any = page
                for part in key.split("."):
                    node = node.get(part, {}) if isinstance(node, dict) else {}
                items.extend(node or [])
        except Exception as exc:  # noqa: BLE001
            self._record(operation, target, impact, exc, started, frozenset())
            return None
        self._log(operation, target, "ok", started)
        return items

    def token_loop(
        self, client: Any, operation: str, key: str, *, impact: str, token_in: str, token_out: str | None = None,
        target: str = "", **kwargs: Any,
    ) -> list[Any] | None:
        """Manual pagination for operations without a botocore paginator."""
        token_out = token_out or token_in
        items: list[Any] = []
        token = None
        for _ in range(MAX_PAGES):
            args = dict(kwargs)
            if token:
                args[token_in] = token
            page = self.call(client, operation, impact=impact, target=target, **args)
            if page is None:
                return None
            node: Any = page
            for part in key.split("."):
                node = node.get(part, {}) if isinstance(node, dict) else {}
            batch = node or []
            items.extend(batch)
            token = page.get(token_out)
            if not token or not batch:
                break
        return items

    def status(self) -> str:
        if self.denied_scp:
            return "denied-scp"
        if self.unsupported:
            return "unsupported"
        if self.enumeration_failed:
            return "error"
        # Cross-checks and optional data ("extra") do not make the result partial; they stay in errors[].
        return "partial" if any(e["impact"] != "extra" for e in self.errors) else "ok"

    def envelope(self, data: dict[str, Any]) -> Envelope:
        return Envelope(
            service=self.service, account_id=self.unit.account.account_id, profile=self.unit.account.profile,
            region=self.unit.region, status=self.status(), errors=self.errors, data=data, collected_at=utcnow(),
        )


@dataclass(frozen=True)
class ServiceSpec:
    name: str
    scope: str                      # "global" or "regional"
    collect: Callable[[Call], dict[str, Any]]
    endpoint: str | None = None     # botocore service used to skip regions without an endpoint
    resource: bool = False          # selectable with --services
    probe: bool = False             # endpoint not in botocore data: probe with short retries


def chunks(items: list[Any], size: int) -> list[list[Any]]:
    return [items[i:i + size] for i in range(0, len(items), size)]


def tag_map(tags: list[dict[str, Any]] | None, key: str = "Key", value: str = "Value") -> dict[str, str]:
    return {str(t[key]): str(t.get(value, "")) for t in tags or [] if key in t}
