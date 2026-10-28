"""WebACL checks. Each module exposes ``run(analysis, ctx) -> list[Finding]``."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from waf_coverage.baseline import Baseline
from waf_coverage.config import Settings
from waf_coverage.findings import Finding
from waf_coverage.webacl.model import Unit
from waf_coverage.webacl.pipeline import Analysis
from waf_coverage.webacl.statements import describe


@dataclass
class CheckContext:
    baseline: Baseline
    settings: Settings
    siem_patterns: tuple[str, ...] = ()
    distributions: dict[str, dict[str, Any]] = field(default_factory=dict)    # distribution ARN -> aliases, domain
    load_balancers: dict[str, dict[str, Any]] = field(default_factory=dict)   # LB ARN -> record (listeners)
    public_origin_lbs: set[str] = field(default_factory=set)                  # LB ARNs used as public CloudFront origins
    lint: bool = False
    resource_type: str = ""                                                   # assumed type in lint mode


def finding(a: Analysis, code: str, unit: Unit | None = None, *, severity: str | None = None, subject: str = "",
            params: dict[str, Any] | None = None, skipped: list[Unit] | None = None) -> Finding:
    from waf_coverage import catalogue

    acl = a.acl
    check = catalogue.get(code)
    return Finding(
        code=code,
        severity=severity or (check.severity if check.severity != "matrix" else "info"),
        org=acl.org, bu=acl.bu, profile=acl.profile, account_id=acl.account_id, region=acl.region, scope=acl.scope,
        webacl=acl.name, webacl_id=acl.id, webacl_arn=acl.arn,
        resources=tuple(sorted(r.get("name") or r.get("arn", "") for r in acl.resources)),
        rule=unit.path if unit else "",
        priority=unit.priority if unit else None,
        section=unit.section if unit else "",
        role=unit.role if unit else "",
        action=(unit.action.kind if unit.action else ("COUNT" if unit.managed and unit.managed.group_count else "")) if unit else "",
        subject=subject,
        trigger_class=unit.trigger.label if unit and unit.trigger else "",
        trigger=describe(unit.statement) if unit and unit.statement is not None else "",
        skipped=tuple(f"{u.path}{' [M]' if u.role in _MANDATORY else ''}" for u in skipped or []),
        params=params or {},
        rule_fingerprint=unit.fingerprint if unit else "",
        rule_metric=unit.metric_name if unit else "",
    )


_MANDATORY = frozenset({
    "block-spoofed-headers", "block-cdn-domains", "waf-deny-list", "rate-limit", "block-oversize",
    "ip-reputation-list", "anonymous-ip-list", "attack-patterns",
})
