"""Finding model shared by the WebACL, resource and origin checks."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from waf_coverage import catalogue
from waf_coverage.webacl.model import SEVERITY_ORDER


@dataclass
class Finding:
    code: str
    severity: str
    org: str = ""
    bu: str = ""
    profile: str = ""
    account_id: str = ""
    region: str = ""
    scope: str = ""                   # CLOUDFRONT | REGIONAL for WebACL findings
    webacl: str = ""
    webacl_id: str = ""
    webacl_arn: str = ""
    resource_arn: str = ""
    resource_name: str = ""
    resource_type: str = ""
    resources: tuple[str, ...] = ()   # resources associated with the WebACL
    rule: str = ""                    # rule path ("<rule>" or "<rule>/<inner>")
    priority: int | None = None
    section: str = ""
    role: str = ""
    action: str = ""
    subject: str = ""                 # discriminator when one rule has several findings of one code
    trigger_class: str = ""
    trigger: str = ""
    skipped: tuple[str, ...] = ()
    params: dict[str, Any] = field(default_factory=dict)
    rule_fingerprint: str = ""
    rule_metric: str = ""             # VisibilityConfig.MetricName of the WebACL-level rule
    impact: dict[str, Any] = field(default_factory=dict)
    exception: dict[str, Any] = field(default_factory=lambda: {"status": "none"})
    owner: str = ""
    stack: str = ""
    project: str = ""

    @property
    def check(self) -> catalogue.Check:
        return catalogue.get(self.code)

    @property
    def approvers(self) -> tuple[str, ...]:
        return self.check.approvers

    @property
    def finding_id(self) -> str:
        """Stable across runs and across edits of the rule content (to avoid duplicate tickets)."""
        anchor = self.webacl_id or self.resource_arn
        raw = "|".join([self.account_id, self.region, self.scope, anchor, self.rule, self.code, self.subject])
        return "wafc-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    @property
    def is_open(self) -> bool:
        return self.exception.get("status") in {"none", "expired", "stale"}

    @property
    def rank(self) -> int:
        return SEVERITY_ORDER[self.severity]

    def sort_key(self) -> tuple[Any, ...]:
        return (self.bu, self.account_id, self.region, self.scope, self.webacl or self.resource_name,
                -self.rank, self.priority if self.priority is not None else 10**9, self.rule, self.code, self.subject)


def at_least(severity: str, minimum: str) -> bool:
    return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[minimum]
