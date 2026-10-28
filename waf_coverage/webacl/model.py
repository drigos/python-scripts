"""WebACL model: units in effective evaluation order."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

from waf_coverage.webacl.statements import Node

PASS_ACTIONS = frozenset({"ALLOW", "MONETIZE"})
BLOCKING_ACTIONS = frozenset({"BLOCK", "CAPTCHA", "CHALLENGE"})
NON_TERMINATING = frozenset({"COUNT", "CAPTCHA", "CHALLENGE"})


class Ctrl(IntEnum):
    """Who can make a statement true."""
    NEVER = 0
    SOURCE = 1
    SECRET = 2
    ATTACKER = 3


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class Action:
    kind: str                                         # ALLOW BLOCK COUNT CAPTCHA CHALLENGE MONETIZE
    insert_headers: tuple[tuple[str, str], ...] = ()

    @classmethod
    def parse(cls, raw: dict[str, Any] | None) -> "Action | None":
        if not raw:
            return None
        (kind, body), = raw.items()
        handling = (body or {}).get("CustomRequestHandling") or {}
        headers = tuple((h.get("Name", ""), h.get("Value", "")) for h in handling.get("InsertHeaders", []) or [])
        return cls(kind.upper(), headers)

    @property
    def passes(self) -> bool:
        return self.kind in PASS_ACTIONS

    @property
    def blocks(self) -> bool:
        return self.kind in BLOCKING_ACTIONS


@dataclass
class ManagedInfo:
    vendor: str
    name: str
    version: str | None
    group_count: bool                                 # OverrideAction Count on the whole group
    scope_down: Node | None
    overrides: dict[str, str]                         # rule name -> action kind
    excluded: frozenset[str]
    catalogue: dict[str, Any] | None                  # describe_managed_rule_group output
    default_version: str | None
    rule_labels: dict[str, str]                       # rule name (lowercase) -> fully qualified label
    label_namespace: str
    configs: list[Any] = field(default_factory=list)

    @property
    def rules(self) -> dict[str, str]:
        """Rule name -> default action kind from the catalogue (BLOCK when unknown)."""
        if not self.catalogue:
            return {}
        result = {}
        for rule in self.catalogue.get("Rules", []) or []:
            action = rule.get("Action") or {"Block": {}}
            result[rule["Name"]] = next(iter(action)).upper()
        return result

    def effective(self, rule: str) -> str:
        if self.group_count or rule in self.excluded:
            return "COUNT"
        if rule in self.overrides:
            return self.overrides[rule]
        return self.rules.get(rule, "BLOCK")

    def counted_rules(self) -> list[str]:
        names = set(self.rules) | set(self.overrides) | set(self.excluded)
        return sorted(r for r in names if self.effective(r) == "COUNT")


@dataclass
class Unit:
    index: int
    priority: int
    origin: str                                       # fms_pre | acl | fms_post
    name: str
    path: str                                         # rule name, or "<rule>/<inner>" inside a rule group
    kind: str                                         # custom | managed | group_inner
    action: Action | None
    statement: Node | None
    labels: tuple[str, ...]                           # fully qualified
    raw_labels: tuple[str, ...]
    context: str                                      # label namespace for relative keys
    metric_name: str
    fingerprint: str
    managed: ManagedInfo | None = None
    group_name: str | None = None
    group_count: bool = False                         # rule group reference with OverrideAction Count
    role: str = "custom"
    role_source: str = ""                             # name | legacy | shape | managed
    section: str = ""
    trigger: Any = None
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def passes(self) -> bool:
        return self.action is not None and self.action.passes

    @property
    def counts(self) -> bool:
        return self.action is not None and self.action.kind == "COUNT"

    def can_block(self) -> bool:
        if self.kind == "managed":
            if self.managed is None:
                return True
            if self.managed.group_count:
                return False
            rules = self.managed.rules
            if not rules:
                return True
            return any(self.managed.effective(r) in BLOCKING_ACTIONS for r in rules)
        return self.action is not None and self.action.blocks


@dataclass
class WebAcl:
    org: str
    bu: str
    profile: str
    account_id: str
    region: str
    scope: str
    name: str
    id: str
    arn: str
    label_namespace: str
    metric_name: str
    default_action: Action
    units: list[Unit]
    capacity: int | None
    token_domains: tuple[str, ...]
    association_config: dict[str, Any]
    resources: list[dict[str, Any]]
    logging: dict[str, Any]
    fms_managed: bool
    missing: set[str]
    metrics: dict[str, Any] | None
    tags: dict[str, str] | None
    data_protection: dict[str, Any] | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    def first(self, role: str) -> Unit | None:
        return next((u for u in self.units if u.role == role), None)

    def units_with(self, role: str) -> list[Unit]:
        return [u for u in self.units if u.role == role]

    def managed(self, name: str) -> list[Unit]:
        return [u for u in self.units if u.managed is not None and u.managed.name == name]
