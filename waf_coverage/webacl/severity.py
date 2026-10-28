"""Severity of an allow path: tier of the most important protection skipped x who can trigger it."""

from __future__ import annotations

from waf_coverage.baseline import ATTACK_GROUPS
from waf_coverage.webacl.model import Ctrl, Unit

# Tier 1 (mandatory attack-pattern groups) is identified by managed group name, tier 2 by role.
T2_ROLES = frozenset({
    "block-spoofed-headers", "block-cdn-domains", "waf-deny-list", "rate-limit", "block-oversize",
    "ip-reputation-list", "anonymous-ip-list",
})

MATRIX = {
    Ctrl.ATTACKER: {1: "critical", 2: "high", 3: "medium", 0: "info"},
    Ctrl.SECRET: {1: "high", 2: "medium", 3: "low", 0: "info"},
    Ctrl.SOURCE: {1: "medium", 2: "low", 3: "low", 0: "info"},
    Ctrl.NEVER: {1: "info", 2: "info", 3: "info", 0: "info"},
}


def tier(units: list[Unit]) -> int:
    """1: mandatory attack-pattern group, 2: other mandatory protection, 3: optional or custom only, 0: nothing."""
    effective = [u for u in units if u.can_block()]
    if any(u.managed is not None and u.managed.name in ATTACK_GROUPS for u in effective):
        return 1
    if any(u.role in T2_ROLES for u in effective):
        return 2
    return 3 if effective else 0


def matrix(ctrl: Ctrl, level: int) -> str:
    return MATRIX[ctrl][level]
