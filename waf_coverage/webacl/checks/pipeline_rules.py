"""Mandatory and recommended rules of the baseline pipeline."""

from __future__ import annotations

import ipaddress
from typing import Any

from waf_coverage.baseline import (
    BOT_CONTROL, CRS, CRS_BODY_LIMIT, DEFAULT_BODY_LIMIT, FIXED_BODY_LIMITS, MANDATORY_GROUPS, OPTIONAL_BLOCK_RULES,
    OS_GROUPS, SIZE_KB,
)
from waf_coverage.findings import Finding
from waf_coverage.services.metrics import expiry_key
from waf_coverage.webacl.checks import CheckContext, finding
from waf_coverage.webacl.evaluate import Probe, evaluate, fires_when_oversize
from waf_coverage.webacl.model import Unit
from waf_coverage.webacl.pipeline import FINAL, POST_FINAL, Analysis
from waf_coverage.webacl.statements import Leaf, Not, leaves, walk

HEADERS, COOKIES, BODY = frozenset({"Headers"}), frozenset({"Cookies"}), frozenset({"Body", "JsonBody"})


def _ip_lists(a: Analysis, ctx: CheckContext) -> list[Finding]:
    out: list[Finding] = []
    deny = [u for u in a.units if u.role == "waf-deny-list"]
    allow = [u for u in a.units if u.role == "waf-allow-list"]
    if not deny:
        out.append(finding(a, "IPL-001"))
    for unit in deny:
        names = {l.ref_name for l in leaves(unit.statement) if l.kind == "ipset"}
        if names != set(a.baseline.deny_ip_sets):
            out.append(finding(a, "IPL-002", unit, params={"ip_sets": sorted(n or "" for n in names), "expected": list(a.baseline.deny_ip_sets)}))
    if not allow:
        out.append(finding(a, "IPL-003"))
    for unit in allow:
        found = leaves(unit.statement)
        names = {l.ref_name for l in found if l.kind == "ipset"}
        if names != set(a.baseline.allow_ip_sets) or any(l.kind != "ipset" for l in found):
            out.append(finding(a, "IPL-004", unit, params={"ip_sets": sorted(n or "" for n in names), "expected": list(a.baseline.allow_ip_sets)}))
        if ctx.settings.bas_cidrs:
            bas = [ipaddress.ip_network(c, strict=False) for c in ctx.settings.bas_cidrs]
            hits = sorted({
                address for leaf in found if leaf.kind == "ipset" for address in leaf.addresses or ()
                if any(_overlaps(address, b) for b in bas)
            })
            if hits:
                out.append(finding(a, "IPL-007", unit, params={"ranges": hits}))
    from waf_coverage.webacl.controllability import is_broad

    for unit in a.units:
        if not unit.passes:
            continue
        for leaf, positive in walk(unit.statement):
            if not positive or leaf.kind != "ipset":
                continue
            if leaf.forwarded:
                out.append(finding(a, "IPL-006", unit, subject=leaf.ref_name or "", params={"ip_set": leaf.ref_name, "header": leaf.forwarded[0]}))
            elif leaf.addresses is not None and is_broad(leaf.addresses, ctx.settings):
                out.append(finding(a, "IPL-005", unit, subject=leaf.ref_name or "", params={"ip_set": leaf.ref_name}))
    return out


def _overlaps(address: str, network: Any) -> bool:
    try:
        return ipaddress.ip_network(address, strict=False).overlaps(network)
    except (ValueError, TypeError):
        return False


def _host_values(unit: Unit) -> list[Leaf]:
    return [l for l in leaves(unit.statement) if l.field is not None and l.field.kind == "SingleHeader" and l.field.name == "host"]


def _listeners_restrict_host(record: dict[str, Any]) -> bool:
    listeners = record.get("listeners")
    if not listeners:
        return False
    for listener in listeners:
        if any(action.get("Type") == "forward" for action in listener.get("DefaultActions", []) or []):
            return False
        for rule in listener.get("Rules") or []:
            if rule.get("IsDefault"):
                continue
            forwards = any(action.get("Type") == "forward" for action in rule.get("Actions", []) or [])
            hosts = any(c.get("Field") == "host-header" for c in rule.get("Conditions", []) or [])
            if forwards and not hosts:
                return False
    return True


def _cdn(a: Analysis, ctx: CheckContext) -> list[Finding]:
    out: list[Finding] = []
    acl = a.acl
    units = [u for u in a.units if u.role == "block-cdn-domains"]
    if not units:
        if acl.scope == "CLOUDFRONT" and (acl.resources or ctx.lint):
            out.append(finding(a, "CDN-001", severity="medium"))
        elif acl.scope == "REGIONAL":
            albs = [r for r in acl.resources if r.get("type") == "APPLICATION_LOAD_BALANCER"]
            if albs and not all(_listeners_restrict_host(ctx.load_balancers.get(r["arn"], {})) for r in albs):
                out.append(finding(a, "CDN-001", severity="low", params={"scope": "REGIONAL"}))
        return out
    unit = units[0]
    hosts = _host_values(unit)
    problems = []
    if any("LOWERCASE" not in l.transforms for l in hosts):
        problems.append("no-lowercase")
    if any(l.constraint != "EXACTLY" for l in hosts if l.kind == "byte"):
        problems.append("not-exactly")
    if unit.action is None or unit.action.kind != "BLOCK":
        problems.append("action-not-block")
    if not isinstance(unit.statement, Not):
        problems.append("not-a-negated-allow-list")
    if problems:
        out.append(finding(a, "CDN-002", unit, severity="medium" if "no-lowercase" in problems else "low", params={"problems": problems}))
    values = {(l.text or "").lower().rstrip(".") for l in hosts if l.kind == "byte"}
    for value in sorted(values):
        if value.endswith(".cloudfront.net"):
            out.append(finding(a, "CDN-004", unit, subject=value, params={"domain": value}))
    if acl.scope == "CLOUDFRONT":
        aliases: set[str] = set()
        for resource in acl.resources:
            aliases |= {x.lower() for x in ctx.distributions.get(resource.get("arn", ""), {}).get("aliases", [])}
        for alias in sorted(aliases - values):
            out.append(finding(a, "CDN-003", unit, subject=alias, params={"domain": alias}))
        if aliases:
            for value in sorted(values - aliases):
                if not value.endswith(".cloudfront.net"):
                    out.append(finding(a, "CDN-005", unit, subject=value, params={"domain": value}))
    return out


def _bot_blockers(a: Analysis) -> list[Unit]:
    result = []
    for unit in a.units:
        if unit.managed is not None and unit.managed.name == BOT_CONTROL and not unit.managed.group_count:
            if any(r.startswith("Category") and unit.managed.effective(r) == "BLOCK" for r in unit.managed.rules) or not unit.managed.rules:
                result.append(unit)
        elif unit.action is not None and unit.action.kind == "BLOCK" and any(
            l.kind == "label" and "bot-control" in (l.label_key or "") for l in leaves(unit.statement)
        ):
            result.append(unit)
    return result


def _static(a: Analysis, ctx: CheckContext) -> list[Finding]:
    from waf_coverage.webacl.checks.bypass import _static_methods_ok

    out: list[Finding] = []
    statics = [u for u in a.units if u.role == "allow-static-files"]
    if not statics:
        out.append(finding(a, "STA-001"))
    for unit in statics:
        if not _static_methods_ok(unit, a):
            out.append(finding(a, "STA-002", unit))
        others = sorted({l.field.describe() for l in leaves(unit.statement) if l.field is not None and l.field.kind not in {"UriPath", "Method"}} |
                        {l.kind for l in leaves(unit.statement) if l.field is None})
        if others:
            out.append(finding(a, "STA-003", unit, params={"fields": others}))
    blockers = _bot_blockers(a)
    if blockers:
        first_block = blockers[0]
        probe = Probe("GET", "/robots.txt")
        reachable = any(u.passes and evaluate(u.statement, probe) is True for u in a.before(first_block))
        if not reachable:
            out.append(finding(a, "STA-004", first_block))
    return out


def _rate(a: Analysis, ctx: CheckContext) -> list[Finding]:
    out: list[Finding] = []
    rates = [u for u in a.units if u.role == "rate-limit"]
    if not rates:
        out.append(finding(a, "RTL-001"))
    for unit in rates:
        leaf = unit.statement if isinstance(unit.statement, Leaf) else None
        rate = (leaf.rate if leaf else None) or {}
        if unit.counts:
            out.append(finding(a, "RTL-002", unit, params={"limit": rate.get("limit"), "window": rate.get("window")}))
        aggregate = rate.get("aggregate")
        keys = rate.get("custom_keys") or []
        if aggregate == "FORWARDED_IP":
            out.append(finding(a, "RTL-003", unit, severity="medium", params={"aggregate": aggregate}))
        elif aggregate == "CUSTOM_KEYS":
            if "IP" not in keys:
                out.append(finding(a, "RTL-003", unit, severity="medium", params={"aggregate": aggregate, "keys": keys}))
            elif any(k in {"Header", "Cookie", "QueryArgument", "QueryString", "ForwardedIP"} for k in keys):
                out.append(finding(a, "RTL-003", unit, severity="low", params={"aggregate": aggregate, "keys": keys}))
        if leaf is not None and leaf.scope_down is not None:
            out.append(finding(a, "RTL-004", unit))
    challenges = [u for u in a.units if u.action is not None and u.action.kind in {"CHALLENGE", "CAPTCHA"}]
    if challenges and not a.acl.token_domains:
        out.append(finding(a, "RTL-005", challenges[0]))
    return out


def body_limits(a: Analysis, ctx: CheckContext) -> dict[str, int]:
    """Body inspection limit per associated resource type."""
    types = sorted({r.get("type", "") for r in a.acl.resources}) or [ctx.resource_type or ("CLOUDFRONT" if a.acl.scope == "CLOUDFRONT" else "APPLICATION_LOAD_BALANCER")]
    config = (a.acl.association_config or {}).get("RequestBody", {})
    limits = {}
    for resource_type in types:
        if resource_type in FIXED_BODY_LIMITS:
            limits[resource_type] = FIXED_BODY_LIMITS[resource_type]
        else:
            setting = (config.get(resource_type) or {}).get("DefaultSizeInspectionLimit")
            limits[resource_type] = SIZE_KB.get(setting, DEFAULT_BODY_LIMIT)
    return limits


def _covered(a: Analysis, components: frozenset[str]) -> list[Unit]:
    first_final = next((u for u in a.units if u.section == FINAL), None)
    limit = first_final.index if first_final is not None else len(a.units)
    return [
        u for u in a.units
        if u.index < limit and u.kind != "managed" and u.action is not None and u.action.kind == "BLOCK"
        and fires_when_oversize(u.statement, components) is True
    ]


def _crs_rule_blocks(a: Analysis, rule: str) -> bool:
    for unit in a.units:
        if unit.managed is not None and unit.managed.name == CRS:
            return unit.managed.effective(rule) == "BLOCK"
    return False


def _oversize(a: Analysis, ctx: CheckContext) -> list[Finding]:
    out: list[Finding] = []
    if not _covered(a, HEADERS):
        out.append(finding(a, "OVS-001"))
    if not _covered(a, COOKIES):
        out.append(finding(a, "OVS-002"))
    body_legs = _covered(a, BODY)
    crs_body = _crs_rule_blocks(a, "SizeRestrictions_BODY")
    limits = body_limits(a, ctx)
    if not body_legs and not crs_body:
        out.append(finding(a, "OVS-003", subject=",".join(sorted(limits)), params={"inspection_limits": limits}))
    for unit in body_legs:
        sizes = sorted({l.size for l in leaves(unit.statement) if l.kind == "size" and l.field is not None and l.field.kind in BODY and l.size is not None})
        wrong = [s for s in sizes if s not in set(limits.values())]
        if wrong:
            out.append(finding(a, "OVS-004", unit, params={"thresholds": sizes, "inspection_limits": limits}))
        if crs_body and any(s > CRS_BODY_LIMIT for s in sizes):
            out.append(finding(a, "OVS-005", unit, params={"thresholds": sizes}))
    return out


def _label_restored(a: Analysis, unit: Unit, label: str) -> bool:
    for later in a.after(unit):
        if later.action is None or later.action.kind != "BLOCK":
            continue
        for leaf, positive in walk(later.statement):
            if positive and leaf.kind == "label" and (leaf.label_key == label or label.endswith(":" + (leaf.label_key or "")) or
                                                      (leaf.label_scope == "NAMESPACE" and label.startswith(leaf.label_key or ""))):
                return True
    return False


def _managed(a: Analysis, ctx: CheckContext, metrics: dict[str, Any] | None) -> list[Finding]:
    out: list[Finding] = []
    present = {u.managed.name for u in a.units if u.managed is not None}
    for name, severity in MANDATORY_GROUPS.items():
        if name not in present:
            out.append(finding(a, "MRG-001", severity=severity, subject=name, params={"group": name}))
    if not present & OS_GROUPS:
        out.append(finding(a, "MRG-006"))
    cookie_leg = bool(_covered(a, COOKIES))
    body_leg = bool(_covered(a, BODY))
    for unit in a.units:
        info = unit.managed
        if info is None:
            continue
        mandatory = info.name in MANDATORY_GROUPS
        if mandatory and info.group_count:
            out.append(finding(a, "MRG-002", unit, severity=MANDATORY_GROUPS[info.name], params={"group": info.name}))
        elif mandatory:
            for rule in info.counted_rules():
                if (info.name, rule) in OPTIONAL_BLOCK_RULES:
                    continue
                if (rule == "SizeRestrictions_BODY" and body_leg) or (rule == "SizeRestrictions_Cookie_HEADER" and cookie_leg):
                    continue
                label = info.rule_labels.get(rule.lower(), "")
                code = "MRG-004" if label and _label_restored(a, unit, label) else "MRG-003"
                out.append(finding(a, code, unit, subject=rule, params={"group": info.name, "rule": rule, "label": label}))
        if info.catalogue is not None:
            known = set(info.rules)
            for name in sorted((set(info.overrides) | set(info.excluded)) - known):
                out.append(finding(a, "MRG-005", unit, subject=name, params={"group": info.name, "rule": name}))
        if info.version and metrics:
            days = (metrics.get("values") or {}).get(expiry_key(info.vendor, info.name, info.version))
            if days is not None and days <= ctx.settings.version_expiry_warn_days:
                out.append(finding(a, "MRG-007", unit, severity="medium" if days <= 7 else "low",
                                   params={"group": info.name, "version": info.version, "days_to_expiry": days}))
        if unit.role == "stack-specific" and unit.section != POST_FINAL:
            out.append(finding(a, "MRG-009", unit, params={"group": info.name, "section": unit.section}))
    if a.acl.capacity is not None and a.acl.capacity > a.baseline.wcu_budget:
        out.append(finding(a, "MRG-008", params={"capacity": a.acl.capacity, "budget": a.baseline.wcu_budget}))
    for unit in a.units:
        if unit.kind == "managed" or not unit.counts or unit.role == "rate-limit":
            continue
        if not any(label in a.consumed_labels for label in unit.labels):
            out.append(finding(a, "CNT-001", unit, params={"labels": list(unit.labels)}))
    return out


def run(a: Analysis, ctx: CheckContext, metrics: dict[str, Any] | None = None) -> list[Finding]:
    return _ip_lists(a, ctx) + _cdn(a, ctx) + _static(a, ctx) + _rate(a, ctx) + _oversize(a, ctx) + _managed(a, ctx, metrics)
