"""Allow paths that skip protections, rule placement and Bot Control conditions."""

from __future__ import annotations

from waf_coverage.baseline import ATTACK_GROUPS, BOT_CONTROL, INITIAL_RANKS, MANDATORY_GROUPS
from waf_coverage.findings import Finding
from waf_coverage.webacl.checks import CheckContext, finding
from waf_coverage.webacl.controllability import is_broad
from waf_coverage.webacl.evaluate import matches_everything
from waf_coverage.webacl.labels import BOT_NAMESPACE, FORGEABLE_WEB_BOT_AUTH, VERIFIED_LABELS
from waf_coverage.webacl.model import Ctrl, Unit
from waf_coverage.webacl.pipeline import FINAL, INITIAL, PRE_INITIAL, Analysis, skipped_protections
from waf_coverage.webacl.severity import matrix, tier
from waf_coverage.webacl.statements import And, Leaf, leaves, walk


def _positive_labels(unit: Unit) -> list[Leaf]:
    return [leaf for leaf, positive in walk(unit.statement) if positive and leaf.kind == "label"]


def _bot_key(key: str) -> str:
    """Bot Control label key relative to the bot-control namespace ('' when the key is not a bot label)."""
    if key.startswith(BOT_NAMESPACE):
        return key[len(BOT_NAMESPACE):]
    for marker in ("bot:", "signal:", "targeted:"):
        if key.startswith(marker):
            return key
    return ""


def _has_verified(unit: Unit) -> tuple[bool, bool]:
    """(any verified condition, both bot:verified and web_bot_auth:verified accepted)."""
    keys = {(leaf.label_key or "") for leaf in _positive_labels(unit)}
    full = {k if k.startswith("awswaf:") else BOT_NAMESPACE + k for k in keys}
    found = full & VERIFIED_LABELS
    return bool(found), found == VERIFIED_LABELS


def _static_methods_ok(unit: Unit, a: Analysis) -> bool:
    if not isinstance(unit.statement, And):
        return False
    methods = [c for c in unit.statement.children if isinstance(c, Leaf) and c.field is not None and c.field.kind == "Method"]
    nested = [l for l in leaves(unit.statement) if l.field is not None and l.field.kind == "Method"]
    values = {(l.text or "").upper() for l in nested if l.kind == "byte"}
    allowed = set(a.baseline.static_methods)
    return bool(methods or nested) and bool(values) and values <= allowed


def sanctioned(a: Analysis, unit: Unit) -> bool:
    found = leaves(unit.statement)
    if unit.role in {"waf-allow-list", "bot-allow-list"}:
        if not found or any(l.kind != "ipset" or l.forwarded for l in found):
            return False
        if unit.role == "waf-allow-list" and not {l.ref_name for l in found} <= set(a.baseline.allow_ip_sets):
            return False
        return not any(l.addresses is not None and is_broad(l.addresses, a.settings) for l in found)
    if unit.role == "allow-static-files":
        return _static_methods_ok(unit, a) and all(l.field is not None and l.field.kind in {"UriPath", "Method"} for l in found)
    if unit.role == "bot-control-actions":
        verified, _ = _has_verified(unit)
        return verified and unit.trigger is not None and unit.trigger.ctrl <= Ctrl.SOURCE
    return False


def _pass_unit(a: Analysis, unit: Unit) -> list[Finding]:
    out: list[Finding] = []
    trig = unit.trigger
    skipped = skipped_protections(a, unit)
    if trig is not None and trig.ctrl == Ctrl.NEVER:
        out.append(finding(a, "BYP-005", unit, params={"reasons": list(trig.reasons)}))
        return out
    level = tier(skipped)
    if level:
        severity = "info" if sanctioned(a, unit) else matrix(trig.ctrl if trig else Ctrl.ATTACKER, level)
        out.append(finding(a, "BYP-001", unit, severity=severity, skipped=skipped,
                           params={"tier": level, "reasons": list(trig.reasons) if trig else [], "unresolved": bool(trig and trig.unresolved),
                                   "sanctioned": severity == "info"}))
    return out


def _managed(a: Analysis, unit: Unit) -> list[Finding]:
    out: list[Finding] = []
    info = unit.managed
    if info is None:
        return out
    later = a.after(unit)
    for rule, action in sorted(info.overrides.items()):
        if action not in {"ALLOW", "MONETIZE"}:
            continue
        if info.name == BOT_CONTROL and rule.startswith(("Category", "Signal", "TGT_")):
            out.append(finding(a, "BOT-006", unit, subject=rule, params={"rule": rule}))
        else:
            level = tier(later) or 3
            out.append(finding(a, "BYP-002", unit, severity=matrix(Ctrl.ATTACKER, level), subject=rule, params={"rule": rule}))
    if info.scope_down is not None:
        if info.name in MANDATORY_GROUPS:
            level = 1 if info.name in ATTACK_GROUPS else 2
            out.append(finding(a, "BYP-003", unit, severity=matrix(Ctrl.ATTACKER, level), params={"group": info.name}))
        elif info.name == BOT_CONTROL:
            out.append(finding(a, "BOT-007", unit))
    return out


def _unreachable(a: Analysis) -> list[Finding]:
    for unit in a.units:
        if unit.passes and unit.kind != "managed" and matches_everything(unit.statement):
            rest = a.after(unit)
            if rest:
                return [finding(a, "BYP-004", unit, params={"unreachable": [u.path for u in rest]})]
            return []
    return []


def _sections(a: Analysis) -> list[Finding]:
    out: list[Finding] = []
    rate = next((u for u in a.units if u.role == "rate-limit"), None)
    first_final = next((u for u in a.units if u.section == FINAL), None)
    seen_groups: dict[str, int] = {}
    for unit in a.units:
        if unit.section == PRE_INITIAL and unit.role != "anti-ddos":
            out.append(finding(a, "SEC-001", unit, severity="medium" if unit.passes else "low"))
        if unit.index in a.out_of_order:
            severity = "low"
            if unit.role == "block-oversize" and first_final is not None and unit.index > first_final.index:
                severity = "medium"
            if unit.role == "bot-control-classification" and rate is not None and unit.index > rate.index:
                severity = "medium"
            out.append(finding(a, "SEC-002", unit, severity=severity, params={"role": unit.role}))
        if unit.role == "custom" and unit.section in {INITIAL, FINAL}:
            out.append(finding(a, "SEC-003", unit))
        if unit.role_source in {"legacy", "shape"} and (unit.role in INITIAL_RANKS or unit.role == "legacy-reset-headers"):
            out.append(finding(a, "SEC-004", unit, subject=unit.role, params={"role": unit.role, "how": unit.role_source}))
        if unit.managed is not None:
            seen_groups[unit.managed.name] = seen_groups.get(unit.managed.name, 0) + 1
            if seen_groups[unit.managed.name] == 2:
                out.append(finding(a, "SEC-005", unit, subject=unit.managed.name))
    return out


def _bots(a: Analysis) -> list[Finding]:
    out: list[Finding] = []
    classifier = next((u for u in a.units if u.managed is not None and u.managed.name == BOT_CONTROL), None)
    for unit in a.units:
        if unit.kind == "managed":
            continue
        bot_leaves = [l for l in leaves(unit.statement) if l.kind == "label" and _bot_key(l.label_key or "")]
        if not bot_leaves:
            continue
        if classifier is None or unit.index < classifier.index:
            out.append(finding(a, "BOT-005", unit, severity="info" if unit.passes else "medium"))
        if not unit.passes:
            continue
        positive = [l for l in _positive_labels(unit) if _bot_key(l.label_key or "")]
        relative = [_bot_key(l.label_key or "") for l in positive]
        if any(k.startswith("signal:") for k in relative):
            out.append(finding(a, "BOT-002", unit))
        forgeable = [k for k in relative if k.startswith("bot:web_bot_auth:") and k.rsplit(":", 1)[-1] in FORGEABLE_WEB_BOT_AUTH]
        namespace_match = [l for l in positive if l.label_scope == "NAMESPACE"]
        if forgeable or namespace_match:
            out.append(finding(a, "BOT-003", unit, params={"labels": sorted(forgeable + [l.label_key or "" for l in namespace_match])}))
        identity = [k for k in relative if k.startswith(("bot:name:", "bot:category:", "bot:organization:", "bot:vendor:"))]
        verified, both = _has_verified(unit)
        if identity and unit.trigger is not None and unit.trigger.ctrl == Ctrl.ATTACKER:
            out.append(finding(a, "BOT-001", unit, params={"labels": sorted(identity)}))
        elif verified and not both:
            out.append(finding(a, "BOT-004", unit))
    if classifier is not None and classifier.managed is not None:
        info = classifier.managed
        blocked = sorted(r for r in info.rules if r.startswith("Category") and info.effective(r) == "BLOCK")
        if blocked:
            out.append(finding(a, "BOT-008", classifier, params={"categories": blocked}))
    for unit in a.units:
        if unit.role == "bot-allow-list":
            out.append(finding(a, "BOT-009", unit))
    return out


def run(a: Analysis, ctx: CheckContext) -> list[Finding]:
    out: list[Finding] = []
    for unit in a.units:
        if unit.kind == "managed":
            out.extend(_managed(a, unit))
        elif unit.passes:
            out.extend(_pass_unit(a, unit))
    out.extend(_unreachable(a))
    out.extend(_sections(a))
    out.extend(_bots(a))
    return out
