"""Roles, sections and triggers of every unit in a WebACL."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from waf_coverage.baseline import INITIAL_RANKS, MANAGED_ROLES, RANKS, Baseline
from waf_coverage.config import Settings
from waf_coverage.webacl.controllability import Trigger, trigger
from waf_coverage.webacl.evaluate import matches_everything
from waf_coverage.webacl.labels import BOT_NAMESPACE, LabelEnv, managed_label_ctrl
from waf_coverage.webacl.model import Ctrl, Unit, WebAcl
from waf_coverage.webacl.statements import Leaf, Not, Or, leaves, walk

PRE_INITIAL, INITIAL, INTERMEDIATE, FINAL, POST_FINAL = "pre-initial", "initial", "intermediate", "final", "post-final"


@dataclass
class Analysis:
    acl: WebAcl
    baseline: Baseline
    settings: Settings
    out_of_order: set[int] = field(default_factory=set)
    env_before: dict[int, LabelEnv] = field(default_factory=dict)
    consumed_labels: set[str] = field(default_factory=set)

    @property
    def units(self) -> list[Unit]:
        return self.acl.units

    def after(self, unit: Unit) -> list[Unit]:
        return [u for u in self.units if u.index > unit.index]

    def before(self, unit: Unit) -> list[Unit]:
        return [u for u in self.units if u.index < unit.index]

    def first_final(self) -> Unit | None:
        return next((u for u in self.units if u.section == FINAL), None)


def _ip_only(unit: Unit) -> bool:
    found = leaves(unit.statement)
    return bool(found) and all(l.kind == "ipset" for l in found) and all(p for _, p in walk(unit.statement))


def _looks_static(unit: Unit, baseline: Baseline) -> bool:
    found = leaves(unit.statement)
    paths = [l for l in found if l.field is not None and l.field.kind == "UriPath"]
    if not paths or any(l.field is None or l.field.kind not in {"UriPath", "Method"} for l in found):
        return False
    for leaf in paths:
        text = (leaf.text or leaf.pattern or "").lower()
        if not text or not (any(m in text for m in baseline.static_markers) or any(text.endswith(e) for e in baseline.static_extensions)):
            return False
    return True


def _shape_role(unit: Unit, baseline: Baseline) -> str | None:
    action = unit.action.kind if unit.action else ""
    found = leaves(unit.statement)
    prefix = baseline.reserved_header_prefix.lower()
    if action == "BLOCK" and any(
        l.field is not None and l.field.kind == "Headers" and (
            (l.kind == "byte" and (l.text or "").lower().startswith(prefix.rstrip("-")))
            or (l.kind == "regex" and prefix.rstrip("-") in (l.pattern or "").lower())
        ) for l in found
    ):
        return "block-spoofed-headers"
    if unit.passes and any(h.lower() == baseline.trace_header.lower() for h, _ in unit.action.insert_headers) and matches_everything(unit.statement):
        return "legacy-reset-headers"
    if action == "BLOCK" and isinstance(unit.statement, Not) and found and all(
        l.field is not None and l.field.kind == "SingleHeader" and l.field.name == "host" for l in found
    ):
        return "block-cdn-domains"
    if isinstance(unit.statement, Leaf) and unit.statement.kind == "rate":
        if action in {"BLOCK", "COUNT"}:
            return "rate-limit"
        if action in {"CHALLENGE", "CAPTCHA"}:
            return "rate-limit-challenge"
    if _ip_only(unit):
        names = {l.ref_name for l in found}
        if action in {"BLOCK", "COUNT"} and names & set(baseline.deny_ip_sets):
            return "waf-deny-list"
        if unit.passes and names & set(baseline.allow_ip_sets):
            return "waf-allow-list"
    if action == "BLOCK" and found and all(l.kind == "geo" or (l.field is not None and l.field.name == "host") for l in found) and any(l.kind == "geo" for l in found):
        return "waf-geo-block"
    if unit.passes and _looks_static(unit, baseline):
        return "allow-static-files"
    if any(l.kind == "label" and (l.label_key or "").startswith(BOT_NAMESPACE) for l in found):
        return "bot-control-actions"
    if action in {"BLOCK", "COUNT"} and found and all(
        l.kind == "size" and l.field is not None and l.field.kind in {"Body", "JsonBody", "Headers", "Cookies"} and l.field.oversize == "MATCH"
        for l in found
    ):
        return "block-oversize"
    return None


def classify(unit: Unit, baseline: Baseline) -> tuple[str, str]:
    if unit.kind == "managed" and unit.managed is not None:
        role = MANAGED_ROLES.get(unit.managed.name, "other-managed")
        return role, "managed"
    name = unit.name.lower()
    if unit.kind == "custom" and name in RANKS:
        return name, "name"
    for pattern, role in baseline.legacy_aliases.items():
        if unit.kind == "custom" and re.search(pattern, name):
            return role, "legacy"
    role = _shape_role(unit, baseline) if unit.kind == "custom" else None
    if role:
        return role, "shape"
    return "custom", ""


def _longest_non_decreasing(ranks: list[int]) -> set[int]:
    """Indexes (into ranks) of a longest non-decreasing subsequence; earliest elements win ties."""
    if not ranks:
        return set()
    length = [1] * len(ranks)
    previous = [-1] * len(ranks)
    for i in range(len(ranks)):
        for j in range(i):
            if ranks[j] <= ranks[i] and length[j] + 1 > length[i]:
                length[i], previous[i] = length[j] + 1, j
    best = max(range(len(ranks)), key=lambda i: (length[i], -i))
    keep = set()
    while best != -1:
        keep.add(best)
        best = previous[best]
    return keep


def assign_sections(analysis: Analysis) -> None:
    units = analysis.units
    anchors = [u for u in units if u.role in RANKS]
    keep_idx = _longest_non_decreasing([RANKS[u.role] for u in anchors])
    kept = [a for i, a in enumerate(anchors) if i in keep_idx]
    analysis.out_of_order = {a.index for i, a in enumerate(anchors) if i not in keep_idx}
    initial = [a for a in kept if RANKS[a.role] < 20]
    final = [a for a in kept if RANKS[a.role] >= 20]
    for unit in units:
        if unit.index in analysis.out_of_order:
            unit.section = INITIAL if unit.role in INITIAL_RANKS else FINAL
        elif initial and unit.index < initial[0].index:
            unit.section = PRE_INITIAL
        elif initial and unit.index <= initial[-1].index:
            unit.section = INITIAL
        elif final and unit.index < final[0].index:
            unit.section = INTERMEDIATE
        elif final and unit.index <= final[-1].index:
            unit.section = FINAL
        elif final:
            unit.section = POST_FINAL
        elif initial:
            unit.section = INTERMEDIATE
        else:
            unit.section = INTERMEDIATE


def compute_triggers(analysis: Analysis) -> None:
    env = LabelEnv()
    settings = analysis.settings
    for unit in analysis.units:
        analysis.env_before[unit.index] = LabelEnv(list(env.emitters))
        if unit.kind == "managed" and unit.statement is None:
            unit.trigger = Trigger(Ctrl.ATTACKER)
        else:
            unit.trigger = trigger(unit.statement, env, unit.context, settings)
        for leaf in leaves(unit.statement):
            if leaf.kind == "label":
                for emitter in env.matching(leaf.label_key or "", leaf.label_scope or "LABEL", unit.context):
                    analysis.consumed_labels.add(emitter.label)
            if leaf.kind == "geo":
                env.add("awswaf:forwardedip:geo:" if leaf.forwarded else "awswaf:clientip:geo:", Ctrl.ATTACKER, unit.path, prefix=True)
        if unit.kind == "managed" and unit.managed is not None:
            gate = unit.trigger.ctrl
            for label in unit.labels:
                env.add(label, min(gate, managed_label_ctrl(label)), unit.path)
            # Bot Control also emits verification and category labels outside its rule list.
            for label in (unit.managed.catalogue or {}).get("AvailableLabels", []) or []:
                name = label.get("Name", "")
                if name and name not in unit.labels:
                    env.add(name, min(gate, managed_label_ctrl(name)), unit.path)
            if unit.managed.catalogue is None:
                env.add(f"awswaf:managed:{unit.managed.vendor.lower()}:", Ctrl.ATTACKER, unit.path, prefix=True)
        elif unit.action is not None and unit.action.kind in {"COUNT", "CAPTCHA", "CHALLENGE"}:
            # Labels of terminating rules are never seen by later rules.
            for label in unit.labels:
                env.add(label, unit.trigger.ctrl, unit.path)


def analyze(acl: WebAcl, baseline: Baseline, settings: Settings) -> Analysis:
    analysis = Analysis(acl, baseline, settings)
    for unit in acl.units:
        unit.role, unit.role_source = classify(unit, baseline)
    assign_sections(analysis)
    compute_triggers(analysis)
    return analysis


def skipped_protections(analysis: Analysis, unit: Unit) -> list[Unit]:
    """Later units that could block a request; a pass unit skips all of them."""
    return [u for u in analysis.after(unit) if u.can_block() or (u.kind == "managed" and u.managed and u.managed.group_count)]


def is_or_of_hosts(node) -> bool:
    return isinstance(node, Or) and all(isinstance(c, Leaf) and c.field is not None and c.field.name == "host" for c in node.children)
