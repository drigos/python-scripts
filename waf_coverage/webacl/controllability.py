"""Who can make a statement true.

Lattice ``NEVER < SOURCE < SECRET < ATTACKER``. A conjunction is as restricted as its most restricted
member; a disjunction as open as its most open member; a negation is satisfiable by anyone outside
the negated set, so it is ATTACKER regardless of its child.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from waf_coverage.config import Settings
from waf_coverage.webacl.labels import LabelEnv
from waf_coverage.webacl.model import Ctrl
from waf_coverage.webacl.statements import And, Leaf, Node, Not

_SECRET_HINT = re.compile(r"key|token|secret|auth|signature|verify|password|apikey", re.IGNORECASE)
PUBLIC_HEADERS = frozenset({"host", "user-agent", "origin", "referer", "accept", "content-type", "x-forwarded-for"})
PLACEHOLDER_NETWORKS = frozenset({"0.0.0.0/32", "::/128"})


@dataclass(frozen=True)
class Trigger:
    ctrl: Ctrl
    reasons: tuple[str, ...] = ()
    unresolved: bool = False

    @property
    def label(self) -> str:
        return self.ctrl.name.lower()


def broadest_prefix(addresses: tuple[str, ...]) -> tuple[int | None, int | None]:
    v4 = v6 = None
    for address in addresses:
        try:
            network = ipaddress.ip_network(address, strict=False)
        except ValueError:
            continue
        if network.version == 4:
            v4 = network.prefixlen if v4 is None else min(v4, network.prefixlen)
        else:
            v6 = network.prefixlen if v6 is None else min(v6, network.prefixlen)
    return v4, v6


def is_broad(addresses: tuple[str, ...], settings: Settings) -> bool:
    v4, v6 = broadest_prefix(addresses)
    return (v4 is not None and v4 <= settings.broad_cidr_v4) or (v6 is not None and v6 <= settings.broad_cidr_v6)


def _impossible_chars(leaf: Leaf) -> str:
    """Characters a raw URI component cannot contain (space; '?' and '#' in the path), when the value requires them."""
    if leaf.kind != "byte" or leaf.field is None or leaf.value is None:
        return ""
    if leaf.field.kind not in {"UriPath", "QueryString"} or set(leaf.transforms) & {"URL_DECODE", "URL_DECODE_UNI"}:
        return ""
    forbidden = " ?#" if leaf.field.kind == "UriPath" else " #"
    text = leaf.value.decode("utf-8", "replace")
    found = sorted({c for c in text if c in forbidden})
    return " ".join(repr(c) for c in found)


def _leaf(leaf: Leaf, env: LabelEnv, context: str, settings: Settings) -> Trigger:
    if leaf.kind == "ipset":
        if leaf.forwarded:
            return Trigger(Ctrl.ATTACKER, (f"ip set {leaf.ref_name} evaluated on client-supplied header {leaf.forwarded[0]}",))
        if leaf.addresses is None:
            return Trigger(Ctrl.SOURCE, (f"ip set {leaf.ref_name} not collected",), unresolved=True)
        real = tuple(a for a in leaf.addresses if a not in PLACEHOLDER_NETWORKS)
        if not real:
            return Trigger(Ctrl.NEVER, (f"ip set {leaf.ref_name} is empty",))
        if is_broad(real, settings):
            return Trigger(Ctrl.ATTACKER, (f"ip set {leaf.ref_name} contains a broad range",))
        return Trigger(Ctrl.SOURCE, (f"source ip in {leaf.ref_name}",))
    if leaf.kind == "label":
        emitters = env.matching(leaf.label_key or "", leaf.label_scope or "LABEL", context)
        if not emitters:
            return Trigger(Ctrl.NEVER, (f"no earlier rule adds a label matching {leaf.label_key}",))
        ctrl = max(e.ctrl for e in emitters)
        return Trigger(ctrl, (f"label {leaf.label_key} from {', '.join(sorted({e.path for e in emitters}))}",))
    field = leaf.field
    if field is not None and field.kind == "SingleHeader" and not field.valid_header_name:
        return Trigger(Ctrl.NEVER, (f"header name {field.name!r} is not a valid token and never matches",))
    impossible = _impossible_chars(leaf)
    if impossible:
        return Trigger(Ctrl.NEVER, (f"{field.describe()} never contains {impossible} without URL decoding",))
    if (
        leaf.kind == "byte" and field is not None and field.kind in {"SingleHeader", "SingleQueryArgument"}
        and field.name not in PUBLIC_HEADERS and leaf.constraint == "EXACTLY"
        and (leaf.value_length or 0) >= settings.secret_min_len and (leaf.redacted or _SECRET_HINT.search(field.name or ""))
    ):
        return Trigger(Ctrl.SECRET, (f"static value of {field.describe()}",))
    return Trigger(Ctrl.ATTACKER)


def trigger(node: Node | None, env: LabelEnv, context: str, settings: Settings) -> Trigger:
    if node is None:
        return Trigger(Ctrl.ATTACKER, ("matches every request",))
    if isinstance(node, Leaf):
        return _leaf(node, env, context, settings)
    if isinstance(node, Not):
        return Trigger(Ctrl.ATTACKER, ("negated condition",))
    parts = [trigger(child, env, context, settings) for child in node.children]
    if not parts:
        return Trigger(Ctrl.ATTACKER)
    pick = min if isinstance(node, And) else max
    chosen = pick(parts, key=lambda t: t.ctrl)
    return Trigger(chosen.ctrl, chosen.reasons, any(p.unresolved for p in parts))
