"""Trace header (block-spoofed-headers, Allower-Rule) and rule label checks."""

from __future__ import annotations

from waf_coverage.findings import Finding
from waf_coverage.webacl.checks import CheckContext, finding
from waf_coverage.webacl.labels import BOT_NAMESPACE
from waf_coverage.webacl.model import Unit
from waf_coverage.webacl.pipeline import Analysis
from waf_coverage.webacl.statements import leaves, walk


def _inserted(unit: Unit, header: str) -> list[tuple[str, str]]:
    if unit.action is None:
        return []
    return [(n, v) for n, v in unit.action.insert_headers if n.lower() == header.lower()]


def _spoof_problems(unit: Unit, prefix: str) -> list[str]:
    problems = []
    if unit.action is None or unit.action.kind != "BLOCK":
        problems.append("action-not-block")
    matches = [
        leaf for leaf, positive in walk(unit.statement)
        if positive and leaf.field is not None and leaf.field.kind == "Headers" and leaf.kind in {"byte", "regex"}
    ]
    if not matches:
        return problems + ["no-header-name-match"]
    leaf = matches[0]
    if not leaf.field.match_all:
        problems.append("match-pattern-not-all")
    if leaf.field.scope != "KEY":
        problems.append("match-scope-not-key")
    if leaf.kind == "byte":
        if leaf.constraint != "STARTS_WITH":
            problems.append("constraint-not-starts-with")
        if (leaf.text or "").lower() != prefix.lower():
            problems.append("search-string-not-reserved-prefix")
    if leaf.field.oversize != "MATCH":
        problems.append("oversize-not-match")
    return problems


def _expected_values(unit: Unit) -> set[str]:
    values = {unit.name}
    for leaf in leaves(unit.statement):
        key = leaf.label_key or ""
        if leaf.kind == "label" and (key.startswith(BOT_NAMESPACE) or key.startswith("bot:")):
            values.add(key.rsplit(":", 1)[-1])
    return values


def run(a: Analysis, ctx: CheckContext) -> list[Finding]:
    out: list[Finding] = []
    header = a.baseline.trace_header
    prefix = a.baseline.reserved_header_prefix
    spoof = next((u for u in a.units if u.role == "block-spoofed-headers"), None)
    note = {"public_cloudfront_origin": True} if a.acl.resources and all(r.get("arn") in ctx.public_origin_lbs for r in a.acl.resources) else {}
    if spoof is None:
        out.append(finding(a, "HDR-001", params=note))
    else:
        first = next((u for u in a.units if u.role != "anti-ddos"), None)
        if first is not None and spoof.index > first.index:
            earlier_pass = [u.path for u in a.before(spoof) if u.passes and not _inserted(u, header)]
            out.append(finding(a, "HDR-002", spoof, severity="high" if earlier_pass else "medium", params={"earlier_allow_without_header": earlier_pass}))
        problems = _spoof_problems(spoof, prefix)
        if problems:
            out.append(finding(a, "HDR-003", spoof, severity="high" if "oversize-not-match" in problems or "no-header-name-match" in problems else "medium",
                               params={"problems": problems}))
    for unit in a.units:
        if unit.kind == "managed":
            continue
        if unit.passes:
            inserted = _inserted(unit, header)
            if not inserted:
                others = [n for n, _ in unit.action.insert_headers]
                out.append(finding(a, "HDR-004", unit, params={"inserted": others}))
            elif unit.role != "legacy-reset-headers" and not any(v in _expected_values(unit) for _, v in inserted):
                out.append(finding(a, "HDR-005", unit, params={"value": inserted[0][1], "expected": unit.name}))
        elif unit.action is not None and unit.action.kind in {"COUNT", "CAPTCHA", "CHALLENGE"} and _inserted(unit, header):
            out.append(finding(a, "HDR-008", unit))
        if unit.role == "legacy-reset-headers":
            out.append(finding(a, "HDR-006", unit, params={"value": (_inserted(unit, header) or [("", "")])[0][1]}))
    if a.acl.default_action.kind == "ALLOW" and any(n.lower() == header.lower() for n, _ in a.acl.default_action.insert_headers):
        out.append(finding(a, "HDR-007", params={"value": next(v for n, v in a.acl.default_action.insert_headers if n.lower() == header.lower())}))
    out.extend(_labels(a))
    return out


def _labels(a: Analysis) -> list[Finding]:
    out: list[Finding] = []
    for unit in a.units:
        if unit.kind == "managed":
            continue
        prefix = a.baseline.rule_group_label_prefix if unit.kind == "group_inner" else a.baseline.custom_label_prefix
        expected = f"{prefix}{unit.name}"
        if not unit.raw_labels:
            out.append(finding(a, "LBL-001", unit, params={"expected": expected}))
        elif expected not in unit.raw_labels:
            out.append(finding(a, "LBL-002", unit, subject=",".join(unit.raw_labels), params={"labels": list(unit.raw_labels), "expected": expected}))
        env = a.env_before.get(unit.index)
        for leaf in leaves(unit.statement):
            if leaf.kind != "label" or env is None:
                continue
            key = leaf.label_key or ""
            if key.startswith("awswaf:managed:token:"):
                continue
            if not env.matching(key, leaf.label_scope or "LABEL", unit.context):
                out.append(finding(a, "LBL-003", unit, severity="medium" if unit.can_block() else "info", subject=key, params={"key": key}))
    return out
