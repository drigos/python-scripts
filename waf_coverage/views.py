"""Tables for the engineering teams: BU summary, approvals by team and the WAF operators' backlog."""

from __future__ import annotations

import datetime as dt
from collections import defaultdict
from typing import Any

from waf_coverage.coverage import CoverageResult
from waf_coverage.findings import Finding, at_least
from waf_coverage.webacl.model import SEVERITY_ORDER

LETTER = {"critical": "C", "high": "H", "medium": "M", "low": "L", "info": "I"}


def human(number: int | None) -> str:
    if number is None:
        return "-"
    for limit, suffix in ((1_000_000_000, "G"), (1_000_000, "M"), (1_000, "k")):
        if number >= limit:
            return f"{number / limit:.1f}{suffix}"
    return str(number)


def severity_counts(findings: list[Finding]) -> str:
    counts: dict[str, int] = defaultdict(int)
    for item in findings:
        counts[item.severity] += 1
    parts = [f"{counts[s]}{LETTER[s]}" for s in ("critical", "high", "medium", "low") if counts[s]]
    return " ".join(parts) or "-"


def worst(findings: list[Finding]) -> str:
    return max((f.severity for f in findings), key=lambda s: SEVERITY_ORDER[s], default="-")


def _open(findings: list[Finding], minimum: str) -> list[Finding]:
    return [f for f in findings if f.is_open and at_least(f.severity, minimum)]


def _acl_key(item: Finding) -> tuple[str, str, str, str, str]:
    return (item.bu, item.account_id, item.region, item.scope, item.webacl)


def bu_summary(coverage: CoverageResult, findings: list[Finding], columns: list[str], as_of: dt.date,
               webacl_counts: dict[str, int] | None = None) -> list[dict[str, Any]]:
    rows = []
    bus = sorted(set(coverage.bus()) | {f.bu for f in findings} | set(webacl_counts or {}))
    for bu in bus:
        total = coverage.summary(bu, columns)
        mine = [f for f in findings if f.bu == bu]
        by_acl: dict[tuple, list[Finding]] = defaultdict(list)
        for item in _open(mine, "low"):
            if item.webacl_id:
                by_acl[_acl_key(item)].append(item)
        acl_worst = [worst(items) for items in by_acl.values()]
        webacls = {(_acl_key(f)) for f in mine if f.webacl_id}
        accepted = [f for f in mine if f.exception.get("status") == "accepted"]
        expiring = [
            f for f in accepted
            if f.exception.get("expires") and dt.date.fromisoformat(f.exception["expires"]) <= as_of + dt.timedelta(days=30)
        ]
        open_low = _open(mine, "low")
        rows.append({
            "bu": bu,
            "coverage": ("N/A" if total.pct is None else f"{total.pct:.2f}%") + ("" if total.complete else "*"),
            "webacls": (webacl_counts or {}).get(bu, len(webacls)),
            "webacls_critical": acl_worst.count("critical"),
            "webacls_high": acl_worst.count("high"),
            "webacls_medium": acl_worst.count("medium"),
            "pending_software": sum(1 for f in open_low if "software" in f.approvers),
            "pending_platform": sum(1 for f in open_low if "platform" in f.approvers),
            "accepted_risks": len(accepted),
            "expiring_30d": len(expiring),
        })
    return rows


def _impact_text(item: Finding) -> str:
    impact = item.impact or {}
    if impact.get("kind") in {"matched", "would_block"}:
        verb = "matched" if impact["kind"] == "matched" else "would block"
        return f"{item.rule or item.subject}: {human(impact.get('requests'))} {verb}"
    return ""


def software_view(findings: list[Finding], minimum: str) -> list[dict[str, Any]]:
    groups: dict[tuple, list[Finding]] = defaultdict(list)
    for item in _open(findings, minimum):
        if "software" in item.approvers:
            groups[(item.bu, item.stack, item.owner, item.account_id, item.region, item.scope, item.webacl or item.resource_name)].append(item)
    rows = []
    for (bu, stack, owner, account, region, _scope, name), items in sorted(groups.items()):
        resources = sorted({r for i in items for r in i.resources} or {i.resource_name for i in items if i.resource_name})
        traffic = sorted((i for i in items if (i.impact or {}).get("requests")), key=lambda i: -i.impact["requests"])[:2]
        rows.append({
            "bu": bu, "stack": stack, "owner": owner, "account_id": account, "region": region, "webacl": name,
            "resources": ", ".join(resources[:2]) + (f" +{len(resources) - 2}" if len(resources) > 2 else ""),
            "changes": severity_counts(items), "worst": worst(items),
            "traffic": "; ".join(_impact_text(i) for i in traffic),
        })
    return rows


def platform_view(findings: list[Finding], minimum: str) -> list[dict[str, Any]]:
    rows = []
    for item in sorted(_open(findings, minimum), key=lambda f: f.sort_key()):
        if "platform" not in item.approvers:
            continue
        rows.append({
            "bu": item.bu, "stack": item.stack, "owner": item.owner, "account_id": item.account_id, "region": item.region,
            "resource": item.resource_name or item.webacl, "type": item.resource_type, "code": item.code,
            "severity": item.severity, "problem": item.check.title_en, "webacl": item.webacl,
        })
    return rows


def cybersec_view(findings: list[Finding], minimum: str) -> list[dict[str, Any]]:
    groups: dict[tuple, list[Finding]] = defaultdict(list)
    for item in _open(findings, minimum):
        if not item.approvers:
            groups[(item.bu, item.account_id, item.region, item.scope, item.webacl or item.resource_name)].append(item)
    rows = []
    for (bu, account, region, _scope, name), items in sorted(groups.items()):
        codes: dict[str, int] = defaultdict(int)
        for item in items:
            codes[item.code] += 1
        rows.append({
            "bu": bu, "account_id": account, "region": region, "webacl": name, "worst": worst(items),
            "items": ", ".join(f"{code} x{count}" if count > 1 else code for code, count in sorted(codes.items())),
        })
    return rows
