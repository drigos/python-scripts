"""Printed tables and output files. File contents are deterministic for a given snapshot and options."""

from __future__ import annotations

import csv
import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

from tabulate import tabulate

from waf_coverage import __version__, catalogue
from waf_coverage.coverage import NOT_FAILURES, CoverageResult
from waf_coverage.findings import Finding, at_least
from waf_coverage.model import SERVICES
from waf_coverage.rules import RULESET_VERSION


def _pct(cell) -> str:
    if cell is None:
        return "N/A"
    mark = "" if cell.complete else "*"
    return ("N/A" if cell.pct is None else f"{cell.pct:.2f}%") + mark


def coverage_columns(coverage: CoverageResult, selected: list[str], show_empty: bool) -> list[str]:
    if show_empty:
        return selected
    return [c for c in selected if any(cell.eligible for (bu, column), cell in coverage.cells.items() if column == c)]


def coverage_table(coverage: CoverageResult, columns: list[str]) -> tuple[list[str], list[list[str]]]:
    headers = ["Profile Prefix"] + [SERVICES[c] for c in columns] + ["Summarized"]
    rows = []
    for bu in coverage.bus():
        rows.append([bu] + [_pct(coverage.cells.get((bu, c))) for c in columns] + [_pct(coverage.summary(bu, columns))])
    return headers, rows


def debug_table(coverage: CoverageResult, columns: list[str]) -> tuple[list[str], list[list[Any]]]:
    headers = ["Profile Prefix"]
    for column in columns + ["Summarized"]:
        label = SERVICES.get(column, column)
        headers += [f"{label}: All", f"{label}: WAF", f"{label}: Unknown"]
    rows = []
    for bu in coverage.bus():
        row: list[Any] = [bu]
        for column in columns:
            cell = coverage.cells.get((bu, column))
            row += [cell.eligible if cell else 0, cell.compliant if cell else 0, cell.unknown if cell else 0]
        total = coverage.summary(bu, columns)
        row += [total.eligible, total.compliant, total.unknown]
        rows.append(row)
    return headers, rows


def policy_blocked(coverage: CoverageResult) -> dict[str, set[str]]:
    """Profile -> regions where an organization policy (SCP) denied the calls."""
    blocked: dict[str, set[str]] = defaultdict(set)
    for issue in coverage.issues:
        if issue.kind == "denied-scp":
            blocked[issue.profile].add(issue.region)
    return blocked


def issues_table(coverage: CoverageResult) -> tuple[list[str], list[list[str]]]:
    grouped: dict[tuple, set[str]] = defaultdict(set)
    for issue in coverage.issues:
        if issue.kind in NOT_FAILURES or issue.impact == "extra":
            continue
        grouped[(issue.bu, issue.profile, issue.service, issue.impact, issue.kind, issue.code)].add(issue.region)
    rows = [[*key, ", ".join(sorted(regions))] for key, regions in sorted(grouped.items())]
    for account in coverage.failed_accounts:
        rows.append([account.get("bu", ""), account.get("profile", ""), "account", "all", account.get("status", ""), account.get("error", "")[:60], "all"])
    return ["BU", "Profile", "Service", "Impact", "Kind", "Code", "Regions"], rows


def print_table(title: str, headers: list[str], rows: list[list[Any]]) -> None:
    print()
    print(title)
    print(tabulate(rows, headers=headers, tablefmt="grid") if rows else "(none)")


def detail(item: Finding, lang: str) -> str:
    pt = lang == "pt-BR"
    parts = []
    if item.rule:
        priority = f", {'prioridade' if pt else 'priority'} {item.priority}" if item.priority is not None else ""
        section = f", {'seção' if pt else 'section'} {item.section}" if item.section else ""
        action = f", {'ação' if pt else 'action'} {item.action}" if item.action else ""
        parts.append(f"{'Regra' if pt else 'Rule'} {item.rule}{priority}{section}{action}.")
    elif item.resource_name:
        parts.append(f"{'Recurso' if pt else 'Resource'} {item.resource_name} ({item.resource_type}).")
    if item.trigger:
        parts.append(f"{'Condição' if pt else 'Condition'}: {item.trigger} [{item.trigger_class}].")
    if item.skipped:
        shown = ", ".join(item.skipped[:8]) + (" ..." if len(item.skipped) > 8 else "")
        parts.append(f"{'Pula' if pt else 'Skips'}: {shown}.")
    if item.params:
        rendered = "; ".join(f"{k}={_render(v)}" for k, v in sorted(item.params.items()) if v not in (None, "", [], {}))
        if rendered:
            parts.append(f"{'Detalhes' if pt else 'Details'}: {rendered}.")
    return " ".join(parts)


def _render(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        return ",".join(_render(v) for v in value)
    if isinstance(value, dict):
        return "{" + ",".join(f"{k}:{_render(v)}" for k, v in sorted(value.items())) + "}"
    return str(value)


FINDING_COLUMNS = (
    "finding_id", "code", "severity", "area", "approvers", "org", "bu", "owner", "stack", "project", "profile", "account_id",
    "region", "scope", "webacl", "webacl_id", "resource_name", "resource_type", "resource_arn", "resources", "rule", "priority",
    "section", "role", "action", "subject", "trigger_class", "trigger", "skipped", "impact_kind", "impact_requests",
    "impact_metric", "exception_status", "exception_id", "exception_ticket", "exception_expires", "rule_fingerprint",
    "baseline_ref", "reference", "title", "detail", "remediation",
)


def finding_row(item: Finding, lang: str, references: dict[str, str]) -> dict[str, Any]:
    check = item.check
    impact = item.impact or {}
    return {
        "finding_id": item.finding_id, "code": item.code, "severity": item.severity, "area": check.area,
        "approvers": ",".join(check.approvers) or "none", "org": item.org, "bu": item.bu, "owner": item.owner,
        "stack": item.stack, "project": item.project, "profile": item.profile, "account_id": item.account_id,
        "region": item.region, "scope": item.scope, "webacl": item.webacl, "webacl_id": item.webacl_id,
        "resource_name": item.resource_name, "resource_type": item.resource_type, "resource_arn": item.resource_arn,
        "resources": ";".join(item.resources), "rule": item.rule, "priority": "" if item.priority is None else item.priority,
        "section": item.section, "role": item.role, "action": item.action, "subject": item.subject,
        "trigger_class": item.trigger_class, "trigger": item.trigger, "skipped": ";".join(item.skipped),
        "impact_kind": impact.get("kind", ""), "impact_requests": impact.get("requests", ""), "impact_metric": impact.get("metric", ""),
        "exception_status": item.exception.get("status", "none"), "exception_id": item.exception.get("id", ""),
        "exception_ticket": item.exception.get("ticket", ""), "exception_expires": item.exception.get("expires", ""),
        "rule_fingerprint": item.rule_fingerprint, "baseline_ref": check.ref, "reference": reference(check.ref, references),
        "title": check.title(lang), "detail": detail(item, lang), "remediation": check.fix(lang),
    }


def reference(ref: str, references: dict[str, str]) -> str:
    head = ref.split("/", 1)[0]
    return references.get(ref) or references.get(head, "")


def write_csv(path: Path, columns: Iterable[str], rows: Iterable[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(columns), lineterminator="\n", extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def work_items(findings: list[Finding]) -> list[dict[str, Any]]:
    """One suggested ticket per (account, WebACL or resource, approving team), open findings of severity >= low."""
    groups: dict[tuple, list[Finding]] = defaultdict(list)
    for item in findings:
        if not item.is_open or not at_least(item.severity, "low"):
            continue
        target = item.webacl_id and f"webacl:{item.scope}:{item.webacl}" or f"resource:{item.resource_arn}"
        for approver in item.approvers or ("cybersec",):
            groups[(item.bu, item.account_id, item.region, target, approver)].append(item)
    result = []
    for (bu, account, region, target, approver), items in sorted(groups.items()):
        items.sort(key=lambda f: f.sort_key())
        result.append({
            "key": f"{account}|{region}|{target}|{approver}", "bu": bu, "account_id": account, "region": region,
            "target": target, "approver": approver, "max_severity": items[0].severity if items else "",
            "finding_ids": [i.finding_id for i in items], "codes": sorted({i.code for i in items}),
        })
    return result


def findings_document(findings: list[Finding], header: dict[str, Any], references: dict[str, str], orphans: list[str]) -> dict[str, Any]:
    entries = []
    for item in findings:
        check = item.check
        entries.append({
            "finding_id": item.finding_id, "code": item.code, "severity": item.severity, "area": check.area,
            "approvers": list(check.approvers),
            "title": {"en": check.title_en, "pt-BR": check.title_pt},
            "detail": {"en": detail(item, "en"), "pt-BR": detail(item, "pt-BR")},
            "remediation": {"en": check.fix_en, "pt-BR": check.fix_pt},
            "location": {
                "org": item.org, "bu": item.bu, "owner": item.owner, "stack": item.stack, "project": item.project,
                "profile": item.profile, "account_id": item.account_id, "region": item.region, "scope": item.scope,
                "webacl": item.webacl, "webacl_id": item.webacl_id, "webacl_arn": item.webacl_arn,
                "resource_arn": item.resource_arn, "resource_name": item.resource_name, "resource_type": item.resource_type,
                "resources": list(item.resources),
            },
            "rule": {"path": item.rule, "priority": item.priority, "section": item.section, "role": item.role,
                     "action": item.action, "fingerprint": item.rule_fingerprint, "subject": item.subject},
            "trigger": {"class": item.trigger_class, "condition": item.trigger},
            "skipped": list(item.skipped),
            "impact": item.impact,
            "exception": item.exception,
            "params": item.params,
            "baseline_ref": check.ref,
            "reference": reference(check.ref, references),
        })
    return {
        "schema_version": 1, "tool_version": __version__, "ruleset_version": RULESET_VERSION, **header,
        "findings": entries, "work_items": work_items(findings), "orphan_exceptions": orphans,
    }


def write_json(path: Path, document: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=1, sort_keys=True, ensure_ascii=False, default=str) + "\n", encoding="utf-8")


def catalogue_markdown(lang: str) -> str:
    from waf_coverage.rules import RULE_TABLE

    lines = ["| Service | Row per | Excluded from the total | Non-compliant |", "|---|---|---|---|"]
    for service, unit, excluded, noncompliant in RULE_TABLE:
        lines.append(f"| {SERVICES[service]} | {unit} | {excluded} | {noncompliant} |")
    lines += ["", "| Code | Area | Severity | Approvers | Impact | Title |", "|---|---|---|---|---|---|"]
    for check in catalogue.CHECKS:
        lines.append(f"| {check.code} | {check.area} | {check.severity} | {', '.join(check.approvers) or 'none'} | {check.impact} | {check.title(lang)} |")
    return "\n".join(lines)
