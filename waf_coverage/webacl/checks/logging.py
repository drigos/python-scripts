"""Logging configuration: presence, SIEM destination, filter coverage of Block and Count, redaction."""

from __future__ import annotations

import re
from typing import Any

from waf_coverage.findings import Finding
from waf_coverage.webacl.checks import CheckContext, finding
from waf_coverage.webacl.pipeline import Analysis

HOSTING_PROVIDER_LABEL = "awswaf:managed:aws:anonymous-ip-list:HostingProviderIPList"
SENSITIVE_HEADERS = ("authorization", "cookie")


def kept(log_filter: dict[str, Any] | None, actions: set[str], labels: set[str]) -> bool:
    """Evaluate a WAF logging filter for a log record with the given actions and labels."""
    if not log_filter:
        return True
    for item in log_filter.get("Filters", []) or []:
        results = []
        for condition in item.get("Conditions", []) or []:
            if "ActionCondition" in condition:
                results.append(condition["ActionCondition"].get("Action") in actions)
            elif "LabelNameCondition" in condition:
                results.append(condition["LabelNameCondition"].get("LabelName") in labels)
        meets = all(results) if item.get("Requirement") == "MEETS_ALL" else any(results)
        if results and meets:
            return item.get("Behavior") == "KEEP"
    return log_filter.get("DefaultBehavior") == "KEEP"


def _redacted(config: dict[str, Any], data_protection: dict[str, Any] | None) -> set[str]:
    names = set()
    for field in config.get("RedactedFields", []) or []:
        header = field.get("SingleHeader", {}).get("Name")
        if header:
            names.add(header.lower())
    for protection in (data_protection or {}).get("DataProtections", []) or []:
        field = protection.get("Field", {})
        if field.get("FieldType") == "SINGLE_HEADER":
            names |= {k.lower() for k in field.get("FieldKeys", []) or []}
        if field.get("FieldType") in {"SINGLE_COOKIE", "ALL_COOKIES"}:
            names.add("cookie")
    return names


def run(a: Analysis, ctx: CheckContext) -> list[Finding]:
    logging = a.acl.logging or {}
    status = logging.get("status")
    if status == "absent":
        return [finding(a, "LOG-001")]
    if status != "present":
        return []
    out: list[Finding] = []
    config = logging.get("configuration") or {}
    destinations = config.get("LogDestinationConfigs", []) or []
    if ctx.siem_patterns and not any(re.search(p, d) for p in ctx.siem_patterns for d in destinations):
        out.append(finding(a, "LOG-002", params={"destinations": destinations}))
    log_filter = config.get("LoggingFilter")
    not_kept_block, not_kept_count = [], []
    for unit in a.units:
        if unit.kind == "managed" and unit.managed is not None:
            info = unit.managed
            for rule in sorted(info.rules or {}):
                label = info.rule_labels.get(rule.lower(), "")
                action = info.effective(rule)
                if action == "BLOCK" and not kept(log_filter, {"BLOCK"}, {label} if label else set()):
                    not_kept_block.append(f"{unit.path}:{rule}")
                elif action == "COUNT" and label != HOSTING_PROVIDER_LABEL and not kept(log_filter, {"EXCLUDED_AS_COUNT", "ALLOW"}, {label} if label else set()):
                    not_kept_count.append(f"{unit.path}:{rule}")
            continue
        if unit.action is None:
            continue
        labels = set(unit.labels)
        if unit.action.kind == "BLOCK" and not kept(log_filter, {"BLOCK"}, labels):
            not_kept_block.append(unit.path)
        elif unit.action.kind == "COUNT" and not kept(log_filter, {"COUNT", "ALLOW"}, labels):
            not_kept_count.append(unit.path)
    if not_kept_block:
        out.append(finding(a, "LOG-003", params={"rules": not_kept_block}))
    if not_kept_count:
        out.append(finding(a, "LOG-004", params={"rules": not_kept_count}))
    if log_filter:
        known = {label for unit in a.units for label in unit.labels}
        for env in a.env_before.values():
            known |= set(env.labels())
        for item in log_filter.get("Filters", []) or []:
            for condition in item.get("Conditions", []) or []:
                label = (condition.get("LabelNameCondition") or {}).get("LabelName")
                if not label:
                    continue
                if not label.startswith("awswaf:"):
                    out.append(finding(a, "LOG-005", subject=label, params={"label": label}))
                elif label not in known:
                    out.append(finding(a, "LOG-006", subject=label, params={"label": label}))
        if any(u.managed is not None and u.managed.name == "AWSManagedRulesAnonymousIpList" for u in a.units) and kept(
            log_filter, {"EXCLUDED_AS_COUNT", "ALLOW"}, {HOSTING_PROVIDER_LABEL}
        ) and HOSTING_PROVIDER_LABEL in {(c.get("LabelNameCondition") or {}).get("LabelName") for f in log_filter.get("Filters", []) for c in f.get("Conditions", [])}:
            out.append(finding(a, "LOG-007"))
    missing = [h for h in SENSITIVE_HEADERS if h not in _redacted(config, a.acl.data_protection)]
    if missing:
        out.append(finding(a, "LOG-008", params={"not_redacted": missing}))
    return out
