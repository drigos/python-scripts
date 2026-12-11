"""CloudWatch AWS/WAFV2 metrics used as traffic evidence for proposed changes.

Rule metrics use the WebACL name and the rule ``VisibilityConfig.MetricName`` as dimensions (plus
``Region`` for regional WebACLs). CloudWatch keys the ``WebACL`` dimension on the WebACL name, not on
its ``VisibilityConfig.MetricName``; the two often differ when a WebACL was created from a template.
Label metrics split the label at its last colon into
``LabelNamespace`` and ``LabelName``; ``AllowedRequests`` for a label added by a Count rule is the
number of requests that carried the label and were still allowed, i.e. would have been blocked.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

from waf_coverage.services.base import Call, chunks
from waf_coverage.services.wafv2 import catalogue_key, managed_rule_labels

RULE_METRICS = ("AllowedRequests", "BlockedRequests", "CountedRequests", "CaptchaRequests", "ChallengeRequests")
LABEL_METRICS = ("AllowedRequests",)


def window(days: int, today: dt.date | None = None) -> tuple[dt.datetime, dt.datetime]:
    """Whole UTC days ending at today's midnight, so a collection run has a well-defined window."""
    today = today or dt.datetime.now(dt.timezone.utc).date()
    end = dt.datetime.combine(today, dt.time(), tzinfo=dt.timezone.utc)
    return end - dt.timedelta(days=days), end


def rule_key(acl_arn: str, rule_metric: str, metric: str) -> str:
    return f"rule|{acl_arn}|{rule_metric}|{metric}"


def label_key(acl_arn: str, label: str, metric: str) -> str:
    return f"label|{acl_arn}|{label}|{metric}"


def expiry_key(vendor: str, name: str, version: str) -> str:
    return f"expiry|{vendor}|{name}|{version}"


def _count_labels(acl: dict[str, Any], catalogue: dict[str, Any], rule_groups: dict[str, Any]) -> set[str]:
    """Fully qualified labels added by rules that run in Count mode (candidates to become Block)."""
    labels: set[str] = set()
    namespace = acl.get("LabelNamespace", "")
    for rule in acl.get("Rules", []):
        statement = rule.get("Statement", {})
        managed = statement.get("ManagedRuleGroupStatement")
        if managed:
            described = (catalogue.get(catalogue_key(managed)) or {}).get("describe")
            by_rule = managed_rule_labels(described)
            group_count = "Count" in (rule.get("OverrideAction") or {})
            # Same precedence as ManagedInfo.effective: group Count, excluded, override, catalogue default.
            defaults = {r["Name"].lower(): "Count" in (r.get("Action") or {}) for r in (described or {}).get("Rules", []) or []}
            overrides = {o["Name"].lower(): "Count" in o.get("ActionToUse", {}) for o in managed.get("RuleActionOverrides", []) or []}
            excluded = {e["Name"].lower() for e in managed.get("ExcludedRules", []) or []}
            for rule_name, label in by_rule.items():
                if group_count or rule_name in excluded or overrides.get(rule_name, defaults.get(rule_name, False)):
                    labels.add(label)
            continue
        if "Count" in (rule.get("Action") or {}):
            for label in rule.get("RuleLabels", []) or []:
                labels.add(label["Name"] if label["Name"].startswith("awswaf:") else namespace + label["Name"])
        reference = statement.get("RuleGroupReferenceStatement")
        if reference:
            group = rule_groups.get(reference.get("ARN"), {})
            group_namespace = group.get("LabelNamespace", "")
            overrides = {o["Name"]: o.get("ActionToUse", {}) for o in reference.get("RuleActionOverrides", []) or []}
            for inner in group.get("Rules", []) or []:
                action = overrides.get(inner["Name"]) or inner.get("Action") or {}
                if "Count" in action or "Count" in (rule.get("OverrideAction") or {}):
                    for label in inner.get("RuleLabels", []) or []:
                        labels.add(label["Name"] if label["Name"].startswith("awswaf:") else group_namespace + label["Name"])
    return labels


def build_queries(
    acls: list[dict[str, Any]], catalogue: dict[str, Any], rule_groups: dict[str, Any], region: str | None,
) -> list[tuple[str, str, dict[str, str], str]]:
    """Return (key, metric name, dimensions, statistic) for every metric the analysis may need."""
    queries: dict[str, tuple[str, str, dict[str, str], str]] = {}
    region_dim = {"Region": region} if region else {}
    for entry in acls:
        acl = entry.get("web_acl")
        if not acl:
            continue
        acl_arn = acl["ARN"]
        acl_name = acl["Name"]
        rule_metrics = ["ALL"] + [r.get("VisibilityConfig", {}).get("MetricName", r["Name"]) for r in acl.get("Rules", [])]
        for rule_metric in rule_metrics:
            for metric in RULE_METRICS:
                key = rule_key(acl_arn, rule_metric, metric)
                queries[key] = (key, metric, {"WebACL": acl_name, "Rule": rule_metric, **region_dim}, "Sum")
        for label in sorted(_count_labels(acl, catalogue, rule_groups)):
            namespace, name = label.rsplit(":", 1)
            for metric in LABEL_METRICS:
                key = label_key(acl_arn, label, metric)
                queries[key] = (key, metric, {"WebACL": acl_name, "LabelNamespace": namespace, "LabelName": name, **region_dim}, "Sum")
        for rule in acl.get("Rules", []):
            managed = rule.get("Statement", {}).get("ManagedRuleGroupStatement")
            if managed and managed.get("Version"):
                key = expiry_key(managed["VendorName"], managed["Name"], managed["Version"])
                queries[key] = (key, "DaysToExpiry", {
                    "ManagedRuleGroup": managed["Name"], "Vendor": managed["VendorName"], "Version": managed["Version"], **region_dim,
                }, "Minimum")
    return [queries[k] for k in sorted(queries)]


def _collect(call: Call, scope: str, region: str | None) -> dict[str, Any]:
    days = call.unit.metrics_days
    if days <= 0:
        return {"enabled": False}
    acls = call.unit.state.get("web_acls", {}).get(scope) or []
    catalogue = call.unit.state.get("managed_catalogue", {}).get(scope) or {}
    rule_groups = call.unit.state.get("rule_groups", {}).get(scope) or {}
    queries = build_queries(acls, catalogue, rule_groups, region)
    start, end = window(days)
    client = call.client("cloudwatch")
    values: dict[str, Any] = {}
    failed: list[str] = []
    for batch in chunks(queries, 500):
        ids = {f"m{i}": q for i, q in enumerate(batch)}
        request = [
            {
                "Id": ident,
                "MetricStat": {
                    "Metric": {"Namespace": "AWS/WAFV2", "MetricName": metric, "Dimensions": [{"Name": k, "Value": v} for k, v in sorted(dims.items())]},
                    "Period": 86400,
                    "Stat": stat,
                },
                "ReturnData": True,
            }
            for ident, (_key, metric, dims, stat) in ids.items()
        ]
        results = call.paginate(
            client, "get_metric_data", "MetricDataResults", impact="extra", target=f"{scope}:{len(batch)} queries",
            MetricDataQueries=request, StartTime=start, EndTime=end,
        )
        if results is None:
            failed.extend(q[0] for q in batch)
            continue
        merged: dict[str, list[float]] = {}
        for result in results:
            merged.setdefault(result["Id"], []).extend(result.get("Values", []))
        for ident, (key, _metric, _dims, stat) in ids.items():
            points = merged.get(ident, [])
            if stat == "Minimum":
                values[key] = min(points) if points else None
            else:
                values[key] = int(sum(points))
    return {"enabled": True, "window": {"start": start, "end": end, "days": days}, "values": values, "failed": sorted(failed)}


def collect_regional(call: Call) -> dict[str, Any]:
    return _collect(call, "REGIONAL", call.unit.region)


def collect_global(call: Call) -> dict[str, Any]:
    return _collect(call, "CLOUDFRONT", None)
