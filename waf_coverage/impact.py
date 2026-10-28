"""Traffic evidence for findings that need approval, from the collected CloudWatch metrics."""

from __future__ import annotations

from typing import Any

from waf_coverage.findings import Finding
from waf_coverage.services.metrics import label_key, rule_key


def _value(metrics: dict[str, Any], key: str) -> int | None:
    """Collected value, or None when the metric was not queried or its query failed."""
    if key in set(metrics.get("failed", [])):
        return None
    return (metrics.get("values") or {}).get(key)


def evidence(finding: Finding, metrics: dict[str, Any] | None) -> dict[str, Any]:
    check = finding.check
    if not check.approvers or check.impact == "none":
        return {"kind": "not_applicable"}
    if check.impact == "unmeasurable":
        return {"kind": "unmeasurable"}
    if not metrics or not metrics.get("enabled"):
        return {"kind": "not_collected"}
    days = (metrics.get("window") or {}).get("days")
    arn = finding.webacl_arn
    candidates: list[tuple[str, str]] = []
    if check.impact == "matched":
        candidates.append((rule_key(arn, finding.rule_metric, "AllowedRequests"), "AllowedRequests"))
    elif check.impact == "would_block":
        label = finding.params.get("label")
        labels = [label] if label else list(finding.params.get("labels", []) or [])
        for item in labels:
            candidates.append((label_key(arn, item, "AllowedRequests"), "AllowedRequests(label)"))
        candidates.append((rule_key(arn, finding.rule_metric, "CountedRequests"), "CountedRequests"))
    for key, metric in candidates:
        value = _value(metrics, key)
        if value is None:
            continue
        kind ="zero" if value == 0 else ("matched" if check.impact == "matched" else "would_block")
        return {"kind": kind, "requests": int(value), "window_days": days, "metric": metric}
    return {"kind": "not_collected"}
