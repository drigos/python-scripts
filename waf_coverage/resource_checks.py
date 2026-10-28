"""Findings about resources (RES-*) and CloudFront origins (ORG-*)."""

from __future__ import annotations

from typing import Any

from waf_coverage.config import TagConfig
from waf_coverage.coverage import CoverageResult
from waf_coverage.findings import Finding
from waf_coverage.model import Evaluation, Resource
from waf_coverage.origin import OriginIndex

UNSUPPORTED_REASONS = {"waf-v1", "classic-elb-waf-unsupported", "waf-unsupported-protocol", "waf-association-not-active"}
STOPPED = {"apprunner": {"PAUSED"}, "agentcore": {"FAILED", "DELETING"}}


def _base(resource: Resource, code: str, severity: str, **params: Any) -> Finding:
    return Finding(
        code=code, severity=severity, org=resource.org, bu=resource.bu, profile=resource.profile,
        account_id=resource.account_id, region=resource.region, resource_arn=resource.arn,
        resource_name=resource.name, resource_type=resource.kind,
        webacl=resource.waf.name if resource.waf else "", params=params,
    )


def resource_findings(coverage: CoverageResult, tags: TagConfig, origins: OriginIndex) -> list[Finding]:
    out: list[Finding] = []
    for resource, evaluation in coverage.resources:
        out.extend(_one(resource, evaluation, tags, origins))
    return out


def _one(resource: Resource, evaluation: Evaluation, tags: TagConfig, origins: OriginIndex) -> list[Finding]:
    out: list[Finding] = []
    resource_tags = resource.tags or {}
    if evaluation.exclusion_reason == "waf-ignore-tag":
        out.append(_base(resource, "RES-006", "info", tag=tags.ignore, value=resource_tags.get(tags.ignore, "")))
    deprecated = sorted(k for k in tags.deprecated_ignore if k in resource_tags)
    if deprecated:
        out.append(_base(resource, "RES-005", "low", tags=deprecated))
    if evaluation.status == "noncompliant":
        if evaluation.noncompliance_reason == "no-waf":
            out.append(_base(resource, "RES-001", "high", reason="no-waf"))
        elif evaluation.noncompliance_reason in UNSUPPORTED_REASONS:
            out.append(_base(resource, "RES-002", "medium", reason=evaluation.noncompliance_reason))
    if resource.service == "cloudfront" and resource.attrs.get("enabled") is False:
        out.append(_base(resource, "RES-003", "low", state="disabled"))
    if resource.attrs.get("status") in STOPPED.get(resource.service, set()):
        out.append(_base(resource, "RES-003", "low", state=resource.attrs.get("status")))
    if resource.service == "elb" and resource.attrs.get("waf_fail_open") and resource.waf is not None:
        out.append(_base(resource, "RES-004", "medium", attribute="waf.fail_open.enabled"))
    if resource.service == "agentcore" and "OPEN" in str(resource.attrs.get("failure_mode") or "").upper():
        out.append(_base(resource, "RES-004", "medium", attribute="wafConfiguration.failureMode"))
    if resource.service == "elb" and resource.kind == "alb" and resource.waf is not None and evaluation.status == "compliant":
        if origins.alb(resource.arn).situation == "vpc-origin":
            out.append(_base(resource, "RES-007", "low", webacl=resource.waf.name))
    return out


def origin_findings(origins: OriginIndex, accounts: dict[str, dict[str, Any]], resources: dict[str, Resource]) -> list[Finding]:
    out: list[Finding] = []
    for item in origins.origin_findings():
        owner = item.target_account or item.distribution_account
        meta = accounts.get(owner, {})
        target = resources.get(item.target_arn)
        out.append(Finding(
            code=item.code, severity=item.severity, org=meta.get("org", ""), bu=meta.get("bu", ""), profile=meta.get("profile", ""),
            account_id=owner, region=item.target_region or "global",
            resource_arn=item.target_arn or f"cloudfront:{item.distribution_id}",
            resource_name=target.name if target else (item.origin_domain or item.distribution_id),
            resource_type=target.kind if target else "origin",
            subject=f"{item.distribution_id}/{item.origin_id}",
            params={"distribution": item.distribution_id, "distribution_account": item.distribution_account,
                    "origin": item.origin_id, "origin_domain": item.origin_domain, **item.detail},
        ))
    return out
