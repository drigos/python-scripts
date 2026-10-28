"""Coverage eligibility and compliance rules.

Coverage is counted per resource, not per request: compliant resources / eligible resources.
Exclusions are evaluated first (the ignore tag first), then non-compliance. A resource whose WebACL
association could not be read is "unknown": it stays in the total and never counts as compliant.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from waf_coverage.model import Evaluation, Resource
from waf_coverage.origin import OriginIndex

RULESET_VERSION = "2026.10"


@dataclass(frozen=True)
class CoverageContext:
    ignore_key: str
    origins: OriginIndex


def _excluded(reason: str) -> Evaluation:
    return Evaluation(False, "excluded", exclusion_reason=reason)


def _noncompliant(reason: str) -> Evaluation:
    return Evaluation(True, "noncompliant", noncompliance_reason=reason)


def waf_check(resource: Resource) -> Evaluation:
    if resource.waf is not None:
        if resource.waf.version == "v2":
            return Evaluation(True, "compliant")
        return _noncompliant("waf-v1")
    if not resource.waf_known:
        return Evaluation(True, "unknown", noncompliance_reason="compliance-unknown")
    return _noncompliant("no-waf")


def _cloudfront(resource: Resource, ctx: CoverageContext) -> Evaluation:
    if resource.kind == "distribution" and resource.attrs.get("multi_tenant"):
        return _excluded("multi-tenant-parent")
    return waf_check(resource)


def _elb(resource: Resource, ctx: CoverageContext) -> Evaluation:
    if resource.kind == "nlb":
        return _excluded("nlb")
    if resource.kind == "gwlb":
        return _excluded("gwlb")
    internal = resource.attrs.get("scheme") == "internal"
    if resource.kind == "clb":
        return _excluded("internal-scheme") if internal else _noncompliant("classic-elb-waf-unsupported")
    origin = ctx.origins.alb(resource.arn)
    if origin.situation == "vpc-origin":
        if origin.reasons:
            return _noncompliant(origin.reasons[0])
        return Evaluation(True, "compliant")
    if internal:
        return _excluded("internal-scheme")
    if origin.situation == "public-origin":
        return _noncompliant("public-cloudfront-origin")
    return waf_check(resource)


def _apigw(resource: Resource, ctx: CoverageContext) -> Evaluation:
    if "PRIVATE" in resource.attrs.get("endpoint_types", []):
        return _excluded("private-endpoint")
    if resource.attrs.get("protocol") in {"HTTP", "WEBSOCKET"}:
        return _noncompliant("waf-unsupported-protocol")
    return waf_check(resource)


def _appsync(resource: Resource, ctx: CoverageContext) -> Evaluation:
    if resource.attrs.get("visibility") == "PRIVATE":
        return _excluded("private-api")
    return waf_check(resource)


def _apprunner(resource: Resource, ctx: CoverageContext) -> Evaluation:
    if resource.attrs.get("public") is False:
        return _excluded("private-endpoint")
    return waf_check(resource)


def _amplify(resource: Resource, ctx: CoverageContext) -> Evaluation:
    status = resource.attrs.get("waf_status")
    if resource.waf is not None and status and status != "ASSOCIATION_SUCCESS":
        return _noncompliant("waf-association-not-active")
    return waf_check(resource)


def _default(resource: Resource, ctx: CoverageContext) -> Evaluation:
    return waf_check(resource)


EVALUATORS: dict[str, Callable[[Resource, CoverageContext], Evaluation]] = {
    "cloudfront": _cloudfront,
    "elb": _elb,
    "apigw": _apigw,
    "cognito": _default,
    "appsync": _appsync,
    "apprunner": _apprunner,
    "verified_access": _default,
    "amplify": _amplify,
    "agentcore": _default,
}


def evaluate(resource: Resource, ctx: CoverageContext) -> Evaluation:
    if resource.tags is not None and ctx.ignore_key in resource.tags:
        return _excluded("waf-ignore-tag")
    return EVALUATORS[resource.service](resource, ctx)


# Documentation table: (service, row unit, excluded from the total, non-compliant reasons).
RULE_TABLE = (
    ("cloudfront", "distribution (tenant of a multi-tenant distribution)", "ignore tag; multi-tenant parent (counted through its tenants)", "WAF v1; no WAF"),
    ("elb", "load balancer", "ignore tag; internal scheme unless it is a VPC origin target; NLB; GWLB",
     "Classic; WAF v1; no WAF when not a CloudFront origin; public CloudFront origin (even with a WebACL); VPC origin without origin protection"),
    ("apigw", "stage", "ignore tag on the API or the stage; PRIVATE endpoint", "HTTP and WEBSOCKET APIs (no WAF support); WAF v1; no WAF"),
    ("cognito", "user pool", "ignore tag", "no WAF"),
    ("appsync", "GraphQL API and Event API", "ignore tag; PRIVATE visibility", "no WAF"),
    ("apprunner", "service", "ignore tag; not publicly accessible", "no WAF"),
    ("verified_access", "instance", "ignore tag", "no WAF"),
    ("amplify", "app", "ignore tag", "WAF association not active; no WAF"),
    ("agentcore", "gateway", "ignore tag", "no WAF"),
)
