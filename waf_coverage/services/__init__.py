"""Service registry: collection order inside a unit and the analysis-side normalizers."""

from __future__ import annotations

from waf_coverage.services import (
    agentcore,
    amplify,
    apigateway,
    apprunner,
    appsync,
    cloudfront,
    cognito,
    elb,
    metrics,
    network,
    verified_access,
    waf_classic,
    wafv2,
    wafv2_lookups,
)
from waf_coverage.services.base import ServiceSpec

GLOBAL_SERVICES = (
    ServiceSpec("wafv2", "global", wafv2.collect_global),
    ServiceSpec("waf-classic", "global", waf_classic.collect_global),
    ServiceSpec("cloudfront", "global", cloudfront.collect, resource=True),
    ServiceSpec("metrics", "global", metrics.collect_global),
)

REGIONAL_SERVICES = (
    ServiceSpec("wafv2", "regional", wafv2.collect_regional, endpoint="wafv2"),
    ServiceSpec("waf-classic", "regional", waf_classic.collect_regional, endpoint="waf-regional"),
    ServiceSpec("elbv2", "regional", elb.collect_v2, endpoint="elbv2", resource=True),
    ServiceSpec("elb", "regional", elb.collect_classic, endpoint="elb", resource=True),
    ServiceSpec("apigateway", "regional", apigateway.collect_rest, endpoint="apigateway", resource=True),
    ServiceSpec("apigatewayv2", "regional", apigateway.collect_v2, endpoint="apigatewayv2", resource=True),
    ServiceSpec("cognito-idp", "regional", cognito.collect, endpoint="cognito-idp", resource=True),
    ServiceSpec("appsync", "regional", appsync.collect, endpoint="appsync", resource=True),
    ServiceSpec("apprunner", "regional", apprunner.collect, endpoint="apprunner", resource=True),
    ServiceSpec("verified-access", "regional", verified_access.collect, endpoint="ec2", resource=True),
    ServiceSpec("amplify", "regional", amplify.collect, endpoint="amplify", resource=True),
    ServiceSpec("bedrock-agentcore-control", "regional", agentcore.collect, endpoint="bedrock-agentcore-control", resource=True, probe=True),
    ServiceSpec("wafv2-lookups", "regional", wafv2_lookups.collect, endpoint="wafv2"),
    ServiceSpec("network", "regional", network.collect, endpoint="ec2"),
    ServiceSpec("metrics", "regional", metrics.collect_regional, endpoint="cloudwatch"),
)

# Coverage column -> collected service files that feed it.
COLUMN_SOURCES = {
    "cloudfront": ("cloudfront",),
    "elb": ("elbv2", "elb"),
    "apigw": ("apigateway", "apigatewayv2"),
    "cognito": ("cognito-idp",),
    "appsync": ("appsync",),
    "apprunner": ("apprunner",),
    "verified_access": ("verified-access",),
    "amplify": ("amplify",),
    "agentcore": ("bedrock-agentcore-control",),
}

# Collected service file -> normalizer.
NORMALIZERS = {
    "cloudfront": cloudfront.normalize,
    "elbv2": elb.normalize_v2,
    "elb": elb.normalize_classic,
    "apigateway": apigateway.normalize_rest,
    "apigatewayv2": apigateway.normalize_v2,
    "cognito-idp": cognito.normalize,
    "appsync": appsync.normalize,
    "apprunner": apprunner.normalize,
    "verified-access": verified_access.normalize,
    "amplify": amplify.normalize,
    "bedrock-agentcore-control": agentcore.normalize,
}


def selected_files(columns: set[str] | None) -> set[str] | None:
    if columns is None:
        return None
    return {name for column in columns for name in COLUMN_SOURCES[column]}
