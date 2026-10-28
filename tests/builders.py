"""Builders for WAFv2 JSON documents (get-web-acl shape) with fictional data only."""

from __future__ import annotations

import base64
import copy
import hashlib
from typing import Any

ACCOUNT = "111122223333"
REGION = "us-east-1"


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def transforms(*names: str) -> list[dict[str, Any]]:
    names = names or ("NONE",)
    return [{"Priority": i, "Type": n} for i, n in enumerate(names)]


def byte(field: dict[str, Any], value: str, constraint: str = "EXACTLY", *tt: str) -> dict[str, Any]:
    return {"ByteMatchStatement": {"SearchString": b64(value), "FieldToMatch": field, "TextTransformations": transforms(*tt), "PositionalConstraint": constraint}}


def path(value: str, constraint: str = "STARTS_WITH", *tt: str) -> dict[str, Any]:
    return byte({"UriPath": {}}, value, constraint, *tt)


def header(name: str, value: str, constraint: str = "EXACTLY", *tt: str) -> dict[str, Any]:
    return byte({"SingleHeader": {"Name": name}}, value, constraint, *tt)


def method(value: str) -> dict[str, Any]:
    return byte({"Method": {}}, value, "EXACTLY")


def size(field: dict[str, Any], limit: int) -> dict[str, Any]:
    return {"SizeConstraintStatement": {"FieldToMatch": field, "ComparisonOperator": "GT", "Size": limit, "TextTransformations": transforms()}}


def headers_field(scope: str = "ALL", oversize: str = "MATCH") -> dict[str, Any]:
    return {"Headers": {"MatchPattern": {"All": {}}, "MatchScope": scope, "OversizeHandling": oversize}}


def cookies_field(oversize: str = "MATCH") -> dict[str, Any]:
    return {"Cookies": {"MatchPattern": {"All": {}}, "MatchScope": "ALL", "OversizeHandling": oversize}}


def ipset_arn(name: str, scope: str = "regional") -> str:
    suffix = hashlib.sha256(name.encode("utf-8")).hexdigest()[:12]
    return f"arn:aws:wafv2:{REGION}:{ACCOUNT}:{scope}/ipset/{name}/00000000-0000-0000-0000-{suffix}"


def ipset(name: str, forwarded: dict[str, Any] | None = None) -> dict[str, Any]:
    statement: dict[str, Any] = {"ARN": ipset_arn(name)}
    if forwarded:
        statement["IPSetForwardedIPConfig"] = forwarded
    return {"IPSetReferenceStatement": statement}


def label(key: str, scope: str = "LABEL") -> dict[str, Any]:
    return {"LabelMatchStatement": {"Scope": scope, "Key": key}}


def and_(*items: dict[str, Any]) -> dict[str, Any]:
    return {"AndStatement": {"Statements": list(items)}}


def or_(*items: dict[str, Any]) -> dict[str, Any]:
    return {"OrStatement": {"Statements": list(items)}}


def not_(item: dict[str, Any]) -> dict[str, Any]:
    return {"NotStatement": {"Statement": item}}


def rule(name: str, priority: int, statement: dict[str, Any], action: str = "Block", *, header_value: str | None = None,
         labels: list[str] | None = None, insert: bool | None = None) -> dict[str, Any]:
    action_body: dict[str, Any] = {}
    if action == "Allow" and insert is not False:
        action_body = {"CustomRequestHandling": {"InsertHeaders": [{"Name": "Allower-Rule", "Value": header_value or name}]}}
    return {
        "Name": name, "Priority": priority, "Statement": statement, "Action": {action: action_body},
        "RuleLabels": [{"Name": l} for l in (labels if labels is not None else [f"custom:rule:{name}"])],
        "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": name},
    }


def managed(name: str, priority: int, *, count: bool = False, overrides: dict[str, str] | None = None,
            scope_down: dict[str, Any] | None = None, version: str | None = None, rule_name: str | None = None) -> dict[str, Any]:
    statement: dict[str, Any] = {"VendorName": "AWS", "Name": name}
    if version:
        statement["Version"] = version
    if overrides:
        statement["RuleActionOverrides"] = [{"Name": k, "ActionToUse": {v: {}}} for k, v in overrides.items()]
    if scope_down:
        statement["ScopeDownStatement"] = scope_down
    return {
        "Name": rule_name or name, "Priority": priority, "Statement": {"ManagedRuleGroupStatement": statement},
        "OverrideAction": {"Count": {}} if count else {"None": {}},
        "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": rule_name or name},
    }


def web_acl(rules: list[dict[str, Any]], *, name: str = "acme-app", scope: str = "regional", default: str = "Allow",
            default_headers: list[dict[str, str]] | None = None) -> dict[str, Any]:
    default_body: dict[str, Any] = {}
    if default_headers:
        default_body = {"CustomRequestHandling": {"InsertHeaders": default_headers}}
    return {
        "Name": name, "Id": f"{name}-id", "ARN": f"arn:aws:wafv2:{REGION}:{ACCOUNT}:{scope}/webacl/{name}/{name}-id",
        "DefaultAction": {default: default_body}, "Rules": rules, "Capacity": 1400,
        "LabelNamespace": f"awswaf:{ACCOUNT}:webacl:{name}:",
        "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": name},
    }


IP_SETS = {
    ipset_arn("waf-deny-list-ipv4"): {"Name": "waf-deny-list-ipv4", "Addresses": ["192.0.2.10/32"], "IPAddressVersion": "IPV4"},
    ipset_arn("waf-deny-list-ipv6"): {"Name": "waf-deny-list-ipv6", "Addresses": ["2001:db8::10/128"], "IPAddressVersion": "IPV6"},
    ipset_arn("waf-allow-list-ipv4"): {"Name": "waf-allow-list-ipv4", "Addresses": ["198.51.100.0/24"], "IPAddressVersion": "IPV4"},
    ipset_arn("waf-allow-list-ipv6"): {"Name": "waf-allow-list-ipv6", "Addresses": ["2001:db8:1::/48"], "IPAddressVersion": "IPV6"},
    ipset_arn("partners"): {"Name": "partners", "Addresses": ["203.0.113.0/28"], "IPAddressVersion": "IPV4"},
    ipset_arn("everyone"): {"Name": "everyone", "Addresses": ["0.0.0.0/1", "128.0.0.0/1"], "IPAddressVersion": "IPV4"},
    ipset_arn("placeholder"): {"Name": "placeholder", "Addresses": ["0.0.0.0/32"], "IPAddressVersion": "IPV4"},
}


def golden_rules() -> list[dict[str, Any]]:
    """WebACL rules that follow the baseline pipeline for a regional ALB."""
    return [
        rule("block-spoofed-headers", 0, byte(headers_field("KEY"), "x-amzn-waf-", "STARTS_WITH")),
        rule("block-cdn-domains", 1, not_(or_(
            header("host", "www.example.com", "EXACTLY", "LOWERCASE"),
            header("host", "example.com", "EXACTLY", "LOWERCASE"),
        ))),
        rule("waf-deny-list", 2, or_(ipset("waf-deny-list-ipv4"), ipset("waf-deny-list-ipv6"))),
        rule("waf-allow-list", 3, or_(ipset("waf-allow-list-ipv4"), ipset("waf-allow-list-ipv6")), "Allow"),
        rule("allow-static-files", 4, and_(
            or_(method("GET"), method("HEAD")),
            path("/static/", "STARTS_WITH", "URL_DECODE", "NORMALIZE_PATH"),
        ), "Allow"),
        rule("rate-limit", 5, {"RateBasedStatement": {"Limit": 300, "EvaluationWindowSec": 300, "AggregateKeyType": "IP"}}),
        rule("block-oversize", 6, or_(size(headers_field(), 8192), size(cookies_field(), 8192))),
        managed("AWSManagedRulesAmazonIpReputationList", 10),
        managed("AWSManagedRulesAnonymousIpList", 11, overrides={"HostingProviderIPList": "Count"}),
        managed("AWSManagedRulesCommonRuleSet", 12),
        managed("AWSManagedRulesKnownBadInputsRuleSet", 13),
        managed("AWSManagedRulesSQLiRuleSet", 14),
        managed("AWSManagedRulesLinuxRuleSet", 15),
    ]


def golden_acl(**kwargs: Any) -> dict[str, Any]:
    return web_acl(golden_rules(), **kwargs)


GOLDEN_LOGGING = {
    "status": "present",
    "configuration": {
        "ResourceArn": "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/acme-app/acme-app-id",
        "LogDestinationConfigs": ["arn:aws:s3:::aws-waf-logs-acme"],
        "RedactedFields": [{"SingleHeader": {"Name": "authorization"}}, {"SingleHeader": {"Name": "cookie"}}],
        "LoggingFilter": {
            "DefaultBehavior": "DROP",
            "Filters": [{"Behavior": "KEEP", "Requirement": "MEETS_ANY", "Conditions": [
                {"ActionCondition": {"Action": "BLOCK"}}, {"ActionCondition": {"Action": "COUNT"}},
            ]}],
        },
    },
}

ALB_ARN = f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:loadbalancer/app/acme-web/0123456789abcdef"


def replace_rule(rules: list[dict[str, Any]], name: str, new: dict[str, Any] | None) -> list[dict[str, Any]]:
    out = []
    for item in copy.deepcopy(rules):
        if item["Name"] == name:
            if new is not None:
                out.append(new)
        else:
            out.append(item)
    return out
