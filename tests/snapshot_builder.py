"""Writes a small fictional snapshot that exercises every coverage situation."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

from tests import builders as b
from waf_coverage.snapshot import Envelope, write_json_atomic

A = b.ACCOUNT
R = b.REGION
PROFILE = "ro-acme-prod"
KEY = f"{A}__{PROFILE}"
CDN_ACL_ARN = f"arn:aws:wafv2:{R}:{A}:global/webacl/acme-cdn/acme-cdn-id"
APP_ACL_ARN = f"arn:aws:wafv2:{R}:{A}:regional/webacl/acme-app/acme-app-id"
POOL_WITH_WAF = f"arn:aws:cognito-idp:{R}:{A}:userpool/{R}_withwaf"


def alb(name: str, scheme: str, kind: str = "application", sgs: tuple[str, ...] = ()) -> dict[str, Any]:
    return {
        "LoadBalancerArn": f"arn:aws:elasticloadbalancing:{R}:{A}:loadbalancer/{ {'application': 'app', 'network': 'net', 'gateway': 'gwy'}[kind] }/{name}/0123456789abcdef",
        "LoadBalancerName": name, "Type": kind, "Scheme": scheme, "DNSName": f"{name}-123.{R}.elb.amazonaws.com", "VpcId": "vpc-1",
        "SecurityGroups": list(sgs),
    }


def arn_of(name: str, kind: str = "app") -> str:
    return f"arn:aws:elasticloadbalancing:{R}:{A}:loadbalancer/{kind}/{name}/0123456789abcdef"


def distribution(ident: str, alias: str, acl: str, origins: list[dict[str, Any]], enabled: bool = True, tags: dict[str, str] | None = None) -> dict[str, Any]:
    return {
        "Id": ident, "ARN": f"arn:aws:cloudfront::{A}:distribution/{ident}", "DomainName": f"{ident.lower()}.cloudfront.net",
        "Aliases": {"Quantity": 1, "Items": [alias]}, "Enabled": enabled, "WebACLId": acl, "Origins": {"Quantity": len(origins), "Items": origins},
        "Tags": tags if tags is not None else {},
    }


def custom_origin(domain: str, header_hash: str | None = None) -> dict[str, Any]:
    origin: dict[str, Any] = {"Id": "origin-1", "DomainName": domain, "CustomOriginConfig": {"HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only"}}
    if header_hash:
        origin["CustomHeaders"] = {"Quantity": 1, "Items": [{"HeaderName": "X-Origin-Verify", "HeaderValue": {"redacted": header_hash, "length": 32}}]}
    return origin


def envelope(service: str, region: str, data: dict[str, Any], status: str = "ok", errors: list[dict[str, Any]] | None = None) -> Envelope:
    return Envelope(service=service, account_id=A, profile=PROFILE, region=region, status=status, errors=errors or [], data=data, collected_at="2026-10-23T00:00:00+00:00")


def acl_entry(acl: dict[str, Any], resources: dict[str, list[str]]) -> dict[str, Any]:
    return {"summary": {"Name": acl["Name"], "Id": acl["Id"], "ARN": acl["ARN"]}, "web_acl": acl, "resources": resources,
            "resource_errors": {}, "logging": copy.deepcopy(b.GOLDEN_LOGGING), "tags": [{"Key": "acme:owner", "Value": "team-web"}]}


def files() -> dict[tuple[str, str], Envelope]:
    cdn_acl = b.golden_acl(name="acme-cdn", scope="global")
    app_acl = b.golden_acl()
    app_acl["Rules"].insert(7, b.rule("allow-api", 7, b.path("/api/", "STARTS_WITH"), "Allow", labels=[]))
    result: dict[tuple[str, str], Envelope] = {}
    result[("global", "wafv2")] = envelope("wafv2", "global", {
        "scope": "CLOUDFRONT", "web_acls": [acl_entry(cdn_acl, {"AMPLIFY": []})], "ip_sets": dict(b.IP_SETS),
        "regex_sets": {}, "rule_groups": {}, "managed_catalogue": {},
    })
    result[("global", "waf-classic")] = envelope("waf-classic", "global", {"web_acls": [{"WebACLId": "classic-0001", "Name": "legacy-acl", "resources": {}}]})
    result[("global", "cloudfront")] = envelope("cloudfront", "global", {
        "distributions": [
            distribution("E1PUBLIC", "www.example.com", CDN_ACL_ARN, [custom_origin("acme-public-123.us-east-1.elb.amazonaws.com")]),
            distribution("E2DISABLED", "static.example.com", "", [{"Id": "s3", "DomainName": "acme-assets.s3.us-east-1.amazonaws.com", "S3OriginConfig": {}}], enabled=False),
            distribution("E3VPC", "app.example.com", CDN_ACL_ARN, [{"Id": "vpc", "DomainName": "acme-internal", "VpcOriginConfig": {"VpcOriginId": "vo-1"}}]),
            distribution("E4CLASSIC", "old.example.com", "classic-0001", [custom_origin("api.example.net")]),
            distribution("E5IGNORED", "lab.example.com", "", [custom_origin("lab.example.net")], tags={"acme:waf-ignore": "true"}),
        ],
        "tenants": [],
        "vpc_origins": [{"summary": {"Id": "vo-1", "OriginEndpointArn": arn_of("acme-internal")},
                         "vpc_origin": {"Id": "vo-1", "VpcOriginEndpointConfig": {"Arn": arn_of("acme-internal"), "HTTPSPort": 443, "HTTPPort": 80,
                                                                                  "OriginProtocolPolicy": "https-only", "OriginSslProtocols": {"Items": ["TLSv1.2"]}}}}],
    })
    result[("global", "metrics")] = envelope("metrics", "global", {"enabled": True, "window": {"days": 30}, "values": {}, "failed": []})
    balancers = [
        alb("acme-web", "internet-facing", sgs=("sg-web",)), alb("acme-public", "internet-facing", sgs=("sg-open",)),
        alb("acme-internal", "internal", sgs=("sg-internal",)), alb("acme-internal-2", "internal"),
        alb("acme-nlb", "internet-facing", "network"), alb("acme-gwlb", "internal", "gateway"),
        alb("acme-noweb", "internet-facing", sgs=("sg-web",)),
    ]
    listener = {"Port": 443, "Protocol": "HTTPS", "DefaultActions": [{"Type": "forward"}], "Rules": []}
    result[(R, "elbv2")] = envelope("elbv2", R, {
        "load_balancers": balancers,
        "tags": {lb["LoadBalancerArn"]: {} for lb in balancers},
        "attributes": {arn_of("acme-web"): {"waf.fail_open.enabled": "true"}},
        "listeners": {lb["LoadBalancerArn"]: [dict(listener)] for lb in balancers if lb["Type"] == "application"},
    })
    result[(R, "elb")] = envelope("elb", R, {
        "load_balancers": [
            {"LoadBalancerName": "acme-classic", "Scheme": "internet-facing", "DNSName": "acme-classic-1.us-east-1.elb.amazonaws.com", "ListenerDescriptions": []},
            {"LoadBalancerName": "acme-classic-int", "Scheme": "internal", "DNSName": "internal-acme-classic-int-1.us-east-1.elb.amazonaws.com", "ListenerDescriptions": []},
        ],
        "tags": {"acme-classic": {}, "acme-classic-int": {}},
    })
    result[(R, "wafv2")] = envelope("wafv2", R, {
        "scope": "REGIONAL",
        "web_acls": [acl_entry(app_acl, {
            "APPLICATION_LOAD_BALANCER": [arn_of("acme-web"), arn_of("acme-public")], "COGNITO_USER_POOL": [POOL_WITH_WAF],
            "API_GATEWAY": [], "APPSYNC": [], "APP_RUNNER_SERVICE": [], "VERIFIED_ACCESS_INSTANCE": [],
        })],
        "ip_sets": dict(b.IP_SETS), "regex_sets": {}, "rule_groups": {}, "managed_catalogue": {},
    })
    result[(R, "wafv2-lookups")] = envelope("wafv2-lookups", R, {"lookups": {arn_of("acme-noweb"): None, arn_of("acme-internal"): None}})
    result[(R, "waf-classic")] = envelope("waf-classic", R, {"web_acls": []})
    result[(R, "apigateway")] = envelope("apigateway", R, {"rest_apis": [
        {"id": "rest000001", "name": "orders", "endpointConfiguration": {"types": ["REGIONAL"]}, "stages": [{"stageName": "prod"}]},
        {"id": "rest000002", "name": "internal", "endpointConfiguration": {"types": ["PRIVATE"]}, "stages": [{"stageName": "prod"}]},
        {"id": "rest000003", "name": "payments", "endpointConfiguration": {"types": ["REGIONAL"]},
         "stages": [{"stageName": "prod", "webAclArn": APP_ACL_ARN}]},
        {"id": "rest000004", "name": "sandbox", "endpointConfiguration": {"types": ["EDGE"]}, "tags": {"acme:waf-ignore": ""}, "stages": [{"stageName": "dev"}]},
    ], "domain_names": []})
    result[(R, "apigatewayv2")] = envelope("apigatewayv2", R, {"apis": [
        {"ApiId": "http000001", "Name": "edge-http", "ProtocolType": "HTTP", "Stages": [{"StageName": "$default"}]},
        {"ApiId": "ws00000001", "Name": "chat", "ProtocolType": "WEBSOCKET", "Stages": [{"StageName": "prod"}]},
    ], "domain_names": []})
    result[(R, "cognito-idp")] = envelope("cognito-idp", R, {"user_pools": [
        {"Id": f"{R}_withwaf", "Name": "customers", "Arn": POOL_WITH_WAF, "UserPoolTags": {}},
        {"Id": f"{R}_nowaf", "Name": "partners", "Arn": f"arn:aws:cognito-idp:{R}:{A}:userpool/{R}_nowaf", "UserPoolTags": {}},
    ]})
    result[(R, "appsync")] = envelope("appsync", R, {"graphql_apis": [
        {"apiId": "gql1", "name": "catalog", "arn": f"arn:aws:appsync:{R}:{A}:apis/gql1", "wafWebAclArn": APP_ACL_ARN, "visibility": "GLOBAL"},
        {"apiId": "gql2", "name": "private", "arn": f"arn:aws:appsync:{R}:{A}:apis/gql2", "visibility": "PRIVATE"},
    ], "event_apis": []})
    result[(R, "apprunner")] = envelope("apprunner", R, {"services": [
        {"summary": {"ServiceArn": f"arn:aws:apprunner:{R}:{A}:service/web/1", "ServiceName": "web", "ServiceId": "1", "Status": "RUNNING"},
         "service": {"NetworkConfiguration": {"IngressConfiguration": {"IsPubliclyAccessible": True}}}, "tags": {}},
        {"summary": {"ServiceArn": f"arn:aws:apprunner:{R}:{A}:service/worker/2", "ServiceName": "worker", "ServiceId": "2", "Status": "RUNNING"},
         "service": {"NetworkConfiguration": {"IngressConfiguration": {"IsPubliclyAccessible": False}}}, "tags": {}},
    ]})
    result[(R, "verified-access")] = envelope("verified-access", R, {"instances": [{"VerifiedAccessInstanceId": "vai-1", "Tags": []}]})
    result[(R, "amplify")] = envelope("amplify", R, {"apps": [
        {"appId": "amp1", "name": "site", "appArn": f"arn:aws:amplify:{R}:{A}:apps/amp1", "wafConfiguration": {"webAclArn": CDN_ACL_ARN, "wafStatus": "ASSOCIATION_SUCCESS"}},
        {"appId": "amp2", "name": "docs", "appArn": f"arn:aws:amplify:{R}:{A}:apps/amp2", "wafConfiguration": {"webAclArn": CDN_ACL_ARN, "wafStatus": "ASSOCIATION_FAILED"}},
    ]})
    result[(R, "bedrock-agentcore-control")] = envelope("bedrock-agentcore-control", R, {"gateways": [
        {"summary": {"gatewayId": "gw-1", "name": "tools"}, "gateway": {"gatewayArn": f"arn:aws:bedrock-agentcore:{R}:{A}:gateway/gw-1", "webAclArn": APP_ACL_ARN}, "tags": {}},
    ]})
    result[(R, "network")] = envelope("network", R, {
        "security_groups": [
            {"GroupId": "sg-open", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]},
            {"GroupId": "sg-internal", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "UserIdGroupPairs": [{"GroupId": "sg-cf"}]}]},
            {"GroupId": "sg-web", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]},
        ],
        "vpc_origin_security_groups": [{"GroupId": "sg-cf", "VpcId": "vpc-1", "GroupName": "CloudFront-VPCOrigins-Service-SG"}],
        "cloudfront_prefix_lists": [{"PrefixListId": "pl-00000001"}],
    })
    result[(R, "metrics")] = envelope("metrics", R, {
        "enabled": True, "window": {"days": 30}, "failed": [],
        "values": {f"rule|{APP_ACL_ARN}|allow-api|AllowedRequests": 1234},
    })
    return result


def write(root: Path, mutate=None) -> Path:
    snapshot = root / "20261023T000000Z"
    data = files()
    if mutate:
        mutate(data)
    for (region, service), item in data.items():
        write_json_atomic(snapshot / "raw" / KEY / region / f"{service}.json", item.to_dict())
    write_json_atomic(snapshot / "raw" / KEY / "account.json", {
        "account_id": A, "profile": PROFILE, "org": "acme", "bu": "acme", "anchor_profile": "ro-acme-mgm", "status": "ok", "regions": [R],
    })
    write_json_atomic(snapshot / "raw" / "_shared" / "dns.json", {"names": {
        "acme-public-123.us-east-1.elb.amazonaws.com": {"canonical": "acme-public-123.us-east-1.elb.amazonaws.com", "aliases": [], "addresses": ["192.0.2.50"]},
    }})
    write_json_atomic(snapshot / "manifest.json", {"schema_version": 1, "snapshot_id": snapshot.name, "status": "complete",
                                                   "accounts": [{"account_id": A, "profile": PROFILE, "bu": "acme", "status": "ok"}]})
    return snapshot
