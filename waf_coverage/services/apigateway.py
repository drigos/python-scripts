"""API Gateway REST APIs (apigateway) and HTTP/WebSocket APIs (apigatewayv2), one row per stage."""

from __future__ import annotations

from typing import Any

from waf_coverage.association import AssociationIndex
from waf_coverage.model import Resource, account_fields
from waf_coverage.services.base import MAX_PAGES, Call
from waf_coverage.snapshot import Envelope


def collect_rest(call: Call) -> dict[str, Any]:
    client = call.client("apigateway")
    apis = call.paginate(client, "get_rest_apis", "items", impact="enumeration", limit=500)
    if apis is None:
        return {"rest_apis": None}
    for api in apis:
        result = call.call(client, "get_stages", impact="enumeration", target=api["id"], restApiId=api["id"])
        stages = (result or {}).get("item") if result is not None else None
        for stage in stages or []:
            if stage.get("variables"):
                stage["variables"] = call.unit.redactor.mapping(stage["variables"])
        api["stages"] = stages
    domains = call.paginate(client, "get_domain_names", "items", impact="origin", limit=500)
    for domain in domains or []:
        domain["mappings"] = call.paginate(
            client, "get_base_path_mappings", "items", impact="origin", target=domain["domainName"], domainName=domain["domainName"],
        )
    return {"rest_apis": apis, "domain_names": domains}


def collect_v2(call: Call) -> dict[str, Any]:
    client = call.client("apigatewayv2")
    apis = call.paginate(client, "get_apis", "Items", impact="enumeration")
    if apis is None:
        return {"apis": None}
    for api in apis:
        stages = call.paginate(client, "get_stages", "Items", impact="enumeration", target=api["ApiId"], ApiId=api["ApiId"])
        for stage in stages or []:
            if stage.get("StageVariables"):
                stage["StageVariables"] = call.unit.redactor.mapping(stage["StageVariables"])
        api["Stages"] = stages
    domains = call.paginate(client, "get_domain_names", "Items", impact="origin")
    for domain in domains or []:
        mappings: list[Any] | None = []
        token = None
        for _ in range(MAX_PAGES):
            args = {"DomainName": domain["DomainName"], **({"NextToken": token} if token else {})}
            page = call.call(client, "get_api_mappings", impact="origin", target=domain["DomainName"], **args)
            if page is None:
                mappings = None
                break
            mappings.extend(page.get("Items", []))
            token = page.get("NextToken")
            if not token:
                break
        domain["Mappings"] = mappings
    return {"apis": apis, "domain_names": domains}


def normalize_rest(envelope: Envelope, account: dict[str, Any], index: AssociationIndex) -> list[Resource]:
    base = account_fields(account, envelope.region)
    resources = []
    account_id = account.get("account_id", "")
    for api in envelope.data.get("rest_apis") or []:
        types = sorted((api.get("endpointConfiguration") or {}).get("types", []) or [])
        api_tags = api.get("tags") or {}
        stages = api.get("stages")
        if stages is None:
            # Stages could not be listed: count the API once, with unknown association.
            resources.append(Resource(
                service="apigw", kind="rest-stage", **base, resource_id=f"{api['id']}/?", name=api.get("name", api["id"]),
                arn=f"arn:aws:apigateway:{envelope.region}::/restapis/{api['id']}",
                attrs={"protocol": "REST", "endpoint_types": types, "api_id": api["id"], "stage": None,
                       "execute_api_disabled": bool(api.get("disableExecuteApiEndpoint"))},
                tags=dict(api_tags), waf_known=False, warnings=["stages-unreadable"],
            ))
            continue
        for stage in stages:
            arn = f"arn:aws:apigateway:{envelope.region}::/restapis/{api['id']}/stages/{stage['stageName']}"
            waf = index.inline(stage.get("webAclArn"), account_id)
            known = True
            if waf is None:
                waf, known = index.resolve(account_id, envelope.region, "API_GATEWAY", arn)
            resources.append(Resource(
                service="apigw", kind="rest-stage", **base, resource_id=f"{api['id']}/{stage['stageName']}",
                name=f"{api.get('name', api['id'])}/{stage['stageName']}", arn=arn,
                attrs={"protocol": "REST", "endpoint_types": types, "api_id": api["id"], "stage": stage["stageName"],
                       "execute_api_disabled": bool(api.get("disableExecuteApiEndpoint"))},
                tags={**api_tags, **(stage.get("tags") or {})},
                waf=waf, waf_known=known,
            ))
    return resources


def normalize_v2(envelope: Envelope, account: dict[str, Any], index: AssociationIndex) -> list[Resource]:
    base = account_fields(account, envelope.region)
    resources = []
    for api in envelope.data.get("apis") or []:
        protocol = api.get("ProtocolType", "")
        kind = "websocket-stage" if protocol == "WEBSOCKET" else "http-stage"
        api_tags = api.get("Tags") or {}
        attrs = {"protocol": protocol, "endpoint_types": ["REGIONAL"], "api_id": api["ApiId"],
                 "execute_api_disabled": bool(api.get("DisableExecuteApiEndpoint"))}
        stages = api.get("Stages")
        for stage in stages if stages is not None else [None]:
            stage_name = stage["StageName"] if stage else None
            resources.append(Resource(
                service="apigw", kind=kind, **base,
                resource_id=f"{api['ApiId']}/{stage_name if stage else '?'}",
                name=f"{api.get('Name', api['ApiId'])}/{stage_name if stage else '?'}",
                arn=f"arn:aws:apigateway:{envelope.region}::/apis/{api['ApiId']}" + (f"/stages/{stage_name}" if stage else ""),
                attrs={**attrs, "stage": stage_name},
                tags={**api_tags, **((stage or {}).get("Tags") or {})},
                warnings=[] if stage else ["stages-unreadable"],
            ))
    return resources
