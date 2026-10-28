"""AWS AppSync GraphQL APIs and Event APIs."""

from __future__ import annotations

from typing import Any

from waf_coverage.association import AssociationIndex
from waf_coverage.model import Resource, account_fields
from waf_coverage.services.base import Call
from waf_coverage.snapshot import Envelope


def collect(call: Call) -> dict[str, Any]:
    client = call.client("appsync")
    graphql = call.paginate(client, "list_graphql_apis", "graphqlApis", impact="enumeration", owner="CURRENT_ACCOUNT")
    events = call.paginate(client, "list_apis", "apis", impact="enumeration", target="event-apis")
    return {"graphql_apis": graphql, "event_apis": events}


def normalize(envelope: Envelope, account: dict[str, Any], index: AssociationIndex) -> list[Resource]:
    base = account_fields(account, envelope.region)
    account_id = account.get("account_id", "")
    resources = []
    for api in envelope.data.get("graphql_apis") or []:
        waf = index.inline(api.get("wafWebAclArn"), account_id)
        known = True
        if waf is None:
            waf, known = index.resolve(account_id, envelope.region, "APPSYNC", api["arn"])
        resources.append(Resource(
            service="appsync", kind="graphql-api", **base, resource_id=api["apiId"], name=api.get("name", api["apiId"]), arn=api["arn"],
            attrs={"visibility": api.get("visibility") or "GLOBAL", "api_type": api.get("apiType") or "GRAPHQL"},
            tags=dict(api.get("tags") or {}), waf=waf, waf_known=known,
        ))
    for api in envelope.data.get("event_apis") or []:
        waf = index.inline(api.get("wafWebAclArn"), account_id)
        known = True
        if waf is None:
            waf, known = index.resolve(account_id, envelope.region, "APPSYNC", api["apiArn"])
        resources.append(Resource(
            service="appsync", kind="event-api", **base, resource_id=api["apiId"], name=api.get("name", api["apiId"]), arn=api["apiArn"],
            attrs={"visibility": "GLOBAL", "api_type": "EVENTS"},
            tags=dict(api.get("tags") or {}), waf=waf, waf_known=known,
        ))
    return resources
