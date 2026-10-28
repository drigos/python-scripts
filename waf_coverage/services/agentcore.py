"""Amazon Bedrock AgentCore gateways."""

from __future__ import annotations

from typing import Any

from waf_coverage.association import AssociationIndex
from waf_coverage.model import Resource, account_fields
from waf_coverage.services.base import Call
from waf_coverage.snapshot import Envelope


def collect(call: Call) -> dict[str, Any]:
    client = call.client("bedrock-agentcore-control", probe=True)
    items = call.paginate(client, "list_gateways", "items", impact="enumeration")
    if items is None:
        return {"gateways": None}
    gateways = []
    for item in items:
        detail = call.call(client, "get_gateway", impact="association", target=item["gatewayId"], gatewayIdentifier=item["gatewayId"])
        tags = None
        if detail and detail.get("gatewayArn"):
            result = call.call(client, "list_tags_for_resource", impact="ignore-tags", target=detail["gatewayArn"], resourceArn=detail["gatewayArn"])
            tags = dict(result.get("tags") or {}) if result is not None else None
        gateways.append({
            "summary": item,
            "gateway": {k: (detail or {}).get(k) for k in ("gatewayArn", "gatewayUrl", "status", "webAclArn", "wafConfiguration", "authorizerType", "protocolType")} if detail else None,
            "tags": tags,
        })
    return {"gateways": gateways}


def normalize(envelope: Envelope, account: dict[str, Any], index: AssociationIndex) -> list[Resource]:
    base = account_fields(account, envelope.region)
    account_id = account.get("account_id", "")
    resources = []
    for entry in envelope.data.get("gateways") or []:
        summary = entry["summary"]
        gateway = entry.get("gateway")
        arn = (gateway or {}).get("gatewayArn") or f"arn:aws:bedrock-agentcore:{envelope.region}:{account_id}:gateway/{summary['gatewayId']}"
        # GetGateway is authoritative for the association; the WAFv2 listing needs AgentCore permissions.
        waf = index.inline((gateway or {}).get("webAclArn"), account_id)
        known = gateway is not None
        resources.append(Resource(
            service="agentcore", kind="agentcore-gateway", **base, resource_id=summary["gatewayId"], name=summary.get("name", summary["gatewayId"]),
            arn=arn,
            attrs={
                "status": (gateway or {}).get("status") or summary.get("status"),
                "failure_mode": ((gateway or {}).get("wafConfiguration") or {}).get("failureMode"),
                "authorizer_type": summary.get("authorizerType"),
            },
            tags=entry.get("tags"), waf=waf, waf_known=known,
        ))
    return resources
