"""AWS App Runner services."""

from __future__ import annotations

from typing import Any

from waf_coverage.association import AssociationIndex
from waf_coverage.model import Resource, account_fields
from waf_coverage.services.base import Call, tag_map
from waf_coverage.snapshot import Envelope


def collect(call: Call) -> dict[str, Any]:
    client = call.client("apprunner")
    summaries = call.token_loop(
        client, "list_services", "ServiceSummaryList", impact="enumeration", token_in="NextToken", MaxResults=20,
    )
    if summaries is None:
        return {"services": None}
    call.unit.state["apprunner_arns"] = [s["ServiceArn"] for s in summaries]
    services = []
    for summary in summaries:
        arn = summary["ServiceArn"]
        result = call.call(client, "describe_service", impact="extra", target=arn, ServiceArn=arn)
        service = (result or {}).get("Service")
        if service:
            call.unit.redactor.apprunner_service(service)
        tags = call.call(client, "list_tags_for_resource", impact="ignore-tags", target=arn, ResourceArn=arn)
        services.append({"summary": summary, "service": service, "tags": tag_map(tags.get("Tags")) if tags is not None else None})
    return {"services": services}


def normalize(envelope: Envelope, account: dict[str, Any], index: AssociationIndex) -> list[Resource]:
    base = account_fields(account, envelope.region)
    account_id = account.get("account_id", "")
    resources = []
    for entry in envelope.data.get("services") or []:
        summary = entry["summary"]
        service = entry.get("service") or {}
        ingress = (service.get("NetworkConfiguration") or {}).get("IngressConfiguration") or {}
        arn = summary["ServiceArn"]
        waf, known = index.resolve(account_id, envelope.region, "APP_RUNNER_SERVICE", arn)
        resources.append(Resource(
            service="apprunner", kind="apprunner-service", **base, resource_id=summary.get("ServiceId", arn), name=summary.get("ServiceName", arn),
            arn=arn,
            attrs={
                "status": summary.get("Status"),
                # Publicly accessible unless the ingress configuration says otherwise.
                "public": ingress.get("IsPubliclyAccessible", True) if service else True,
                "url": summary.get("ServiceUrl"),
            },
            tags=entry.get("tags"), waf=waf, waf_known=known,
            warnings=[] if service else ["describe-failed"],
        ))
    return resources
