"""CloudFront distributions, multi-tenant distribution tenants and VPC origins."""

from __future__ import annotations

from typing import Any

from waf_coverage.association import AssociationIndex
from waf_coverage.model import Resource, account_fields
from waf_coverage.services.base import MAX_PAGES, Call, tag_map
from waf_coverage.snapshot import Envelope


def _tags(call: Call, client: Any, arn: str) -> dict[str, str] | None:
    result = call.call(client, "list_tags_for_resource", impact="ignore-tags", target=arn, Resource=arn)
    if result is None:
        return None
    return tag_map(result.get("Tags", {}).get("Items"))


def _vpc_origins(call: Call, client: Any) -> list[dict[str, Any]] | None:
    summaries: list[dict[str, Any]] = []
    marker = None
    for _ in range(MAX_PAGES):
        args = {"Marker": marker} if marker else {}
        page = call.call(client, "list_vpc_origins", impact="origin", **args)
        if page is None:
            return None
        listing = page.get("VpcOriginList", {})
        summaries.extend(listing.get("Items", []) or [])
        marker = listing.get("NextMarker")
        if not listing.get("IsTruncated") or not marker:
            break
    origins = []
    for summary in summaries:
        detail = call.call(client, "get_vpc_origin", impact="origin", target=summary["Id"], Id=summary["Id"])
        origins.append({"summary": summary, "vpc_origin": (detail or {}).get("VpcOrigin")})
    return origins


def collect(call: Call) -> dict[str, Any]:
    client = call.client("cloudfront")
    distributions = call.paginate(client, "list_distributions", "DistributionList.Items", impact="enumeration")
    if distributions is None:
        return {"distributions": None}
    tenants: list[dict[str, Any]] = []
    for distribution in distributions:
        call.unit.redactor.cloudfront_distribution(distribution)
        distribution["Tags"] = _tags(call, client, distribution["ARN"])
        if distribution.get("ConnectionMode") == "tenant-only":
            listed = call.paginate(
                client, "list_distribution_tenants", "DistributionTenantList", impact="enumeration",
                target=distribution["Id"], AssociationFilter={"DistributionId": distribution["Id"]},
            )
            for tenant in listed or []:
                tenant["Tags"] = _tags(call, client, tenant["Arn"])
                tenants.append(tenant)
            if listed is None:
                distribution["TenantsError"] = True
    return {"distributions": distributions, "tenants": tenants, "vpc_origins": _vpc_origins(call, client)}


def custom_origin_domains(envelope: Envelope) -> set[str]:
    """Origin domain names that may point to a load balancer or API through DNS."""
    domains = set()
    for distribution in envelope.data.get("distributions") or []:
        for origin in distribution.get("Origins", {}).get("Items", []) or []:
            if origin.get("CustomOriginConfig") and not origin.get("VpcOriginConfig"):
                domains.add(origin["DomainName"].lower().rstrip("."))
    return domains


def normalize(envelope: Envelope, account: dict[str, Any], index: AssociationIndex) -> list[Resource]:
    base = account_fields(account, envelope.region)
    resources = []
    tenants_by_parent: dict[str, list[dict[str, Any]]] = {}
    for tenant in envelope.data.get("tenants") or []:
        tenants_by_parent.setdefault(tenant["DistributionId"], []).append(tenant)
    for distribution in envelope.data.get("distributions") or []:
        aliases = sorted(distribution.get("Aliases", {}).get("Items", []) or [])
        parent_waf = index.inline(distribution.get("WebACLId") or None, account.get("account_id", ""))
        multi_tenant = distribution.get("ConnectionMode") == "tenant-only"
        resources.append(Resource(
            service="cloudfront", kind="distribution", **base,
            resource_id=distribution["Id"], name=aliases[0] if aliases else distribution["DomainName"],
            arn=distribution["ARN"],
            attrs={
                "enabled": bool(distribution.get("Enabled")),
                "domain_name": distribution["DomainName"],
                "aliases": aliases,
                "staging": bool(distribution.get("Staging")),
                "multi_tenant": multi_tenant,
            },
            tags=distribution.get("Tags"),
            waf=parent_waf,
        ))
        for tenant in tenants_by_parent.get(distribution["Id"], []):
            customization = (tenant.get("Customizations") or {}).get("WebAcl") or {}
            action = customization.get("Action")
            if action == "override":
                waf = index.inline(customization.get("Arn"), account.get("account_id", ""))
            elif action == "disable":
                waf = None
            else:
                waf = parent_waf
            domains = sorted(d.get("Domain", "") for d in tenant.get("Domains", []) or [])
            resources.append(Resource(
                service="cloudfront", kind="distribution-tenant", **base,
                resource_id=tenant["Id"], name=domains[0] if domains else tenant.get("Name", tenant["Id"]),
                arn=tenant["Arn"],
                attrs={"enabled": bool(tenant.get("Enabled")), "parent": distribution["Id"], "aliases": domains, "webacl_action": action or "inherit"},
                tags=tenant.get("Tags"),
                waf=waf,
            ))
    return resources
