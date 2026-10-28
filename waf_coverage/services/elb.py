"""Elastic Load Balancing: ALB/NLB/GWLB (elbv2) and Classic Load Balancers (elb)."""

from __future__ import annotations

from typing import Any

from waf_coverage.association import AssociationIndex
from waf_coverage.model import Resource, account_fields
from waf_coverage.services.base import Call, chunks, tag_map
from waf_coverage.snapshot import Envelope


def collect_v2(call: Call) -> dict[str, Any]:
    client = call.client("elbv2")
    balancers = call.paginate(client, "describe_load_balancers", "LoadBalancers", impact="enumeration")
    if balancers is None:
        return {"load_balancers": None}
    tags: dict[str, dict[str, str] | None] = {}
    for batch in chunks([lb["LoadBalancerArn"] for lb in balancers], 20):
        result = call.call(client, "describe_tags", impact="ignore-tags", target=batch[0], ResourceArns=batch)
        for arn in batch:
            tags[arn] = None
        for description in (result or {}).get("TagDescriptions", []):
            tags[description["ResourceArn"]] = tag_map(description.get("Tags"))
    attributes: dict[str, dict[str, str] | None] = {}
    listeners: dict[str, list[dict[str, Any]] | None] = {}
    security_groups = call.unit.state.setdefault("security_group_ids", set())
    for lb in balancers:
        security_groups.update(lb.get("SecurityGroups", []) or [])
        if lb.get("Type") != "application":
            continue
        arn = lb["LoadBalancerArn"]
        result = call.call(client, "describe_load_balancer_attributes", impact="extra", target=arn, LoadBalancerArn=arn)
        attributes[arn] = {a["Key"]: a.get("Value", "") for a in result.get("Attributes", [])} if result else None
        found = call.paginate(client, "describe_listeners", "Listeners", impact="origin", target=arn, LoadBalancerArn=arn)
        if found is not None:
            for listener in found:
                rules = call.paginate(
                    client, "describe_rules", "Rules", impact="origin", target=listener["ListenerArn"], ListenerArn=listener["ListenerArn"],
                )
                for rule in rules or []:
                    call.unit.redactor.listener_rule(rule)
                listener["Rules"] = rules
        listeners[arn] = found
    call.unit.state["load_balancers_v2"] = balancers
    return {"load_balancers": balancers, "tags": tags, "attributes": attributes, "listeners": listeners}


def collect_classic(call: Call) -> dict[str, Any]:
    client = call.client("elb")
    balancers = call.paginate(client, "describe_load_balancers", "LoadBalancerDescriptions", impact="enumeration")
    if balancers is None:
        return {"load_balancers": None}
    tags: dict[str, dict[str, str] | None] = {}
    for batch in chunks([lb["LoadBalancerName"] for lb in balancers], 20):
        result = call.call(client, "describe_tags", impact="ignore-tags", target=batch[0], LoadBalancerNames=batch)
        for name in batch:
            tags[name] = None
        for description in (result or {}).get("TagDescriptions", []):
            tags[description["LoadBalancerName"]] = tag_map(description.get("Tags"))
    security_groups = call.unit.state.setdefault("security_group_ids", set())
    for lb in balancers:
        security_groups.update(lb.get("SecurityGroups", []) or [])
    return {"load_balancers": balancers, "tags": tags}


def normalize_v2(envelope: Envelope, account: dict[str, Any], index: AssociationIndex) -> list[Resource]:
    base = account_fields(account, envelope.region)
    resources = []
    tags = envelope.data.get("tags", {})
    for lb in envelope.data.get("load_balancers") or []:
        arn = lb["LoadBalancerArn"]
        waf, known = (None, True)
        if lb.get("Type") == "application":
            waf, known = index.resolve(account.get("account_id", ""), envelope.region, "APPLICATION_LOAD_BALANCER", arn)
        attributes = (envelope.data.get("attributes") or {}).get(arn) or {}
        resources.append(Resource(
            service="elb", kind={"application": "alb", "network": "nlb", "gateway": "gwlb"}.get(lb.get("Type", ""), lb.get("Type", "")),
            **base, resource_id=arn.split(":loadbalancer/", 1)[-1], name=lb["LoadBalancerName"], arn=arn,
            attrs={
                "type": lb.get("Type"),
                "scheme": lb.get("Scheme"),
                "dns_name": (lb.get("DNSName") or "").lower(),
                "vpc_id": lb.get("VpcId"),
                "security_groups": sorted(lb.get("SecurityGroups", []) or []),
                "waf_fail_open": attributes.get("waf.fail_open.enabled") == "true",
            },
            tags=tags.get(arn, {}) if arn in tags else None,
            waf=waf, waf_known=known,
        ))
    return resources


def normalize_classic(envelope: Envelope, account: dict[str, Any], index: AssociationIndex) -> list[Resource]:
    base = account_fields(account, envelope.region)
    resources = []
    tags = envelope.data.get("tags", {})
    for lb in envelope.data.get("load_balancers") or []:
        name = lb["LoadBalancerName"]
        resources.append(Resource(
            service="elb", kind="clb", **base, resource_id=name, name=name,
            arn=f"arn:aws:elasticloadbalancing:{envelope.region}:{account.get('account_id', '')}:loadbalancer/{name}",
            attrs={
                "type": "classic",
                "scheme": lb.get("Scheme"),
                "dns_name": (lb.get("DNSName") or "").lower(),
                "vpc_id": lb.get("VPCId"),
                "security_groups": sorted(lb.get("SecurityGroups", []) or []),
                "listener_ports": sorted({l["Listener"]["LoadBalancerPort"] for l in lb.get("ListenerDescriptions", []) if "Listener" in l}),
            },
            tags=tags.get(name, {}) if name in tags else None,
        ))
    return resources
