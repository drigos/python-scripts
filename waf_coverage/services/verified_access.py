"""AWS Verified Access instances."""

from __future__ import annotations

from typing import Any

from waf_coverage.association import AssociationIndex
from waf_coverage.model import Resource, account_fields
from waf_coverage.services.base import Call, tag_map
from waf_coverage.snapshot import Envelope


def collect(call: Call) -> dict[str, Any]:
    client = call.client("ec2")
    instances = call.paginate(client, "describe_verified_access_instances", "VerifiedAccessInstances", impact="enumeration")
    call.unit.state["verified_access_ids"] = [i["VerifiedAccessInstanceId"] for i in instances or []]
    return {"instances": instances}


def normalize(envelope: Envelope, account: dict[str, Any], index: AssociationIndex) -> list[Resource]:
    base = account_fields(account, envelope.region)
    account_id = account.get("account_id", "")
    resources = []
    for instance in envelope.data.get("instances") or []:
        ident = instance["VerifiedAccessInstanceId"]
        arn = f"arn:aws:ec2:{envelope.region}:{account_id}:verified-access-instance/{ident}"
        waf, known = index.resolve(account_id, envelope.region, "VERIFIED_ACCESS_INSTANCE", arn)
        tags = tag_map(instance.get("Tags"))
        resources.append(Resource(
            service="verified_access", kind="va-instance", **base, resource_id=ident, name=tags.get("Name", ident), arn=arn,
            attrs={"description": instance.get("Description")}, tags=tags, waf=waf, waf_known=known,
        ))
    return resources
