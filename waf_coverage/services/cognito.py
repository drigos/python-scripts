"""Amazon Cognito user pools."""

from __future__ import annotations

from typing import Any

from waf_coverage.association import AssociationIndex
from waf_coverage.model import Resource, account_fields
from waf_coverage.services.base import Call
from waf_coverage.snapshot import Envelope


def collect(call: Call) -> dict[str, Any]:
    client = call.client("cognito-idp")
    pools = call.paginate(client, "list_user_pools", "UserPools", impact="enumeration", MaxResults=60)
    if pools is None:
        return {"user_pools": None}
    detailed = []
    for pool in pools:
        result = call.call(client, "describe_user_pool", impact="ignore-tags", target=pool["Id"], UserPoolId=pool["Id"])
        detail = (result or {}).get("UserPool")
        if detail:
            detailed.append({
                key: detail.get(key)
                for key in ("Id", "Name", "Arn", "UserPoolTags", "Domain", "CustomDomain", "UserPoolTier", "Status")
            })
        else:
            detailed.append({"Id": pool["Id"], "Name": pool.get("Name"), "DescribeFailed": True})
    call.unit.state["user_pools"] = detailed
    return {"user_pools": detailed}


def normalize(envelope: Envelope, account: dict[str, Any], index: AssociationIndex) -> list[Resource]:
    base = account_fields(account, envelope.region)
    account_id = account.get("account_id", "")
    resources = []
    for pool in envelope.data.get("user_pools") or []:
        arn = pool.get("Arn") or f"arn:aws:cognito-idp:{envelope.region}:{account_id}:userpool/{pool['Id']}"
        waf, known = index.resolve(account_id, envelope.region, "COGNITO_USER_POOL", arn)
        resources.append(Resource(
            service="cognito", kind="user-pool", **base, resource_id=pool["Id"], name=pool.get("Name") or pool["Id"], arn=arn,
            attrs={"tier": pool.get("UserPoolTier"), "domain": pool.get("Domain"), "custom_domain": pool.get("CustomDomain")},
            tags=None if pool.get("DescribeFailed") else dict(pool.get("UserPoolTags") or {}),
            waf=waf, waf_known=known,
        ))
    return resources
