"""AWS WAF Classic, read only to label resources still attached to a v1 WebACL.

WAF Classic reached end of support; failures here only change the non-compliance reason (v1 and
no WAF are both non-compliant), so they are recorded with impact "label".
"""

from __future__ import annotations

from typing import Any

from waf_coverage.services.base import Call

RESOURCE_TYPES = ("APPLICATION_LOAD_BALANCER", "API_GATEWAY")


def collect_global(call: Call) -> dict[str, Any]:
    client = call.client("waf")
    acls = call.paginate(client, "list_web_acls", "WebACLs", impact="label")
    return {"web_acls": [{"WebACLId": a["WebACLId"], "Name": a.get("Name"), "resources": {}} for a in acls] if acls is not None else None}


def collect_regional(call: Call) -> dict[str, Any]:
    client = call.client("waf-regional")
    acls = call.token_loop(client, "list_web_acls", "WebACLs", impact="label", token_in="NextMarker", Limit=100)
    if acls is None:
        return {"web_acls": None}
    result = []
    for acl in acls:
        entry = {"WebACLId": acl["WebACLId"], "Name": acl.get("Name"), "resources": {}}
        for resource_type in RESOURCE_TYPES:
            listed = call.call(
                client, "list_resources_for_web_acl", impact="label", target=f"{acl['WebACLId']}|{resource_type}",
                WebACLId=acl["WebACLId"], ResourceType=resource_type,
            )
            if listed is not None:
                entry["resources"][resource_type] = sorted(listed.get("ResourceArns", []))
        result.append(entry)
    return {"web_acls": result}
