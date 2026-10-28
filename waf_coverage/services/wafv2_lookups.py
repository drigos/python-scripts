"""Per-resource WebACL lookups for resources missing from the WebACL listings.

Covers associations the listing did not return (eventual consistency, Firewall Manager) and
resource types whose listing failed in the region.
"""

from __future__ import annotations

from typing import Any

from waf_coverage.services.base import Call


def _candidates(call: Call) -> dict[str, list[str]]:
    state = call.unit.state
    account_id = call.unit.account.account_id
    region = call.unit.region
    candidates: dict[str, list[str]] = {}
    albs = [lb["LoadBalancerArn"] for lb in state.get("load_balancers_v2", []) if lb.get("Type") == "application"]
    candidates["APPLICATION_LOAD_BALANCER"] = albs
    candidates["COGNITO_USER_POOL"] = [
        p.get("Arn") or f"arn:aws:cognito-idp:{region}:{account_id}:userpool/{p['Id']}" for p in state.get("user_pools", [])
    ]
    candidates["APP_RUNNER_SERVICE"] = list(state.get("apprunner_arns", []))
    candidates["VERIFIED_ACCESS_INSTANCE"] = [
        f"arn:aws:ec2:{region}:{account_id}:verified-access-instance/{i}" for i in state.get("verified_access_ids", [])
    ]
    return candidates


def collect(call: Call) -> dict[str, Any]:
    mapped: set[str] = set()
    for entry in call.unit.state.get("web_acls", {}).get("REGIONAL", []) or []:
        for arns in entry.get("resources", {}).values():
            mapped.update(arns)
    client = call.client("wafv2")
    lookups: dict[str, Any] = {}
    for resource_type, arns in _candidates(call).items():
        for arn in sorted(set(arns) - mapped):
            result = call.call(client, "get_web_acl_for_resource", impact="association", target=arn, ResourceArn=arn)
            if result is None:
                lookups[arn] = {"error": call.last_error}
            elif result.get("WebACL"):
                lookups[arn] = {"arn": result["WebACL"]["ARN"], "name": result["WebACL"]["Name"], "type": resource_type}
            else:
                lookups[arn] = None
    return {"lookups": lookups}
