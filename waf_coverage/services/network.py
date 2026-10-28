"""Security groups of load balancers and the CloudFront-managed network objects they may reference."""

from __future__ import annotations

from typing import Any

from waf_coverage.services.base import Call, chunks

CLOUDFRONT_ORIGIN_FACING_PREFIX_LIST = "com.amazonaws.global.cloudfront.origin-facing"
CLOUDFRONT_VPC_ORIGINS_SG = "CloudFront-VPCOrigins-Service-SG"


def collect(call: Call) -> dict[str, Any]:
    client = call.client("ec2")
    group_ids = sorted(call.unit.state.get("security_group_ids", set()))
    groups: list[dict[str, Any]] = []
    failed = False
    for batch in chunks(group_ids, 200):
        found = call.paginate(
            client, "describe_security_groups", "SecurityGroups", impact="origin", target=batch[0],
            Filters=[{"Name": "group-id", "Values": batch}],
        )
        if found is None:
            failed = True
        groups.extend(found or [])
    vpc_origin_groups = call.paginate(
        client, "describe_security_groups", "SecurityGroups", impact="origin", target=CLOUDFRONT_VPC_ORIGINS_SG,
        Filters=[{"Name": "group-name", "Values": [CLOUDFRONT_VPC_ORIGINS_SG]}],
    )
    prefix_lists = call.paginate(
        client, "describe_managed_prefix_lists", "PrefixLists", impact="origin", target=CLOUDFRONT_ORIGIN_FACING_PREFIX_LIST,
        Filters=[{"Name": "prefix-list-name", "Values": [CLOUDFRONT_ORIGIN_FACING_PREFIX_LIST]}],
    )
    return {
        "security_groups": None if failed and not groups else groups,
        "vpc_origin_security_groups": vpc_origin_groups,
        "cloudfront_prefix_lists": prefix_lists,
    }
