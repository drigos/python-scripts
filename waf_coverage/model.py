"""Coverage data model."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Report column order; keys are stable identifiers, labels are what the tables print.
SERVICES: dict[str, str] = {
    "cloudfront": "CloudFront",
    "elb": "ELB",
    "apigw": "API Gateway",
    "cognito": "Cognito",
    "appsync": "AppSync",
    "apprunner": "App Runner",
    "verified_access": "Verified Access",
    "amplify": "Amplify",
    "agentcore": "AgentCore",
}
LEGACY_SERVICES = ("cloudfront", "elb", "apigw")


@dataclass(frozen=True)
class WafRef:
    version: str            # "v2" or "v1"
    arn: str
    name: str
    source: str             # "inline", "map" or "lookup"


@dataclass
class Resource:
    service: str
    kind: str
    org: str
    bu: str
    profile: str
    account_id: str
    region: str
    resource_id: str
    name: str
    arn: str
    attrs: dict[str, Any] = field(default_factory=dict)
    tags: dict[str, str] | None = field(default_factory=dict)   # None: tags could not be read
    waf: WafRef | None = None
    waf_known: bool = True                                      # False: the association could not be read
    warnings: list[str] = field(default_factory=list)

    @property
    def key(self) -> tuple[str, str, str, str, str]:
        return (self.bu, self.account_id, self.region, self.service, self.resource_id)


@dataclass(frozen=True)
class Evaluation:
    eligible: bool
    status: str                     # excluded | compliant | noncompliant | unknown
    exclusion_reason: str = ""
    noncompliance_reason: str = ""


def account_fields(account: dict[str, Any], region: str) -> dict[str, str]:
    return {
        "org": account.get("org", ""),
        "bu": account.get("bu", ""),
        "profile": account.get("profile", ""),
        "account_id": account.get("account_id", ""),
        "region": region,
    }
