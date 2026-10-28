"""WebACL associations by resource ARN.

Sources, in order of precedence: the WAFv2 listing per WebACL and resource type, the per-resource
lookup done for resources missing from the listing, and WAF Classic. When a source that would have
answered failed, the association is unknown rather than absent.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from waf_coverage.model import WafRef
from waf_coverage.snapshot import SnapshotReader

# Resource types whose association is read from the resource itself; the WAFv2 listing is only a
# cross-check, so a failed listing for them does not make the association unknown.
TYPE_IMPACT = {"AGENTCORE_GATEWAY": "extra", "AMPLIFY": "extra", "APPSYNC": "extra", "API_GATEWAY": "extra"}


def waf_version_of_arn(arn: str) -> str:
    if arn.startswith("arn:aws:wafv2:") or ":wafv2:" in arn.split("/", 1)[0]:
        return "v2"
    return "v1"


def name_of_wafv2_arn(arn: str) -> str:
    parts = arn.split("/")
    return parts[-2] if len(parts) >= 3 else arn


@dataclass
class AssociationIndex:
    v2: dict[str, WafRef] = field(default_factory=dict)
    v1: dict[str, WafRef] = field(default_factory=dict)
    lookups: dict[str, WafRef | None] = field(default_factory=dict)
    failed_types: set[tuple[str, str, str]] = field(default_factory=set)
    failed_lookups: set[str] = field(default_factory=set)
    classic_names: dict[tuple[str, str], str] = field(default_factory=dict)   # (account_id, classic id) -> name

    @classmethod
    def build(cls, reader: SnapshotReader) -> "AssociationIndex":
        index = cls()
        for account, envelope in reader.iter_envelopes("wafv2"):
            account_id = account["account_id"]
            if envelope.data.get("web_acls") is None:
                index.failed_types.add((account_id, envelope.region, "*"))
                continue
            for entry in envelope.data["web_acls"]:
                summary = entry["summary"]
                ref = WafRef("v2", summary["ARN"], summary["Name"], "map")
                for arns in entry.get("resources", {}).values():
                    for arn in arns:
                        index.v2.setdefault(arn, ref)
                for resource_type, kind in entry.get("resource_errors", {}).items():
                    if kind not in {"invalid", "unsupported"} and resource_type not in TYPE_IMPACT:
                        index.failed_types.add((account_id, envelope.region, resource_type))
        for _account, envelope in reader.iter_envelopes("wafv2-lookups"):
            for arn, result in envelope.data.get("lookups", {}).items():
                if result is None:
                    index.lookups[arn] = None
                elif "error" in result:
                    index.failed_lookups.add(arn)
                else:
                    index.lookups[arn] = WafRef("v2", result["arn"], result["name"], "lookup")
        for account, envelope in reader.iter_envelopes("waf-classic"):
            for acl in envelope.data.get("web_acls") or []:
                for arns in acl.get("resources", {}).values():
                    for arn in arns:
                        index.v1.setdefault(arn, WafRef("v1", acl["WebACLId"], acl.get("Name", acl["WebACLId"]), "map"))
                if envelope.region == "global":
                    index.classic_names[(account["account_id"], acl["WebACLId"])] = acl.get("Name", acl["WebACLId"])
        return index

    def resolve(self, account_id: str, region: str, resource_type: str, arn: str) -> tuple[WafRef | None, bool]:
        """Return (reference, known). known=False means the association could not be determined."""
        if arn in self.v2:
            return self.v2[arn], True
        if self.lookups.get(arn):
            return self.lookups[arn], True
        if arn in self.v1:
            return self.v1[arn], True
        if arn in self.lookups:
            return None, True
        unknown = (
            arn in self.failed_lookups
            or (account_id, region, resource_type) in self.failed_types
            or (account_id, region, "*") in self.failed_types
        )
        return None, not unknown

    def inline(self, arn: str | None, account_id: str = "") -> WafRef | None:
        """Reference for a WebACL identifier carried by the resource itself (ARN, or a classic id)."""
        if not arn:
            return None
        if arn.startswith("arn:"):
            version = waf_version_of_arn(arn)
            name = name_of_wafv2_arn(arn) if version == "v2" else arn.rsplit("/", 1)[-1]
            return WafRef(version, arn, name, "inline")
        return WafRef("v1", arn, self.classic_names.get((account_id, arn), arn), "inline")
