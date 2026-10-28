"""Collection gaps and unused WebACLs."""

from __future__ import annotations

from waf_coverage.findings import Finding
from waf_coverage.webacl.checks import CheckContext, finding
from waf_coverage.webacl.pipeline import Analysis


def run(a: Analysis, ctx: CheckContext) -> list[Finding]:
    out: list[Finding] = []
    if a.acl.missing:
        out.append(finding(a, "GEN-001", params={"objects": sorted(a.acl.missing)}))
    if not a.acl.resources and not ctx.lint:
        out.append(finding(a, "GEN-002"))
    return out
