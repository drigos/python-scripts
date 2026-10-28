"""Entry point of the WebACL analysis: model + pipeline + checks."""

from __future__ import annotations

from typing import Any

from waf_coverage.findings import Finding
from waf_coverage.webacl.checks import CheckContext, bypass, general, hardening, headers, logging, pipeline_rules
from waf_coverage.webacl.model import WebAcl
from waf_coverage.webacl.pipeline import Analysis, analyze


def check_webacl(acl: WebAcl, ctx: CheckContext, metrics: dict[str, Any] | None = None) -> tuple[Analysis, list[Finding]]:
    analysis = analyze(acl, ctx.baseline, ctx.settings)
    findings: list[Finding] = []
    findings += bypass.run(analysis, ctx)
    findings += headers.run(analysis, ctx)
    findings += pipeline_rules.run(analysis, ctx, metrics)
    findings += logging.run(analysis, ctx)
    findings += hardening.run(analysis, ctx)
    findings += general.run(analysis, ctx)
    return analysis, findings
