from __future__ import annotations

from typing import Any

from tests import builders as b
from waf_coverage.baseline import Baseline
from waf_coverage.config import Settings
from waf_coverage.findings import Finding, at_least
from waf_coverage.webacl.checks import CheckContext
from waf_coverage.webacl.engine import check_webacl
from waf_coverage.webacl.parse import build_webacl
from waf_coverage.webacl.pipeline import Analysis
from waf_coverage.webacl.statements import Dependencies

CONTEXT = {"org": "acme", "bu": "acme", "profile": "ro-acme-prod", "account_id": b.ACCOUNT, "region": b.REGION}


def run(acl: dict[str, Any], *, logging: dict[str, Any] | None = None, resources: list[dict[str, Any]] | None = None,
        catalogue: dict[str, Any] | None = None, rule_groups: dict[str, Any] | None = None, settings: Settings | None = None,
        ctx: CheckContext | None = None, scope: str | None = None, metrics: dict[str, Any] | None = None,
        encoding: str = "base64") -> tuple[Analysis, list[Finding]]:
    deps = Dependencies(ip_sets=dict(b.IP_SETS), regex_sets={}, rule_groups=rule_groups or {}, encoding=encoding)
    webacl = build_webacl(
        acl, deps=deps, catalogue=catalogue or {}, context=CONTEXT,
        scope=scope or ("CLOUDFRONT" if ":global/" in acl["ARN"] else "REGIONAL"),
        resources=resources if resources is not None else [{"arn": b.ALB_ARN, "type": "APPLICATION_LOAD_BALANCER", "name": "acme-web"}],
        logging=logging if logging is not None else b.GOLDEN_LOGGING, metrics=metrics,
    )
    context = ctx or CheckContext(Baseline(), settings or Settings())
    return check_webacl(webacl, context, metrics)


def codes(findings: list[Finding], minimum: str = "info") -> set[str]:
    return {f.code for f in findings if at_least(f.severity, minimum)}


def by_code(findings: list[Finding], code: str) -> list[Finding]:
    return [f for f in findings if f.code == code]
