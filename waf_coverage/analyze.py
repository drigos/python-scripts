"""analyze, lint-webacl and catalogue commands."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Any

from waf_coverage import exceptions as exceptions_mod
from waf_coverage.association import AssociationIndex
from waf_coverage.baseline import Baseline
from waf_coverage.config import DEFAULT_EXCEPTIONS_PATH, Config
from waf_coverage.coverage import CoverageResult, compute
from waf_coverage.findings import Finding, at_least
from waf_coverage.impact import evidence
from waf_coverage.model import SERVICES, Resource
from waf_coverage.origin import OriginIndex
from waf_coverage.report import (
    FINDING_COLUMNS, catalogue_markdown, coverage_columns, coverage_table, debug_table, finding_row, findings_document,
    issues_table, policy_blocked, print_table, write_csv, write_json,
)
from waf_coverage.resource_checks import origin_findings, resource_findings
from waf_coverage.rules import CoverageContext
from waf_coverage.services import selected_files
from waf_coverage.services.base import tag_map
from waf_coverage.snapshot import GLOBAL, SnapshotError, SnapshotReader, resolve_snapshot
from waf_coverage.views import bu_summary, cybersec_view, platform_view, software_view
from waf_coverage.webacl.checks import CheckContext
from waf_coverage.webacl.engine import check_webacl
from waf_coverage.webacl.model import SEVERITY_ORDER, WebAcl
from waf_coverage.webacl.parse import build_webacl
from waf_coverage.webacl.statements import Dependencies

RESOURCE_TYPE_OF_KIND = {
    "alb": "APPLICATION_LOAD_BALANCER", "rest-stage": "API_GATEWAY", "graphql-api": "APPSYNC", "event-api": "APPSYNC",
    "user-pool": "COGNITO_USER_POOL", "apprunner-service": "APP_RUNNER_SERVICE", "va-instance": "VERIFIED_ACCESS_INSTANCE",
    "amplify-app": "AMPLIFY", "agentcore-gateway": "AGENTCORE_GATEWAY", "distribution": "CLOUDFRONT", "distribution-tenant": "CLOUDFRONT",
}


def load_webacls(reader: SnapshotReader, coverage: CoverageResult) -> list[tuple[WebAcl, dict[str, Any] | None]]:
    by_arn: dict[str, Resource] = {r.arn: r for r, _ in coverage.resources}
    attached: dict[str, list[Resource]] = {}
    for resource, _ in coverage.resources:
        if resource.waf is not None and resource.waf.version == "v2":
            attached.setdefault(resource.waf.arn, []).append(resource)
    result = []
    for account, envelope in reader.iter_envelopes("wafv2"):
        if not envelope.data.get("web_acls"):
            continue
        metrics_envelope = reader.envelope(account["_key"], envelope.region, "metrics")
        metrics = metrics_envelope.data if metrics_envelope else None
        scope = envelope.data.get("scope", "CLOUDFRONT" if envelope.region == GLOBAL else "REGIONAL")
        for entry in envelope.data["web_acls"]:
            acl = entry.get("web_acl")
            if not acl:
                continue
            deps = Dependencies(
                ip_sets=envelope.data.get("ip_sets", {}), regex_sets=envelope.data.get("regex_sets", {}),
                rule_groups=envelope.data.get("rule_groups", {}), encoding="base64",
            )
            resources: dict[str, dict[str, Any]] = {}
            for resource_type, arns in (entry.get("resources") or {}).items():
                for arn in arns:
                    known = by_arn.get(arn)
                    resources[arn] = {"arn": arn, "type": resource_type, "name": known.name if known else arn.rsplit("/", 1)[-1]}
            for resource in attached.get(acl["ARN"], []):
                resources.setdefault(resource.arn, {"arn": resource.arn, "type": RESOURCE_TYPE_OF_KIND.get(resource.kind, resource.kind), "name": resource.name})
            context = {k: account.get(k, "") for k in ("org", "bu", "profile", "account_id")}
            context["region"] = envelope.region
            webacl = build_webacl(
                acl, deps=deps, catalogue=envelope.data.get("managed_catalogue", {}), context=context, scope=scope,
                resources=sorted(resources.values(), key=lambda r: r["arn"]), logging=entry.get("logging"),
                metrics=metrics, tags=tag_map(entry.get("tags")) if entry.get("tags") is not None else None,
            )
            result.append((webacl, metrics))
    return result


def snapshot_date(snapshot_id: str) -> dt.date:
    try:
        return dt.datetime.strptime(snapshot_id[:8], "%Y%m%d").date()
    except ValueError:
        return dt.date.today()


def _tag_fields(item: Finding, tags: dict[str, str] | None, config: Config) -> None:
    tags = tags or {}
    item.owner = tags.get(config.tags.owner, "") if config.tags.owner else ""
    item.stack = tags.get(config.tags.stack, "") if config.tags.stack else ""
    item.project = tags.get(config.tags.project, "") if config.tags.project else ""


def _check_context(config: Config, baseline: Baseline, coverage: CoverageResult | None, origins: OriginIndex | None,
                   lint: bool = False, resource_type: str = "") -> CheckContext:
    distributions = {}
    if coverage is not None:
        for resource, _ in coverage.resources:
            if resource.service == "cloudfront":
                distributions[resource.arn] = {"aliases": resource.attrs.get("aliases", []), "domain": resource.attrs.get("domain_name")}
    public = set()
    if origins is not None:
        public = {arn for arn in origins.links if origins.alb(arn).situation == "public-origin"}
    return CheckContext(
        baseline=baseline, settings=config.settings, siem_patterns=config.siem.destination_patterns,
        distributions=distributions, load_balancers=origins.albs if origins else {}, public_origin_lbs=public,
        lint=lint, resource_type=resource_type,
    )


def run_analyze(args: argparse.Namespace, config: Config) -> int:
    try:
        path = resolve_snapshot(args.snapshot, args.output_dir)
        reader = SnapshotReader(path)
    except SnapshotError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if reader.manifest.get("status") in {"running", "aborted"}:
        print(f"warning: snapshot status is {reader.manifest.get('status')}; results are partial", file=sys.stderr)
    baseline = Baseline.from_config(config.baseline)
    index = AssociationIndex.build(reader)
    origins = OriginIndex.build(reader)
    columns = list(args.services) if args.services else list(SERVICES)
    coverage = compute(reader, CoverageContext(config.tags.ignore, origins), index, selected_files(set(columns)))
    as_of = args.as_of or snapshot_date(reader.snapshot_id)
    findings: list[Finding] = []
    webacl_counts: dict[str, int] = {}
    ctx = _check_context(config, baseline, coverage, origins)
    if "findings" in args.only:
        for webacl, metrics in load_webacls(reader, coverage):
            webacl_counts[webacl.bu] = webacl_counts.get(webacl.bu, 0) + 1
            _, items = check_webacl(webacl, ctx, metrics)
            for item in items:
                item.impact = evidence(item, metrics)
                _tag_fields(item, webacl.tags, config)
            findings.extend(items)
        resources_by_arn = {r.arn: r for r, _ in coverage.resources}
        for item in resource_findings(coverage, config.tags, origins):
            item.impact = evidence(item, None)
            target = resources_by_arn.get(item.resource_arn)
            _tag_fields(item, target.tags if target else None, config)
            findings.append(item)
    if "origin" in args.only:
        accounts = {a.get("account_id", ""): a for a in reader.accounts()}
        resources_by_arn = {r.arn: r for r, _ in coverage.resources}
        for item in origin_findings(origins, accounts, resources_by_arn):
            item.impact = evidence(item, None)
            target = resources_by_arn.get(item.resource_arn)
            _tag_fields(item, target.tags if target else None, config)
            findings.append(item)
    exceptions_path = args.exceptions or (DEFAULT_EXCEPTIONS_PATH if DEFAULT_EXCEPTIONS_PATH.exists() else None)
    try:
        documented = exceptions_mod.load(exceptions_path)
    except (exceptions_mod.ExceptionsError, OSError) as exc:
        print(f"exceptions error: {exc}", file=sys.stderr)
        return 1
    orphans = exceptions_mod.apply(findings, documented, as_of)
    findings.sort(key=lambda f: f.sort_key())

    out_dir = path / "analysis"
    shown = coverage_columns(coverage, columns, args.show_empty)
    summary = bu_summary(coverage, findings, shown, as_of, webacl_counts or None)
    write_outputs(out_dir, coverage, findings, summary, args.lang, config, reader, as_of, [o.id for o in orphans])
    if not args.quiet:
        _print(coverage, findings, shown, summary, args, orphans)
        print(f"\noutputs: {out_dir}")
    if args.strict and any(not cell.complete for cell in coverage.cells.values()):
        return 2
    if args.fail_on and any(f.is_open and at_least(f.severity, args.fail_on) for f in findings):
        return 3
    return 0


def write_outputs(out_dir: Path, coverage: CoverageResult, findings: list[Finding], summary: list[dict[str, Any]], lang: str,
                  config: Config, reader: SnapshotReader, as_of: dt.date, orphans: list[str]) -> None:
    resource_rows = []
    for resource, evaluation in coverage.resources:
        resource_rows.append({
            "org": resource.org, "bu": resource.bu, "profile": resource.profile, "account_id": resource.account_id,
            "region": resource.region, "service": resource.service, "kind": resource.kind, "resource_id": resource.resource_id,
            "name": resource.name, "arn": resource.arn, "status": evaluation.status, "eligible": evaluation.eligible,
            "exclusion_reason": evaluation.exclusion_reason, "noncompliance_reason": evaluation.noncompliance_reason,
            "waf_version": resource.waf.version if resource.waf else "", "waf_name": resource.waf.name if resource.waf else "",
            "waf_arn": resource.waf.arn if resource.waf else "", "waf_source": resource.waf.source if resource.waf else "",
            "tags_readable": resource.tags is not None, "details": json.dumps(resource.attrs, sort_keys=True, default=str),
            "warnings": ";".join(resource.warnings),
        })
    write_csv(out_dir / "resources.csv", list(resource_rows[0]) if resource_rows else ["arn"], resource_rows)
    cell_rows = [
        {"bu": bu, "service": service, "eligible": c.eligible, "compliant": c.compliant, "unknown": c.unknown,
         "pct": "" if c.pct is None else f"{c.pct:.2f}", "complete": c.complete}
        for (bu, service), c in sorted(coverage.cells.items())
    ]
    write_csv(out_dir / "coverage.csv", ["bu", "service", "eligible", "compliant", "unknown", "pct", "complete"], cell_rows)
    write_csv(out_dir / "coverage-errors.csv", ["bu", "profile", "account_id", "region", "service", "status", "impact", "kind", "code", "operation", "message"],
              [vars(i) for i in coverage.issues])
    rows = [finding_row(f, lang, config.references) for f in findings]
    write_csv(out_dir / "findings.csv", FINDING_COLUMNS, rows)
    write_csv(out_dir / "origin-bypass.csv", FINDING_COLUMNS, [r for r in rows if r["code"].startswith("ORG-")])
    write_csv(out_dir / "views" / "bu-summary.csv", list(summary[0]) if summary else ["bu"], summary)
    for name, builder in (("software", software_view), ("platform", platform_view), ("cybersec", cybersec_view)):
        view = builder(findings, "low")
        write_csv(out_dir / "views" / f"{name}.csv", list(view[0]) if view else ["bu"], view)
    window = next((e.data.get("window") for _, e in reader.iter_envelopes("metrics") if e.data.get("window")), None)
    header = {"snapshot_id": reader.snapshot_id, "as_of": as_of.isoformat(), "metrics_window": window}
    write_json(out_dir / "findings.json", findings_document(findings, header, config.references, orphans))


def _print(coverage: CoverageResult, findings: list[Finding], columns: list[str], summary: list[dict[str, Any]],
           args: argparse.Namespace, orphans: list[Any]) -> None:
    headers, rows = coverage_table(coverage, columns)
    print_table("WAF coverage (compliant / eligible resources; * = incomplete data)", headers, rows)
    if args.debug:
        headers, rows = debug_table(coverage, columns)
        print_table("Coverage counts", headers, rows)
    headers, rows = issues_table(coverage)
    if rows:
        print_table("Collection issues", headers, rows)
    blocked = policy_blocked(coverage)
    if blocked:
        regions = sum(len(r) for r in blocked.values())
        print(f"\n{regions} account-regions denied by organization policy (SCP) in {len(blocked)} profiles; listed in coverage-errors.csv")
    if "findings" not in args.only and "origin" not in args.only:
        return
    print_table("Summary by BU", list(summary[0]) if summary else [], [list(r.values()) for r in summary])
    minimum = args.min_severity
    for title, builder in (
        (f"Software engineering approval (open, >= {minimum})", software_view),
        (f"Platform engineering approval (open, >= {minimum})", platform_view),
        (f"WAF operators backlog, no application impact (open, >= {minimum})", cybersec_view),
    ):
        view = builder(findings, minimum)
        print_table(title, list(view[0]) if view else [], [list(r.values()) for r in view])
    if orphans:
        print(f"\nexceptions matching nothing: {', '.join(o.id for o in orphans)}", file=sys.stderr)


def _load_acl_file(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if "WebACL" in data:
        return data["WebACL"]
    return data


def run_lint(args: argparse.Namespace, config: Config) -> int:
    baseline = Baseline.from_config(config.baseline)
    ctx = _check_context(config, baseline, None, None, lint=True, resource_type=args.resource_type)
    findings: list[Finding] = []
    for file in args.files:
        raw = _load_acl_file(file)
        arn = raw.get("ARN", "")
        account_id = arn.split(":")[4] if arn.count(":") >= 5 else ""
        scope = "CLOUDFRONT" if ":global/" in arn else "REGIONAL"
        acl = build_webacl(raw, deps=Dependencies(encoding=args.search_string_encoding), catalogue={},
                           context={"account_id": account_id, "region": arn.split(":")[3] if account_id else "", "profile": str(file)},
                           scope=scope, logging={"status": "unknown"})
        _, items = check_webacl(acl, ctx)
        for item in items:
            item.impact = evidence(item, None)
        findings.extend(items)
    findings.sort(key=lambda f: f.sort_key())
    selected = [f for f in findings if at_least(f.severity, args.min_severity)]
    if args.format == "json":
        print(json.dumps(findings_document(selected, {"files": [str(f) for f in args.files]}, config.references, []),
                         indent=1, sort_keys=True, ensure_ascii=False, default=str))
        return 0
    rows = [[f.webacl, f.priority if f.priority is not None else "", f.rule, f.code, f.severity, f.check.title(args.lang), (f.trigger or "")[:70]]
            for f in selected]
    print_table("WebACL findings", ["WebACL", "Priority", "Rule", "Code", "Severity", "Title", "Condition"], rows)
    counts: dict[str, int] = {}
    for item in selected:
        counts[item.severity] = counts.get(item.severity, 0) + 1
    print("\n" + ", ".join(f"{s}: {counts[s]}" for s in sorted(counts, key=lambda s: -SEVERITY_ORDER[s])))
    return 0


def run_catalogue(args: argparse.Namespace, config: Config) -> int:
    print(catalogue_markdown(args.lang))
    return 0
