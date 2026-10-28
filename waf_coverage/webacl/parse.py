"""Build the WebACL model from a get-web-acl document and its collected dependencies."""

from __future__ import annotations

from typing import Any

from waf_coverage.services.wafv2 import catalogue_key, managed_rule_labels
from waf_coverage.webacl.model import Action, ManagedInfo, Unit, WebAcl
from waf_coverage.webacl.statements import Dependencies, fingerprint, parse_statement


def _qualify(label: str, namespace: str) -> str:
    return label if label.startswith("awswaf:") else namespace + label


def _managed_info(statement: dict[str, Any], override: dict[str, Any] | None, catalogue: dict[str, Any], deps: Dependencies) -> ManagedInfo:
    entry = catalogue.get(catalogue_key(statement)) or {}
    described = entry.get("describe")
    if described is None:
        deps.missing.add(f"managed:{catalogue_key(statement)}")
    overrides = {}
    for item in statement.get("RuleActionOverrides", []) or []:
        overrides[item["Name"]] = next(iter(item.get("ActionToUse") or {"Count": {}})).upper()
    return ManagedInfo(
        vendor=statement.get("VendorName", ""),
        name=statement.get("Name", ""),
        version=statement.get("Version"),
        group_count="Count" in (override or {}),
        scope_down=parse_statement(statement.get("ScopeDownStatement"), deps),
        overrides=overrides,
        excluded=frozenset(e["Name"] for e in statement.get("ExcludedRules", []) or []),
        catalogue=described,
        default_version=entry.get("default_version"),
        rule_labels=managed_rule_labels(described),
        label_namespace=(described or {}).get("LabelNamespace", ""),
        configs=list(statement.get("ManagedRuleGroupConfigs", []) or []),
    )


def _units_for_rule(
    rule: dict[str, Any], origin: str, acl_namespace: str, catalogue: dict[str, Any], deps: Dependencies, start: int,
) -> list[Unit]:
    statement = rule.get("Statement") or rule.get("FirewallManagerStatement") or {}
    name = rule.get("Name", "")
    priority = int(rule.get("Priority", 0))
    metric = (rule.get("VisibilityConfig") or {}).get("MetricName", name)
    raw_labels = tuple(l["Name"] for l in rule.get("RuleLabels", []) or [])
    print_ = fingerprint(statement, rule.get("Action") or rule.get("OverrideAction"), raw_labels)
    if "ManagedRuleGroupStatement" in statement:
        info = _managed_info(statement["ManagedRuleGroupStatement"], rule.get("OverrideAction"), catalogue, deps)
        return [Unit(
            index=start, priority=priority, origin=origin, name=name, path=name, kind="managed", action=None,
            statement=info.scope_down, labels=tuple(sorted(info.rule_labels.values())), raw_labels=raw_labels,
            context=info.label_namespace, metric_name=metric, fingerprint=print_, managed=info, role_source="managed", raw=rule,
        )]
    if "RuleGroupReferenceStatement" in statement:
        reference = statement["RuleGroupReferenceStatement"]
        group = deps.rule_groups.get(reference.get("ARN", ""))
        group_count = "Count" in (rule.get("OverrideAction") or {})
        if not group or "error" in group:
            deps.missing.add(reference.get("ARN", ""))
            # Unknown content: model as one opaque unit that may block or pass.
            return [Unit(
                index=start, priority=priority, origin=origin, name=name, path=name, kind="group_inner",
                action=None if group_count else Action("BLOCK"), statement=None, labels=(), raw_labels=raw_labels,
                context=acl_namespace, metric_name=metric, fingerprint=print_, group_name=name, group_count=group_count, raw=rule,
            )]
        namespace = group.get("LabelNamespace", "")
        overrides = {o["Name"]: o.get("ActionToUse") for o in reference.get("RuleActionOverrides", []) or []}
        excluded = {e["Name"] for e in reference.get("ExcludedRules", []) or []}
        units = []
        for offset, inner in enumerate(sorted(group.get("Rules", []) or [], key=lambda r: r.get("Priority", 0))):
            if group_count or inner["Name"] in excluded:
                action = Action("COUNT")
            else:
                action = Action.parse(overrides.get(inner["Name"]) or inner.get("Action"))
            inner_labels = tuple(l["Name"] for l in inner.get("RuleLabels", []) or [])
            units.append(Unit(
                index=start + offset, priority=priority, origin=origin, name=inner["Name"], path=f"{name}/{inner['Name']}",
                kind="group_inner", action=action, statement=parse_statement(inner.get("Statement"), deps),
                labels=tuple(_qualify(l, namespace) for l in inner_labels), raw_labels=inner_labels, context=namespace,
                metric_name=metric, fingerprint=fingerprint(inner.get("Statement"), inner.get("Action"), inner_labels),
                group_name=name, group_count=group_count, raw=inner,
            ))
        return units
    return [Unit(
        index=start, priority=priority, origin=origin, name=name, path=name, kind="custom", action=Action.parse(rule.get("Action")),
        statement=parse_statement(statement, deps), labels=tuple(_qualify(l, acl_namespace) for l in raw_labels), raw_labels=raw_labels,
        context=acl_namespace, metric_name=metric, fingerprint=print_, raw=rule,
    )]


def build_webacl(
    acl: dict[str, Any], *, deps: Dependencies, catalogue: dict[str, Any], context: dict[str, str], scope: str,
    resources: list[dict[str, Any]] | None = None, logging: dict[str, Any] | None = None,
    metrics: dict[str, Any] | None = None, tags: dict[str, str] | None = None,
) -> WebAcl:
    namespace = acl.get("LabelNamespace") or f"awswaf:{context.get('account_id', '')}:webacl:{acl.get('Name', '')}:"
    units: list[Unit] = []
    groups = (
        [("fms_pre", g) for g in sorted(acl.get("PreProcessFirewallManagerRuleGroups", []) or [], key=lambda g: g.get("Priority", 0))]
        + [("acl", r) for r in sorted(acl.get("Rules", []) or [], key=lambda r: r.get("Priority", 0))]
        + [("fms_post", g) for g in sorted(acl.get("PostProcessFirewallManagerRuleGroups", []) or [], key=lambda g: g.get("Priority", 0))]
    )
    for origin, rule in groups:
        units.extend(_units_for_rule(rule, origin, namespace, catalogue, deps, len(units)))
    for position, unit in enumerate(units):
        unit.index = position
    return WebAcl(
        org=context.get("org", ""), bu=context.get("bu", ""), profile=context.get("profile", ""),
        account_id=context.get("account_id", ""), region=context.get("region", ""), scope=scope,
        name=acl.get("Name", ""), id=acl.get("Id", ""), arn=acl.get("ARN", ""), label_namespace=namespace,
        metric_name=(acl.get("VisibilityConfig") or {}).get("MetricName", acl.get("Name", "")),
        default_action=Action.parse(acl.get("DefaultAction")) or Action("ALLOW"),
        units=units, capacity=acl.get("Capacity"), token_domains=tuple(acl.get("TokenDomains", []) or []),
        association_config=acl.get("AssociationConfig") or {}, resources=resources or [],
        logging=logging or {"status": "unknown"}, fms_managed=bool(acl.get("ManagedByFirewallManager")),
        missing=deps.missing, metrics=metrics, tags=tags, data_protection=acl.get("DataProtectionConfig"), raw=acl,
    )
