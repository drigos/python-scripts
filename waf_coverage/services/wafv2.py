"""WAFv2 WebACLs, their dependencies, associations and the managed rule group catalogue."""

from __future__ import annotations

from typing import Any, Iterator

from waf_coverage.association import TYPE_IMPACT
from waf_coverage.services.base import MAX_PAGES, Call

REGIONAL_RESOURCE_TYPES = (
    "APPLICATION_LOAD_BALANCER",
    "API_GATEWAY",
    "APPSYNC",
    "COGNITO_USER_POOL",
    "APP_RUNNER_SERVICE",
    "VERIFIED_ACCESS_INSTANCE",
    "AGENTCORE_GATEWAY",
)
GLOBAL_RESOURCE_TYPES = ("AMPLIFY",)


def iter_statements(node: Any) -> Iterator[dict[str, Any]]:
    """Yield every statement dict nested in a statement, rule or list, including scope-downs."""
    if isinstance(node, list):
        for item in node:
            yield from iter_statements(item)
        return
    if not isinstance(node, dict):
        return
    for key, value in node.items():
        if key.endswith("Statement") and isinstance(value, dict):
            yield {key: value}
            yield from iter_statements(value)
        elif key in {"Statements"}:
            yield from iter_statements(value)
        elif isinstance(value, (dict, list)) and key not in {"FieldToMatch", "TextTransformations"}:
            yield from iter_statements(value)


def acl_statements(acl: dict[str, Any]) -> list[Any]:
    nodes: list[Any] = [rule.get("Statement") for rule in acl.get("Rules", [])]
    for group in acl.get("PreProcessFirewallManagerRuleGroups", []) + acl.get("PostProcessFirewallManagerRuleGroups", []):
        nodes.append(group.get("FirewallManagerStatement"))
    return nodes


def parse_wafv2_arn(arn: str) -> tuple[str, str, str]:
    """Return (scope, name, id) from arn:aws:wafv2:<region>:<account>:<regional|global>/<type>/<name>/<id>."""
    resource = arn.split(":", 5)[5]
    scope_part, _kind, name, ident = resource.split("/", 3)
    return ("CLOUDFRONT" if scope_part == "global" else "REGIONAL"), name, ident


def _collect_dependencies(call: Call, client: Any, statements: list[Any], scope: str, deps: dict[str, dict[str, Any]]) -> None:
    pending = list(statements)
    while pending:
        node = pending.pop()
        for statement in iter_statements(node):
            (kind, body), = statement.items()
            if kind == "ManagedRuleGroupStatement":
                key = f"{body.get('VendorName')}|{body.get('Name')}|{body.get('Version') or ''}"
                deps["managed"].setdefault(key, {"VendorName": body.get("VendorName"), "Name": body.get("Name"), "Version": body.get("Version")})
                continue
            arn = body.get("ARN") if isinstance(body, dict) else None
            if not arn:
                continue
            if kind == "IPSetReferenceStatement" and arn not in deps["ip_sets"]:
                set_scope, name, ident = parse_wafv2_arn(arn)
                result = call.call(client, "get_ip_set", impact="rules", target=arn, Name=name, Scope=set_scope, Id=ident)
                deps["ip_sets"][arn] = (result or {}).get("IPSet") or {"error": call.last_error}
            elif kind == "RegexPatternSetReferenceStatement" and arn not in deps["regex_sets"]:
                set_scope, name, ident = parse_wafv2_arn(arn)
                result = call.call(client, "get_regex_pattern_set", impact="rules", target=arn, Name=name, Scope=set_scope, Id=ident)
                deps["regex_sets"][arn] = (result or {}).get("RegexPatternSet") or {"error": call.last_error}
            elif kind == "RuleGroupReferenceStatement" and arn not in deps["rule_groups"]:
                result = call.call(client, "get_rule_group", impact="rules", target=arn, ARN=arn)
                group = (result or {}).get("RuleGroup")
                if group:
                    call.unit.redactor.waf_rules(group.get("Rules"))
                    deps["rule_groups"][arn] = group
                    pending.extend(rule.get("Statement") for rule in group.get("Rules", []))
                else:
                    deps["rule_groups"][arn] = {"error": call.last_error}


def _collect_catalogue(call: Call, client: Any, scope: str, managed: dict[str, dict[str, Any]]) -> dict[str, Any]:
    catalogue: dict[str, Any] = {}
    versions_seen: dict[str, Any] = {}
    for key, ref in sorted(managed.items()):
        args = {"VendorName": ref["VendorName"], "Name": ref["Name"], "Scope": scope}
        if ref.get("Version"):
            args["VersionName"] = ref["Version"]
        described = call.call(client, "describe_managed_rule_group", impact="rules", target=key, **args)
        group_key = f"{ref['VendorName']}|{ref['Name']}"
        if group_key not in versions_seen:
            versions_seen[group_key] = _list_versions(call, client, scope, ref, group_key)
        catalogue[key] = {"describe": described, **versions_seen[group_key]}
    return catalogue


def _list_versions(call: Call, client: Any, scope: str, ref: dict[str, Any], target: str) -> dict[str, Any]:
    versions: list[Any] | None = []
    default = None
    marker = None
    for _ in range(MAX_PAGES):
        args = {"VendorName": ref["VendorName"], "Name": ref["Name"], "Scope": scope}
        if marker:
            args["NextMarker"] = marker
        page = call.call(client, "list_available_managed_rule_group_versions", impact="extra", target=target, **args)
        if page is None:
            versions = None
            break
        default = default or page.get("CurrentDefaultVersion")
        versions.extend(page.get("Versions", []))
        marker = page.get("NextMarker")
        if not marker or not page.get("Versions"):
            break
    return {"versions": versions, "default_version": default}


def collect_web_acls(call: Call, scope: str, resource_types: tuple[str, ...]) -> dict[str, Any]:
    client = call.client("wafv2")
    summaries = call.token_loop(
        client, "list_web_acls", "WebACLs", impact="enumeration", token_in="NextMarker", Scope=scope, Limit=100,
    )
    if summaries is None:
        return {"scope": scope, "web_acls": None}
    deps: dict[str, dict[str, Any]] = {"ip_sets": {}, "regex_sets": {}, "rule_groups": {}, "managed": {}}
    web_acls = []
    for summary in summaries:
        arn = summary["ARN"]
        detail = call.call(client, "get_web_acl", impact="rules", target=arn, Name=summary["Name"], Scope=scope, Id=summary["Id"])
        acl = (detail or {}).get("WebACL")
        entry: dict[str, Any] = {"summary": summary, "web_acl": acl, "resources": {}, "resource_errors": {}}
        if acl:
            call.unit.redactor.waf_rules(acl.get("Rules"))
            for group in acl.get("PreProcessFirewallManagerRuleGroups", []) + acl.get("PostProcessFirewallManagerRuleGroups", []):
                call.unit.redactor.waf_statement(group.get("FirewallManagerStatement"))
            _collect_dependencies(call, client, acl_statements(acl), scope, deps)
        logging = call.call(
            client, "get_logging_configuration", impact="rules", target=arn, quiet=frozenset({"not-found"}), ResourceArn=arn,
        )
        if logging is not None:
            entry["logging"] = {"status": "present", "configuration": logging.get("LoggingConfiguration")}
        elif call.last_error == "not-found":
            entry["logging"] = {"status": "absent"}
        else:
            entry["logging"] = {"status": "error", "kind": call.last_error}
        tags = call.token_loop(
            client, "list_tags_for_resource", "TagInfoForResource.TagList", impact="extra", target=arn,
            token_in="NextMarker", ResourceARN=arn,
        )
        entry["tags"] = tags
        for resource_type in resource_types:
            result = call.call(
                client, "list_resources_for_web_acl", impact=TYPE_IMPACT.get(resource_type, "association"), target=f"{arn}|{resource_type}",
                quiet=frozenset({"invalid", "unsupported"}), WebACLArn=arn, ResourceType=resource_type,
            )
            if result is not None:
                entry["resources"][resource_type] = sorted(result.get("ResourceArns", []))
            else:
                entry["resource_errors"][resource_type] = call.last_error
        web_acls.append(entry)
    catalogue = _collect_catalogue(call, client, scope, deps.pop("managed"))
    call.unit.state.setdefault("web_acls", {})[scope] = web_acls
    call.unit.state.setdefault("managed_catalogue", {})[scope] = catalogue
    call.unit.state.setdefault("rule_groups", {})[scope] = deps["rule_groups"]
    return {"scope": scope, "web_acls": web_acls, **deps, "managed_catalogue": catalogue}


def catalogue_key(statement: dict[str, Any]) -> str:
    return f"{statement.get('VendorName')}|{statement.get('Name')}|{statement.get('Version') or ''}"


def managed_rule_labels(described: dict[str, Any] | None) -> dict[str, str]:
    """Map each managed rule name (lowercase) to the fully qualified label it adds.

    The catalogue lists labels separately from rules; AWS names each rule label after the rule with
    a different case (``SizeRestrictions_BODY`` adds ``...:core-rule-set:SizeRestrictions_Body``).
    """
    if not described:
        return {}
    labels = {}
    for label in described.get("AvailableLabels", []) or []:
        name = label.get("Name", "")
        labels.setdefault(name.rsplit(":", 1)[-1].lower(), name)
    return {rule["Name"].lower(): labels[rule["Name"].lower()] for rule in described.get("Rules", []) if rule["Name"].lower() in labels}


def collect_regional(call: Call) -> dict[str, Any]:
    return collect_web_acls(call, "REGIONAL", REGIONAL_RESOURCE_TYPES)


def collect_global(call: Call) -> dict[str, Any]:
    return collect_web_acls(call, "CLOUDFRONT", GLOBAL_RESOURCE_TYPES)
