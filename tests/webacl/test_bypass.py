from tests import builders as b
from tests.webacl.helpers import by_code, codes, run


def _with(rule, position=7):
    rules = b.golden_rules()
    rules.insert(position, rule)
    return b.web_acl(rules)


def test_path_only_allow_before_managed_groups_is_critical():
    _, findings = run(_with(b.rule("allow-api", 7, b.path("/api/", "STARTS_WITH", "URL_DECODE", "NORMALIZE_PATH"), "Allow")))
    found = by_code(findings, "BYP-001")
    target = [f for f in found if f.rule == "allow-api"]
    assert target and target[0].severity == "critical"
    assert any("AWSManagedRulesCommonRuleSet" in s for s in target[0].skipped)


def test_allow_restricted_to_partner_ips_is_medium():
    statement = b.and_(b.ipset("partners"), b.path("/hooks/", "STARTS_WITH", "URL_DECODE", "NORMALIZE_PATH"))
    _, findings = run(_with(b.rule("allow-partner-hooks", 7, statement, "Allow")))
    target = [f for f in by_code(findings, "BYP-001") if f.rule == "allow-partner-hooks"]
    assert target[0].severity == "medium"
    assert target[0].trigger_class == "source"


def test_allow_after_all_protections_is_not_a_bypass():
    rules = b.golden_rules() + [b.rule("allow-late", 99, b.path("/late/", "STARTS_WITH", "URL_DECODE", "NORMALIZE_PATH"), "Allow")]
    _, findings = run(b.web_acl(rules))
    assert not [f for f in by_code(findings, "BYP-001") if f.rule == "allow-late"]


def test_secret_header_allow_is_high():
    statement = b.header("x-api-key", "0123456789abcdef0123456789abcdef")
    _, findings = run(_with(b.rule("allow-header-key", 7, statement, "Allow")))
    target = [f for f in by_code(findings, "BYP-001") if f.rule == "allow-header-key"]
    assert target[0].severity == "high"
    assert target[0].trigger_class == "secret"


def test_user_agent_allow_is_attacker_controlled():
    _, findings = run(_with(b.rule("allow-ua", 7, b.header("user-agent", "monitor-bot", "CONTAINS", "LOWERCASE"), "Allow")))
    target = [f for f in by_code(findings, "BYP-001") if f.rule == "allow-ua"]
    assert target[0].severity == "critical"


def test_never_matching_allow_is_dead_rule():
    statement = b.and_(b.header("origin: https://example.com", "x"), b.path("/x", "STARTS_WITH"))
    _, findings = run(_with(b.rule("allow-broken", 7, statement, "Allow")))
    assert [f for f in by_code(findings, "BYP-005") if f.rule == "allow-broken"]
    assert not [f for f in by_code(findings, "BYP-001") if f.rule == "allow-broken"]


def test_path_with_question_mark_never_matches():
    _, findings = run(_with(b.rule("allow-query", 7, b.path("/login?next=", "STARTS_WITH"), "Allow")))
    assert [f for f in by_code(findings, "BYP-005") if f.rule == "allow-query"]


def test_broad_ip_set_in_allow_is_attacker():
    _, findings = run(_with(b.rule("allow-everyone", 7, b.ipset("everyone"), "Allow")))
    assert "IPL-005" in codes(findings)
    target = [f for f in by_code(findings, "BYP-001") if f.rule == "allow-everyone"]
    assert target[0].severity == "critical"


def test_forwarded_ip_allow():
    forwarded = {"HeaderName": "X-Forwarded-For", "FallbackBehavior": "MATCH", "Position": "FIRST"}
    _, findings = run(_with(b.rule("allow-xff", 7, b.ipset("partners", forwarded), "Allow")))
    assert "IPL-006" in codes(findings)
    assert [f for f in by_code(findings, "BYP-001") if f.rule == "allow-xff"][0].severity == "critical"


def test_scope_down_on_mandatory_group():
    rules = b.replace_rule(b.golden_rules(), "AWSManagedRulesCommonRuleSet",
                           b.managed("AWSManagedRulesCommonRuleSet", 12, scope_down=b.not_(b.path("/upload", "STARTS_WITH"))))
    _, findings = run(b.web_acl(rules))
    found = by_code(findings, "BYP-003")
    assert found and found[0].severity == "critical"


def test_managed_override_to_allow():
    rules = b.replace_rule(b.golden_rules(), "AWSManagedRulesAnonymousIpList",
                           b.managed("AWSManagedRulesAnonymousIpList", 11, overrides={"AnonymousIPList": "Allow"}))
    _, findings = run(b.web_acl(rules))
    assert by_code(findings, "BYP-002")[0].subject == "AnonymousIPList"


def test_catch_all_allow_makes_rules_unreachable():
    rules = b.golden_rules()
    rules.insert(7, b.rule("allow-all", 7, b.path("/", "STARTS_WITH"), "Allow"))
    _, findings = run(b.web_acl(rules))
    unreachable = by_code(findings, "BYP-004")
    assert unreachable and "AWSManagedRulesCommonRuleSet" in unreachable[0].params["unreachable"]


def test_rule_in_pre_initial_section():
    rules = b.golden_rules()
    rules.insert(0, b.rule("allow-docs", 0, b.path("/docs", "STARTS_WITH", "URL_DECODE", "NORMALIZE_PATH"), "Allow"))
    _, findings = run(b.web_acl(rules))
    assert by_code(findings, "SEC-001")[0].severity == "medium"
    assert by_code(findings, "HDR-002")[0].severity == "medium"


def test_out_of_order_oversize_after_managed_groups():
    rules = b.golden_rules()
    oversize = next(r for r in rules if r["Name"] == "block-oversize")
    oversize["Priority"] = 99
    _, findings = run(b.web_acl(rules))
    target = by_code(findings, "SEC-002")
    assert target and target[0].rule == "block-oversize" and target[0].severity == "medium"
    # Headers stay covered by block-spoofed-headers (OversizeHandling MATCH); cookies are now uncovered.
    assert "OVS-001" not in codes(findings)
    assert "OVS-002" in codes(findings)


def test_legacy_names_are_recognised():
    rules = b.replace_rule(b.golden_rules(), "rate-limit", b.rule("limit-per-user", 5, {"RateBasedStatement": {"Limit": 300, "AggregateKeyType": "IP"}}))
    analysis, findings = run(b.web_acl(rules))
    unit = next(u for u in analysis.units if u.name == "limit-per-user")
    assert unit.role == "rate-limit" and unit.role_source == "legacy"
    assert "SEC-004" in codes(findings)
    assert "RTL-001" not in codes(findings)
