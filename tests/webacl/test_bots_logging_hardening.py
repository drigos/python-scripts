import copy

from tests import builders as b
from tests.webacl.helpers import by_code, codes, run

BOT_CATALOGUE = {
    "AWS|AWSManagedRulesBotControlRuleSet|": {"describe": {
        "LabelNamespace": "awswaf:managed:aws:bot-control:",
        "Rules": [{"Name": "CategorySearchEngine", "Action": {"Block": {}}}, {"Name": "CategoryScrapingFramework", "Action": {"Block": {}}},
                  {"Name": "SignalNonBrowserUserAgent", "Action": {"Block": {}}}],
        "AvailableLabels": [{"Name": "awswaf:managed:aws:bot-control:bot:verified"},
                            {"Name": "awswaf:managed:aws:bot-control:bot:web_bot_auth:verified"},
                            {"Name": "awswaf:managed:aws:bot-control:bot:category:search_engine"},
                            {"Name": "awswaf:managed:aws:bot-control:signal:non_browser_user_agent"}],
    }},
}
VERIFIED = b.or_(b.label("awswaf:managed:aws:bot-control:bot:verified"), b.label("awswaf:managed:aws:bot-control:bot:web_bot_auth:verified"))
CATEGORY = b.label("awswaf:managed:aws:bot-control:bot:category:search_engine")


def _ordered(rules_before_rate):
    """Golden rules with Bot Control and the given rules inserted before the rate limit."""
    rules = b.golden_rules()
    index = next(i for i, r in enumerate(rules) if r["Name"] == "rate-limit")
    rules[index:index] = [b.managed("AWSManagedRulesBotControlRuleSet", 0)] + rules_before_rate
    for i, r in enumerate(rules):
        r["Priority"] = i
    return b.web_acl(rules)


def test_bot_allow_without_verified_condition():
    _, findings = run(_ordered([b.rule("bot-allow-search", 0, CATEGORY, "Allow")]), catalogue=BOT_CATALOGUE)
    assert by_code(findings, "BOT-001")[0].rule == "bot-allow-search"


def test_bot_allow_with_verified_condition_is_inventory():
    acl = _ordered([b.rule("bot-allow-search", 0, b.and_(CATEGORY, VERIFIED), "Allow")])
    _, findings = run(acl, catalogue=BOT_CATALOGUE)
    assert "BOT-001" not in codes(findings) and "BOT-004" not in codes(findings)
    allow = [f for f in by_code(findings, "BYP-001") if f.rule == "bot-allow-search"][0]
    assert allow.severity == "info"


def test_bot_allow_only_bot_verified():
    acl = _ordered([b.rule("bot-allow-search", 0, b.and_(CATEGORY, b.label("awswaf:managed:aws:bot-control:bot:verified")), "Allow")])
    _, findings = run(acl, catalogue=BOT_CATALOGUE)
    assert "BOT-004" in codes(findings)


def test_bot_allow_on_signal_and_forgeable_status():
    acl = _ordered([
        b.rule("allow-signal", 0, b.label("awswaf:managed:aws:bot-control:signal:non_browser_user_agent"), "Allow"),
        b.rule("allow-wba", 0, b.label("awswaf:managed:aws:bot-control:bot:web_bot_auth:", "NAMESPACE"), "Allow"),
    ])
    _, findings = run(acl, catalogue=BOT_CATALOGUE)
    assert {"BOT-002", "BOT-003"} <= codes(findings)


def test_bot_rule_before_classification_and_override_to_allow():
    rules = b.golden_rules()
    rules.insert(5, b.rule("bot-block-scrapers", 0, b.label("awswaf:managed:aws:bot-control:bot:category:scraping_framework")))
    rules.insert(6, b.managed("AWSManagedRulesBotControlRuleSet", 0, overrides={"CategorySearchEngine": "Allow"}))
    for i, r in enumerate(rules):
        r["Priority"] = i
    _, findings = run(b.web_acl(rules), catalogue=BOT_CATALOGUE)
    assert by_code(findings, "BOT-005")[0].severity == "medium"
    assert by_code(findings, "BOT-006")[0].severity == "critical"


def test_logging_absent_and_filters():
    _, findings = run(b.golden_acl(), logging={"status": "absent"})
    assert by_code(findings, "LOG-001")[0].severity == "high"
    logging = copy.deepcopy(b.GOLDEN_LOGGING)
    logging["configuration"]["LoggingFilter"] = {"DefaultBehavior": "DROP", "Filters": [{"Behavior": "KEEP", "Requirement": "MEETS_ANY", "Conditions": [
        {"LabelNameCondition": {"LabelName": "custom:rule:block-spoofed-headers"}}]}]}
    logging["configuration"]["RedactedFields"] = []
    _, findings = run(b.golden_acl(), logging=logging)
    assert {"LOG-003", "LOG-005", "LOG-008"} <= codes(findings)


def test_logging_destination_patterns():
    from waf_coverage.baseline import Baseline
    from waf_coverage.config import Settings
    from waf_coverage.webacl.checks import CheckContext

    ctx = CheckContext(Baseline(), Settings(), siem_patterns=(r"^arn:aws:firehose:",))
    _, findings = run(b.golden_acl(), ctx=ctx)
    assert "LOG-002" in codes(findings)


def test_hardening_block_rule_without_transformations():
    rules = b.golden_rules()
    rules.insert(7, b.rule("block-admin", 7, b.path("/Admin", "EXACTLY")))
    _, findings = run(b.web_acl(rules))
    found = {f.code for f in findings if f.rule == "block-admin"}
    assert {"HRD-001", "HRD-002", "HRD-003", "HRD-008"} <= found


def test_hardening_wrong_order_and_dead_lowercase():
    rules = b.golden_rules()
    rules.insert(7, b.rule("block-admin", 7, b.path("/Admin", "STARTS_WITH", "NORMALIZE_PATH", "URL_DECODE", "LOWERCASE")))
    _, findings = run(b.web_acl(rules))
    found = {f.code for f in findings if f.rule == "block-admin"}
    assert {"HRD-004", "HRD-005"} <= found


def test_hardening_allow_suffix_match_and_negation_flips_direction():
    rules = b.golden_rules()
    rules.insert(7, b.rule("allow-js", 7, b.path(".js", "ENDS_WITH"), "Allow"))
    rules.insert(8, b.rule("block-outside-api", 8, b.not_(b.path("/api/", "CONTAINS"))))
    _, findings = run(b.web_acl(rules))
    assert [f for f in by_code(findings, "HRD-007") if f.rule == "allow-js"]
    # Under NOT, the inner match works as an exception of a block, i.e. allow direction.
    assert [f for f in by_code(findings, "HRD-007") if f.rule == "block-outside-api"]


def test_hardening_body_and_json():
    rules = b.golden_rules()
    json_field = {"JsonBody": {"MatchPattern": {"All": {}}, "MatchScope": "VALUE", "OversizeHandling": "CONTINUE"}}
    rules.insert(7, b.rule("block-json", 7, {"SqliMatchStatement": {"FieldToMatch": json_field, "TextTransformations": b.transforms()}}))
    rules = b.replace_rule(rules, "block-oversize", b.rule("block-oversize", 6, b.or_(b.size(b.headers_field(), 8192), b.size(b.cookies_field(), 8192))))
    _, findings = run(b.web_acl(rules))
    found = {f.code for f in findings if f.rule == "block-json"}
    assert {"HRD-009", "HRD-010", "HRD-011"} <= found


def test_hardening_secret_in_allow():
    rules = b.golden_rules()
    rules.insert(7, b.rule("allow-key", 7, b.header("x-api-key", "0123456789abcdef0123"), "Allow"))
    _, findings = run(b.web_acl(rules))
    assert [f for f in by_code(findings, "HRD-014") if f.rule == "allow-key"]
