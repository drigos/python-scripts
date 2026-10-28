from waf_coverage.config import Settings

from tests import builders as b
from tests.webacl.helpers import by_code, codes, run

CRS_CATALOGUE = {
    "AWS|AWSManagedRulesCommonRuleSet|": {"describe": {
        "LabelNamespace": "awswaf:managed:aws:core-rule-set:",
        "Rules": [{"Name": "SizeRestrictions_BODY", "Action": {"Block": {}}}, {"Name": "CrossSiteScripting_BODY", "Action": {"Block": {}}},
                  {"Name": "NoUserAgent_HEADER", "Action": {"Block": {}}}],
        "AvailableLabels": [{"Name": "awswaf:managed:aws:core-rule-set:SizeRestrictions_Body"},
                            {"Name": "awswaf:managed:aws:core-rule-set:CrossSiteScripting_Body"},
                            {"Name": "awswaf:managed:aws:core-rule-set:NoUserAgent_Header"}],
    }},
    "AWS|AWSManagedRulesKnownBadInputsRuleSet|": {"describe": {
        "LabelNamespace": "awswaf:managed:aws:known-bad-inputs:",
        "Rules": [{"Name": "Log4JRCE_HEADER", "Action": {"Block": {}}}],
        "AvailableLabels": [{"Name": "awswaf:managed:aws:known-bad-inputs:Log4JRCE_Header"}],
    }},
}


def test_missing_lists_and_standard_names():
    rules = b.replace_rule(b.golden_rules(), "waf-deny-list", None)
    rules = b.replace_rule(rules, "waf-allow-list", b.rule("waf-allow-list", 3, b.ipset("partners"), "Allow"))
    _, findings = run(b.web_acl(rules))
    assert {"IPL-001", "IPL-004"} <= codes(findings)


def test_bas_ranges_inside_allow_list():
    _, findings = run(b.golden_acl(), settings=Settings(bas_cidrs=("198.51.100.128/25",)))
    assert by_code(findings, "IPL-007")[0].params["ranges"] == ["198.51.100.0/24"]


def test_cdn_domains_shape_and_cloudfront_domain():
    statement = b.not_(b.or_(b.header("host", "www.example.com", "EXACTLY"), b.header("host", "d111111abcdef8.cloudfront.net", "EXACTLY", "LOWERCASE")))
    rules = b.replace_rule(b.golden_rules(), "block-cdn-domains", b.rule("block-cdn-domains", 1, statement))
    _, findings = run(b.web_acl(rules))
    assert by_code(findings, "CDN-002")[0].severity == "medium"
    assert by_code(findings, "CDN-004")[0].params["domain"] == "d111111abcdef8.cloudfront.net"


def test_cdn_domains_missing_on_cloudfront_acl():
    acl = b.web_acl(b.replace_rule(b.golden_rules(), "block-cdn-domains", None), scope="global")
    _, findings = run(acl, resources=[{"arn": "arn:aws:cloudfront::111122223333:distribution/E2EXAMPLE", "type": "CLOUDFRONT", "name": "www.example.com"}])
    assert by_code(findings, "CDN-001")[0].severity == "medium"


def test_static_files_without_method_restriction():
    rules = b.replace_rule(b.golden_rules(), "allow-static-files",
                           b.rule("allow-static-files", 4, b.path("/static/", "STARTS_WITH", "URL_DECODE", "NORMALIZE_PATH"), "Allow"))
    _, findings = run(b.web_acl(rules))
    assert "STA-002" in codes(findings)
    allow = [f for f in by_code(findings, "BYP-001") if f.rule == "allow-static-files"][0]
    assert allow.severity == "critical"


def test_rate_limit_count_and_forwarded_aggregation():
    rules = b.replace_rule(b.golden_rules(), "rate-limit", b.rule("rate-limit", 5, {"RateBasedStatement": {
        "Limit": 300, "AggregateKeyType": "FORWARDED_IP", "ForwardedIPConfig": {"HeaderName": "X-Forwarded-For", "FallbackBehavior": "MATCH"},
    }}, "Count"))
    _, findings = run(b.web_acl(rules))
    assert {"RTL-002", "RTL-003", "HRD-013"} <= codes(findings)


def test_body_coverage_on_alb():
    crs = b.managed("AWSManagedRulesCommonRuleSet", 12, overrides={"SizeRestrictions_BODY": "Count"})
    rules = b.replace_rule(b.golden_rules(), "AWSManagedRulesCommonRuleSet", crs)
    _, findings = run(b.web_acl(rules), catalogue=CRS_CATALOGUE)
    assert {"OVS-003", "MRG-003"} <= codes(findings)
    # A body leg at the ALB inspection limit closes both.
    rules = b.replace_rule(rules, "block-oversize", b.rule("block-oversize", 6, b.or_(
        b.size(b.headers_field(), 8192), b.size(b.cookies_field(), 8192), b.size({"Body": {"OversizeHandling": "MATCH"}}, 8192))))
    _, findings = run(b.web_acl(rules), catalogue=CRS_CATALOGUE)
    assert not {"OVS-003", "OVS-004"} & codes(findings)
    assert not [f for f in by_code(findings, "MRG-003") if f.subject == "SizeRestrictions_BODY"]


def test_body_leg_threshold_differs_from_limit():
    rules = b.replace_rule(b.golden_rules(), "block-oversize", b.rule("block-oversize", 6, b.or_(
        b.size(b.headers_field(), 8192), b.size(b.cookies_field(), 8192), b.size({"Body": {"OversizeHandling": "MATCH"}}, 16384))))
    _, findings = run(b.web_acl(rules))
    assert {"OVS-004", "OVS-005"} <= codes(findings)


def test_cookie_leg_missing():
    rules = b.replace_rule(b.golden_rules(), "block-oversize", b.rule("block-oversize", 6, b.size(b.headers_field(), 8192)))
    _, findings = run(b.web_acl(rules))
    assert "OVS-002" in codes(findings)


def test_managed_groups_missing_count_and_unknown_override():
    rules = b.replace_rule(b.golden_rules(), "AWSManagedRulesSQLiRuleSet", None)
    rules = b.replace_rule(rules, "AWSManagedRulesAmazonIpReputationList", b.managed("AWSManagedRulesAmazonIpReputationList", 10, count=True))
    rules = b.replace_rule(rules, "AWSManagedRulesKnownBadInputsRuleSet",
                           b.managed("AWSManagedRulesKnownBadInputsRuleSet", 13, overrides={"NoUserAgent_HEADER": "Count"}))
    _, findings = run(b.web_acl(rules), catalogue=CRS_CATALOGUE)
    assert by_code(findings, "MRG-001")[0].subject == "AWSManagedRulesSQLiRuleSet"
    assert by_code(findings, "MRG-002")[0].severity == "medium"
    assert by_code(findings, "MRG-005")[0].subject == "NoUserAgent_HEADER"


def test_count_override_restored_by_label_rule():
    crs = b.managed("AWSManagedRulesCommonRuleSet", 12, overrides={"CrossSiteScripting_BODY": "Count"})
    rules = b.replace_rule(b.golden_rules(), "AWSManagedRulesCommonRuleSet", crs)
    rules.append(b.rule("block-xss-outside-editor", 90, b.and_(
        b.label("awswaf:managed:aws:core-rule-set:CrossSiteScripting_Body"),
        b.not_(b.path("/editor/", "STARTS_WITH", "URL_DECODE", "NORMALIZE_PATH")))))
    _, findings = run(b.web_acl(rules), catalogue=CRS_CATALOGUE)
    assert by_code(findings, "MRG-004")[0].subject == "CrossSiteScripting_BODY"
    assert not by_code(findings, "MRG-003")


def test_custom_count_rule_nobody_uses():
    rules = b.replace_rule(b.golden_rules(), "waf-deny-list", b.rule("waf-deny-list", 2, b.or_(b.ipset("waf-deny-list-ipv4"), b.ipset("waf-deny-list-ipv6")), "Count"))
    _, findings = run(b.web_acl(rules))
    assert by_code(findings, "CNT-001")[0].rule == "waf-deny-list"


def test_capacity_and_os_group():
    acl = b.web_acl(b.replace_rule(b.golden_rules(), "AWSManagedRulesLinuxRuleSet", None))
    acl["Capacity"] = 1600
    _, findings = run(acl)
    assert {"MRG-006", "MRG-008"} <= codes(findings)


def test_version_expiry_from_metrics():
    rules = b.replace_rule(b.golden_rules(), "AWSManagedRulesCommonRuleSet", b.managed("AWSManagedRulesCommonRuleSet", 12, version="Version_1.12"))
    metrics = {"enabled": True, "values": {"expiry|AWS|AWSManagedRulesCommonRuleSet|Version_1.12": 5}}
    _, findings = run(b.web_acl(rules), metrics=metrics)
    assert by_code(findings, "MRG-007")[0].severity == "medium"
