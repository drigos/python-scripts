from tests import builders as b
from tests.webacl.helpers import by_code, codes, run


def test_missing_spoofed_headers_rule():
    _, findings = run(b.web_acl(b.replace_rule(b.golden_rules(), "block-spoofed-headers", None)))
    assert by_code(findings, "HDR-001")[0].severity == "high"


def test_spoofed_headers_without_oversize_match():
    rules = b.replace_rule(b.golden_rules(), "block-spoofed-headers",
                           b.rule("block-spoofed-headers", 0, b.byte(b.headers_field("KEY", "CONTINUE"), "x-amzn-waf-", "STARTS_WITH")))
    _, findings = run(b.web_acl(rules))
    problem = by_code(findings, "HDR-003")[0]
    assert problem.severity == "high" and "oversize-not-match" in problem.params["problems"]


def test_spoofed_headers_found_by_shape_with_other_name():
    rules = b.replace_rule(b.golden_rules(), "block-spoofed-headers",
                           b.rule("strip-reserved", 0, b.byte(b.headers_field("KEY"), "x-amzn-waf-", "STARTS_WITH")))
    analysis, findings = run(b.web_acl(rules))
    assert analysis.units[0].role == "block-spoofed-headers"
    assert "HDR-001" not in codes(findings)
    assert "SEC-004" in codes(findings)


def test_allow_without_trace_header_and_wrong_name():
    rules = b.golden_rules()
    no_header = b.rule("allow-a", 7, b.ipset("partners"), "Allow", insert=False)
    wrong = b.rule("allow-b", 8, b.ipset("partners"), "Allow")
    wrong["Action"]["Allow"]["CustomRequestHandling"]["InsertHeaders"][0]["Name"] = "Allower-Request"
    rules[7:7] = [no_header, wrong]
    _, findings = run(b.web_acl(rules))
    assert {f.rule for f in by_code(findings, "HDR-004")} == {"allow-a", "allow-b"}


def test_trace_header_value_must_be_rule_name():
    rules = b.golden_rules()
    rules.insert(7, b.rule("allow-c", 7, b.ipset("partners"), "Allow", header_value="true"))
    _, findings = run(b.web_acl(rules))
    assert by_code(findings, "HDR-005")[0].params["value"] == "true"


def test_legacy_reset_headers_and_default_action():
    rules = b.golden_rules() + [b.rule("reset-headers", 99, b.path("/", "STARTS_WITH"), "Allow", header_value="false")]
    acl = b.web_acl(rules, default_headers=[{"Name": "Allower-Rule", "Value": "false"}])
    analysis, findings = run(acl)
    assert analysis.units[-1].role == "legacy-reset-headers"
    assert {"HDR-006", "HDR-007"} <= codes(findings)
    assert "BYP-004" not in codes(findings)


def test_labels_missing_and_off_format():
    rules = b.golden_rules()
    rules.insert(7, b.rule("block-x", 7, b.path("/x", "STARTS_WITH", "URL_DECODE", "NORMALIZE_PATH", "LOWERCASE"), labels=[]))
    rules.insert(8, b.rule("block-y", 8, b.path("/y", "STARTS_WITH", "URL_DECODE", "NORMALIZE_PATH", "LOWERCASE"), labels=["custom:block-y"]))
    _, findings = run(b.web_acl(rules))
    assert by_code(findings, "LBL-001")[0].rule == "block-x"
    assert by_code(findings, "LBL-002")[0].rule == "block-y"


def test_label_match_without_emitter():
    rules = b.golden_rules()
    rules.insert(7, b.rule("block-labelled", 7, b.label("custom:rule:does-not-exist")))
    _, findings = run(b.web_acl(rules))
    assert by_code(findings, "LBL-003")[0].severity == "medium"


def test_label_from_earlier_count_rule_is_resolved():
    rules = b.golden_rules()
    rules.insert(7, b.rule("tag-admin", 7, b.path("/admin", "STARTS_WITH", "URL_DECODE", "NORMALIZE_PATH", "LOWERCASE"), "Count"))
    rules.insert(8, b.rule("block-admin", 8, b.and_(b.label("custom:rule:tag-admin"), b.not_(b.ipset("partners")))))
    _, findings = run(b.web_acl(rules))
    assert "LBL-003" not in codes(findings)
    assert "CNT-001" not in codes(findings)
