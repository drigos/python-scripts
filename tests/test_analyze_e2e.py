import csv
import json

import pytest

from tests import snapshot_builder as sb
from waf_coverage.cli import main

CONFIG = """
schema_version = 1
[tags]
ignore = "acme:waf-ignore"
owner = "acme:owner"
"""


@pytest.fixture()
def snapshot(tmp_path):
    return sb.write(tmp_path / "snapshots")


@pytest.fixture()
def config(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(CONFIG, encoding="utf-8")
    return path


def analyze(snapshot, config, *extra):
    return main(["--config", str(config), "analyze", "--snapshot", str(snapshot), "--quiet", "--exceptions", str(snapshot / "none.toml"), *extra])


def rows(path):
    with open(path, encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def test_coverage_cells(snapshot, config):
    assert analyze(snapshot, config) == 0
    cells = {r["service"]: r for r in rows(snapshot / "analysis" / "coverage.csv")}
    expected = {
        "cloudfront": ("4", "2"), "elb": ("5", "2"), "apigw": ("4", "1"), "cognito": ("2", "1"), "appsync": ("1", "1"),
        "apprunner": ("1", "0"), "verified_access": ("1", "0"), "amplify": ("2", "1"), "agentcore": ("1", "1"),
    }
    assert {k: (v["eligible"], v["compliant"]) for k, v in cells.items()} == expected


def test_resource_reasons(snapshot, config):
    analyze(snapshot, config)
    by_name = {r["name"]: r for r in rows(snapshot / "analysis" / "resources.csv")}
    assert by_name["acme-public"]["noncompliance_reason"] == "public-cloudfront-origin"
    assert by_name["acme-internal"]["status"] == "compliant"
    assert by_name["acme-internal-2"]["exclusion_reason"] == "internal-scheme"
    assert by_name["acme-nlb"]["exclusion_reason"] == "nlb"
    assert by_name["acme-gwlb"]["exclusion_reason"] == "gwlb"
    assert by_name["acme-classic"]["noncompliance_reason"] == "classic-elb-waf-unsupported"
    assert by_name["chat/prod"]["noncompliance_reason"] == "waf-unsupported-protocol"
    assert by_name["sandbox/dev"]["exclusion_reason"] == "waf-ignore-tag"
    assert by_name["lab.example.com"]["exclusion_reason"] == "waf-ignore-tag"
    assert by_name["static.example.com"]["noncompliance_reason"] == "no-waf"
    assert by_name["old.example.com"]["noncompliance_reason"] == "waf-v1"
    assert by_name["docs"]["noncompliance_reason"] == "waf-association-not-active"


def test_findings_and_views(snapshot, config):
    analyze(snapshot, config)
    found = rows(snapshot / "analysis" / "findings.csv")
    pairs = {(r["code"], r["resource_name"] or r["rule"]) for r in found}
    assert ("ORG-001", "acme-public") in pairs
    assert ("RES-003", "static.example.com") in pairs
    assert ("RES-004", "acme-web") in pairs
    assert ("RES-006", "sandbox/dev") in pairs
    allow = next(r for r in found if r["code"] == "BYP-001" and r["rule"] == "allow-api")
    assert allow["severity"] == "critical" and allow["impact_kind"] == "matched" and allow["impact_requests"] == "1234"
    assert allow["owner"] == "team-web"
    org = next(r for r in found if r["code"] == "ORG-001")
    assert org["severity"] == "critical"
    software = rows(snapshot / "analysis" / "views" / "software.csv")
    assert any(r["webacl"] == "acme-app" and "allow-api: 1.2k matched" in r["traffic"] for r in software)


def test_findings_json_is_deterministic_and_ids_stable(snapshot, config, tmp_path):
    analyze(snapshot, config)
    first = (snapshot / "analysis" / "findings.json").read_text(encoding="utf-8")
    analyze(snapshot, config)
    assert (snapshot / "analysis" / "findings.json").read_text(encoding="utf-8") == first

    def change_rule(data):
        acl = data[("us-east-1", "wafv2")].data["web_acls"][0]["web_acl"]
        target = next(r for r in acl["Rules"] if r["Name"] == "allow-api")
        target["Statement"] = sb.b.path("/api/v2/", "STARTS_WITH")

    other = sb.write(tmp_path / "other", change_rule)
    analyze(other, config)
    before = {f["finding_id"]: f for f in json.loads(first)["findings"] if f["rule"]["path"] == "allow-api" and f["code"] == "BYP-001"}
    after = {f["finding_id"]: f for f in json.loads((other / "analysis" / "findings.json").read_text())["findings"]
             if f["rule"]["path"] == "allow-api" and f["code"] == "BYP-001"}
    assert before.keys() == after.keys()
    (identifier,) = before
    assert before[identifier]["rule"]["fingerprint"] != after[identifier]["rule"]["fingerprint"]


def test_work_items_group_by_webacl_and_approver(snapshot, config):
    analyze(snapshot, config)
    document = json.loads((snapshot / "analysis" / "findings.json").read_text())
    keys = {(w["target"], w["approver"]) for w in document["work_items"]}
    assert ("webacl:REGIONAL:acme-app", "software") in keys
    assert ("webacl:REGIONAL:acme-app", "cybersec") in keys
    ids = {f["finding_id"] for f in document["findings"]}
    assert all(set(w["finding_ids"]) <= ids for w in document["work_items"])


def test_exceptions_accept_expire_and_go_stale(snapshot, config, tmp_path):
    exceptions = tmp_path / "exceptions.toml"
    exceptions.write_text("""
schema_version = 1
[[exception]]
id = "EXC-0001"
webacl = "acme-app"
rule = "allow-api"
checks = ["BYP-001"]
justification = "Partner integration"
ticket = "SEC-1"
expires = 2027-01-01

[[exception]]
id = "EXC-0002"
webacl = "acme-app"
rule = "allow-api"
checks = ["HRD-003"]
justification = "old"
ticket = "SEC-2"
expires = 2026-01-01

[[exception]]
id = "EXC-0003"
account = "111122223333"
webacl = "acme-app"
rule = "allow-api"
checks = ["HRD-002"]
rule_fingerprint = "deadbeefcafe"
justification = "approved before the rule changed"
ticket = "SEC-3"

[[exception]]
id = "EXC-0004"
webacl = "nothing"
checks = ["LOG-*"]
justification = "orphan"
ticket = "SEC-4"
""", encoding="utf-8")
    main(["--config", str(config), "analyze", "--snapshot", str(snapshot), "--quiet", "--exceptions", str(exceptions)])
    document = json.loads((snapshot / "analysis" / "findings.json").read_text())
    statuses = {f["code"]: f["exception"]["status"] for f in document["findings"] if f["rule"]["path"] == "allow-api"}
    assert statuses["BYP-001"] == "accepted"
    assert statuses["HRD-003"] == "expired"
    assert statuses["HRD-002"] == "stale"
    assert statuses["LBL-001"] == "none"
    assert document["orphan_exceptions"] == ["EXC-0004"]
    # Accepted findings leave the work items; expired and stale ones stay open.
    open_ids = {i for w in document["work_items"] for i in w["finding_ids"]}
    by_code = {f["code"]: f["finding_id"] for f in document["findings"] if f["rule"]["path"] == "allow-api"}
    assert by_code["BYP-001"] not in open_ids
    assert by_code["HRD-003"] in open_ids and by_code["HRD-002"] in open_ids


def test_invalid_exceptions_file(snapshot, config, tmp_path):
    exceptions = tmp_path / "bad.toml"
    exceptions.write_text('[[exception]]\nid = "X"\nchecks = ["NOPE-1"]\njustification = "a"\nticket = "b"\n', encoding="utf-8")
    assert main(["--config", str(config), "analyze", "--snapshot", str(snapshot), "--quiet", "--exceptions", str(exceptions)]) == 1


def test_strict_and_fail_on(snapshot, config):
    assert analyze(snapshot, config, "--fail-on", "critical") == 3

    def break_wafv2(data):
        data[("us-east-1", "wafv2")] = sb.envelope("wafv2", "us-east-1", {"scope": "REGIONAL", "web_acls": None}, status="error",
                                                   errors=[{"operation": "list_web_acls", "target": "", "impact": "enumeration", "kind": "denied", "code": "AccessDenied", "message": ""}])

    broken = sb.write(snapshot.parent / "broken", break_wafv2)
    assert analyze(broken, config, "--strict", "--only", "coverage") == 2
    cells = {r["service"]: r for r in rows(broken / "analysis" / "coverage.csv")}
    assert cells["elb"]["complete"] == "False"
