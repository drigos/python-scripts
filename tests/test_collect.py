import datetime as dt
import weakref
from pathlib import Path

import boto3
import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from botocore.stub import Stubber

from waf_coverage.awsclient import AccountContext, classify_error, new_session
from waf_coverage.orchestrator import CollectOptions, _collect_unit, run_unit
from waf_coverage.profiles import Account, read_profiles, select_accounts
from waf_coverage.redact import Redactor
from waf_coverage.services import REGIONAL_SERVICES
from waf_coverage.services.base import Call, ServiceSpec, UnitContext
from waf_coverage.services import elb, metrics, wafv2

AWS_CONFIG = """
[profile ro-acme-mgm]
sso_session = acme
sso_account_id = 111122223333
sso_role_name = ReadOnly

[profile ro-acme-prod-web]
role_arn = arn:aws:iam::444455556666:role/audit
source_profile = ro-acme-mgm

[profile ro-acme-dup]
role_arn = arn:aws:iam::444455556666:role/audit
source_profile = ro-acme-mgm

[profile ro-beta]
role_arn = arn:aws:iam::777788889999:role/audit
source_profile = ro-acme-mgm

[profile personal]
region = us-east-1

[profile gamma-dev]
sso_session = other-sso
sso_account_id = 777788889999
sso_role_name = Admin
"""


def test_profiles(tmp_path):
    path = tmp_path / "config"
    path.write_text(AWS_CONFIG, encoding="utf-8")
    accounts, warnings = select_accounts(read_profiles(path), ("ro-*",), "ro-")
    assert [(a.profile, a.account_id, a.org, a.bu) for a in accounts] == [
        ("ro-acme-dup", "444455556666", "acme", "acme"),
        ("ro-acme-mgm", "111122223333", "acme", "acme"),
        ("ro-beta", "777788889999", "acme", "beta"),
    ]
    assert warnings and "ro-acme-prod-web" in warnings[0]
    # A direct SSO profile takes its organization from the SSO session name.
    (gamma,), _ = select_accounts(read_profiles(path), ("gamma-*",), "ro-")
    assert (gamma.org, gamma.bu) == ("other", "gamma")


def _client_error(code, message=""):
    return ClientError({"Error": {"Code": code, "Message": message}}, "Op")


def test_classify_error():
    assert classify_error(_client_error("AccessDeniedException")).kind == "denied"
    assert classify_error(_client_error("AccessDenied", "explicit deny in a service control policy")).kind == "denied-scp"
    assert classify_error(_client_error("ExpiredToken")).kind == "auth"
    assert classify_error(_client_error("WAFNonexistentItemException")).kind == "not-found"
    assert classify_error(_client_error("WAFInvalidParameterException")).kind == "invalid"
    assert classify_error(EndpointConnectionError(endpoint_url="https://x")).kind == "unsupported"


def test_redactor_keeps_comparable_digests():
    redactor = Redactor(key=b"k" * 32)
    distribution = {"Origins": {"Items": [{"CustomHeaders": {"Items": [{"HeaderName": "X-Origin-Verify", "HeaderValue": "s3cr3t"}]}}]}}
    rule = {"Conditions": [{"Field": "http-header", "HttpHeaderConfig": {"HttpHeaderName": "X-Origin-Verify", "Values": ["s3cr3t"]}}]}
    redactor.cloudfront_distribution(distribution)
    redactor.listener_rule(rule)
    header = distribution["Origins"]["Items"][0]["CustomHeaders"]["Items"][0]["HeaderValue"]
    assert header == rule["Conditions"][0]["HttpHeaderConfig"]["Values"][0]
    assert "s3cr3t" not in str(header) and header["length"] == 6
    statement = {"ByteMatchStatement": {"SearchString": b"secret-value", "FieldToMatch": {"SingleHeader": {"Name": "x-api-key"}}}}
    host = {"ByteMatchStatement": {"SearchString": b"example.com", "FieldToMatch": {"SingleHeader": {"Name": "Host"}}}}
    redactor.waf_statement({"OrStatement": {"Statements": [statement, host]}})
    assert "redacted" in statement["ByteMatchStatement"]["SearchString"]
    assert host["ByteMatchStatement"]["SearchString"] == b"example.com"


class FakeContext:
    def __init__(self, clients):
        self.clients = clients

    def client(self, service, region, probe=False):
        return self.clients[service]

    def available_regions(self, service):
        return None


def _unit(clients, region="us-east-1"):
    account = Account("111122223333", "ro-acme-prod", "acme", "acme", "ro-acme-mgm")
    return UnitContext(account, FakeContext(clients), region, None, Redactor(key=b"k" * 32), metrics_days=30)


def test_elbv2_collector_with_partial_failures():
    client = boto3.client("elbv2", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x")
    lb = {"LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/web/1", "LoadBalancerName": "web",
          "Type": "application", "Scheme": "internet-facing", "SecurityGroups": ["sg-1"]}
    with Stubber(client) as stub:
        stub.add_response("describe_load_balancers", {"LoadBalancers": [lb]})
        stub.add_client_error("describe_tags", "AccessDenied")
        stub.add_response("describe_load_balancer_attributes", {"Attributes": [{"Key": "waf.fail_open.enabled", "Value": "false"}]})
        stub.add_response("describe_listeners", {"Listeners": [{"ListenerArn": "arn:listener", "Port": 443, "Protocol": "HTTPS"}]})
        stub.add_response("describe_rules", {"Rules": [{"RuleArn": "arn:rule", "IsDefault": True, "Conditions": [], "Actions": []}]})
        unit = _unit({"elbv2": client})
        call = Call(unit, "elbv2")
        data = elb.collect_v2(call)
    assert data["tags"][lb["LoadBalancerArn"]] is None
    assert call.status() == "partial"
    assert call.errors[0]["impact"] == "ignore-tags"
    assert unit.state["security_group_ids"] == {"sg-1"}


def test_enumeration_denied_marks_error():
    client = boto3.client("elbv2", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x")
    with Stubber(client) as stub:
        stub.add_client_error("describe_load_balancers", "AccessDenied")
        call = Call(_unit({"elbv2": client}), "elbv2")
        data = elb.collect_v2(call)
    assert data == {"load_balancers": None}
    assert call.status() == "error"


def test_scp_denial_skips_the_rest_of_the_region():
    def denied(call):
        call.call(_Raiser(_client_error("AccessDenied", "with an explicit deny in a service control policy")), "list_web_acls", impact="enumeration")
        return {}

    specs = (ServiceSpec("wafv2", "regional", denied), ServiceSpec("elbv2", "regional", lambda c: {"load_balancers": []}, resource=True))
    envelopes = run_unit(_unit({}), specs, CollectOptions(output_dir=Path(".")))
    assert [e.status for e in envelopes] == ["denied-scp", "skipped"]


def test_unit_frees_its_clients_and_state(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "x")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "x")
    ctx = AccountContext("acme", session_factory=lambda profile_name: boto3.Session())
    regional, other = _unit({}), _unit({}, region="global")
    regional.ctx = other.ctx = ctx
    refs = []

    def collect(call):
        client = call.client("wafv2")
        assert call.client("wafv2") is client
        refs.append(weakref.ref(client))
        call.unit.state["web_acls"] = ["acme"]
        call.call(_Raiser(_client_error("AccessDenied")), "list_web_acls", impact="enumeration")
        return {}

    # Both units use us-east-1 at the same time: releasing one must not close the client of the other.
    kept = other.client("wafv2")
    assert _collect_unit(regional, (ServiceSpec("wafv2", "regional", collect),), CollectOptions(output_dir=Path("."))) == ["wafv2"]
    assert refs[0]() is None
    assert not regional.clients and not regional.state
    assert other.client("wafv2") is kept


def test_sessions_share_the_service_models(tmp_path, monkeypatch):
    path = tmp_path / "config"
    path.write_text(AWS_CONFIG, encoding="utf-8")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(path))
    first, second = new_session("ro-acme-mgm"), new_session("ro-beta")
    assert (first.profile_name, second.profile_name) == ("ro-acme-mgm", "ro-beta")
    assert first._session.get_component("data_loader") is second._session.get_component("data_loader")


class _Raiser:
    def __init__(self, exc):
        self.exc = exc

    def __getattr__(self, name):
        def raise_(**kwargs):
            raise self.exc
        return raise_


def test_wafv2_logging_absent_is_not_an_error():
    client = boto3.client("wafv2", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x")
    acl_arn = "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/acme/abc"
    with Stubber(client) as stub:
        stub.add_response("list_web_acls", {"WebACLs": [{"Name": "acme", "Id": "abc", "ARN": acl_arn}]})
        stub.add_response("get_web_acl", {"WebACL": {"Name": "acme", "Id": "abc", "ARN": acl_arn, "DefaultAction": {"Allow": {}},
                                                     "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "acme"}, "Rules": []}})
        stub.add_client_error("get_logging_configuration", "WAFNonexistentItemException")
        stub.add_response("list_tags_for_resource", {"TagInfoForResource": {"ResourceARN": acl_arn, "TagList": [{"Key": "team", "Value": "web"}]}})
        for _ in wafv2.REGIONAL_RESOURCE_TYPES:
            stub.add_response("list_resources_for_web_acl", {"ResourceArns": []})
        call = Call(_unit({"wafv2": client}), "wafv2")
        data = wafv2.collect_regional(call)
    assert data["web_acls"][0]["logging"] == {"status": "absent"}
    assert call.status() == "ok"


def test_metric_queries_and_window():
    start, end = metrics.window(30, dt.date(2026, 10, 23))
    assert (end - start).days == 30 and end.hour == 0
    acl = {"Name": "acme", "ARN": "arn:acl", "LabelNamespace": "awswaf:111122223333:webacl:acme:", "VisibilityConfig": {"MetricName": "acme"},
           "Rules": [{"Name": "tag-x", "Action": {"Count": {}}, "RuleLabels": [{"Name": "custom:rule:tag-x"}], "VisibilityConfig": {"MetricName": "tag-x"}, "Statement": {}}]}
    queries = metrics.build_queries([{"web_acl": acl}], {}, {}, "us-east-1")
    keys = {q[0] for q in queries}
    assert metrics.rule_key("arn:acl", "tag-x", "CountedRequests") in keys
    label = [q for q in queries if q[0].startswith("label|")][0]
    assert label[2]["LabelNamespace"] == "awswaf:111122223333:webacl:acme:custom:rule" and label[2]["LabelName"] == "tag-x"


def test_metric_queries_use_webacl_name_and_rule_metric_name():
    # CloudWatch keys WebACL on the WebACL name and Rule on the rule's VisibilityConfig.MetricName.
    acl = {"Name": "acme", "ARN": "arn:acl", "LabelNamespace": "awswaf:111122223333:webacl:acme:", "VisibilityConfig": {"MetricName": "template-metric"},
           "Rules": [{"Name": "tag-x", "Action": {"Count": {}}, "RuleLabels": [{"Name": "custom:rule:tag-x"}], "VisibilityConfig": {"MetricName": "tag-x-metric"}, "Statement": {}}]}
    queries = metrics.build_queries([{"web_acl": acl}], {}, {}, "us-east-1")
    assert {q[2]["WebACL"] for q in queries} == {"acme"}
    rule = {q[0]: q[2] for q in queries}[metrics.rule_key("arn:acl", "tag-x-metric", "CountedRequests")]
    assert rule == {"WebACL": "acme", "Rule": "tag-x-metric", "Region": "us-east-1"}


def test_metric_queries_include_managed_rules_in_count_by_default():
    namespace = "awswaf:managed:aws:example-list"
    described = {
        "Rules": [{"Name": "DefaultCount", "Action": {"Count": {}}}, {"Name": "DefaultCountToBlock", "Action": {"Count": {}}},
                  {"Name": "DefaultBlock", "Action": {"Block": {}}}, {"Name": "BlockToCount", "Action": {"Block": {}}}],
        "AvailableLabels": [{"Name": f"{namespace}:{n}"} for n in ("DefaultCount", "DefaultCountToBlock", "DefaultBlock", "BlockToCount")],
    }
    managed = {"VendorName": "AWS", "Name": "ExampleList", "RuleActionOverrides": [
        {"Name": "DefaultCountToBlock", "ActionToUse": {"Block": {}}}, {"Name": "BlockToCount", "ActionToUse": {"Count": {}}}]}
    rule = {"Name": "ExampleList", "OverrideAction": {"None": {}}, "VisibilityConfig": {"MetricName": "ExampleList"},
            "Statement": {"ManagedRuleGroupStatement": managed}}
    acl = {"Name": "acme", "ARN": "arn:acl", "VisibilityConfig": {"MetricName": "acme"}, "Rules": [rule]}
    catalogue = {wafv2.catalogue_key(managed): {"describe": described}}

    def labels(acl: dict) -> set[str]:
        return {q[2]["LabelName"] for q in metrics.build_queries([{"web_acl": acl}], catalogue, {}, None) if q[0].startswith("label|")}

    assert labels(acl) == {"DefaultCount", "BlockToCount"}
    rule["OverrideAction"] = {"Count": {}}
    assert labels(acl) == {"DefaultCount", "DefaultCountToBlock", "DefaultBlock", "BlockToCount"}


def test_registry_order():
    names = [s.name for s in REGIONAL_SERVICES]
    assert names.index("wafv2") < names.index("elbv2") < names.index("wafv2-lookups") < names.index("network") < names.index("metrics")


@pytest.mark.parametrize("arn,expected", [
    ("arn:aws:wafv2:us-east-1:111122223333:regional/ipset/name/id", ("REGIONAL", "name", "id")),
    ("arn:aws:wafv2:us-east-1:111122223333:global/ipset/name/id", ("CLOUDFRONT", "name", "id")),
])
def test_parse_wafv2_arn(arn, expected):
    assert wafv2.parse_wafv2_arn(arn) == expected
