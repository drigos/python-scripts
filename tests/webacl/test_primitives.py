from tests import builders as b
from waf_coverage.config import Settings
from waf_coverage.webacl.controllability import trigger
from waf_coverage.webacl.evaluate import Probe, apply_transforms, evaluate, fires_when_oversize, matches_everything
from waf_coverage.webacl.labels import LabelEnv, key_matches
from waf_coverage.webacl.model import Ctrl
from waf_coverage.webacl.statements import Dependencies, describe, parse_statement

DEPS = Dependencies(ip_sets=dict(b.IP_SETS))


def parse(raw):
    return parse_statement(raw, Dependencies(ip_sets=dict(b.IP_SETS)))


def ctrl(raw, env=None):
    return trigger(parse(raw), env or LabelEnv(), "awswaf:111122223333:webacl:acme-app:", Settings()).ctrl


def test_search_string_base64_and_raw():
    leaf = parse(b.path("/static/"))
    assert leaf.value == b"/static/"
    raw = parse_statement({"ByteMatchStatement": {"SearchString": "/api", "FieldToMatch": {"UriPath": {}}, "TextTransformations": [],
                                                  "PositionalConstraint": "EXACTLY"}}, Dependencies(encoding="raw"))
    assert raw.value == b"/api"


def test_redacted_value_is_described_without_secret():
    leaf = parse({"ByteMatchStatement": {"SearchString": {"redacted": "hmac-sha256:abc", "length": 32},
                                         "FieldToMatch": {"SingleHeader": {"Name": "x-api-key"}}, "TextTransformations": [], "PositionalConstraint": "EXACTLY"}})
    assert leaf.value is None and "<secret len=32>" in describe(leaf)
    assert ctrl({"ByteMatchStatement": {"SearchString": {"redacted": "hmac-sha256:abc", "length": 32},
                                        "FieldToMatch": {"SingleHeader": {"Name": "x-origin-verify"}}, "TextTransformations": [], "PositionalConstraint": "EXACTLY"}}) == Ctrl.SECRET


def test_lattice():
    assert ctrl(b.ipset("partners")) == Ctrl.SOURCE
    assert ctrl(b.and_(b.ipset("partners"), b.path("/x"))) == Ctrl.SOURCE
    assert ctrl(b.or_(b.ipset("partners"), b.path("/x"))) == Ctrl.ATTACKER
    assert ctrl(b.not_(b.ipset("partners"))) == Ctrl.ATTACKER
    assert ctrl(b.ipset("placeholder")) == Ctrl.NEVER
    assert ctrl(b.ipset("everyone")) == Ctrl.ATTACKER
    assert ctrl({"GeoMatchStatement": {"CountryCodes": ["US"]}}) == Ctrl.ATTACKER


def test_labels():
    context = "awswaf:111122223333:webacl:acme-app:"
    assert key_matches("custom:rule:x", "LABEL", context + "custom:rule:x", context)
    assert key_matches("rule:x", "LABEL", context + "custom:rule:x", context)
    assert not key_matches("custom:rule:x", "LABEL", "awswaf:111122223333:webacl:other:custom:rule:x", context)
    assert key_matches("awswaf:managed:aws:bot-control:bot:", "NAMESPACE", "awswaf:managed:aws:bot-control:bot:verified", context)
    env = LabelEnv()
    env.add("awswaf:managed:aws:bot-control:bot:verified", Ctrl.SOURCE, "bot-control")
    env.add("awswaf:managed:aws:bot-control:bot:category:search_engine", Ctrl.ATTACKER, "bot-control")
    assert ctrl(b.label("awswaf:managed:aws:bot-control:bot:verified"), env) == Ctrl.SOURCE
    assert ctrl(b.and_(b.label("awswaf:managed:aws:bot-control:bot:category:search_engine"),
                       b.label("awswaf:managed:aws:bot-control:bot:verified")), env) == Ctrl.SOURCE
    assert ctrl(b.label("custom:rule:missing"), env) == Ctrl.NEVER


def test_transforms_and_probes():
    assert apply_transforms("/static/%2e%2e/api", ("URL_DECODE", "NORMALIZE_PATH")) == "/api"
    assert apply_transforms("//a/./b/", ("NORMALIZE_PATH",)) == "/a/b/"
    assert apply_transforms("/x", ("CMD_LINE",)) is None
    allow_static = parse(b.and_(b.method("GET"), b.path("/static/", "STARTS_WITH", "URL_DECODE", "NORMALIZE_PATH")))
    assert evaluate(allow_static, Probe("GET", "/static/app.js")) is True
    assert evaluate(allow_static, Probe("GET", "/static/%2e%2e/admin")) is False
    assert evaluate(allow_static, Probe("POST", "/static/app.js")) is False
    assert evaluate(parse(b.header("host", "x")), Probe("GET", "/")) is None
    assert matches_everything(parse(b.path("/", "STARTS_WITH")))
    assert not matches_everything(parse(b.path("/api", "STARTS_WITH")))


def test_oversize_evaluation():
    leg = parse(b.or_(b.size(b.headers_field(), 8192), b.size(b.cookies_field(), 8192)))
    assert fires_when_oversize(leg, frozenset({"Headers"})) is True
    scoped = parse(b.and_(b.path("/upload"), b.size(b.headers_field(), 8192)))
    assert fires_when_oversize(scoped, frozenset({"Headers"})) is None
    no_match = parse(b.size(b.headers_field(oversize="NO_MATCH"), 8192))
    assert fires_when_oversize(no_match, frozenset({"Headers"})) is False
