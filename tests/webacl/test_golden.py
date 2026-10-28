"""A WebACL built from the baseline must not produce findings of low severity or higher."""

from tests import builders as b
from tests.webacl.helpers import by_code, codes, run
from waf_coverage.webacl.pipeline import FINAL, INITIAL


def test_golden_has_no_actionable_findings():
    _, findings = run(b.golden_acl())
    actionable = sorted((f.code, f.rule, f.severity) for f in findings if f.severity != "info")
    assert actionable == []


def test_golden_roles_and_sections():
    analysis, _ = run(b.golden_acl())
    roles = [(u.name, u.role, u.section) for u in analysis.units]
    assert roles[0] == ("block-spoofed-headers", "block-spoofed-headers", INITIAL)
    assert ("block-oversize", "block-oversize", INITIAL) in roles
    assert all(section == FINAL for name, role, section in roles if name.startswith("AWSManagedRules"))
    assert not analysis.out_of_order


def test_golden_sanctioned_allows_are_inventory():
    _, findings = run(b.golden_acl())
    allows = by_code(findings, "BYP-001")
    assert {f.rule for f in allows} == {"waf-allow-list", "allow-static-files"}
    assert all(f.severity == "info" and f.params["sanctioned"] for f in allows)


def test_golden_only_info_codes():
    _, findings = run(b.golden_acl())
    assert codes(findings, "low") == set()
