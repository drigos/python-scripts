"""The project is public: versioned files must not carry organization data.

Fictional values allowed in tests: account IDs 111122223333, 444455556666, 777788889999; IPv4
documentation ranges (RFC 5737) plus 0.0.0.0, 128.0.0.0 and private ranges; IPv6 2001:db8::/32;
example.com/net/org domains. Extra forbidden terms can be listed, one per line, in the untracked file
workspace/denylist.txt.
"""

from __future__ import annotations

import ipaddress
import re
import subprocess
from pathlib import Path

import pytest

from waf_coverage import catalogue

ROOT = Path(__file__).resolve().parent.parent
SCOPE = ("waf_coverage", "tests", "pyproject.toml", "README.md")
ALLOWED_ACCOUNTS = {"111122223333", "444455556666", "777788889999", "248400274283"}
ACCOUNT = re.compile(r"(?<![\d.])\d{12}(?!\d)")
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?(?![\d.])")


def _files() -> list[Path]:
    try:
        listed = subprocess.run(["git", "ls-files", "--others", "--cached", "--exclude-standard", *SCOPE],
                                cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
    except (OSError, subprocess.CalledProcessError):
        listed = [str(p.relative_to(ROOT)) for s in SCOPE for p in (ROOT / s).rglob("*") if p.is_file()]
    return [ROOT / f for f in listed if f.endswith((".py", ".md", ".toml", ".json"))]


def _allowed_ip(text: str) -> bool:
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return True
    documentation = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    return address.is_private or str(address) in {"0.0.0.0", "128.0.0.0"} or any(address in n for n in documentation) or address.is_loopback


def test_no_organization_data_in_versioned_files():
    denylist_file = ROOT / "workspace" / "denylist.txt"
    terms = [t.strip().lower() for t in denylist_file.read_text(encoding="utf-8").splitlines() if t.strip() and not t.startswith("#")] if denylist_file.exists() else []
    problems = []
    for path in _files():
        text = path.read_text(encoding="utf-8", errors="replace")
        lowered = text.lower()
        for account in set(ACCOUNT.findall(text)) - ALLOWED_ACCOUNTS:
            problems.append(f"{path.relative_to(ROOT)}: account-like number {account}")
        for address in set(IPV4.findall(text)):
            if not _allowed_ip(address):
                problems.append(f"{path.relative_to(ROOT)}: IP {address}")
        for term in terms:
            if term in lowered:
                problems.append(f"{path.relative_to(ROOT)}: denylisted term {term!r}")
    assert problems == []


@pytest.mark.parametrize("check", catalogue.CHECKS, ids=lambda c: c.code)
def test_catalogue_entries_are_complete(check):
    assert re.fullmatch(r"[A-Z]{3}-\d{3}", check.code)
    assert check.title_en and check.title_pt and check.fix_en and check.fix_pt
    assert check.severity in {"matrix", "info", "low", "medium", "high", "critical"}
    assert check.impact in {"matched", "would_block", "unmeasurable", "none"}
    assert set(check.approvers) <= {"software", "platform"}
    assert "\N{EM DASH}" not in check.title_pt + check.fix_pt + check.title_en + check.fix_en


def test_catalogue_codes_are_unique():
    codes = [c.code for c in catalogue.CHECKS]
    assert len(codes) == len(set(codes))
