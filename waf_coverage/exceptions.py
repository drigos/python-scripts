"""Documented exceptions (accepted risks), read from a TOML file kept outside version control."""

from __future__ import annotations

import datetime as dt
import fnmatch
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from waf_coverage import catalogue
from waf_coverage.findings import Finding

REQUIRED = ("id", "checks", "justification", "ticket")
ALLOWED = set(REQUIRED) | {"account", "webacl", "resource", "scope", "rule", "rule_fingerprint", "approved_by", "created", "expires"}


class ExceptionsError(ValueError):
    pass


@dataclass
class DocumentedException:
    id: str
    checks: tuple[str, ...]
    justification: str
    ticket: str
    account: str = "*"
    webacl: str | None = None
    resource: str | None = None
    scope: str | None = None
    rule: str | None = None
    rule_fingerprint: str | None = None
    approved_by: str = ""
    created: dt.date | None = None
    expires: dt.date | None = None
    matches: int = field(default=0, compare=False)

    def covers(self, finding: Finding) -> bool:
        if self.account != "*" and self.account != finding.account_id:
            return False
        if self.scope and self.scope != finding.scope:
            return False
        if self.webacl is not None and self.webacl != finding.webacl:
            return False
        if self.resource is not None and self.resource not in {finding.resource_arn, finding.resource_name}:
            return False
        if self.rule is not None and self.rule != finding.rule:
            # "<group rule>:<managed rule>" targets one rule inside a managed group.
            group, _, inner = self.rule.partition(":")
            if not (inner and group == finding.rule and inner == finding.subject):
                return False
        return any(fnmatch.fnmatchcase(finding.code, pattern) for pattern in self.checks)


def _parse_entry(raw: dict[str, Any]) -> DocumentedException:
    unknown = sorted(set(raw) - ALLOWED)
    if unknown:
        raise ExceptionsError(f"exception {raw.get('id', '?')}: unknown keys {', '.join(unknown)}")
    missing = [k for k in REQUIRED if not raw.get(k)]
    if missing:
        raise ExceptionsError(f"exception {raw.get('id', '?')}: missing {', '.join(missing)}")
    checks = tuple(raw["checks"])
    for pattern in checks:
        if pattern.endswith("*"):
            if not any(code.startswith(pattern[:-1]) for code in catalogue.BY_CODE):
                raise ExceptionsError(f"exception {raw['id']}: pattern {pattern} matches no check")
        elif pattern not in catalogue.BY_CODE:
            raise ExceptionsError(f"exception {raw['id']}: unknown check {pattern}")
    account = str(raw.get("account", "*"))
    if account != "*" and not re.fullmatch(r"\d{12}", account):
        raise ExceptionsError(f"exception {raw['id']}: account must be a 12-digit id or '*'")
    return DocumentedException(
        id=str(raw["id"]), checks=checks, justification=str(raw["justification"]), ticket=str(raw["ticket"]),
        account=account, webacl=raw.get("webacl"), resource=raw.get("resource"), scope=raw.get("scope"),
        rule=raw.get("rule"), rule_fingerprint=raw.get("rule_fingerprint"), approved_by=str(raw.get("approved_by", "")),
        created=raw.get("created"), expires=raw.get("expires"),
    )


def load(path: Path | None) -> list[DocumentedException]:
    if path is None or not path.exists():
        return []
    with open(path, "rb") as handle:
        data = tomllib.load(handle)
    if data.get("schema_version", 1) != 1:
        raise ExceptionsError("unsupported schema_version")
    entries = [_parse_entry(raw) for raw in data.get("exception", [])]
    ids = [e.id for e in entries]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise ExceptionsError(f"duplicate exception ids: {', '.join(duplicates)}")
    return entries


def apply(findings: list[Finding], exceptions: list[DocumentedException], as_of: dt.date) -> list[DocumentedException]:
    """Annotate findings with their exception status; return the orphan exceptions."""
    for item in findings:
        match = next((e for e in exceptions if e.covers(item)), None)
        if match is None:
            item.exception = {"status": "none"}
            continue
        match.matches += 1
        if match.expires is not None and match.expires < as_of:
            status = "expired"
        elif match.rule_fingerprint and item.rule_fingerprint and match.rule_fingerprint != item.rule_fingerprint:
            status = "stale"
        else:
            status = "accepted"
        item.exception = {
            "status": status, "id": match.id, "ticket": match.ticket,
            "expires": match.expires.isoformat() if match.expires else "",
        }
    return [e for e in exceptions if e.matches == 0]
