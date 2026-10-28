"""Coverage aggregation: resources from a snapshot, their evaluation and the BU x service matrix."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from waf_coverage.association import AssociationIndex
from waf_coverage.model import SERVICES, Evaluation, Resource
from waf_coverage.rules import CoverageContext, evaluate
from waf_coverage.services import COLUMN_SOURCES, NORMALIZERS
from waf_coverage.snapshot import SnapshotReader


@dataclass
class CoverageCell:
    eligible: int = 0
    compliant: int = 0
    unknown: int = 0
    complete: bool = True

    @property
    def pct(self) -> float | None:
        return self.compliant / self.eligible * 100 if self.eligible else None


@dataclass
class CollectionIssue:
    bu: str
    profile: str
    account_id: str
    region: str
    service: str
    status: str
    impact: str
    kind: str
    code: str
    operation: str
    message: str


@dataclass
class CoverageResult:
    resources: list[tuple[Resource, Evaluation]]
    cells: dict[tuple[str, str], CoverageCell]
    issues: list[CollectionIssue] = field(default_factory=list)
    failed_accounts: list[dict[str, Any]] = field(default_factory=list)

    def bus(self) -> list[str]:
        return sorted({bu for bu, _ in self.cells})

    def summary(self, bu: str, columns: list[str]) -> CoverageCell:
        total = CoverageCell()
        for column in columns:
            cell = self.cells.get((bu, column))
            if cell:
                total.eligible += cell.eligible
                total.compliant += cell.compliant
                total.unknown += cell.unknown
                total.complete &= cell.complete
        return total


SERVICE_OF_FILE = {name: column for column, names in COLUMN_SOURCES.items() for name in names}
INCOMPLETE_IMPACTS = {"enumeration", "association"}
NOT_FAILURES = {"denied-scp", "unsupported"}


def load_resources(reader: SnapshotReader, index: AssociationIndex, files: set[str] | None = None) -> tuple[list[Resource], list[CollectionIssue]]:
    resources: list[Resource] = []
    issues: list[CollectionIssue] = []
    for service_file, normalize in NORMALIZERS.items():
        if files is not None and service_file not in files:
            continue
        for account, envelope in reader.iter_envelopes(service_file):
            resources.extend(normalize(envelope, account, index))
            for error in envelope.errors:
                issues.append(CollectionIssue(
                    bu=account.get("bu", ""), profile=account.get("profile", ""), account_id=account.get("account_id", ""),
                    region=envelope.region, service=service_file, status=envelope.status, impact=error.get("impact", ""),
                    kind=error.get("kind", ""), code=error.get("code", ""), operation=error.get("operation", ""), message=error.get("message", ""),
                ))
    for service_file in ("wafv2", "wafv2-lookups", "waf-classic", "network", "metrics"):
        for account, envelope in reader.iter_envelopes(service_file):
            for error in envelope.errors:
                issues.append(CollectionIssue(
                    bu=account.get("bu", ""), profile=account.get("profile", ""), account_id=account.get("account_id", ""),
                    region=envelope.region, service=service_file, status=envelope.status, impact=error.get("impact", ""),
                    kind=error.get("kind", ""), code=error.get("code", ""), operation=error.get("operation", ""), message=error.get("message", ""),
                ))
    resources.sort(key=lambda r: r.key)
    issues.sort(key=lambda i: (i.bu, i.profile, i.region, i.service, i.operation, i.code))
    return resources, issues


def compute(reader: SnapshotReader, ctx: CoverageContext, index: AssociationIndex, files: set[str] | None = None) -> CoverageResult:
    resources, issues = load_resources(reader, index, files)
    evaluated = [(resource, evaluate(resource, ctx)) for resource in resources]
    cells: dict[tuple[str, str], CoverageCell] = {}
    for resource, evaluation in evaluated:
        cell = cells.setdefault((resource.bu, resource.service), CoverageCell())
        if not evaluation.eligible:
            continue
        cell.eligible += 1
        if evaluation.status == "compliant":
            cell.compliant += 1
        elif evaluation.status == "unknown":
            cell.unknown += 1
            cell.complete = False
    for issue in issues:
        # Policy denials and services absent from a region are not read failures.
        if issue.kind in NOT_FAILURES:
            continue
        column = SERVICE_OF_FILE.get(issue.service)
        if column and issue.impact in INCOMPLETE_IMPACTS:
            cells.setdefault((issue.bu, column), CoverageCell()).complete = False
        if issue.service == "wafv2" and issue.impact == "enumeration":
            for column in SERVICES:
                if (issue.bu, column) in cells:
                    cells[(issue.bu, column)].complete = False
    failed = [a for a in reader.manifest.get("accounts", []) if a.get("status") != "ok"]
    for account in failed:
        for column in SERVICES:
            cells.setdefault((account.get("bu", ""), column), CoverageCell()).complete = False
    return CoverageResult(evaluated, cells, issues, failed)
