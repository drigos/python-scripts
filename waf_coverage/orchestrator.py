"""Collection run: accounts, units, worker pool and the final DNS resolution step."""

from __future__ import annotations

import gc
import socket
import sys
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

import botocore

from waf_coverage import __version__
from waf_coverage.awsclient import GLOBAL_REGION, AccountContext, classify_error
from waf_coverage.profiles import Account
from waf_coverage.redact import Redactor
from waf_coverage.services import GLOBAL_SERVICES, REGIONAL_SERVICES, cloudfront
from waf_coverage.services.base import Call, ServiceSpec, UnitContext
from waf_coverage.snapshot import GLOBAL, Envelope, SnapshotReader, SnapshotWriter, utcnow


@dataclass
class CollectOptions:
    output_dir: Path
    regions: tuple[str, ...] | None = None
    services: set[str] | None = None      # collected file names; None = all
    metrics_days: int = 30
    workers: int = 16
    quiet: bool = False
    args: dict[str, Any] | None = None


def _say(options: CollectOptions, message: str) -> None:
    if not options.quiet:
        print(message, file=sys.stderr, flush=True)


def _prepare_account(account: Account, options: CollectOptions) -> tuple[AccountContext | None, dict[str, Any]]:
    meta: dict[str, Any] = {
        "account_id": account.account_id, "profile": account.profile, "org": account.org, "bu": account.bu,
        "anchor_profile": account.anchor_profile, "status": "ok", "regions": [],
    }
    try:
        ctx = AccountContext(account.profile)
        identity = ctx.client("sts", GLOBAL_REGION).get_caller_identity()
        meta["identity_arn"] = identity["Arn"]
        if account.account_id and identity["Account"] != account.account_id:
            meta.update(status="error", error=f"identity account {identity['Account']} does not match profile account")
            return None, meta
        meta["account_id"] = identity["Account"]
        regions = sorted(r["RegionName"] for r in ctx.client("ec2", GLOBAL_REGION).describe_regions()["Regions"])
    except Exception as exc:  # noqa: BLE001
        info = classify_error(exc)
        meta.update(status=info.kind, error=f"{info.code}: {info.message}")
        return None, meta
    if options.regions:
        regions = [r for r in regions if r in options.regions]
    meta["regions"] = regions
    return ctx, meta


def _skipped(unit: UnitContext, spec: ServiceSpec, status: str, reason: str) -> Envelope:
    return Envelope(
        service=spec.name, account_id=unit.account.account_id, profile=unit.account.profile, region=unit.region,
        status=status, errors=[{"operation": "", "target": "", "impact": "enumeration", "kind": status, "code": reason, "message": ""}] if status != "unsupported" else [],
        data={}, collected_at=utcnow(),
    )


def run_unit(unit: UnitContext, specs: Iterable[ServiceSpec], options: CollectOptions) -> list[Envelope]:
    envelopes = []
    blocked = False
    for spec in specs:
        if spec.resource and options.services is not None and spec.name not in options.services:
            continue
        if blocked:
            envelope = _skipped(unit, spec, "skipped", "denied-scp")
        elif spec.scope == "regional" and spec.endpoint and not spec.probe and (
            (regions := unit.ctx.available_regions(spec.endpoint)) is not None and unit.region not in regions
        ):
            envelope = _skipped(unit, spec, "unsupported", "no-endpoint")
        else:
            call = Call(unit, spec.name)
            try:
                data = spec.collect(call)
            except Exception as exc:  # noqa: BLE001 - a collector bug must not stop the run
                info = classify_error(exc)
                call.errors.append({
                    "operation": "collect", "target": "", "impact": "enumeration", "kind": "exception",
                    "code": info.code, "message": traceback.format_exc(limit=3)[-500:],
                })
                call.enumeration_failed = True
                data = {}
            envelope = call.envelope(data)
            if spec.name == "wafv2" and envelope.status == "denied-scp":
                blocked = True
        if unit.writer is not None:
            unit.writer.write_envelope(envelope)
        envelopes.append(envelope)
    return envelopes


def _collect_unit(unit: UnitContext, specs: Iterable[ServiceSpec], options: CollectOptions) -> list[str]:
    """Run one unit, free its memory and return the names of the services that failed."""
    try:
        return [e.service for e in run_unit(unit, specs, options) if e.status in {"error", "partial"}]
    finally:
        unit.release()
        # boto3 clients are reference cycles: only the garbage collector frees them.
        gc.collect()


def _resolve(name: str) -> dict[str, Any]:
    try:
        canonical, aliases, addresses = socket.gethostbyname_ex(name)
    except OSError as exc:
        return {"error": type(exc).__name__}
    return {"canonical": canonical.lower(), "aliases": sorted(a.lower() for a in aliases), "addresses": sorted(addresses)}


def resolve_origin_dns(snapshot: Path, workers: int) -> dict[str, Any]:
    """Resolve custom origin domains and public load balancer names, to link CloudFront origins to load balancers."""
    reader = SnapshotReader(snapshot)
    names: set[str] = set()
    for account in reader.accounts():
        for region in reader.regions(account["_key"]):
            if region == GLOBAL:
                envelope = reader.envelope(account["_key"], region, "cloudfront")
                if envelope:
                    names |= cloudfront.custom_origin_domains(envelope)
                continue
            for service in ("elbv2", "elb"):
                envelope = reader.envelope(account["_key"], region, service)
                for lb in (envelope.data.get("load_balancers") or []) if envelope else []:
                    if lb.get("Scheme") == "internet-facing" and lb.get("DNSName"):
                        names.add(lb["DNSName"].lower())
    results: dict[str, Any] = {}
    with ThreadPoolExecutor(max_workers=max(4, workers)) as pool:
        futures = {pool.submit(_resolve, name): name for name in sorted(names)}
        for future in as_completed(futures):
            results[futures[future]] = future.result()
    return {"resolved_at": utcnow(), "names": dict(sorted(results.items()))}


def run_collect(accounts: list[Account], options: CollectOptions, warnings: list[str]) -> int:
    writer = SnapshotWriter(options.output_dir)
    redactor = Redactor()
    manifest: dict[str, Any] = {
        "tool_version": __version__, "botocore_version": botocore.__version__, "started_at": utcnow(),
        "status": "running", "args": options.args or {}, "warnings": warnings, "accounts": [],
    }
    writer.write_manifest(manifest)
    _say(options, f"snapshot {writer.path}")
    units: list[tuple[UnitContext, tuple[ServiceSpec, ...]]] = []
    for account in accounts:
        ctx, meta = _prepare_account(account, options)
        if meta["account_id"] and meta["account_id"] != account.account_id:
            account = Account(meta["account_id"], account.profile, account.org, account.bu, account.anchor_profile)
        manifest["accounts"].append(meta)
        if meta["account_id"]:
            writer.write_account(meta["account_id"], account.profile, meta)
        if ctx is None:
            _say(options, f"  {account.profile}: {meta['status']} {meta.get('error', '')}")
            continue
        units.append((UnitContext(account, ctx, GLOBAL, writer, redactor, options.metrics_days), GLOBAL_SERVICES))
        for region in meta["regions"]:
            units.append((UnitContext(account, ctx, region, writer, redactor, options.metrics_days), REGIONAL_SERVICES))
    errors = 0
    done = 0
    try:
        with ThreadPoolExecutor(max_workers=options.workers) as pool:
            futures = {pool.submit(_collect_unit, unit, specs, options): f"{unit.account.profile} {unit.region}" for unit, specs in units}
            for future in as_completed(futures):
                done += 1
                failed = future.result()
                errors += len(failed)
                _say(options, f"[{done}/{len(units)}] {futures[future]}" + (f" issues: {', '.join(failed)}" if failed else ""))
    except KeyboardInterrupt:
        manifest.update(status="aborted", finished_at=utcnow())
        writer.write_manifest(manifest)
        raise
    writer.write_shared("dns", resolve_origin_dns(writer.path, options.workers))
    failed_accounts = [a for a in manifest["accounts"] if a["status"] != "ok"]
    manifest.update(
        status="complete-with-errors" if errors or failed_accounts else "complete",
        finished_at=utcnow(), units=len(units), service_issues=errors,
    )
    writer.write_manifest(manifest)
    writer.finalize()
    _say(options, f"done: {len(units)} units, {errors} service files with errors, {len(failed_accounts)} accounts failed")
    print(writer.path)
    return 2 if errors or failed_accounts else 0
