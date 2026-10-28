"""Command line interface: collect | analyze | lint-webacl | catalogue."""

from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path

from waf_coverage.config import DEFAULT_EXCEPTIONS_PATH, ConfigError, load_config
from waf_coverage.model import SERVICES

DEFAULT_OUTPUT = Path("workspace/waf-coverage")
SEVERITIES = ("info", "low", "medium", "high", "critical")


def _csv(value: str) -> tuple[str, ...]:
    return tuple(v.strip() for v in value.split(",") if v.strip())


def _services(value: str) -> tuple[str, ...]:
    items = _csv(value)
    unknown = sorted(set(items) - set(SERVICES))
    if unknown:
        raise argparse.ArgumentTypeError(f"unknown services: {', '.join(unknown)} (known: {', '.join(SERVICES)})")
    return items


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m waf_coverage", description="AWS WAF coverage and WebACL rule analysis.")
    parser.add_argument("--config", type=Path, help="TOML configuration (default: workspace/waf-coverage.toml when present)")
    sub = parser.add_subparsers(dest="command", required=True)

    collect = sub.add_parser("collect", help="collect a raw snapshot from AWS (read-only calls)")
    collect.add_argument("--profiles", type=_csv, help="comma-separated profile globs (overrides [collect].profiles)")
    collect.add_argument("--profile-prefix", help="prefix removed before deriving the BU (overrides config)")
    collect.add_argument("--bu", type=_csv, help="only these BUs")
    collect.add_argument("--org", type=_csv, help="only these organizations")
    collect.add_argument("--regions", type=_csv, help="only these regions (default: every enabled region)")
    collect.add_argument("--services", type=_services, help=f"only these coverage services ({', '.join(SERVICES)})")
    collect.add_argument("--metrics-days", type=int, help="CloudWatch window in days, 0 disables (overrides config)")
    collect.add_argument("--workers", type=int, default=16)
    collect.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    collect.add_argument("--aws-config", type=Path, help="AWS CLI config file (default: AWS_CONFIG_FILE or ~/.aws/config)")
    collect.add_argument("--dry-run", action="store_true", help="list the selected accounts and exit")
    collect.add_argument("--quiet", action="store_true")

    analyze = sub.add_parser("analyze", help="analyze a snapshot offline")
    analyze.add_argument("--snapshot", default="latest", help="snapshot path, or 'latest' under --output-dir")
    analyze.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    analyze.add_argument("--exceptions", type=Path, help=f"documented exceptions (default: {DEFAULT_EXCEPTIONS_PATH} when present)")
    analyze.add_argument("--only", type=_csv, default=("coverage", "findings", "origin"), help="coverage,findings,origin")
    analyze.add_argument("--services", type=_services, help="coverage columns to report")
    analyze.add_argument("--lang", choices=("en", "pt-BR"), default="en")
    analyze.add_argument("--min-severity", choices=SEVERITIES, default="high", help="lowest severity printed in the findings tables")
    analyze.add_argument("--as-of", type=dt.date.fromisoformat, help="date used to evaluate exception expiry (default: snapshot date)")
    analyze.add_argument("--show-empty", action="store_true", help="print coverage columns without eligible resources")
    analyze.add_argument("--debug", action="store_true", help="print the coverage count table")
    analyze.add_argument("--strict", action="store_true", help="exit 2 when any coverage cell is incomplete")
    analyze.add_argument("--fail-on", choices=SEVERITIES, help="exit 3 when an open finding has at least this severity")
    analyze.add_argument("--quiet", action="store_true", help="write files only")

    lint = sub.add_parser("lint-webacl", help="analyze WebACL JSON files (get-web-acl output) without a snapshot")
    lint.add_argument("files", nargs="+", type=Path)
    lint.add_argument("--search-string-encoding", choices=("base64", "raw"), default="base64",
                      help="SearchString encoding in the files (CLI output is base64)")
    lint.add_argument("--resource-type", default="APPLICATION_LOAD_BALANCER", help="resource type assumed for inspection limits")
    lint.add_argument("--lang", choices=("en", "pt-BR"), default="en")
    lint.add_argument("--min-severity", choices=SEVERITIES, default="low")
    lint.add_argument("--format", choices=("table", "json"), default="table")

    catalogue = sub.add_parser("catalogue", help="print the coverage rules and the check catalogue")
    catalogue.add_argument("--markdown", action="store_true")
    catalogue.add_argument("--lang", choices=("en", "pt-BR"), default="en")
    return parser


def _collect(args: argparse.Namespace, config) -> int:
    from waf_coverage.orchestrator import CollectOptions, run_collect
    from waf_coverage.profiles import default_config_path, read_profiles, select_accounts
    from waf_coverage.services import selected_files

    globs = args.profiles or config.collect.profiles
    prefix = args.profile_prefix if args.profile_prefix is not None else config.collect.profile_prefix
    profiles = read_profiles(args.aws_config or default_config_path())
    accounts, warnings = select_accounts(profiles, tuple(globs), prefix)
    if args.bu:
        accounts = [a for a in accounts if a.bu in args.bu]
    if args.org:
        accounts = [a for a in accounts if a.org in args.org]
    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)
    if not accounts:
        print("no profiles selected", file=sys.stderr)
        return 1
    if args.dry_run:
        for account in accounts:
            print(f"{account.org}\t{account.bu}\t{account.profile}\t{account.account_id or '?'}\t{account.anchor_profile}")
        return 0
    options = CollectOptions(
        output_dir=args.output_dir,
        regions=args.regions,
        services=selected_files(set(args.services)) if args.services else None,
        metrics_days=args.metrics_days if args.metrics_days is not None else config.collect.metrics_days,
        workers=args.workers,
        quiet=args.quiet,
        args={k: (list(v) if isinstance(v, tuple) else str(v) if isinstance(v, Path) else v) for k, v in vars(args).items()},
    )
    return run_collect(accounts, options, warnings)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config = load_config(args.config)
    except (ConfigError, OSError) as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 1
    if args.command == "collect":
        return _collect(args, config)
    if args.command == "analyze":
        from waf_coverage.analyze import run_analyze
        return run_analyze(args, config)
    if args.command == "lint-webacl":
        from waf_coverage.analyze import run_lint
        return run_lint(args, config)
    if args.command == "catalogue":
        from waf_coverage.analyze import run_catalogue
        return run_catalogue(args, config)
    return 1
