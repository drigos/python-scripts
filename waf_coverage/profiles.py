"""AWS CLI profile discovery.

Accounts are read from the AWS CLI config file. The business unit (BU) is the first dash-separated
segment of the profile name after an optional prefix is removed. The organization comes from the
profile that anchors the credential chain (the last ``source_profile``): the first segment of its
``sso_session`` when it has one, otherwise the first segment of its name.
"""

from __future__ import annotations

import configparser
import fnmatch
import os
import re
from dataclasses import dataclass
from pathlib import Path

_ACCOUNT_IN_ARN = re.compile(r"^arn:aws[\w-]*:iam::(\d{12}):")


@dataclass(frozen=True, order=True)
class Account:
    account_id: str
    profile: str
    org: str
    bu: str
    anchor_profile: str


def default_config_path() -> Path:
    return Path(os.environ.get("AWS_CONFIG_FILE", "~/.aws/config")).expanduser()


def read_profiles(path: Path) -> dict[str, dict[str, str]]:
    parser = configparser.ConfigParser(interpolation=None)
    parser.read(path)
    profiles: dict[str, dict[str, str]] = {}
    for section in parser.sections():
        if section.startswith("profile "):
            name = section.removeprefix("profile ").strip()
        elif section == "default":
            name = "default"
        else:
            continue
        profiles[name] = dict(parser.items(section))
    return profiles


def derive_segment(profile: str, prefix: str) -> str:
    return profile.removeprefix(prefix).split("-")[0]


def anchor_of(profile: str, profiles: dict[str, dict[str, str]]) -> str:
    seen = {profile}
    current = profile
    while True:
        source = profiles.get(current, {}).get("source_profile")
        if not source or source in seen or source not in profiles:
            return current
        seen.add(source)
        current = source


def account_id_of(options: dict[str, str]) -> str:
    match = _ACCOUNT_IN_ARN.match(options.get("role_arn", ""))
    if match:
        return match.group(1)
    return options.get("sso_account_id", "")


def select_accounts(
    profiles: dict[str, dict[str, str]], globs: tuple[str, ...], prefix: str
) -> tuple[list[Account], list[str]]:
    """Return the selected accounts (one per account ID) and warnings about skipped profiles."""
    selected = sorted(name for name in profiles if any(fnmatch.fnmatchcase(name, g) for g in globs))
    accounts: list[Account] = []
    warnings: list[str] = []
    seen: dict[str, str] = {}
    for name in selected:
        account_id = account_id_of(profiles[name])
        if account_id and account_id in seen:
            warnings.append(f"profile {name} skipped: account {account_id} already selected via {seen[account_id]}")
            continue
        if account_id:
            seen[account_id] = name
        anchor = anchor_of(name, profiles)
        session = profiles.get(anchor, {}).get("sso_session")
        accounts.append(
            Account(
                account_id=account_id,
                profile=name,
                org=derive_segment(session, "") if session else derive_segment(anchor, prefix),
                bu=derive_segment(name, prefix),
                anchor_profile=anchor,
            )
        )
    return accounts, warnings
