"""Tool configuration.

Organization-specific values (profile selection, tag keys, SIEM destinations) are read from a
TOML file kept outside version control. The code only carries generic defaults.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = Path("workspace/waf-coverage.toml")
DEFAULT_EXCEPTIONS_PATH = Path("workspace/waf-exceptions.toml")
SCHEMA_VERSION = 1


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class CollectConfig:
    profiles: tuple[str, ...] = ("*",)
    profile_prefix: str = ""
    metrics_days: int = 30


@dataclass(frozen=True)
class TagConfig:
    ignore: str = "waf-ignore"
    deprecated_ignore: tuple[str, ...] = ()
    owner: str | None = None
    project: str | None = None
    stack: str | None = None


@dataclass(frozen=True)
class SiemConfig:
    destination_patterns: tuple[str, ...] = ()


@dataclass(frozen=True)
class Settings:
    broad_cidr_v4: int = 8
    broad_cidr_v6: int = 32
    secret_min_len: int = 16
    version_expiry_warn_days: int = 30
    bot_allow_review_days: int = 180
    bas_cidrs: tuple[str, ...] = ()


@dataclass(frozen=True)
class Config:
    collect: CollectConfig = field(default_factory=CollectConfig)
    tags: TagConfig = field(default_factory=TagConfig)
    siem: SiemConfig = field(default_factory=SiemConfig)
    settings: Settings = field(default_factory=Settings)
    baseline: dict[str, Any] = field(default_factory=dict)
    references: dict[str, str] = field(default_factory=dict)
    source: str | None = None


def _build(cls: type, section: str, values: dict[str, Any]) -> Any:
    known = {f.name: f for f in fields(cls)}
    unknown = sorted(set(values) - set(known))
    if unknown:
        raise ConfigError(f"[{section}] unknown keys: {', '.join(unknown)}")
    kwargs = {}
    for name, value in values.items():
        default = getattr(cls(), name)
        if isinstance(default, tuple):
            if not isinstance(value, list):
                raise ConfigError(f"[{section}].{name} must be a list")
            value = tuple(value)
        kwargs[name] = value
    return cls(**kwargs)


def parse_config(data: dict[str, Any], source: str | None = None) -> Config:
    data = dict(data)
    version = data.pop("schema_version", SCHEMA_VERSION)
    if version != SCHEMA_VERSION:
        raise ConfigError(f"unsupported schema_version {version}")
    sections = {"collect": CollectConfig, "tags": TagConfig, "siem": SiemConfig, "settings": Settings}
    unknown = sorted(set(data) - set(sections) - {"baseline", "references"})
    if unknown:
        raise ConfigError(f"unknown sections: {', '.join(unknown)}")
    built = {name: _build(cls, name, data.get(name, {})) for name, cls in sections.items()}
    return Config(
        **built,
        baseline=dict(data.get("baseline", {})),
        references={str(k): str(v) for k, v in data.get("references", {}).items()},
        source=source,
    )


def load_config(path: Path | None) -> Config:
    """Load the configuration; a missing default file yields the generic defaults."""
    if path is None:
        if not DEFAULT_CONFIG_PATH.exists():
            return Config()
        path = DEFAULT_CONFIG_PATH
    with open(path, "rb") as handle:
        return parse_config(tomllib.load(handle), source=str(path))
