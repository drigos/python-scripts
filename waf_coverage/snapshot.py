"""Snapshot storage.

A snapshot is an immutable directory of raw API responses written by ``collect`` and read by
``analyze``. Every service file shares one envelope so that "no resources" and "could not read"
stay distinguishable::

    <snapshot>/manifest.json
    <snapshot>/collection-log.tsv
    <snapshot>/raw/<account_id>__<profile>/account.json
    <snapshot>/raw/<account_id>__<profile>/<region|global>/<service>.json
    <snapshot>/raw/_shared/<name>.json
    <snapshot>/SHA256SUMS
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

SCHEMA_VERSION = 1
GLOBAL = "global"
SHARED_DIR = "_shared"
LOG_COLUMNS = (
    "ts", "profile", "account_id", "region", "service", "operation", "target",
    "status", "error_kind", "error_code", "message", "duration_ms",
)


class SnapshotError(RuntimeError):
    pass


def _default(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        return base64.b64encode(bytes(value)).decode("ascii")
    if isinstance(value, (dt.datetime, dt.date)):
        return value.isoformat()
    raise TypeError(f"not JSON serializable: {type(value).__name__}")


def dumps(data: Any, sort_keys: bool = False) -> str:
    return json.dumps(data, indent=1, default=_default, sort_keys=sort_keys, ensure_ascii=False)


def write_json_atomic(path: Path, data: Any, sort_keys: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(dumps(data, sort_keys=sort_keys) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def account_key(account_id: str, profile: str) -> str:
    return f"{account_id}__{profile}"


@dataclass(frozen=True)
class Envelope:
    service: str
    account_id: str
    profile: str
    region: str
    status: str
    errors: list[dict[str, Any]]
    data: dict[str, Any]
    collected_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "service": self.service,
            "account_id": self.account_id,
            "profile": self.profile,
            "region": self.region,
            "collected_at": self.collected_at,
            "status": self.status,
            "errors": self.errors,
            "data": self.data,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Envelope":
        return cls(
            service=raw["service"],
            account_id=raw["account_id"],
            profile=raw["profile"],
            region=raw["region"],
            status=raw["status"],
            errors=list(raw.get("errors", [])),
            data=dict(raw.get("data", {})),
            collected_at=raw.get("collected_at", ""),
        )

    def failed(self, impact: str) -> bool:
        return any(e.get("impact") == impact for e in self.errors) or self.status in {"error", "denied-scp", "skipped"}


class SnapshotWriter:
    def __init__(self, root: Path, snapshot_id: str | None = None) -> None:
        self.snapshot_id = snapshot_id or dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.path = root / self.snapshot_id
        if self.path.exists():
            raise SnapshotError(f"snapshot already exists: {self.path}")
        (self.path / "raw").mkdir(parents=True)
        self._log_lock = threading.Lock()
        self._log = open(self.path / "collection-log.tsv", "w", encoding="utf-8")
        self._log.write("\t".join(LOG_COLUMNS) + "\n")

    def account_dir(self, account_id: str, profile: str) -> Path:
        return self.path / "raw" / account_key(account_id, profile)

    def write_account(self, account_id: str, profile: str, data: dict[str, Any]) -> None:
        write_json_atomic(self.account_dir(account_id, profile) / "account.json", data)

    def write_envelope(self, envelope: Envelope) -> None:
        path = self.account_dir(envelope.account_id, envelope.profile) / envelope.region / f"{envelope.service}.json"
        write_json_atomic(path, envelope.to_dict())

    def write_shared(self, name: str, data: Any) -> None:
        write_json_atomic(self.path / "raw" / SHARED_DIR / f"{name}.json", data)

    def log(self, **row: Any) -> None:
        values = []
        for column in LOG_COLUMNS:
            value = str(row.get(column, ""))
            values.append(value.replace("\t", " ").replace("\n", " "))
        with self._log_lock:
            self._log.write("\t".join(values) + "\n")
            self._log.flush()

    def write_manifest(self, manifest: dict[str, Any]) -> None:
        write_json_atomic(self.path / "manifest.json", {"schema_version": SCHEMA_VERSION, "snapshot_id": self.snapshot_id, **manifest})

    def finalize(self) -> None:
        self._log.close()
        lines = []
        for file in sorted(self.path.rglob("*")):
            if file.is_file() and file.name != "SHA256SUMS" and "analysis" not in file.relative_to(self.path).parts:
                digest = hashlib.sha256(file.read_bytes()).hexdigest()
                lines.append(f"{digest}  {file.relative_to(self.path).as_posix()}")
        (self.path / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")


class SnapshotReader:
    def __init__(self, path: Path) -> None:
        self.path = path
        manifest_path = path / "manifest.json"
        if not manifest_path.exists():
            raise SnapshotError(f"not a snapshot (no manifest.json): {path}")
        self.manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.snapshot_id = self.manifest.get("snapshot_id", path.name)

    def accounts(self) -> list[dict[str, Any]]:
        result = []
        raw = self.path / "raw"
        for directory in sorted(raw.iterdir()) if raw.exists() else []:
            if directory.name == SHARED_DIR or not directory.is_dir():
                continue
            account_file = directory / "account.json"
            if account_file.exists():
                meta = json.loads(account_file.read_text(encoding="utf-8"))
                meta["_key"] = directory.name
                result.append(meta)
        return result

    def envelope(self, key: str, region: str, service: str) -> Envelope | None:
        path = self.path / "raw" / key / region / f"{service}.json"
        if not path.exists():
            return None
        return Envelope.from_dict(json.loads(path.read_text(encoding="utf-8")))

    def regions(self, key: str) -> list[str]:
        directory = self.path / "raw" / key
        return sorted(d.name for d in directory.iterdir() if d.is_dir()) if directory.exists() else []

    def iter_envelopes(self, service: str) -> Iterator[tuple[dict[str, Any], Envelope]]:
        for account in self.accounts():
            for region in self.regions(account["_key"]):
                envelope = self.envelope(account["_key"], region, service)
                if envelope is not None:
                    yield account, envelope

    def shared(self, name: str) -> Any:
        path = self.path / "raw" / SHARED_DIR / f"{name}.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def resolve_snapshot(value: str, base: Path) -> Path:
    if value != "latest":
        return Path(value)
    candidates = sorted(p for p in base.iterdir() if (p / "manifest.json").exists()) if base.exists() else []
    if not candidates:
        raise SnapshotError(f"no snapshot under {base}")
    return candidates[-1]
