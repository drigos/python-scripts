"""Statement tree: parsing from WAFv2 JSON, traversal and human-readable descriptions."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterator, Union

from waf_coverage.redact import is_redacted

# RFC 9110 token characters, used to detect header names that can never match.
_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


@dataclass(frozen=True)
class Field:
    kind: str                         # UriPath, QueryString, SingleHeader, SingleQueryArgument, Body, JsonBody, Method, Headers, Cookies...
    name: str | None = None           # lowercase header or argument name
    scope: str | None = None          # MatchScope for Headers, Cookies and JsonBody
    oversize: str | None = None       # OversizeHandling
    invalid_fallback: str | None = None
    match_all: bool = False

    def describe(self) -> str:
        if self.kind in {"SingleHeader", "SingleQueryArgument"}:
            return f"{'header' if self.kind == 'SingleHeader' else 'arg'}:{self.name}"
        if self.kind in {"Headers", "Cookies", "JsonBody"}:
            return f"{self.kind.lower()}[{(self.scope or '').lower()}]"
        return {"UriPath": "path", "QueryString": "query", "Method": "method", "Body": "body", "AllQueryArguments": "args"}.get(self.kind, self.kind)

    @property
    def valid_header_name(self) -> bool:
        return self.kind != "SingleHeader" or bool(self.name and _TOKEN.match(self.name))


@dataclass(frozen=True)
class Leaf:
    kind: str                         # byte regex regex_set size sqli xss ipset geo asn label rate
    field: Field | None = None
    constraint: str | None = None
    value: bytes | None = None        # byte match value; None when redacted
    redacted: str | None = None
    value_length: int | None = None
    pattern: str | None = None
    patterns: tuple[str, ...] | None = None
    transforms: tuple[str, ...] = ()
    comparison: str | None = None
    size: int | None = None
    ref_arn: str | None = None
    ref_name: str | None = None
    addresses: tuple[str, ...] | None = None
    forwarded: tuple[str, str, str] | None = None     # (header, fallback, position)
    countries: tuple[str, ...] = ()
    label_scope: str | None = None
    label_key: str | None = None
    rate: dict[str, Any] | None = None
    scope_down: "Node | None" = None
    unresolved: bool = False

    @property
    def text(self) -> str | None:
        return self.value.decode("utf-8", "replace") if self.value is not None else None


@dataclass(frozen=True)
class And:
    children: tuple["Node", ...]


@dataclass(frozen=True)
class Or:
    children: tuple["Node", ...]


@dataclass(frozen=True)
class Not:
    child: "Node"


Node = Union[Leaf, And, Or, Not]


@dataclass
class Dependencies:
    ip_sets: dict[str, dict[str, Any]] = field(default_factory=dict)
    regex_sets: dict[str, dict[str, Any]] = field(default_factory=dict)
    rule_groups: dict[str, dict[str, Any]] = field(default_factory=dict)
    encoding: str = "base64"          # SearchString encoding: "base64" (CLI and snapshot) or "raw"
    missing: set[str] = field(default_factory=set)


def decode_search_string(value: Any, encoding: str) -> tuple[bytes | None, str | None, int | None]:
    """Return (value, redacted digest, length)."""
    if is_redacted(value):
        return None, value["redacted"], value.get("length")
    if isinstance(value, (bytes, bytearray)):
        return bytes(value), None, len(value)
    text = str(value)
    if encoding == "base64":
        try:
            decoded = base64.b64decode(text, validate=True)
            return decoded, None, len(decoded)
        except (binascii.Error, ValueError):
            pass
    raw = text.encode("utf-8")
    return raw, None, len(raw)


def parse_field(raw: dict[str, Any] | None) -> Field | None:
    if not raw:
        return None
    (kind, body), = raw.items()
    body = body or {}
    name = body.get("Name")
    pattern = body.get("MatchPattern") or {}
    return Field(
        kind=kind,
        name=name.lower() if isinstance(name, str) else None,
        scope=body.get("MatchScope"),
        oversize=body.get("OversizeHandling"),
        invalid_fallback=body.get("InvalidFallbackBehavior"),
        match_all="All" in pattern,
    )


def _transforms(body: dict[str, Any]) -> tuple[str, ...]:
    pre = sorted(body.get("PreParseTextTransformations", []) or [], key=lambda t: t.get("Priority", 0))
    post = sorted(body.get("TextTransformations", []) or [], key=lambda t: t.get("Priority", 0))
    return tuple(t["Type"] for t in pre + post if t.get("Type") and t["Type"] != "NONE")


def _forwarded(config: dict[str, Any] | None) -> tuple[str, str, str] | None:
    if not config:
        return None
    return (str(config.get("HeaderName", "")).lower(), str(config.get("FallbackBehavior", "")), str(config.get("Position", "")))


def parse_statement(raw: dict[str, Any] | None, deps: Dependencies) -> Node | None:
    if not raw:
        return None
    (kind, body), = raw.items()
    if kind == "AndStatement":
        return And(tuple(n for n in (parse_statement(s, deps) for s in body.get("Statements", [])) if n is not None))
    if kind == "OrStatement":
        return Or(tuple(n for n in (parse_statement(s, deps) for s in body.get("Statements", [])) if n is not None))
    if kind == "NotStatement":
        child = parse_statement(body.get("Statement"), deps)
        return Not(child) if child is not None else None
    if kind == "ByteMatchStatement":
        value, redacted, length = decode_search_string(body.get("SearchString", ""), deps.encoding)
        return Leaf("byte", parse_field(body.get("FieldToMatch")), constraint=body.get("PositionalConstraint"),
                    value=value, redacted=redacted, value_length=length, transforms=_transforms(body))
    if kind == "RegexMatchStatement":
        return Leaf("regex", parse_field(body.get("FieldToMatch")), pattern=body.get("RegexString", ""), transforms=_transforms(body))
    if kind == "RegexPatternSetReferenceStatement":
        arn = body.get("ARN", "")
        regex_set = deps.regex_sets.get(arn)
        patterns = tuple(p.get("RegexString", "") for p in (regex_set or {}).get("RegularExpressionList", []) or []) if regex_set and "error" not in regex_set else None
        if patterns is None:
            deps.missing.add(arn)
        return Leaf("regex_set", parse_field(body.get("FieldToMatch")), patterns=patterns, ref_arn=arn,
                    ref_name=(regex_set or {}).get("Name") or arn.split("/")[-2] if "/" in arn else arn,
                    transforms=_transforms(body), unresolved=patterns is None)
    if kind == "SizeConstraintStatement":
        return Leaf("size", parse_field(body.get("FieldToMatch")), comparison=body.get("ComparisonOperator"), size=body.get("Size"),
                    transforms=_transforms(body))
    if kind in {"SqliMatchStatement", "XssMatchStatement"}:
        return Leaf("sqli" if kind.startswith("Sqli") else "xss", parse_field(body.get("FieldToMatch")), transforms=_transforms(body))
    if kind == "IPSetReferenceStatement":
        arn = body.get("ARN", "")
        ip_set = deps.ip_sets.get(arn)
        addresses = tuple(ip_set.get("Addresses", []) or []) if ip_set and "error" not in ip_set else None
        if addresses is None:
            deps.missing.add(arn)
        name = (ip_set or {}).get("Name") if ip_set and "error" not in ip_set else (arn.split("/")[-2] if arn.count("/") >= 3 else arn)
        return Leaf("ipset", ref_arn=arn, ref_name=name, addresses=addresses,
                    forwarded=_forwarded(body.get("IPSetForwardedIPConfig")), unresolved=addresses is None)
    if kind == "GeoMatchStatement":
        return Leaf("geo", countries=tuple(body.get("CountryCodes", []) or []), forwarded=_forwarded(body.get("ForwardedIPConfig")))
    if kind == "AsnMatchStatement":
        return Leaf("asn", countries=tuple(str(a) for a in body.get("AsnList", []) or []), forwarded=_forwarded(body.get("ForwardedIPConfig")))
    if kind == "LabelMatchStatement":
        return Leaf("label", label_scope=body.get("Scope"), label_key=body.get("Key", ""))
    if kind == "RateBasedStatement":
        rate = {
            "limit": body.get("Limit"), "window": body.get("EvaluationWindowSec", 300), "aggregate": body.get("AggregateKeyType"),
            "custom_keys": [next(iter(k)) for k in body.get("CustomKeys", []) or []],
        }
        return Leaf("rate", rate=rate, forwarded=_forwarded(body.get("ForwardedIPConfig")),
                    scope_down=parse_statement(body.get("ScopeDownStatement"), deps))
    return Leaf(kind.removesuffix("Statement").lower(), unresolved=True)


def walk(node: Node | None, polarity: bool = True) -> Iterator[tuple[Leaf, bool]]:
    """Yield (leaf, positive) pairs; positive is False under an odd number of NOTs."""
    if node is None:
        return
    if isinstance(node, Leaf):
        yield node, polarity
        if node.scope_down is not None:
            yield from walk(node.scope_down, polarity)
    elif isinstance(node, (And, Or)):
        for child in node.children:
            yield from walk(child, polarity)
    elif isinstance(node, Not):
        yield from walk(node.child, not polarity)


def leaves(node: Node | None) -> list[Leaf]:
    return [leaf for leaf, _ in walk(node)]


def _quote(text: str, limit: int = 60) -> str:
    text = text if len(text) <= limit else text[: limit - 3] + "..."
    return json.dumps(text, ensure_ascii=False)


def describe(node: Node | None, depth: int = 0) -> str:
    """Compact, deterministic description; redacted values print as <secret len=N>."""
    if node is None:
        return "-"
    if isinstance(node, And):
        return "(" + " AND ".join(describe(c, depth + 1) for c in node.children) + ")" if depth else " AND ".join(describe(c, depth + 1) for c in node.children)
    if isinstance(node, Or):
        return "(" + " OR ".join(describe(c, depth + 1) for c in node.children) + ")"
    if isinstance(node, Not):
        return "NOT " + describe(node.child, depth + 1)
    leaf = node
    transforms = f" [{','.join(leaf.transforms)}]" if leaf.transforms else ""
    if leaf.kind == "byte":
        value = f"<secret len={leaf.value_length}>" if leaf.redacted else _quote(leaf.text or "")
        return f"{leaf.field.describe() if leaf.field else '?'} {leaf.constraint} {value}{transforms}"
    if leaf.kind == "regex":
        return f"{leaf.field.describe() if leaf.field else '?'} ~ {_quote(leaf.pattern or '')}{transforms}"
    if leaf.kind == "regex_set":
        return f"{leaf.field.describe() if leaf.field else '?'} ~ set:{leaf.ref_name}{transforms}"
    if leaf.kind == "size":
        return f"size({leaf.field.describe() if leaf.field else '?'}) {leaf.comparison} {leaf.size}{transforms}"
    if leaf.kind in {"sqli", "xss"}:
        return f"{leaf.kind}({leaf.field.describe() if leaf.field else '?'}){transforms}"
    if leaf.kind == "ipset":
        count = "?" if leaf.addresses is None else str(len(leaf.addresses))
        via = f" via {leaf.forwarded[0]}" if leaf.forwarded else ""
        return f"ip in {leaf.ref_name} ({count} CIDRs){via}"
    if leaf.kind == "geo":
        return f"geo in {','.join(leaf.countries[:6])}{'...' if len(leaf.countries) > 6 else ''}"
    if leaf.kind == "asn":
        return f"asn in {','.join(leaf.countries[:6])}"
    if leaf.kind == "label":
        return f"label{'/ns' if leaf.label_scope == 'NAMESPACE' else ''} {leaf.label_key}"
    if leaf.kind == "rate":
        rate = leaf.rate or {}
        scope = f" WHERE {describe(leaf.scope_down, depth + 1)}" if leaf.scope_down is not None else ""
        return f"rate>{rate.get('limit')}/{rate.get('window')}s by {rate.get('aggregate')}{scope}"
    return leaf.kind


def fingerprint(*parts: Any) -> str:
    canonical = json.dumps(parts, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]
