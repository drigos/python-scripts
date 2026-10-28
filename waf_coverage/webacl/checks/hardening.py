"""Text transformation and matching hardening, by direction.

In a blocking condition the attacker wants the condition to be false, so a missing transformation
allows evasion (``/ADMIN``, ``%61dmin``, ``//admin``). In an allow condition the attacker wants it to
be true, so a loose match or an unnormalized path lets a request trigger the allow while the origin
routes it elsewhere (``/static/../api``, ``/api;.js``). A NOT flips the direction of its operand.
"""

from __future__ import annotations

import re

from waf_coverage.findings import Finding
from waf_coverage.webacl.checks import CheckContext, finding
from waf_coverage.webacl.controllability import PUBLIC_HEADERS
from waf_coverage.webacl.evaluate import fires_when_oversize
from waf_coverage.webacl.model import Unit
from waf_coverage.webacl.pipeline import Analysis, skipped_protections
from waf_coverage.webacl.severity import tier
from waf_coverage.webacl.statements import Leaf, Node, describe, walk

DECODE = {"URL_DECODE", "URL_DECODE_UNI"}
NORMALIZE = {"NORMALIZE_PATH", "NORMALIZE_PATH_WIN"}
QUERY_FIELDS = {"QueryString", "SingleQueryArgument", "AllQueryArguments"}
CASE_INSENSITIVE_HEADERS = {"host", "user-agent", "origin", "referer"}
LARGE_FIELDS = {"Body", "JsonBody", "Headers", "Cookies"}


def _index(transforms: tuple[str, ...], names: set[str]) -> int | None:
    return next((i for i, t in enumerate(transforms) if t in names), None)


def _has_letters(text: str) -> bool:
    return re.search(r"[A-Za-z]", text) is not None


def _regex_insensitive(pattern: str) -> bool:
    return pattern.startswith("(?i)") or not _has_letters(re.sub(r"\\.", "", pattern))


def _directions(a: Analysis, unit: Unit) -> list[tuple[Node, str]]:
    """Statements to inspect with their base direction ("block" or "allow")."""
    if unit.kind == "managed":
        return [(unit.statement, "block")] if unit.statement is not None else []
    if unit.statement is None or unit.action is None:
        return []
    if unit.passes:
        return [(unit.statement, "allow")]
    if unit.can_block():
        return [(unit.statement, "block")]
    if unit.counts:
        # A Count rule feeds later rules through its labels, or is a block waiting to be promoted.
        consumers = [u for u in a.after(unit) if any(
            leaf.kind == "label" and any(label == leaf.label_key or label.endswith(":" + (leaf.label_key or "")) for label in unit.labels)
            for leaf in _labels_of(u)
        )]
        if consumers and all(u.passes for u in consumers):
            return [(unit.statement, "allow")]
        return [(unit.statement, "block")]
    return []


def _labels_of(unit: Unit) -> list[Leaf]:
    return [leaf for leaf, _ in walk(unit.statement) if leaf.kind == "label"]


def _oversize_covered(a: Analysis, unit: Unit, component: str) -> bool:
    components = frozenset({"Body", "JsonBody"}) if component in {"Body", "JsonBody"} else frozenset({component})
    return any(
        u.index < unit.index and u.kind != "managed" and u.action is not None and u.action.kind == "BLOCK"
        and fires_when_oversize(u.statement, components) is True
        for u in a.units
    )


def _leaf_findings(a: Analysis, unit: Unit, leaf: Leaf, direction: str) -> list[tuple[str, str]]:
    """(code, reason) pairs for one leaf."""
    found: list[tuple[str, str]] = []
    field = leaf.field
    transforms = leaf.transforms
    decode, normalize = _index(transforms, DECODE), _index(transforms, NORMALIZE)
    lower = "LOWERCASE" in transforms
    text = leaf.text or ""
    if leaf.kind == "byte" and leaf.value is not None:
        if lower and text != text.lower():
            found.append(("HRD-005", "uppercase value under LOWERCASE"))
        if "UPPERCASE" in transforms and text != text.upper():
            found.append(("HRD-005", "lowercase value under UPPERCASE"))
    if leaf.kind in {"ipset", "geo", "asn"} and leaf.forwarded and direction == "block":
        found.append(("HRD-013", f"{leaf.kind} on {leaf.forwarded[0]}"))
    if leaf.kind == "rate" and leaf.forwarded and direction == "block":
        found.append(("HRD-013", f"rate on {leaf.forwarded[0]}"))
    if field is None:
        return found
    is_path = field.kind == "UriPath"
    textual = leaf.kind in {"byte", "regex", "regex_set"}
    if direction == "block":
        if textual and (is_path or field.kind in QUERY_FIELDS) and decode is None:
            found.append(("HRD-002", f"{field.describe()} without URL_DECODE"))
        if textual and is_path and normalize is None:
            found.append(("HRD-003", "path without NORMALIZE_PATH"))
        if textual and is_path and decode is not None and normalize is not None and normalize < decode:
            found.append(("HRD-004", "NORMALIZE_PATH before URL_DECODE"))
        if leaf.kind == "byte" and _has_letters(text) and not lower and (is_path or (field.kind == "SingleHeader" and field.name in CASE_INSENSITIVE_HEADERS)):
            found.append(("HRD-001", f"{field.describe()} without LOWERCASE"))
        if leaf.kind in {"regex", "regex_set"} and not lower and (is_path or field.name in CASE_INSENSITIVE_HEADERS):
            patterns = [leaf.pattern] if leaf.kind == "regex" else list(leaf.patterns or [])
            if any(p and not _regex_insensitive(p) for p in patterns):
                found.append(("HRD-006", "case-sensitive pattern without (?i) or LOWERCASE"))
        if leaf.kind == "byte" and is_path and leaf.constraint == "EXACTLY":
            found.append(("HRD-008", "EXACTLY on path"))
        if leaf.kind == "byte" and field.kind == "SingleHeader" and field.name == "host" and leaf.constraint == "EXACTLY":
            found.append(("HRD-012", "host EXACTLY"))
        if leaf.kind in {"sqli", "xss"}:
            needed = {"HTML_ENTITY_DECODE"} | ({"COMPRESS_WHITE_SPACE"} if leaf.kind == "sqli" else set())
            if decode is None or not (needed & set(transforms)):
                found.append(("HRD-009", f"{leaf.kind} transformations {list(transforms) or ['NONE']}"))
        if field.kind in LARGE_FIELDS and leaf.kind != "size" and field.oversize in {"CONTINUE", "NO_MATCH", None}:
            if not _oversize_covered(a, unit, field.kind):
                found.append(("HRD-010", f"{field.describe()} OversizeHandling {field.oversize or 'CONTINUE'}"))
        if field.kind == "JsonBody" and field.invalid_fallback in {None, "NO_MATCH"}:
            found.append(("HRD-011", f"InvalidFallbackBehavior {field.invalid_fallback or 'unset'}"))
    else:
        if leaf.kind == "byte" and is_path and leaf.constraint in {"CONTAINS", "ENDS_WITH", "CONTAINS_WORD"}:
            found.append(("HRD-007", f"path {leaf.constraint}"))
        if textual and is_path:
            if decode is None:
                found.append(("HRD-002", "path without URL_DECODE"))
            if normalize is None:
                found.append(("HRD-003", "path without NORMALIZE_PATH"))
            elif decode is not None and normalize < decode:
                found.append(("HRD-004", "NORMALIZE_PATH before URL_DECODE"))
        if leaf.kind == "regex" and is_path and not (leaf.pattern or "").startswith(("^", "(?i)^")):
            found.append(("HRD-006", "unanchored pattern in allow"))
        if leaf.kind == "byte" and field.kind in {"SingleHeader", "SingleQueryArgument"} and field.name not in PUBLIC_HEADERS and (
            leaf.redacted or (leaf.value_length or 0) >= a.settings.secret_min_len
        ) and leaf.constraint == "EXACTLY":
            found.append(("HRD-014", f"static value in {field.describe()}"))
    return found


def run(a: Analysis, ctx: CheckContext) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[int, str, str]] = set()
    for unit in a.units:
        for statement, base in _directions(a, unit):
            for leaf, positive in walk(statement):
                direction = base if positive else ("allow" if base == "block" else "block")
                for code, reason in _leaf_findings(a, unit, leaf, direction):
                    subject = describe(leaf)
                    key = (unit.index, code, subject)
                    if key in seen:
                        continue
                    seen.add(key)
                    severity = None
                    if direction == "allow" and code in {"HRD-002", "HRD-003", "HRD-004", "HRD-007"}:
                        severity = "medium" if tier(skipped_protections(a, unit)) == 1 else "low"
                    if code == "HRD-005" and direction == "allow":
                        severity = "low"
                    out.append(finding(a, code, unit, severity=severity, subject=subject,
                                       params={"direction": direction, "reason": reason, "leaf": subject}))
    return out
