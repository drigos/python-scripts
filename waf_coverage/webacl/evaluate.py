"""Three-valued evaluation of statements against synthetic requests.

Only the method and URI path of a probe are known; any other field evaluates to UNKNOWN. Text
transformations outside the supported set also make a leaf UNKNOWN.
"""

from __future__ import annotations

import posixpath
import re
import urllib.parse
from dataclasses import dataclass

from waf_coverage.webacl.statements import And, Leaf, Node, Not

TRUE, FALSE, UNKNOWN = True, False, None
Tri = bool | None


@dataclass(frozen=True)
class Probe:
    method: str
    path: str


def _normalize_path(path: str, windows: bool = False) -> str:
    if windows:
        path = path.replace("\\", "/")
    collapsed = re.sub(r"/{2,}", "/", path)
    normalized = posixpath.normpath(collapsed) if collapsed else collapsed
    if collapsed.endswith("/") and not normalized.endswith("/"):
        normalized += "/"
    return normalized if collapsed.startswith("/") else normalized.lstrip("/")


def apply_transforms(value: str, transforms: tuple[str, ...]) -> str | None:
    for transform in transforms:
        if transform == "LOWERCASE":
            value = value.lower()
        elif transform == "UPPERCASE":
            value = value.upper()
        elif transform in {"URL_DECODE", "URL_DECODE_UNI"}:
            value = urllib.parse.unquote(value)
        elif transform in {"NORMALIZE_PATH", "NORMALIZE_PATH_WIN"}:
            value = _normalize_path(value, windows=transform.endswith("WIN"))
        elif transform == "COMPRESS_WHITE_SPACE":
            value = re.sub(r"\s+", " ", value)
        elif transform in {"REMOVE_NULLS", "REPLACE_NULLS"}:
            value = value.replace("\x00", "" if transform == "REMOVE_NULLS" else " ")
        elif transform == "TRIM":
            value = value.strip()
        else:
            return None
    return value


def _byte(constraint: str, haystack: str, needle: str) -> bool:
    if constraint == "EXACTLY":
        return haystack == needle
    if constraint == "STARTS_WITH":
        return haystack.startswith(needle)
    if constraint == "ENDS_WITH":
        return haystack.endswith(needle)
    if constraint == "CONTAINS":
        return needle in haystack
    if constraint == "CONTAINS_WORD":
        return re.search(r"(^|[^0-9A-Za-z_])" + re.escape(needle) + r"($|[^0-9A-Za-z_])", haystack) is not None
    return False


def _leaf(leaf: Leaf, probe: Probe) -> Tri:
    if leaf.field is None or leaf.field.kind not in {"UriPath", "Method"}:
        return UNKNOWN
    raw = probe.path if leaf.field.kind == "UriPath" else probe.method
    value = apply_transforms(raw, leaf.transforms)
    if value is None:
        return UNKNOWN
    try:
        if leaf.kind == "byte":
            if leaf.value is None:
                return UNKNOWN
            return _byte(leaf.constraint or "", value, leaf.value.decode("utf-8", "replace"))
        if leaf.kind == "regex":
            return re.search(leaf.pattern or "", value) is not None
        if leaf.kind == "regex_set":
            if leaf.patterns is None:
                return UNKNOWN
            return any(re.search(p, value) for p in leaf.patterns)
    except re.error:
        return UNKNOWN
    return UNKNOWN


def evaluate(node: Node | None, probe: Probe) -> Tri:
    if node is None:
        return TRUE
    if isinstance(node, Leaf):
        return _leaf(node, probe)
    if isinstance(node, Not):
        inner = evaluate(node.child, probe)
        return None if inner is None else not inner
    results = [evaluate(c, probe) for c in node.children]
    if isinstance(node, And):
        if any(r is False for r in results):
            return FALSE
        return TRUE if all(r is True for r in results) else UNKNOWN
    if any(r is True for r in results):
        return TRUE
    return FALSE if all(r is False for r in results) else UNKNOWN


CATCH_ALL_PROBES = tuple(
    Probe(method, path)
    for method in ("GET", "POST", "PUT", "DELETE")
    for path in ("/", "/x", "/api/v1/login", "/static/app.js", "/a/b/c?d")
)


def matches_everything(node: Node | None) -> bool:
    return all(evaluate(node, probe) is True for probe in CATCH_ALL_PROBES)


def fires_when_oversize(node: Node | None, components: frozenset[str]) -> Tri:
    """TRUE when the statement certainly matches a request whose component exceeds the inspection limit."""
    if node is None:
        return UNKNOWN
    if isinstance(node, Leaf):
        if node.field is not None and node.field.kind in components and node.field.oversize:
            return {"MATCH": TRUE, "NO_MATCH": FALSE}.get(node.field.oversize, UNKNOWN)
        return UNKNOWN
    if isinstance(node, Not):
        inner = fires_when_oversize(node.child, components)
        return None if inner is None else not inner
    results = [fires_when_oversize(c, components) for c in node.children]
    if isinstance(node, And):
        if any(r is False for r in results):
            return FALSE
        return TRUE if all(r is True for r in results) else UNKNOWN
    if any(r is True for r in results):
        return TRUE
    return FALSE if all(r is False for r in results) else UNKNOWN
