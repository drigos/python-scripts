"""Removal of secret-bearing values before anything is written to disk.

Values are replaced by an HMAC-SHA256 under a key generated per collection run and never stored, so
values can be compared within one snapshot (for example a CloudFront origin custom header against an
ALB listener condition) but the digest cannot be brute-forced or correlated across runs.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Any

# Header values the analysis needs in clear text (domains and client-declared identifiers).
PUBLIC_HEADERS = frozenset({"host", "user-agent", "origin", "referer", "content-type", "accept"})


def is_redacted(value: Any) -> bool:
    return isinstance(value, dict) and "redacted" in value


class Redactor:
    def __init__(self, key: bytes | None = None) -> None:
        self._key = key if key is not None else os.urandom(32)

    def value(self, raw: Any) -> dict[str, Any]:
        if is_redacted(raw):
            return raw
        data = raw if isinstance(raw, (bytes, bytearray)) else str(raw).encode("utf-8")
        digest = hmac.new(self._key, bytes(data), hashlib.sha256).hexdigest()[:24]
        return {"redacted": f"hmac-sha256:{digest}", "length": len(data)}

    def mapping(self, values: dict[str, Any] | None) -> dict[str, Any] | None:
        if not values:
            return values
        return {k: self.value(v) for k, v in values.items()}

    def waf_statement(self, statement: Any) -> None:
        """Redact SearchString of byte matches on non-public single headers and query arguments, in place."""
        if isinstance(statement, list):
            for item in statement:
                self.waf_statement(item)
            return
        if not isinstance(statement, dict):
            return
        byte_match = statement.get("ByteMatchStatement")
        if isinstance(byte_match, dict):
            field = byte_match.get("FieldToMatch", {})
            header = field.get("SingleHeader", {}).get("Name")
            if (header is not None and header.lower() not in PUBLIC_HEADERS) or "SingleQueryArgument" in field:
                byte_match["SearchString"] = self.value(byte_match.get("SearchString", b""))
        for value in statement.values():
            if isinstance(value, (dict, list)):
                self.waf_statement(value)

    def waf_rules(self, rules: list[dict[str, Any]] | None) -> None:
        for rule in rules or []:
            self.waf_statement(rule.get("Statement"))

    def cloudfront_distribution(self, distribution: dict[str, Any]) -> None:
        for origin in distribution.get("Origins", {}).get("Items", []) or []:
            for header in origin.get("CustomHeaders", {}).get("Items", []) or []:
                header["HeaderValue"] = self.value(header.get("HeaderValue", ""))

    def listener_rule(self, rule: dict[str, Any]) -> None:
        for condition in rule.get("Conditions", []) or []:
            config = condition.get("HttpHeaderConfig")
            if config:
                config["Values"] = [self.value(v) for v in config.get("Values", [])]
                if config.get("RegexValues"):
                    config["RegexValues"] = [self.value(v) for v in config["RegexValues"]]
            query = condition.get("QueryStringConfig")
            if query:
                for pair in query.get("Values", []) or []:
                    if "Value" in pair:
                        pair["Value"] = self.value(pair["Value"])

    def apprunner_service(self, service: dict[str, Any]) -> None:
        source = service.get("SourceConfiguration", {})
        for path in (("ImageRepository", "ImageConfiguration"), ("CodeRepository", "CodeConfiguration", "CodeConfigurationValues")):
            node: Any = source
            for key in path:
                node = node.get(key, {}) if isinstance(node, dict) else {}
            if isinstance(node, dict) and node.get("RuntimeEnvironmentVariables"):
                node["RuntimeEnvironmentVariables"] = self.mapping(node["RuntimeEnvironmentVariables"])

    def amplify_app(self, app: dict[str, Any]) -> None:
        for node in (app, app.get("autoBranchCreationConfig") or {}):
            if node.get("environmentVariables"):
                node["environmentVariables"] = self.mapping(node["environmentVariables"])
            if node.get("basicAuthCredentials"):
                node["basicAuthCredentials"] = self.value(node["basicAuthCredentials"])
