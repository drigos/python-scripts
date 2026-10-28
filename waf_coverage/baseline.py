"""Default rule pipeline the WebACL analysis compares against.

Sections, in evaluation order: pre-initial (custom, discouraged), initial (flow control), intermediate
(custom), final (managed rule groups), post-final (custom and stack-specific groups). Every value can be
overridden in the ``[baseline]`` section of the configuration file.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields, replace
from typing import Any

# Role -> canonical rank. Ranks below 20 belong to the initial section, 20 and above to the final one.
INITIAL_RANKS = {
    "block-spoofed-headers": 1,
    "block-cdn-domains": 2,
    "waf-deny-list": 3,
    "waf-allow-list": 4,
    "waf-geo-block": 5,
    "allow-static-files": 6,
    "bot-control-classification": 7,
    "bot-control-actions": 8,
    "bot-allow-list": 9,
    "rate-limit": 10,
    "rate-limit-challenge": 11,
    "block-oversize": 12,
}
FINAL_RANKS = {
    "ip-reputation-list": 20,
    "anonymous-ip-list": 21,
    "attack-patterns": 22,
    "attack-patterns-os": 22,
    "admin-protection": 23,
    "atp": 24,
    "acfp": 25,
}
RANKS = {**INITIAL_RANKS, **FINAL_RANKS}

MANDATORY_ROLES = (
    "block-spoofed-headers", "block-cdn-domains", "waf-deny-list", "waf-allow-list", "allow-static-files",
    "rate-limit", "block-oversize", "ip-reputation-list", "anonymous-ip-list", "attack-patterns",
)

MANAGED_ROLES = {
    "AWSManagedRulesAmazonIpReputationList": "ip-reputation-list",
    "AWSManagedRulesAnonymousIpList": "anonymous-ip-list",
    "AWSManagedRulesCommonRuleSet": "attack-patterns",
    "AWSManagedRulesKnownBadInputsRuleSet": "attack-patterns",
    "AWSManagedRulesSQLiRuleSet": "attack-patterns",
    "AWSManagedRulesLinuxRuleSet": "attack-patterns-os",
    "AWSManagedRulesUnixRuleSet": "attack-patterns-os",
    "AWSManagedRulesBotControlRuleSet": "bot-control-classification",
    "AWSManagedRulesAdminProtectionRuleSet": "admin-protection",
    "AWSManagedRulesATPRuleSet": "atp",
    "AWSManagedRulesACFPRuleSet": "acfp",
    "AWSManagedRulesPHPRuleSet": "stack-specific",
    "AWSManagedRulesWordPressRuleSet": "stack-specific",
    "AWSManagedRulesWindowsRuleSet": "stack-specific",
    "AWSManagedRulesAntiDDoSRuleSet": "anti-ddos",
}
MANDATORY_GROUPS = {
    "AWSManagedRulesCommonRuleSet": "high",
    "AWSManagedRulesKnownBadInputsRuleSet": "high",
    "AWSManagedRulesSQLiRuleSet": "high",
    "AWSManagedRulesAmazonIpReputationList": "medium",
    "AWSManagedRulesAnonymousIpList": "medium",
}
ATTACK_GROUPS = frozenset({"AWSManagedRulesCommonRuleSet", "AWSManagedRulesKnownBadInputsRuleSet", "AWSManagedRulesSQLiRuleSet"})
OS_GROUPS = frozenset({"AWSManagedRulesLinuxRuleSet", "AWSManagedRulesUnixRuleSet"})
CRS = "AWSManagedRulesCommonRuleSet"
BOT_CONTROL = "AWSManagedRulesBotControlRuleSet"

# Managed rules that may run in Count without a finding (blocking is optional in the baseline).
OPTIONAL_BLOCK_RULES = frozenset({("AWSManagedRulesAnonymousIpList", "HostingProviderIPList")})

# Fixed inspection limits (bytes) per associated resource type; others default to 16 KB, configurable.
FIXED_BODY_LIMITS = {"APPLICATION_LOAD_BALANCER": 8192, "APPSYNC": 8192}
DEFAULT_BODY_LIMIT = 16384
HEADER_LIMIT = 8192
CRS_BODY_LIMIT = 8192
CRS_COOKIE_LIMIT = 10240
SIZE_KB = {"KB_16": 16384, "KB_32": 32768, "KB_48": 49152, "KB_64": 65536}


@dataclass(frozen=True)
class Baseline:
    trace_header: str = "Allower-Rule"
    reserved_header_prefix: str = "x-amzn-waf-"
    custom_label_prefix: str = "custom:rule:"
    rule_group_label_prefix: str = "customrg:rule:"
    deny_ip_sets: tuple[str, ...] = ("waf-deny-list-ipv4", "waf-deny-list-ipv6")
    allow_ip_sets: tuple[str, ...] = ("waf-allow-list-ipv4", "waf-allow-list-ipv6")
    static_methods: tuple[str, ...] = ("GET", "HEAD")
    static_markers: tuple[str, ...] = (
        "/static/", "/assets/", "/images/", "/img/", "/css/", "/js/", "/fonts/", "/media/", "/public/",
        "favicon.ico", "robots.txt", "manifest.json", "sitemap.xml",
    )
    static_extensions: tuple[str, ...] = (
        ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot",
        ".map", ".webp", ".avif", ".mp4", ".webm", ".txt", ".xml", ".json",
    )
    rate_limit_recommended: int = 300
    wcu_budget: int = 1500
    legacy_aliases: dict[str, str] = field(default_factory=lambda: {
        r"^limit-per-(user|ip)": "rate-limit",
        r"^rate-?limit-": "rate-limit",
        r"^waf-?geo-?match$": "waf-geo-block",
        r"^geo-?block": "waf-geo-block",
        r"^reset-headers$": "legacy-reset-headers",
    })

    @classmethod
    def from_config(cls, overrides: dict[str, Any]) -> "Baseline":
        base = cls()
        known = {f.name for f in fields(cls)}
        unknown = sorted(set(overrides) - known)
        if unknown:
            raise ValueError(f"[baseline] unknown keys: {', '.join(unknown)}")
        values = {k: tuple(v) if isinstance(getattr(base, k), tuple) else v for k, v in overrides.items()}
        return replace(base, **values)
