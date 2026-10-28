"""CloudFront origin relationships across the whole snapshot.

A load balancer is linked to CloudFront when a distribution origin reaches it: through a VPC origin
(``OriginEndpointArn``), or through a custom origin whose domain name, CNAME chain or resolved
addresses match the load balancer DNS name. The distribution and the load balancer may live in
different accounts, so the index is built over every account in the snapshot.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from waf_coverage.services.network import CLOUDFRONT_VPC_ORIGINS_SG
from waf_coverage.snapshot import GLOBAL, SnapshotReader

_EXECUTE_API = re.compile(r"^([a-z0-9]{10})\.execute-api\.([a-z0-9-]+)\.amazonaws\.com$")
_REGIONAL_DOMAIN = re.compile(r"^d-[a-z0-9]+\.execute-api\.[a-z0-9-]+\.amazonaws\.com$")
_LAMBDA_URL = re.compile(r"\.lambda-url\.[a-z0-9-]+\.on\.aws$")
_S3_WEBSITE = re.compile(r"\.s3-website[.-][a-z0-9-]+\.amazonaws\.com$")
_ELB = re.compile(r"\.elb\.amazonaws\.com$")
TLS_ORDER = {"SSLv3": 0, "TLSv1": 1, "TLSv1.1": 2, "TLSv1.2": 3, "TLSv1.3": 4}


def _norm_dns(name: str) -> str:
    name = (name or "").lower().rstrip(".")
    return name.removeprefix("dualstack.")


@dataclass
class OriginLink:
    distribution_id: str
    distribution_arn: str
    distribution_account: str
    distribution_enabled: bool
    distribution_webacl: str | None
    origin_id: str
    origin_domain: str
    method: str                       # vpc-origin | dns-name | cname | address
    header_hashes: dict[str, str] = field(default_factory=dict)   # lowercase header -> redacted digest
    vpc_origin: dict[str, Any] | None = None


@dataclass
class AlbOrigin:
    situation: str                    # direct | public-origin | vpc-origin
    links: list[OriginLink] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)              # vpc-origin non-compliance reasons
    exposure: str = ""                # public-origin: open | prefix-list | restricted | secret-header
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class OriginFinding:
    code: str
    severity: str
    distribution_id: str
    distribution_account: str
    origin_id: str
    origin_domain: str
    target_arn: str
    target_account: str
    target_region: str
    detail: dict[str, Any]


def _covers_port(permission: dict[str, Any], port: int) -> bool:
    if permission.get("IpProtocol") == "-1":
        return True
    low, high = permission.get("FromPort"), permission.get("ToPort")
    if low is None or high is None:
        return False
    return int(low) <= port <= int(high)


class OriginIndex:
    def __init__(self) -> None:
        self.albs: dict[str, dict[str, Any]] = {}              # arn -> record
        self.lbs_by_dns: dict[str, str] = {}                   # dns name -> lb arn (ALB and CLB)
        self.lb_addresses: dict[str, set[str]] = {}            # lb arn -> resolved addresses
        self.security_groups: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.vpc_origin_sgs: dict[tuple[str, str, str], set[str]] = {}   # (account, region, vpc) -> sg ids
        self.prefix_lists: dict[tuple[str, str], set[str]] = {}          # (account, region) -> origin-facing ids
        self.vpc_origins: dict[str, dict[str, Any]] = {}                 # vpc origin id -> config
        self.apis: dict[str, dict[str, Any]] = {}                        # api id -> record
        self.api_domains: dict[str, list[str]] = {}                      # regional domain -> api ids
        self.links: dict[str, list[OriginLink]] = {}                     # target arn -> links
        self.findings: list[OriginFinding] = []
        self.dns: dict[str, Any] = {}
        self.complete = True

    # Building ---------------------------------------------------------------------------------

    @classmethod
    def build(cls, reader: SnapshotReader) -> "OriginIndex":
        index = cls()
        index.dns = (reader.shared("dns") or {}).get("names", {})
        index._load_regional(reader)
        index._load_global(reader)
        index._link()
        return index

    def _load_regional(self, reader: SnapshotReader) -> None:
        for account, envelope in reader.iter_envelopes("elbv2"):
            listeners = envelope.data.get("listeners") or {}
            for lb in envelope.data.get("load_balancers") or []:
                arn = lb["LoadBalancerArn"]
                record = {
                    "arn": arn, "account_id": account["account_id"], "region": envelope.region, "type": lb.get("Type"),
                    "scheme": lb.get("Scheme"), "dns": _norm_dns(lb.get("DNSName", "")), "vpc_id": lb.get("VpcId"),
                    "security_groups": lb.get("SecurityGroups", []) or [], "listeners": listeners.get(arn),
                }
                self.albs[arn] = record
                self.lbs_by_dns[record["dns"]] = arn
        for account, envelope in reader.iter_envelopes("elb"):
            for lb in envelope.data.get("load_balancers") or []:
                arn = f"arn:aws:elasticloadbalancing:{envelope.region}:{account['account_id']}:loadbalancer/{lb['LoadBalancerName']}"
                self.albs[arn] = {
                    "arn": arn, "account_id": account["account_id"], "region": envelope.region, "type": "classic",
                    "scheme": lb.get("Scheme"), "dns": _norm_dns(lb.get("DNSName", "")), "vpc_id": lb.get("VPCId"),
                    "security_groups": lb.get("SecurityGroups", []) or [],
                    "listeners": [{"Port": l["Listener"]["LoadBalancerPort"], "Protocol": l["Listener"]["Protocol"]} for l in lb.get("ListenerDescriptions", []) if "Listener" in l],
                }
                self.lbs_by_dns[_norm_dns(lb.get("DNSName", ""))] = arn
        for account, envelope in reader.iter_envelopes("network"):
            key = (account["account_id"], envelope.region)
            if envelope.status in {"error", "partial"}:
                self.complete = False
            for group in envelope.data.get("security_groups") or []:
                self.security_groups[(account["account_id"], envelope.region, group["GroupId"])] = group
            for group in envelope.data.get("vpc_origin_security_groups") or []:
                self.vpc_origin_sgs.setdefault((account["account_id"], envelope.region, group.get("VpcId", "")), set()).add(group["GroupId"])
            self.prefix_lists[key] = {p["PrefixListId"] for p in envelope.data.get("cloudfront_prefix_lists") or []}
        for account, envelope in reader.iter_envelopes("apigateway"):
            for api in envelope.data.get("rest_apis") or []:
                self.apis[api["id"]] = {"kind": "rest", "account_id": account["account_id"], "region": envelope.region, "api": api}
            for domain in envelope.data.get("domain_names") or []:
                regional = _norm_dns(domain.get("regionalDomainName", ""))
                if regional:
                    self.api_domains.setdefault(regional, []).extend(m.get("restApiId", "") for m in domain.get("mappings") or [])
        for account, envelope in reader.iter_envelopes("apigatewayv2"):
            for api in envelope.data.get("apis") or []:
                self.apis[api["ApiId"]] = {"kind": api.get("ProtocolType", "HTTP").lower(), "account_id": account["account_id"], "region": envelope.region, "api": api}
            for domain in envelope.data.get("domain_names") or []:
                for config in domain.get("DomainNameConfigurations", []) or []:
                    regional = _norm_dns(config.get("ApiGatewayDomainName", ""))
                    if regional:
                        self.api_domains.setdefault(regional, []).extend(m.get("ApiId", "") for m in domain.get("Mappings") or [])
        for arn, record in self.albs.items():
            resolved = self.dns.get(record["dns"], {})
            self.lb_addresses[arn] = set(resolved.get("addresses", []))

    def _load_global(self, reader: SnapshotReader) -> None:
        self._distributions: list[tuple[dict[str, Any], dict[str, Any]]] = []
        for account, envelope in reader.iter_envelopes("cloudfront"):
            if envelope.region != GLOBAL:
                continue
            for item in envelope.data.get("vpc_origins") or []:
                origin = item.get("vpc_origin") or {}
                summary = item.get("summary") or {}
                config = origin.get("VpcOriginEndpointConfig") or {}
                self.vpc_origins[summary.get("Id", origin.get("Id", ""))] = {
                    "id": summary.get("Id"), "endpoint_arn": config.get("Arn") or summary.get("OriginEndpointArn"),
                    "protocol_policy": config.get("OriginProtocolPolicy"), "https_port": config.get("HTTPSPort"),
                    "http_port": config.get("HTTPPort"), "ssl_protocols": (config.get("OriginSslProtocols") or {}).get("Items", []),
                    "account_id": account["account_id"], "detail_known": bool(origin),
                }
            for distribution in envelope.data.get("distributions") or []:
                self._distributions.append((account, distribution))

    def _link(self) -> None:
        address_owner: dict[str, str] = {}
        for arn, addresses in self.lb_addresses.items():
            for address in addresses:
                address_owner[address] = arn
        for account, distribution in self._distributions:
            for origin in distribution.get("Origins", {}).get("Items", []) or []:
                self._link_origin(account, distribution, origin, address_owner)

    def _link_origin(self, account: dict[str, Any], distribution: dict[str, Any], origin: dict[str, Any], address_owner: dict[str, str]) -> None:
        domain = _norm_dns(origin.get("DomainName", ""))
        headers = {
            h["HeaderName"].lower(): (h.get("HeaderValue") or {}).get("redacted", "") if isinstance(h.get("HeaderValue"), dict) else ""
            for h in (origin.get("CustomHeaders") or {}).get("Items", []) or []
        }
        base = dict(
            distribution_id=distribution["Id"], distribution_arn=distribution["ARN"], distribution_account=account["account_id"],
            distribution_enabled=bool(distribution.get("Enabled")), distribution_webacl=distribution.get("WebACLId") or None,
            origin_id=origin.get("Id", ""), origin_domain=domain, header_hashes=headers,
        )
        vpc_config = origin.get("VpcOriginConfig")
        if vpc_config:
            vpc_origin = self.vpc_origins.get(vpc_config.get("VpcOriginId", ""))
            target = (vpc_origin or {}).get("endpoint_arn")
            if target:
                self.links.setdefault(target, []).append(OriginLink(method="vpc-origin", vpc_origin=vpc_origin, **base))
            else:
                self._finding("ORG-006", "info", base, "", "", "", {"reason": "vpc-origin-not-in-snapshot", "vpc_origin_id": vpc_config.get("VpcOriginId")})
            return
        if not origin.get("CustomOriginConfig"):
            return
        target, method = self._match_lb(domain, address_owner)
        if target:
            self.links.setdefault(target, []).append(OriginLink(method=method, **base))
            return
        api_match = _EXECUTE_API.match(domain)
        api_ids = [api_match.group(1)] if api_match else []
        if not api_ids:
            resolved = self.dns.get(domain, {})
            for name in [domain, resolved.get("canonical", ""), *resolved.get("aliases", [])]:
                api_ids.extend(self.api_domains.get(_norm_dns(name), []))
        if api_ids:
            for api_id in sorted(set(api_ids)):
                self._check_api_origin(base, api_id)
            return
        if _LAMBDA_URL.search(domain):
            if not origin.get("OriginAccessControlId"):
                self._finding("ORG-005", "high", base, "", "", "", {"reason": "lambda-url-without-oac"})
            return
        if _S3_WEBSITE.search(domain):
            self._finding("ORG-007", "low", base, "", "", "", {"reason": "s3-website-endpoint"})
            return
        resolved = self.dns.get(domain, {})
        chain = [resolved.get("canonical", ""), *resolved.get("aliases", [])]
        if "error" in resolved or _ELB.search(domain) or any(_ELB.search(n or "") for n in chain) or any(_REGIONAL_DOMAIN.match(n or "") for n in chain):
            self._finding("ORG-006", "info", base, "", "", "", {"reason": "origin-not-matched", "dns": resolved})

    def _match_lb(self, domain: str, address_owner: dict[str, str]) -> tuple[str | None, str]:
        if domain in self.lbs_by_dns:
            return self.lbs_by_dns[domain], "dns-name"
        resolved = self.dns.get(domain, {})
        for name in [resolved.get("canonical", ""), *resolved.get("aliases", [])]:
            if _norm_dns(name) in self.lbs_by_dns:
                return self.lbs_by_dns[_norm_dns(name)], "cname"
        owners = {address_owner[a] for a in resolved.get("addresses", []) if a in address_owner}
        if len(owners) == 1:
            return owners.pop(), "address"
        return None, ""

    def _check_api_origin(self, base: dict[str, Any], api_id: str) -> None:
        record = self.apis.get(api_id)
        if record is None:
            self._finding("ORG-006", "info", base, "", "", "", {"reason": "api-not-in-snapshot", "api_id": api_id})
            return
        api = record["api"]
        target = f"arn:aws:apigateway:{record['region']}::/{'restapis' if record['kind'] == 'rest' else 'apis'}/{api_id}"
        if record["kind"] != "rest":
            self._finding("ORG-004", "high", base, target, record["account_id"], record["region"], {"reason": "api-without-waf-support", "protocol": record["kind"]})
            return
        stages = api.get("stages") or []
        unprotected = sorted(s["stageName"] for s in stages if not s.get("webAclArn"))
        if unprotected:
            self._finding("ORG-004", "high", base, target, record["account_id"], record["region"], {"reason": "stage-without-waf", "stages": unprotected})

    def _finding(self, code: str, severity: str, base: dict[str, Any], target: str, target_account: str, target_region: str, detail: dict[str, Any]) -> None:
        self.findings.append(OriginFinding(
            code=code, severity=severity, distribution_id=base["distribution_id"], distribution_account=base["distribution_account"],
            origin_id=base["origin_id"], origin_domain=base["origin_domain"], target_arn=target, target_account=target_account,
            target_region=target_region, detail=detail,
        ))

    # Load balancer evaluation -----------------------------------------------------------------

    def _ingress(self, record: dict[str, Any], port: int) -> list[dict[str, Any]]:
        sources = []
        for group_id in record["security_groups"]:
            group = self.security_groups.get((record["account_id"], record["region"], group_id))
            if group is None:
                sources.append({"kind": "unknown", "group": group_id})
                continue
            for permission in group.get("IpPermissions", []) or []:
                if not _covers_port(permission, port):
                    continue
                for item in permission.get("IpRanges", []) or []:
                    sources.append({"kind": "cidr", "value": item.get("CidrIp"), "group": group_id})
                for item in permission.get("Ipv6Ranges", []) or []:
                    sources.append({"kind": "cidr", "value": item.get("CidrIpv6"), "group": group_id})
                for item in permission.get("PrefixListIds", []) or []:
                    sources.append({"kind": "prefix-list", "value": item.get("PrefixListId"), "group": group_id})
                for item in permission.get("UserIdGroupPairs", []) or []:
                    sources.append({"kind": "group", "value": item.get("GroupId"), "group": group_id})
        return sources

    def _listener_ports(self, record: dict[str, Any]) -> list[tuple[int, str]]:
        return sorted({(int(l["Port"]), str(l.get("Protocol", ""))) for l in record.get("listeners") or [] if "Port" in l})

    def _requires_secret(self, record: dict[str, Any], port: int, links: list[OriginLink]) -> bool:
        """True when the listener only forwards requests that carry a header value CloudFront injects."""
        expected = {(name, digest) for link in links for name, digest in link.header_hashes.items() if digest}
        if not expected:
            return False
        for listener in record.get("listeners") or []:
            if int(listener.get("Port", -1)) != port:
                continue
            default_forwards = any(a.get("Type") == "forward" for a in listener.get("DefaultActions", []) or [])
            if default_forwards:
                return False
            for rule in listener.get("Rules") or []:
                if rule.get("IsDefault"):
                    continue
                for condition in rule.get("Conditions", []) or []:
                    config = condition.get("HttpHeaderConfig") or {}
                    name = str(config.get("HttpHeaderName", "")).lower()
                    for value in config.get("Values", []) or []:
                        if isinstance(value, dict) and (name, value.get("redacted")) in expected:
                            return True
            return False
        return False

    def alb(self, arn: str) -> AlbOrigin:
        record = self.albs.get(arn)
        links = self.links.get(arn, [])
        if record is None or not links:
            return AlbOrigin("direct")
        vpc_links = [l for l in links if l.method == "vpc-origin"]
        public_links = [l for l in links if l.method != "vpc-origin"]
        if public_links or record.get("scheme") == "internet-facing":
            return self._public(record, public_links or links)
        return self._vpc(record, vpc_links)

    def _public(self, record: dict[str, Any], links: list[OriginLink]) -> AlbOrigin:
        ports = self._listener_ports(record) or [(443, "HTTPS"), (80, "HTTP")]
        cloudfront_lists = self.prefix_lists.get((record["account_id"], record["region"]), set())
        exposure = "restricted"
        open_ports = []
        for port, _protocol in ports:
            sources = self._ingress(record, port)
            if any(s["kind"] == "cidr" and s["value"] in {"0.0.0.0/0", "::/0"} for s in sources):
                open_ports.append(port)
        if open_ports:
            exposure = "open"
        else:
            only_prefix = all(
                all(s["kind"] == "prefix-list" and s["value"] in cloudfront_lists for s in self._ingress(record, port))
                and self._ingress(record, port)
                for port, _ in ports
            )
            if only_prefix:
                exposure = "prefix-list"
        if exposure != "open" and all(self._requires_secret(record, port, links) for port, _ in ports):
            exposure = "secret-header"
        return AlbOrigin("public-origin", links, exposure=exposure, details={"open_ports": open_ports, "ports": [p for p, _ in ports]})

    def _vpc(self, record: dict[str, Any], links: list[OriginLink]) -> AlbOrigin:
        reasons: list[str] = []
        extra_sources: list[dict[str, Any]] = []
        managed = self.vpc_origin_sgs.get((record["account_id"], record["region"], record.get("vpc_id") or ""), set())
        for link in links:
            vpc_origin = link.vpc_origin or {}
            if vpc_origin.get("protocol_policy") != "https-only":
                reasons.append("origin-not-https")
            protocols = vpc_origin.get("ssl_protocols") or []
            if protocols and min(TLS_ORDER.get(p, 0) for p in protocols) < TLS_ORDER["TLSv1.2"]:
                reasons.append("origin-not-https")
            https_port = vpc_origin.get("https_port") or 443
            listener = next((l for l in record.get("listeners") or [] if int(l.get("Port", -1)) == int(https_port)), None)
            if listener is not None and listener.get("Protocol") != "HTTPS":
                reasons.append("origin-not-https")
            port = int(https_port if vpc_origin.get("protocol_policy") != "http-only" else (vpc_origin.get("http_port") or 80))
            sources = self._ingress(record, port)
            if not any(s["kind"] == "group" and s["value"] in managed for s in sources):
                reasons.append("origin-sg-not-restricted")
            extra_sources.extend(s for s in sources if not (s["kind"] == "group" and s["value"] in managed))
        return AlbOrigin(
            "vpc-origin", links, reasons=sorted(set(reasons)),
            details={"managed_security_groups": sorted(managed), "other_ingress": extra_sources, "managed_sg_name": CLOUDFRONT_VPC_ORIGINS_SG},
        )

    def origin_findings(self) -> list[OriginFinding]:
        """ORG-001..003 for linked load balancers, plus the API, Lambda URL, S3 website and unresolved findings."""
        findings = list(self.findings)
        for arn in sorted(self.links):
            record = self.albs.get(arn)
            if record is None:
                continue
            state = self.alb(arn)
            for link in state.links:
                base = dict(distribution_id=link.distribution_id, distribution_account=link.distribution_account,
                            origin_id=link.origin_id, origin_domain=link.origin_domain)
                if state.situation == "public-origin":
                    severity = {"open": "critical", "prefix-list": "medium", "restricted": "medium", "secret-header": "low"}[state.exposure]
                    findings.append(OriginFinding("ORG-001", severity, target_arn=arn, target_account=record["account_id"],
                                                  target_region=record["region"], detail={"exposure": state.exposure, "method": link.method, **state.details}, **base))
                elif state.situation == "vpc-origin":
                    if state.details["other_ingress"]:
                        findings.append(OriginFinding("ORG-002", "medium", target_arn=arn, target_account=record["account_id"],
                                                      target_region=record["region"], detail={"other_ingress": state.details["other_ingress"], "reasons": state.reasons}, **base))
                    if "origin-not-https" in state.reasons:
                        findings.append(OriginFinding("ORG-003", "medium", target_arn=arn, target_account=record["account_id"],
                                                      target_region=record["region"], detail={"vpc_origin": link.vpc_origin}, **base))
        return sorted(findings, key=lambda f: (f.distribution_account, f.distribution_id, f.origin_id, f.code, f.target_arn))
