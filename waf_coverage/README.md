# waf_coverage

Measures AWS WAF coverage across many accounts and checks every WebACL against an opinionated rule pipeline. The output is meant for two audiences: the people who operate the WAF, and the engineering teams who must approve changes that can alter which application requests are accepted or blocked.

The tool works in two phases:

1. `collect` reads AWS with read-only calls and writes an immutable snapshot of raw API responses.
2. `analyze` reads only the snapshot, offline. The same snapshot and options always produce the same files.

What it reports:

- **Coverage:** compliant resources over eligible resources, per business unit (BU) and service, for every resource type WAFv2 can protect (CloudFront, ALB, API Gateway REST, AppSync, Cognito, App Runner, Verified Access, Amplify, AgentCore Gateway).
- **WebACL findings:** allow rules that skip protections, missing or misplaced baseline rules, rules in Count, missing oversize handling, logging gaps, Bot Control conditions, and hardening of text transformations.
- **Origin findings:** load balancers and APIs behind CloudFront that can be reached directly.
- **Traffic evidence:** how many requests a proposed change would affect, from CloudWatch metrics.
- **Tickets input:** a deterministic `findings.json` with stable IDs, grouped into suggested work items per WebACL and approving team.

Coverage is counted per resource, not per request. WAF is billed per request, so protecting low-traffic resources costs little, and every unprotected endpoint is a possible entry point.

## Setup

Requirements: Python 3.12 and [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run pytest
```

AWS access: one AWS CLI profile per account in `~/.aws/config`. Each profile needs read-only access; the AWS managed policy `ReadOnlyAccess` covers the calls the tool makes. A common layout is one SSO profile per organization that chains into a read-only role in each account:

```ini
[profile <prefix>-<org>-mgm]
sso_session = <org>
sso_account_id = <management-account-id>
sso_role_name = ReadOnlyAccess

[profile <prefix>-<bu>-<account>]
role_arn = arn:aws:iam::<account-id>:role/<read-only-role>
source_profile = <prefix>-<org>-mgm
```

Log in to every anchor SSO session before collecting (`aws sso login --sso-session <org>`).

## Configuration

Organization-specific values never live in the code. Put them in `workspace/waf-coverage.toml`; the `workspace/` directory is ignored by git. Without the file the tool uses generic defaults (every profile, no prefix, ignore tag `waf-ignore`).

```toml
schema_version = 1

[collect]
profiles = ["<profile-glob>"]          # fnmatch globs over ~/.aws/config profile names
profile_prefix = "<profile-prefix>"    # removed before deriving the BU
metrics_days = 30                      # CloudWatch window; 0 disables metrics

[tags]
ignore = "<prefix>:waf-ignore"         # presence of the key excludes the resource from coverage
deprecated_ignore = ["<old-key>"]      # reported (RES-005), not honoured
owner = "<prefix>:owner"               # optional: fills the owner column of the views
project = "<prefix>:project"
stack = "<prefix>:stack"

[siem]
destination_patterns = ["<regex>"]     # log destinations the SIEM ingests; empty = LOG-002 not assessed

[settings]
broad_cidr_v4 = 8                      # IPv4 prefix length at or below which an IP set counts as "anyone"
broad_cidr_v6 = 32
secret_min_len = 16                    # minimum length of a static header value treated as a secret
version_expiry_warn_days = 30
bot_allow_review_days = 180
bas_cidrs = []                         # attack simulation ranges that must not be in the allow list

[baseline]                             # optional overrides of the baseline defaults (waf_coverage/baseline.py)
# trace_header = "Allower-Rule"

[references]                           # optional: names of internal documents printed next to findings
# baseline = "<internal-doc>"
```

Business unit and organization: the BU is the first dash-separated segment of the profile name after `profile_prefix` is removed (`<prefix>-acme-prod` gives `acme`). The organization comes from the profile at the start of the credential chain (`source_profile`): the first segment of its `sso_session` when it has one (`acme-sso` gives `acme`), otherwise of its name. Profiles outside the read-only role chain can be selected too, for example a direct SSO profile in another organization, by adding their names or globs to `profiles`.

### Documented exceptions

Accepted risks live in `workspace/waf-exceptions.toml` (default path, or `--exceptions`). A finding covered by an exception is reported with status `accepted` and leaves the work items; an expired exception, or one whose rule changed since approval, counts as open again.

```toml
schema_version = 1

[[exception]]
id = "EXC-0001"                        # unique
account = "*"                          # 12-digit account ID or "*"
webacl = "<webacl-name>"               # for WebACL findings
# resource = "<arn or name>"           # for resource and origin findings
scope = "REGIONAL"                     # optional: REGIONAL or CLOUDFRONT
rule = "<rule-name>"                   # "<rule>/<inner>" in rule groups; "<group-rule>:<managed-rule>" for managed overrides
checks = ["BYP-001", "HRD-*"]          # codes or prefixes
rule_fingerprint = "<12 hex>"          # optional; a different fingerprint makes the exception "stale"
justification = "..."
ticket = "<ticket-id>"
approved_by = "..."
created = 2026-01-01
expires = 2026-07-01                   # optional
```

Unknown codes, missing justification or ticket, and duplicate IDs are errors. Exceptions that match nothing are listed as orphans.

## Commands

```bash
# Collect (read-only). Default output: workspace/waf-coverage/<UTC timestamp>/
uv run python -m waf_coverage collect
uv run python -m waf_coverage collect --profiles '<glob>' --regions us-east-1 --services cloudfront,elb   # smaller run
uv run python -m waf_coverage collect --dry-run                                                     # list selected accounts

# Analyze the latest snapshot (or --snapshot PATH)
uv run python -m waf_coverage analyze
uv run python -m waf_coverage analyze --services cloudfront,elb,apigw --debug   # legacy scope with count table
uv run python -m waf_coverage analyze --lang pt-BR --min-severity medium

# Review WebACL JSON files (get-web-acl output) without a snapshot, e.g. before applying a change
uv run python -m waf_coverage lint-webacl webacl.json --resource-type APPLICATION_LOAD_BALANCER
uv run python -m waf_coverage lint-webacl draft.json --search-string-encoding raw   # SearchString written in clear text

# Print the coverage rules and the check catalogue
uv run python -m waf_coverage catalogue --markdown
```

| Command | Exit codes |
|---|---|
| `collect` | 0 complete; 2 finished with service or account errors; 1 fatal |
| `analyze` | 0; 2 with `--strict` when a coverage cell is incomplete; 3 with `--fail-on <severity>` when an open finding reaches it; 1 on input errors |

## Snapshot

```
workspace/waf-coverage/<YYYYmmddTHHMMSSZ>/
  manifest.json          versions, arguments, status (running | complete | complete-with-errors | aborted), accounts
  collection-log.tsv     one line per API call: profile, region, service, operation, target, status, error
  raw/<account>__<profile>/account.json
  raw/<account>__<profile>/global/<service>.json        CloudFront-scope WebACLs, distributions, VPC origins
  raw/<account>__<profile>/<region>/<service>.json
  raw/_shared/dns.json   resolution of custom origin domains and public load balancer names
  SHA256SUMS
  analysis/              written by analyze
```

Every service file is an envelope with `status` (`ok`, `partial`, `error`, `unsupported`, `denied-scp`, `skipped`) and the list of failed calls with their impact. This is what separates "no resources" from "could not read".

Collection details:

- All enabled regions of each account are scanned; services without an endpoint in a region are skipped without calls. If the WAFv2 listing of a region is denied by a service control policy, the rest of the region is marked `skipped`.
- Associations come from the resource when the service exposes them (CloudFront, API Gateway stages, AppSync, Amplify, AgentCore), and from the WebACL listings plus a per-resource lookup for ALB, Cognito, App Runner and Verified Access.
- WAF Classic is read only to label resources still on a v1 WebACL.
- Secret-bearing values are replaced by an HMAC under a key generated for the run and never stored: CloudFront origin custom header values, ALB listener header conditions, byte matches on non-public headers and query arguments, stage variables, App Runner and Amplify environment variables, Amplify basic auth. Values stay comparable inside one snapshot (the origin check uses this) and cannot be recovered or correlated across runs.

## Coverage rules

`compliant / eligible`, per BU and service, plus a summary column. Every resource row carries `status` (`excluded`, `compliant`, `noncompliant`, `unknown`) and the reason. A resource whose association could not be read is `unknown`: it stays in the total, never counts as compliant, and the cell is marked `*`.

| Service | Row per | Excluded from the total | Non-compliant |
|---|---|---|---|
| CloudFront | distribution (tenant of a multi-tenant distribution) | ignore tag; multi-tenant parent (counted through its tenants) | WAF v1; no WAF |
| ELB | load balancer | ignore tag; internal scheme unless it is a VPC origin target; NLB; GWLB | Classic; WAF v1; no WAF when not a CloudFront origin; public CloudFront origin (even with a WebACL); VPC origin without origin protection |
| API Gateway | stage | ignore tag on the API or the stage; PRIVATE endpoint | HTTP and WEBSOCKET APIs (no WAF support); WAF v1; no WAF |
| Cognito | user pool | ignore tag | no WAF |
| AppSync | GraphQL API and Event API | ignore tag; PRIVATE visibility | no WAF |
| App Runner | service | ignore tag; not publicly accessible | no WAF |
| Verified Access | instance | ignore tag | no WAF |
| Amplify | app | ignore tag | WAF association not active; no WAF |
| AgentCore | gateway | ignore tag | no WAF |

Disabled or stopped resources stay in the total, so obsolete resources show up until they are removed (`RES-003`).

### Load balancers behind CloudFront

A load balancer behind CloudFront does not need its own WebACL: the CloudFront WebACL inspects the traffic, and a second one doubles the cost. What it needs is an origin that cannot be reached any other way. Each Application Load Balancer is classified by its relationship with CloudFront, resolved across the whole snapshot (distribution and load balancer may be in different accounts):

| ALB situation | In the total | Compliant when | Reason when not |
|---|---|---|---|
| internet-facing, not a CloudFront origin | yes | a WAFv2 WebACL is associated | `no-waf`, `waf-v1` |
| internet-facing, CloudFront origin (origin domain, CNAME chain or resolved address matches the ALB) | yes | never: move it behind a VPC origin | `public-cloudfront-origin` |
| internal, target of a CloudFront VPC origin | yes | its security group admits the listener port only from `CloudFront-VPCOrigins-Service-SG`, the VPC origin is `https-only`, the listener is HTTPS and TLS is 1.2 or later | `origin-sg-not-restricted`, `origin-not-https` |
| internal, not a VPC origin | no (`internal-scheme`) | | |

The CloudFront WebACL is measured on the CloudFront row, not again on the ALB. A compliant VPC-origin ALB that also has a WebACL is reported as `RES-007` (redundant cost). The ignore tag remains for cases this logic does not cover. If a collection covers only some accounts, origin links to accounts outside it are not visible.

## Baseline rule pipeline

The WebACL checks compare each WebACL with this pipeline. Every allow terminates evaluation, so the order of the sections is part of the control.

| Section | Rules, in order (mandatory in bold) |
|---|---|
| pre-initial | custom rules; discouraged, because they run before flow control |
| initial | **block-spoofed-headers**, **block-cdn-domains**, **waf-deny-list**, **waf-allow-list**, waf-geo-block, **allow-static-files**, bot-control-classification, bot-control-actions, bot-allow-list, **rate-limit**, rate-limit-challenge, **block-oversize** |
| intermediate | custom rules |
| final | **ip-reputation-list** (AmazonIpReputationList), **anonymous-ip-list** (AnonymousIpList), **attack-patterns** (CommonRuleSet, KnownBadInputsRuleSet, SQLiRuleSet; Linux or Unix by available capacity), admin-protection, atp, acfp |
| post-final | custom rules and stack-specific groups (PHP, WordPress, Windows) |

Rule conventions:

- **Trace header:** every allow inserts the header `Allower-Rule` with the rule name; AWS prefixes it with `x-amzn-waf-`. The application reads it by presence. `block-spoofed-headers` blocks any request that already carries a header starting with `x-amzn-waf-` (Headers, MatchPattern All, MatchScope KEY, STARTS_WITH, OversizeHandling MATCH). AWS overwrites a header of the same name when it inserts one, so forgery only reaches the application through paths that forward without inserting the header, the default action in particular.
- **Labels:** every custom rule adds `custom:rule:<rule-name>`; rules inside custom rule groups add `customrg:rule:<rule-name>`.
- **IP lists:** `waf-deny-list` and `waf-allow-list` reference the IP sets `waf-deny-list-ipv4`/`-ipv6` and `waf-allow-list-ipv4`/`-ipv6`. Attack simulation tools must not be in the allow list.
- **block-cdn-domains:** `NOT(OR(host EXACTLY <domain>))` with `LOWERCASE`, action Block; the CDN default domain stays outside the list.
- **allow-static-files:** restricted to GET and HEAD, before the rate limit, so the rate limit counts intentional requests only.
- **rate-limit:** aggregated by source IP, action Block; recommended start 300 requests per 5 minutes.
- **block-oversize:** blocks headers, cookies and body beyond the inspection limit (OversizeHandling MATCH). Headers and cookies: 8 KB or 200 items. Body: 8 KB on ALB and AppSync; 16 KB by default elsewhere, configurable up to 64 KB. `SizeRestrictions_BODY` of the Core Rule Set cuts at 8 KB: keep it in Block, or set it to Count and let a body leg cut at the configured limit.
- **Bot Control:** allows require `bot:verified` OR `web_bot_auth:verified`; never allow on signals, on `web_bot_auth` `invalid`/`expired`/`unknown_bot`, or by namespace match. Rules that act on bot labels go after the classification group.
- **Managed groups:** mandatory groups run in Block. `HostingProviderIPList` may run in Count. Versions are chosen deliberately and tested in Count before promotion.

Legacy names are recognised (`limit-per-user*` as rate-limit, `waf-geomatch` as waf-geo-block, `reset-headers` as the legacy trace header model), as are rules that match a baseline shape under another name; both produce `SEC-004`.

## How rules are analysed

The WebACL is modelled in effective evaluation order: Firewall Manager pre-process groups, rules by priority, post-process groups, default action. Custom rule groups are expanded (an allow inside a rule group ends the whole WebACL evaluation); managed groups use their catalogue (rules, default actions, labels) with the WebACL overrides applied.

**Who can trigger a rule.** Each condition gets one of `never < source < secret < attacker`:

- `source`: source IP in a narrow IP set; vendor-verified bot labels.
- `secret`: a static value in a non-public header or query argument.
- `attacker`: path, query, method, body, cookies, `host`, `user-agent`, `origin`, `referer`, geography, ASN, size, fingerprints, bot name or category labels, signals, IP sets evaluated on a forwarded header, IP sets with a broad range.
- `never`: empty IP sets, invalid header names, labels no earlier rule adds, path values containing `?`, `#` or a space without URL decoding.
- AND takes the most restricted member, OR the most open, NOT is always `attacker`. Custom labels inherit the class of the rules that add them.

**Severity of an allow.** The tier is the most important protection the allow skips: T1 a mandatory attack-pattern group, T2 another mandatory protection, T3 optional or custom only.

| Who can trigger | T1 | T2 | T3 | nothing skipped |
|---|---|---|---|---|
| attacker | critical | high | medium | info |
| secret | high | medium | low | info |
| source | medium | low | low | info |
| never | info | info | info | info |

Allows that follow the baseline shape (standard allow list, static files restricted to GET/HEAD, bot allows with the verified condition) are reported as `info` inventory.

**Hardening by direction.** In a blocking condition the attacker wants the condition to be false, so a missing `LOWERCASE`, `URL_DECODE` or `NORMALIZE_PATH` allows evasion (`/ADMIN`, `%61dmin`, `//admin`). In an allow condition the attacker wants it true, so a substring or suffix match, or an unnormalized path, lets a request trigger the allow while the origin routes it elsewhere (`/static/../api`, `/api;.js`). A NOT flips the direction of its operand.

## Check catalogue

Approvers: `software` when the change alters which application requests are accepted or blocked, `platform` when it changes a resource or infrastructure, `none` when only the WAF operators are involved. Impact: `matched` (requests that matched an allow), `would_block` (requests in Count that a block would stop), `unmeasurable` (needs a Count trial first), `none`.

| Code | Area | Severity | Approvers | Impact | Title |
|---|---|---|---|---|---|
| BYP-001 | bypass | matrix | software | matched | Allow rule skips later protections |
| BYP-002 | bypass | matrix | software | unmeasurable | Rule group rule overridden to Allow |
| BYP-003 | bypass | matrix | software | unmeasurable | Scope-down statement on a mandatory managed group |
| BYP-004 | bypass | low | none | none | Rules unreachable after a catch-all Allow |
| BYP-005 | bypass | info | none | none | Allow rule that can never match |
| SEC-001 | sections | medium | software | matched | Rule in the pre-initial section |
| SEC-002 | sections | low | software | unmeasurable | Baseline rule out of order |
| SEC-003 | sections | low | software | unmeasurable | Custom rule inside a baseline section |
| SEC-004 | sections | low | none | none | Baseline rule with a non-standard name |
| SEC-005 | sections | info | none | none | Duplicate managed rule group |
| HDR-001 | trace-header | high | software | unmeasurable | block-spoofed-headers missing |
| HDR-002 | trace-header | medium | software | unmeasurable | block-spoofed-headers is not the first rule |
| HDR-003 | trace-header | high | software | unmeasurable | block-spoofed-headers with the wrong shape |
| HDR-004 | trace-header | medium | none | none | Allow rule does not insert the trace header |
| HDR-005 | trace-header | low | none | none | Trace header value differs from the rule name |
| HDR-006 | trace-header | medium | software | matched | Legacy reset-headers model |
| HDR-007 | trace-header | medium | software | none | Default action inserts the trace header |
| HDR-008 | trace-header | low | none | none | Trace header inserted by a non-terminating action |
| LBL-001 | labels | low | none | none | Rule without a label |
| LBL-002 | labels | low | none | none | Label outside the naming format |
| LBL-003 | labels | medium | none | none | Label match without an earlier rule that adds the label |
| IPL-001 | ip-lists | medium | none | none | waf-deny-list missing |
| IPL-002 | ip-lists | low | none | none | waf-deny-list without the standard IP sets |
| IPL-003 | ip-lists | low | none | none | waf-allow-list missing |
| IPL-004 | ip-lists | low | none | none | waf-allow-list outside the standard |
| IPL-005 | ip-lists | high | software | matched | Broad IP range in an Allow rule |
| IPL-006 | ip-lists | high | software | matched | Allow rule on a client-supplied IP header |
| IPL-007 | ip-lists | medium | none | none | Attack simulation ranges inside the allow list |
| CDN-001 | cdn-domain | medium | software | unmeasurable | block-cdn-domains missing |
| CDN-002 | cdn-domain | medium | software | unmeasurable | block-cdn-domains with the wrong shape |
| CDN-003 | cdn-domain | low | software | unmeasurable | Associated domain missing from block-cdn-domains |
| CDN-004 | cdn-domain | high | software | unmeasurable | CDN default domain accepted by block-cdn-domains |
| CDN-005 | cdn-domain | info | none | none | Stale domain in block-cdn-domains |
| STA-001 | static-files | low | software | unmeasurable | allow-static-files missing |
| STA-002 | static-files | medium | software | matched | allow-static-files not restricted to GET and HEAD |
| STA-003 | static-files | low | software | matched | allow-static-files matches fields other than path and method |
| STA-004 | static-files | low | software | unmeasurable | robots.txt unreachable for blocked bots |
| RTL-001 | rate-limit | medium | software | unmeasurable | rate-limit missing |
| RTL-002 | rate-limit | medium | software | would_block | rate-limit in Count |
| RTL-003 | rate-limit | medium | software | unmeasurable | rate-limit not aggregated by source IP |
| RTL-004 | rate-limit | info | none | none | rate-limit with a scope-down statement |
| RTL-005 | rate-limit | low | none | none | Challenge or CAPTCHA without token domains |
| OVS-001 | oversize | high | software | unmeasurable | Oversize headers are not blocked |
| OVS-002 | oversize | medium | software | unmeasurable | Oversize cookies are not blocked |
| OVS-003 | oversize | high | software | unmeasurable | Body beyond the inspection limit is not blocked |
| OVS-004 | oversize | low | software | unmeasurable | Body size threshold differs from the inspection limit |
| OVS-005 | oversize | info | none | none | Body size rule shadowed by SizeRestrictions_BODY |
| MRG-001 | managed-groups | high | software | unmeasurable | Mandatory managed rule group missing |
| MRG-002 | managed-groups | high | software | would_block | Mandatory managed rule group in Count |
| MRG-003 | managed-groups | medium | software | would_block | Mandatory managed rule in Count |
| MRG-004 | managed-groups | low | software | would_block | Managed rule in Count restored by a label rule |
| MRG-005 | managed-groups | low | none | none | Override names a rule that does not exist in the group |
| MRG-006 | managed-groups | low | software | unmeasurable | No operating system rule group |
| MRG-007 | managed-groups | low | software | unmeasurable | Pinned managed group version close to expiry |
| MRG-008 | managed-groups | low | none | none | WebACL capacity above the included budget |
| MRG-009 | managed-groups | info | software | unmeasurable | Stack-specific group outside the post-final section |
| CNT-001 | count | medium | software | would_block | Custom rule in Count whose label nothing uses |
| BOT-001 | bot-control | high | software | matched | Allow on bot name or category without the verified condition |
| BOT-002 | bot-control | high | software | matched | Allow on a bot signal label |
| BOT-003 | bot-control | high | software | matched | Allow on a forgeable Web Bot Auth status |
| BOT-004 | bot-control | low | software | unmeasurable | Verified condition ignores Web Bot Auth |
| BOT-005 | bot-control | medium | software | unmeasurable | Bot action rule before the classification group |
| BOT-006 | bot-control | critical | software | unmeasurable | Bot Control rule overridden to Allow |
| BOT-007 | bot-control | info | none | none | Bot Control with a scope-down statement |
| BOT-008 | bot-control | info | none | none | Bot categories blocked by default |
| BOT-009 | bot-control | low | none | none | Bot allow list by IP needs periodic review |
| LOG-001 | logging | high | none | none | WebACL without logging |
| LOG-002 | logging | medium | none | none | Log destination is not a SIEM destination |
| LOG-003 | logging | medium | none | none | Blocked requests not kept by the logging filter |
| LOG-004 | logging | medium | none | none | Counted requests not kept by the logging filter |
| LOG-005 | logging | low | none | none | Logging filter label not fully qualified |
| LOG-006 | logging | info | none | none | Logging filter label nobody adds |
| LOG-007 | logging | info | none | none | HostingProviderIPList matches are logged |
| LOG-008 | logging | medium | none | none | Credentials not redacted from the logs |
| HRD-001 | hardening | medium | software | unmeasurable | Case-insensitive value compared without LOWERCASE |
| HRD-002 | hardening | medium | software | unmeasurable | Path or query compared without URL decoding |
| HRD-003 | hardening | medium | software | unmeasurable | Path compared without normalization |
| HRD-004 | hardening | medium | software | unmeasurable | Path normalized before URL decoding |
| HRD-005 | hardening | medium | software | unmeasurable | Comparison that can never match after its transformation |
| HRD-006 | hardening | medium | software | unmeasurable | Regular expression without anchor or case handling |
| HRD-007 | hardening | medium | software | matched | Allow rule matches the path by substring or suffix |
| HRD-008 | hardening | low | software | unmeasurable | Block rule matches the path exactly |
| HRD-009 | hardening | medium | software | unmeasurable | SQL injection or XSS statement without decoding |
| HRD-010 | hardening | medium | software | unmeasurable | Block rule ignores content beyond the inspection limit |
| HRD-011 | hardening | medium | software | unmeasurable | JSON body rule skips invalid JSON |
| HRD-012 | hardening | low | software | unmeasurable | Host block does not handle port or trailing dot |
| HRD-013 | hardening | medium | software | unmeasurable | Block rule evaluates a client-supplied IP header |
| HRD-014 | hardening | low | software | matched | Static secret embedded in a WAF rule |
| RES-001 | resources | high | platform, software | unmeasurable | Public resource without WAF |
| RES-002 | resources | medium | platform, software | unmeasurable | Resource on WAF Classic or a type without WAF support |
| RES-003 | resources | low | platform | none | Disabled or stopped resource |
| RES-004 | resources | medium | platform | none | WAF fails open on the resource |
| RES-005 | resources | low | platform | none | Deprecated ignore tag |
| RES-006 | resources | info | none | none | Resource excluded by the ignore tag |
| RES-007 | resources | low | platform | none | Redundant WebACL on a load balancer behind a VPC origin |
| ORG-001 | origin | critical | platform, software | unmeasurable | Public load balancer used as CloudFront origin |
| ORG-002 | origin | medium | platform | none | VPC origin load balancer accepts other sources |
| ORG-003 | origin | medium | platform | none | VPC origin without HTTPS end to end |
| ORG-004 | origin | high | platform | none | API Gateway origin reachable without WAF |
| ORG-005 | origin | high | platform | none | Lambda function URL origin without origin access control |
| ORG-006 | origin | info | none | none | CloudFront origin not resolved in the snapshot |
| ORG-007 | origin | low | platform | none | S3 website endpoint as CloudFront origin |
| GEN-001 | general | info | none | none | Referenced object not collected |
| GEN-002 | general | info | none | none | WebACL not associated with any resource |

ORG-001 severity depends on how open the direct path is: critical when a security group admits the Internet on a listener port, medium when only the CloudFront origin-facing prefix list is admitted (any distribution, including a third party's, reaches the origin), low when the listener also requires a secret header injected by CloudFront.

## Traffic evidence

`collect` reads `AWS/WAFV2` metrics for the window (whole UTC days ending at midnight of the collection day): allowed, blocked, counted, CAPTCHA and challenge requests per rule, and per label for rules running in Count. For a label added by a Count rule, `AllowedRequests` is the number of requests that carried the label and were still allowed, that is, requests a block would have stopped.

| `impact.kind` | Meaning |
|---|---|
| `matched` | requests matched the allow in the window; after the change they would be inspected by the protections it skips |
| `would_block` | requests the change from Count to Block would stop (for a whole group in Count, an upper bound) |
| `zero` | the metric exists and summed zero: no expected impact |
| `unmeasurable` | new rule or transformation: run it in Count first |
| `not_collected` | metrics disabled or not readable |
| `not_applicable` | no approval needed |

## Outputs

`analyze` prints the tables below and writes them to `<snapshot>/analysis/`:

| File | Content |
|---|---|
| `resources.csv` | every resource with status, exclusion or non-compliance reason, WebACL and source |
| `coverage.csv`, `coverage-errors.csv` | the coverage matrix and the collection failures that affect it |
| `findings.csv`, `findings.json` | every finding; JSON adds both languages and the work items |
| `origin-bypass.csv` | the ORG-* findings |
| `views/bu-summary.csv` | per BU: coverage, WebACLs by worst open severity, changes pending per approving team, accepted risks |
| `views/software.csv` | per WebACL (or resource): open changes that need software engineering approval, with traffic evidence |
| `views/platform.csv` | per resource: open changes that need platform engineering approval |
| `views/cybersec.csv` | per WebACL: changes with no application impact |

The coverage table keeps the format of the original scripts (one row per BU, one column per service, `xx.xx%`). Columns for services without eligible resources are hidden unless `--show-empty`.

`findings.json` is designed as input for ticket automation:

- Deterministic: sorted, no run timestamps in the records (only `snapshot_id`, `as_of` and the metrics window in the header).
- `finding_id` is stable across runs and across edits of the rule content: it hashes the account, region, scope, WebACL or resource, rule path, check code and subject. `rule.fingerprint` changes when the rule content changes.
- Each finding carries approvers, impact, skipped protections, the trigger condition, title, detail and remediation in English and Brazilian Portuguese, and its exception status.
- `work_items` groups open findings (severity low or higher) per account, WebACL or resource, and approving team, as one suggested ticket each.

## Changes from the legacy scripts

`waf-coverage-collect.py` and `waf-coverage-analyze.py` were replaced. The coverage formula and the per-service rules were kept, with these corrections:

- every enabled region is collected, not only the profile's default region;
- the ignore tag is read for CloudFront and API Gateway too;
- compliance is an explicit status, never inferred from string placeholders (a WEBSOCKET API was counted as compliant, a GWLB entered the total);
- access errors are reported instead of being counted as zero resources;
- new services, the CloudFront origin rule for load balancers, and disabled resources counted in the total.

## Development

- `uv run pytest` runs the unit tests and an end-to-end analysis of a fictional snapshot (`tests/snapshot_builder.py`).
- `tests/webacl/test_golden.py` checks that a WebACL built from the baseline produces no finding of low severity or higher. Keep it passing when adding checks.
- `tests/test_repository_hygiene.py` fails if versioned files contain account-like numbers, IP addresses outside documentation and private ranges, or any term listed in the untracked `workspace/denylist.txt`.
- Dependencies are pinned to exact versions in `pyproject.toml`; `uv.lock` holds the hashes.
- Adding a check: add the entry to `waf_coverage/catalogue.py` (code, severity, approvers, impact, texts), implement it in `waf_coverage/webacl/checks/`, add a positive and a negative test, and refresh the catalogue table above with `catalogue --markdown`.
