# Python Scripts

## AWS

### aws-sso-profiles-get.py

This script will get all the AWS SSO profiles from the AWS CLI configuration file and create a CSV with:

- SSO session name
- Profile name
- Account ID

This information can be used in other scripts to create others AWS CLI configuration file or to scripts that need to assume roles in multiple accounts.

### aws-sso-profiles-set.py

This script will set the AWS SSO profiles in the AWS CLI configuration file. The profiles are read from a CSV file with the following columns:

- SSO session name
- Profile name
- Account ID

With this script, you can create a AWS CLI configuration file writing just a few information in a CSV file instead of writing the whole configuration file. And the CSV file can be shared with other team members.

It's useful define standard profiles names, like slugs for each AWS account. This slugs can be used in other parts of the infrastructure, like Pulumi or Terraform.

### waf_coverage

Measures AWS WAF coverage across accounts and regions for every resource type WAFv2 protects, and checks each WebACL against an opinionated rule pipeline: allow rules that skip protections, missing baseline rules, rules in Count, oversize handling, logging, Bot Control conditions, text transformation hardening, and load balancers reachable around CloudFront. It replaces `waf-coverage-collect.py` and `waf-coverage-analyze.py`. See [waf_coverage/README.md](waf_coverage/README.md).

```bash
uv sync
uv run python -m waf_coverage collect
uv run python -m waf_coverage analyze
```
