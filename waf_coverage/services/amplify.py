"""AWS Amplify Hosting apps (WAF is attached through the app's wafConfiguration)."""

from __future__ import annotations

from typing import Any

from waf_coverage.association import AssociationIndex
from waf_coverage.model import Resource, account_fields
from waf_coverage.services.base import Call
from waf_coverage.snapshot import Envelope


def collect(call: Call) -> dict[str, Any]:
    client = call.client("amplify")
    apps = call.paginate(client, "list_apps", "apps", impact="enumeration")
    for app in apps or []:
        call.unit.redactor.amplify_app(app)
    return {"apps": apps}


def normalize(envelope: Envelope, account: dict[str, Any], index: AssociationIndex) -> list[Resource]:
    base = account_fields(account, envelope.region)
    account_id = account.get("account_id", "")
    resources = []
    for app in envelope.data.get("apps") or []:
        config = app.get("wafConfiguration") or {}
        waf = index.inline(config.get("webAclArn"), account_id)
        known = True
        if waf is None:
            waf, known = index.resolve(account_id, envelope.region, "AMPLIFY", app["appArn"])
        resources.append(Resource(
            service="amplify", kind="amplify-app", **base, resource_id=app["appId"], name=app.get("name", app["appId"]), arn=app["appArn"],
            attrs={"waf_status": config.get("wafStatus"), "default_domain": app.get("defaultDomain")},
            tags=dict(app.get("tags") or {}), waf=waf, waf_known=known,
        ))
    return resources
