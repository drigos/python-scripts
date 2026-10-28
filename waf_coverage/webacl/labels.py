"""Label semantics.

A LabelMatch key that starts with ``awswaf:`` is fully qualified. Any other key is relative to the
context of the rule (its WebACL or rule group namespace) and may omit leading namespace segments,
so it matches a label of that context when the label ends with ``:<key>`` on a namespace boundary.
When in doubt the matcher answers "matches", which is the cautious choice for who-can-trigger.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from waf_coverage.webacl.model import Ctrl

BOT_NAMESPACE = "awswaf:managed:aws:bot-control:"
VERIFIED_LABELS = frozenset({
    "awswaf:managed:aws:bot-control:bot:verified",
    "awswaf:managed:aws:bot-control:bot:web_bot_auth:verified",
})
FORGEABLE_WEB_BOT_AUTH = ("invalid", "expired", "unknown_bot")

# Who can obtain a managed label. Only vendor-verified bot identity is restricted.
_MANAGED_LABEL_CTRL = (
    (re.compile(r"^awswaf:managed:aws:bot-control:bot:(web_bot_auth:)?verified$"), Ctrl.SOURCE),
)


def managed_label_ctrl(label: str) -> Ctrl:
    for pattern, ctrl in _MANAGED_LABEL_CTRL:
        if pattern.match(label):
            return ctrl
    return Ctrl.ATTACKER


def key_matches(key: str, scope: str, label: str, context: str) -> bool:
    if key.startswith("awswaf:"):
        if scope == "NAMESPACE":
            prefix = key if key.endswith(":") else key + ":"
            return label.startswith(prefix)
        return label == key
    if not label.startswith(context):
        return False
    relative = label[len(context):]
    if scope == "NAMESPACE":
        prefix = key if key.endswith(":") else key + ":"
        return relative.startswith(prefix) or (":" + prefix) in (":" + relative)
    return relative == key or relative.endswith(":" + key)


@dataclass
class Emitter:
    label: str
    ctrl: Ctrl
    path: str
    prefix: bool = False          # wildcard emitter (geo labels): any label under this namespace


@dataclass
class LabelEnv:
    emitters: list[Emitter] = field(default_factory=list)

    def add(self, label: str, ctrl: Ctrl, path: str, prefix: bool = False) -> None:
        self.emitters.append(Emitter(label, ctrl, path, prefix))

    def matching(self, key: str, scope: str, context: str) -> list[Emitter]:
        found = []
        for emitter in self.emitters:
            if emitter.prefix:
                probe = key if key.startswith("awswaf:") else context + key
                if probe.startswith(emitter.label) or emitter.label.startswith(probe):
                    found.append(emitter)
            elif key_matches(key, scope, emitter.label, context):
                found.append(emitter)
        return found

    def labels(self) -> list[str]:
        return [e.label for e in self.emitters]
