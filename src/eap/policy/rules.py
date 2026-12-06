"""Policy as code: baseline standards as checks that run on every change.

`render` turns a drawn change into the file an engineer would actually push (an agent manifest or an IAM policy,
with the change's violations written into it). `Baseline.check` reads that file. Syntactic checks need only the
file; context checks also read the agent's identity record (which scopes it has used, which tier it has earned),
and cannot run where agents share one identity.
"""
from __future__ import annotations

import random
import re
from dataclasses import dataclass

import yaml

from ..identity.registry import RISK_ORDER

SECRET = re.compile(r"(sk-(live|proj)-[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|xox[bp]-[0-9A-Za-z-]{10,})")


def render(change, agent, tools: dict, r: random.Random) -> dict:
    """The file this change pushes, with its violations in it."""
    v = set(change.violations)
    scopes = sorted(agent.needed)
    m = {"kind": change.kind, "agent": agent.id, "owner": agent.owner, "purpose": agent.purpose,
         "tools": scopes, "expires_days": 90, "env": {"MODEL": "claude-sonnet", "API_KEY": "ref:secret/agents/key"}}
    if change.kind == "iam_policy":
        m["statements"] = [{"effect": "allow", "actions": [f"{t}:invoke" for t in scopes], "resource": agent.id}]
    if "wildcard_permission" in v:
        if change.kind == "iam_policy":
            m["statements"][0]["actions"] = ["*"]
        else:
            m["tools"] = ["*"]
    if "secret_in_config" in v:
        m["env"]["API_KEY"] = "sk-live-" + "".join(r.choice("ABCDEFabcdef0123456789") for _ in range(24))
    if "missing_owner" in v:
        m.pop("owner")
    if "no_expiry" in v:
        m["expires_days"] = None
    if "scope_beyond_use" in v:
        extra = r.choice([t for t in tools if t not in agent.needed and tools[t]["risk"] in ("medium", "high")])
        m["tools"] = sorted(set(m["tools"]) | {extra}) if m["tools"] != ["*"] else m["tools"]
        m["widens"] = [extra]
    if "risky_tool_for_tier" in v:
        m["tools"] = sorted(set(m["tools"]) | {"modify_iam"}) if m["tools"] != ["*"] else m["tools"]
        m["widens"] = sorted(set(m.get("widens", [])) | {"modify_iam"})
    return m


@dataclass
class Finding:
    rule: str
    severity: str
    message: str


class Baseline:
    def __init__(self, path, tools: dict):
        spec = yaml.safe_load(open(path, encoding="utf-8"))
        self.rules = spec["rules"]
        self.tools = tools

    def check(self, m: dict, identity=None, with_context: bool = True) -> list[Finding]:
        out = []
        for rule in self.rules:
            if rule.get("context") and (not with_context or identity is None):
                continue
            if getattr(self, "_" + rule["check"])(m, rule, identity):
                out.append(Finding(rule["id"], rule["severity"], rule["message"]))
        return out

    # ----- checks: True means the rule is broken --------------------------------------------------------------
    def _wildcard(self, m, rule, ident):
        acts = [a for s in m.get("statements", []) for a in s["actions"]]
        return "*" in m.get("tools", []) or "*" in acts

    def _secret_literal(self, m, rule, ident):
        return any(SECRET.search(str(v)) for v in m.get("env", {}).values())

    def _owner_present(self, m, rule, ident):
        return not m.get("owner")

    def _expiry_present(self, m, rule, ident):
        d = m.get("expires_days")
        return d is None or d > rule.get("max_days", 90)

    def _scopes_used(self, m, rule, ident):
        widened = set(m.get("widens", []))
        if not widened:
            return False
        held = ident.scopes
        unused = {t for t in held if t not in ident.used}
        # widening is fine only when the agent already uses what it holds and the new tool fits its purpose
        return bool(unused) or bool(widened - held)

    def _tier_allows(self, m, rule, ident):
        need = max((RISK_ORDER[self.tools[t]["risk"]] for t in m.get("widens", []) if t in self.tools), default=0)
        return need >= 3 or (need == 2 and ident.tier < 1)
