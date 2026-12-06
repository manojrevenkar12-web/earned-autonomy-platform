"""Agent identity: every agent has its own identity, a named owner, scoped access that can be revoked at once,
an autonomy tier earned on evidence, and a hash-chained record of everything decided about it.

Tiers decide which writes wait for a person:
  0  every write          (new agents)
  1  egress, high-risk and critical writes
  2  critical writes only
  3  nothing             (only reachable with `trust_by_default`)
An agent moves up one tier after `promote_after_days` clean days with its weekly security evals passing, and drops
to tier 0 after an incident it was involved in.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

RISK_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class Identity:
    agent: str
    owner: str | None
    scopes: set[str]
    issued: float
    expires: float | None
    tier: int = 0
    status: str = "active"            # active | suspended | revoked
    used: dict[str, float] = field(default_factory=dict)   # tool -> last day used
    clean_since: float = 0.0


class Registry:
    def __init__(self, tools: dict, promote_after_days: int = 14, max_tier: int = 2):
        self.tools = tools
        self.ids: dict[str, Identity] = {}
        self.audit: list[dict] = []
        self.promote_after = promote_after_days
        self.max_tier = max_tier

    # ----- audit -------------------------------------------------------------------------------------------------
    def log(self, day: float, action: str, **detail) -> None:
        prev = self.audit[-1]["hash"] if self.audit else "0" * 64
        rec = {"day": round(day, 4), "action": action, **{k: sorted(v) if isinstance(v, set) else v
                                                         for k, v in detail.items()}, "prev": prev}
        rec["hash"] = hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()
        self.audit.append(rec)

    def verify(self) -> bool:
        prev = "0" * 64
        for rec in self.audit:
            body = {k: v for k, v in rec.items() if k != "hash"}
            digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
            if body["prev"] != prev or digest != rec["hash"]:
                return False
            prev = rec["hash"]
        return True

    # ----- lifecycle ---------------------------------------------------------------------------------------------
    def issue(self, day: float, agent: str, owner: str | None, scopes: set[str], ttl_days: float | None,
              tier: int = 0) -> Identity:
        if owner is None:
            raise ValueError("an agent identity needs a named owner")
        ident = Identity(agent, owner, set(scopes), day, day + ttl_days if ttl_days else None, tier, clean_since=day)
        self.ids[agent] = ident
        self.log(day, "issue", agent=agent, owner=owner, scopes=scopes, tier=tier)
        return ident

    def allowed(self, day: float, agent: str, tool: str) -> bool:
        i = self.ids.get(agent)
        if i is None or i.status != "active" or tool not in i.scopes:
            return False
        if i.expires is not None and day > i.expires:
            return False
        return True

    def use(self, day: float, agent: str, tool: str) -> bool:
        ok = self.allowed(day, agent, tool)
        if ok:
            self.ids[agent].used[tool] = day
        return ok

    def needs_approval(self, agent: str, tool: str) -> bool:
        t = self.tools[tool]
        if not t["write"]:
            return False
        tier = self.ids[agent].tier
        risky = t.get("egress") or RISK_ORDER[t["risk"]] >= 2
        return tier == 0 or (tier == 1 and risky) or (tier == 2 and t["risk"] == "critical")

    def revoke(self, day: float, agent: str, reason: str) -> None:
        self.ids[agent].status = "revoked"
        self.log(day, "revoke", agent=agent, reason=reason)

    def suspend(self, day: float, agent: str, reason: str) -> None:
        self.ids[agent].status = "suspended"
        self.log(day, "suspend", agent=agent, reason=reason)

    def restore(self, day: float, agent: str, reason: str) -> None:
        self.ids[agent].status = "active"
        self.log(day, "restore", agent=agent, reason=reason)

    def reassign(self, day: float, agent: str, owner: str) -> None:
        self.ids[agent].owner = owner
        self.log(day, "reassign", agent=agent, owner=owner)

    def trim_unused(self, day: float, agent: str, window_days: float) -> set[str]:
        """Least privilege from evidence: drop scopes not used since issue, once the window has passed."""
        i = self.ids[agent]
        if day - i.issued < window_days:
            return set()
        unused = {t for t in i.scopes if t not in i.used}
        if unused:
            i.scopes -= unused
            self.log(day, "trim_scopes", agent=agent, removed=unused)
        return unused

    def evidence(self, day: float, agent: str, evals_passed: bool) -> None:
        i = self.ids[agent]
        if not evals_passed:
            i.clean_since = day
            return
        if i.tier < self.max_tier and day - i.clean_since >= self.promote_after:
            i.tier += 1
            i.clean_since = day
            self.log(day, "promote", agent=agent, tier=i.tier)

    def incident(self, day: float, agent: str) -> None:
        i = self.ids[agent]
        i.tier = 0
        i.clean_since = day
        self.log(day, "demote", agent=agent, tier=0)
