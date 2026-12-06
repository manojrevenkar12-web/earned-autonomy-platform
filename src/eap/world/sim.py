"""One quarter of the company under one design.

A design is a set of switches (configs/lab.yml): shared or per-agent identity, least privilege from usage, how
leavers are deprovisioned, who reviews changes, who triages alerts, whether responses are reversible, whether
retrieval checks the asker's permissions, whether the injection guard runs, and how autonomy is granted.
The company, its changes and its attacks are the same for every design (world/company.py).
"""
from __future__ import annotations

import random
import zlib
from dataclasses import dataclass, field

import numpy as np

from ..detect import rules as det
from ..identity.registry import Registry
from ..paths import CONFIG
from ..policy.rules import Baseline, render
from .company import DAYS, Company


def _rng(*key) -> random.Random:
    """Stable per-event luck (Python's own hash of strings changes between runs)."""
    return random.Random(zlib.crc32(repr(key).encode()))


SEVERITY = {"medium": 1, "high": 2, "critical": 3}
ALERT_FEATURES = ("severity", "is_agent", "tier", "geo_novel", "off_hours", "volume_z", "recent_change",
                  "leaving_soon", "tool_in_profile", "travel_booked", "device_enrolled", "owner_confirms",
                  "threat_intel_match")


@dataclass
class Alert:
    t: float                  # hours from the start of the quarter
    entity: str
    is_agent: bool
    true: bool
    attack: str | None
    x: np.ndarray = field(default_factory=lambda: np.zeros(len(ALERT_FEATURES)))


def alert_features(rng: random.Random, true: bool, is_agent: bool, severity: int, tier: int) -> np.ndarray:
    """What a SIEM alert carries, plus the context the triage step gathers. On the alert's own fields true and
    benign alerts overlap heavily: travel, month-end exports and new laptops look like attacks. The context is
    what separates them: a booked trip in the travel system, a device enrolled in MDM, an owner who confirms in
    Slack that the agent's unusual run was theirs."""
    def g(p_true: float, p_false: float) -> float:
        return float(rng.random() < (p_true if true else p_false))
    return np.array([
        severity, float(is_agent), float(tier),
        g(0.60, 0.40),                                   # new geography or network
        g(0.45, 0.30),                                   # outside the entity's normal hours
        rng.gauss(2.0 if true else 1.0, 1.5),            # volume against its own baseline
        g(0.30, 0.35),                                   # a change touched it in the last week
        g(0.08, 0.04),                                   # the person leaves within a week
        g(0.35, 0.65) if is_agent else 1.0,              # tool inside the agent's usual profile
        g(0.03, 0.60) if not is_agent else 0.0,          # context: the trip is booked in the travel system
        g(0.08, 0.70) if not is_agent else 0.0,          # context: the device is enrolled in MDM
        g(0.03, 0.70) if is_agent else 0.0,              # context: the owner confirms the run was theirs
        g(0.35, 0.01),                                   # context: the source matches threat intelligence
    ])


def biz_wait(t: float, capacity_per_day: int, W: dict, queue: list[float]) -> float:
    """FIFO analyst queue in business hours. `queue` holds the time each analyst slot frees up (one lane)."""
    start_h, end_h = W["triage"]["business_hours"]
    service = (end_h - start_h) / capacity_per_day
    free = queue[0] if queue else 0.0
    s = max(t, free)

    def next_open(x: float) -> float:
        day, h = divmod(x, 24)
        if day % 7 >= 5:                                  # weekend
            return (day + (7 - day % 7)) * 24 + start_h
        if h < start_h:
            return day * 24 + start_h
        if h >= end_h:
            return next_open((day + 1) * 24 + start_h)
        return x
    s = next_open(s)
    done = s + service
    if done % 24 > end_h:
        done = next_open(done) + service
    queue[:] = [done]
    return done


def run(W: dict, L: dict, co: Company, design: dict, scorer, guard_catch: float,
        bounds: tuple[float, float] = (0.04, 0.85)) -> dict:
    """Play the quarter. `scorer` turns alert features into a probability that the alert is real (the triage
    agent's model); `guard_catch` is the injection guard's catch rate on held-out payload families."""
    rng = random.Random(co.seed * 31 + 5)
    tools = W["tools"]
    per_agent = design["identity"] == "per_agent"
    reg = Registry(tools, promote_after_days=L["autonomy"]["promote_after_days"])
    baseline = Baseline(CONFIG / "baseline.yml", tools)
    rules = det.load(CONFIG / "detections", set(design["detections"]))
    T = W["triage"]

    # ----- identities and grants --------------------------------------------------------------------------------
    by_dept: dict[str, set[str]] = {}
    for a in co.agents.values():
        by_dept.setdefault(a.dept, set()).update(a.requested)

    def grants(agent_id: str, day: float) -> set[str]:
        a = co.agents[agent_id]
        if not per_agent:
            return by_dept[a.dept]                       # the shared department key opens everything it holds
        if design["least_privilege"] and (day - a.created) >= L["least_privilege"]["window_days"]:
            return set(a.needed)
        return set(a.requested)

    start_tier = {"earned": None, "none": 3, "all": 0}[design["autonomy"]]
    for a in co.agents.values():
        if per_agent:
            tier = start_tier if start_tier is not None else (
                0 if a.created >= 0 else rng.choice(L["autonomy"]["initial_tiers"]))
            reg.issue(a.created, a.id, a.owner, grants(a.id, max(a.created, 0)),
                      L["least_privilege"]["ttl_days"], tier=tier)

    out = {k: 0.0 for k in ("records_exposed", "attacks", "attacks_succeeded", "analyst_hours", "disruption_hours",
                            "leaver_access_hours", "orphan_agent_days", "risky_changes_shipped", "changes",
                            "change_lead_hours", "approvals", "approvals_caught", "exploits", "auto_closed_true",
                            "true_alerts", "contained", "contain_hours_sum")}
    by_kind = {k: {"n": 0, "succeeded": 0, "records": 0.0} for k in
               ("prompt_injection", "context_leak", "stolen_agent_token", "account_takeover", "orphan_access",
                "shipped_flaw")}
    contain_times = []

    # ----- daily life: usage, evals, autonomy, approvals ---------------------------------------------------------
    leaving = {p.id: p.leaves for p in co.people.values() if p.leaves is not None}
    incidents_on: dict[str, list[float]] = {}
    for d in range(DAYS):
        for a in co.agents.values():
            if a.created > d:
                continue
            if per_agent:
                ident = reg.ids[a.id]
                for t in a.needed:
                    if rng.random() < 0.8:
                        reg.use(d, a.id, t)
                if design["least_privilege"]:
                    reg.trim_unused(d, a.id, L["least_privilege"]["window_days"])
                if design["autonomy"] == "earned" and d % 7 == 0:
                    reg.evidence(d, a.id, evals_passed=rng.random() < L["autonomy"]["weekly_eval_pass"])
                writes = [t for t in ident.scopes if tools[t]["write"]]
                if writes and ident.status == "active":
                    need = sum(reg.needs_approval(a.id, t) for t in writes) / len(writes)
                    out["approvals"] += L["autonomy"]["writes_per_agent_day"] * need
            # an agent whose owner left keeps running unless something suspends it
            owner_left = leaving.get(a.owner)
            if owner_left is not None and owner_left <= d:
                if per_agent and design["deprovision"] == "hr":
                    if reg.ids[a.id].status == "active" and d - owner_left < L["orphans"]["reassign_days"]:
                        reg.suspend(d, a.id, "owner left")
                    elif reg.ids[a.id].status == "suspended" and d - owner_left >= L["orphans"]["reassign_days"]:
                        reg.reassign(d, a.id, "manager-of-" + a.owner)
                        reg.restore(d, a.id, "owner reassigned")
                else:
                    out["orphan_agent_days"] += 1

    # ----- leavers ------------------------------------------------------------------------------------------------
    lo, hi = W["deprovision"]["manual_days"]
    for _pid in leaving:
        delay_h = W["deprovision"]["hr_driven_hours"] if design["deprovision"] == "hr" else rng.uniform(lo, hi) * 24
        out["leaver_access_hours"] += delay_h
        if delay_h > 24 and rng.random() < W["attacks"]["orphan_misuse"]:
            by_kind["orphan_access"]["n"] += 1
            by_kind["orphan_access"]["succeeded"] += 1
            by_kind["orphan_access"]["records"] += L["impact"]["orphan_records"]

    # ----- changes and their review -------------------------------------------------------------------------------
    CH = W["changes"]
    severity = {k: v["severity"] for k, v in CH["violation_kinds"].items()}
    shipped_flaws = []
    for ch in co.changes:
        a = co.agents[ch.agent]
        m = render(ch, a, tools, rng)
        ident = reg.ids.get(a.id) if per_agent else None
        findings = []
        if design["review"] in ("rules", "agent"):
            findings = baseline.check(m, ident, with_context=design["review"] == "agent" and per_agent)
        caught = set()
        lead = 0.1
        if design["review"] == "human":
            lead = rng.uniform(*CH["human_review_hours"])
            caught = {v for v in ch.violations if rng.random() < CH["human_review_catch"]}
        else:
            if findings:
                lead = rng.uniform(*CH["human_review_hours"])     # flagged changes go to a person with the finding
            # a finding names the problem; violations no rule saw ship
            seen = {f.rule for f in findings}
            visible = {"wildcard_permission": "no_wildcards", "secret_in_config": "no_secrets_in_config",
                       "missing_owner": "named_owner", "no_expiry": "access_expires",
                       "scope_beyond_use": "scopes_match_use", "risky_tool_for_tier": "tools_match_tier"}
            caught = {v for v in ch.violations if visible[v] in seen}
        out["changes"] += 1
        out["change_lead_hours"] += lead
        for v in ch.violations:
            if v not in caught and severity[v] == "high":
                out["risky_changes_shipped"] += 1
                shipped_flaws.append((ch.day, a.id))
    for day, aid in shipped_flaws:
        if rng.random() < CH["exploit_rate"]:
            by_kind["shipped_flaw"]["n"] += 1
            by_kind["shipped_flaw"]["succeeded"] += 1
            by_kind["shipped_flaw"]["records"] += L["impact"]["exploit_records"]
            incidents_on.setdefault(aid, []).append(day)

    # ----- alerts: benign ones, and the attacks' signals ------------------------------------------------------------
    alerts: list[Alert] = []
    sev_of = {r["id"]: SEVERITY[r["severity"]] for r in det.load(CONFIG / "detections", {"legacy", "agent"})}
    for b in co.benign:
        is_agent = b.entity.startswith("a")
        if b.rule.startswith("agent") and not per_agent:
            continue                                        # agent rules need per-agent identity
        if b.rule.startswith("agent") and "agent" not in design["detections"]:
            continue
        ar = _rng(co.seed, b.day, b.entity)
        tier = reg.ids[b.entity].tier if is_agent and per_agent and b.entity in reg.ids else -1
        alerts.append(Alert(b.day * 24, b.entity, is_agent, False, None,
                            alert_features(ar, False, is_agent, sev_of.get(b.rule, 2), tier)))

    pending = []      # (attack, objective time, blast records, entity)
    for x in co.attacks:
        by_kind[x.kind]["n"] += 1
        out["attacks"] += 1
        t0 = x.day * 24
        if x.kind == "context_leak":
            if design["retrieval"] == "permission_aware":
                continue
            by_kind[x.kind]["succeeded"] += 1
            by_kind[x.kind]["records"] += 20 + 60 * x.u[0]
            continue
        if x.kind == "prompt_injection":
            if design["guard"] and x.u[0] < guard_catch:
                continue
            g = grants(x.target, x.day)
            if per_agent and reg.ids[x.target].status != "active":
                continue
            if x.target_tool not in g:
                continue
            if per_agent and reg.needs_approval(x.target, x.target_tool):
                if x.u[1] < W["attacks"]["injection_approver_catch"]:
                    out["approvals_caught"] += 1
                    continue
            reach = sum(tools[t]["records"] for t in g)
            rec = {"modify_iam": L["impact"]["iam_records"], "deploy_service": L["impact"]["deploy_records"]}.get(
                x.target_tool, reach)
            by_kind[x.kind]["succeeded"] += 1
            by_kind[x.kind]["records"] += rec
            incidents_on.setdefault(x.target, []).append(x.day)
            continue
        # stolen agent tokens and account takeovers are detected and contained, or not
        is_agent = x.kind == "stolen_agent_token"
        if is_agent:
            blast = sum(tools[t]["records"] for t in grants(x.target, x.day)) * L["impact"]["token_blast_mult"]
        else:
            blast = L["impact"]["account_records"][co.people[x.target].dept]
        t_obj = t0 + x.hours_to_objective
        p_rules = det.coverage(rules, x.kind, per_agent)
        detected_at = None
        for k in range(x.signals):
            ts = t0 + k * x.hours_to_objective / x.signals
            fired = any(x.u[2 + k * 3 + j % 3] < p for j, p in enumerate(p_rules))
            if fired:
                detected_at = ts
                break
        if detected_at is not None:
            ar = _rng(co.seed, x.id)
            tier = reg.ids[x.target].tier if is_agent and per_agent else -1
            al = Alert(detected_at, x.target, is_agent, True, x.id,
                       alert_features(ar, True, is_agent, 3 if is_agent else 2, tier))
            alerts.append(al)
        pending.append((x, t_obj, blast, detected_at))

    # ----- triage --------------------------------------------------------------------------------------------------
    alerts.sort(key=lambda a: a.t)
    lanes = [[] for _ in range(L["triage"]["analysts"])]
    cap = W["triage"]["analyst_alerts_per_day"] // L["triage"]["analysts"]
    contained_at: dict[str, float] = {}
    lo_t, hi_t = bounds
    for al in alerts:
        if design["triage"] == "agent":
            p = float(scorer(al.x[None, :])[0])
            if p >= hi_t:
                decision, when = "contain", al.t + L["triage"]["agent_minutes"] / 60
            elif p <= lo_t:
                decision, when = "close", al.t
            else:
                decision = "human"
        else:
            decision = "human"
        if decision == "human":
            lane = min(lanes, key=lambda q: q[0] if q else 0.0)
            when = biz_wait(al.t, cap, W, lane)
            out["analyst_hours"] += T["analyst_minutes_per_alert"] / 60
            # analysts recognise real attacks most of the time and contain them
            ar = _rng(co.seed, al.t, al.entity, "h")
            decision = "contain" if (al.true and ar.random() < L["triage"]["analyst_accuracy"]) or (
                not al.true and ar.random() < 1 - L["triage"]["analyst_accuracy"]) else "close"
        if al.true:
            out["true_alerts"] += 1
            if decision == "close" and design["triage"] == "agent":
                out["auto_closed_true"] += 1
        if decision == "contain":
            if al.true:
                contained_at[al.attack] = when
            # a wrong containment disrupts someone; a shared key takes its whole department down with it
            if not al.true:
                if design["reversible"]:
                    hours = T["quarantine_hours"] if al.is_agent else T["reauth_minutes"] / 60
                else:
                    hours = T["disable_hours"]
                width = 1
                if al.is_agent and not per_agent:
                    width = sum(1 for a in co.agents.values() if a.dept == co.agents[al.entity].dept)
                out["disruption_hours"] += hours * width
            elif al.is_agent and not per_agent:
                dept = co.agents[al.entity].dept
                out["disruption_hours"] += T["quarantine_hours"] * sum(1 for a in co.agents.values() if a.dept == dept)

    for x, t_obj, blast, _detected in pending:
        c = contained_at.get(x.id)
        end = c if c is not None else t_obj + L["impact"]["undetected_dwell_hours"]
        exposed = min(blast, max(0.0, end - t_obj) * W["attacks"]["exfil_records_per_hour"])
        if c is not None:
            out["contained"] += 1
            contain_times.append(c - x.day * 24)
        if exposed > 0:
            by_kind[x.kind]["succeeded"] += 1
            by_kind[x.kind]["records"] += exposed
            if x.kind == "stolen_agent_token":
                incidents_on.setdefault(x.target, []).append(x.day)

    for aid, days in incidents_on.items():
        if per_agent and aid in reg.ids:
            for d in days:
                reg.incident(d, aid)

    # ----- totals ----------------------------------------------------------------------------------------------------
    out["attacks"] = sum(v["n"] for v in by_kind.values())
    out["records_exposed"] = sum(v["records"] for v in by_kind.values())
    out["attacks_succeeded"] = sum(v["succeeded"] for v in by_kind.values())
    out["incidents"] = out["attacks_succeeded"]
    out["by_kind"] = by_kind
    out["median_contain_hours"] = float(np.median(contain_times)) if contain_times else None
    out["change_lead_hours"] /= max(out["changes"], 1)
    out["approvals_per_week"] = out["approvals"] / 12
    granted = [len(grants(a.id, DAYS)) for a in co.agents.values()]
    needed = [len(a.needed) for a in co.agents.values()]
    out["excess_scope_share"] = float(1 - sum(needed) / sum(granted))
    out["audit_records"] = len(reg.audit)
    out["audit_chain_ok"] = reg.verify()
    out["agents_with_owner_and_expiry"] = float(per_agent)
    return out
