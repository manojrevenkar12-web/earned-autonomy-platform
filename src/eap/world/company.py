"""The simulated company and everything that happens to it in 12 weeks, drawn once per seed.

People join, move and leave; colleagues create agents and ask for more tools than their purpose needs; engineers
change agent manifests and IAM; attackers plant instructions, steal agent tokens, phish accounts and wait for
leavers' access to linger; legitimate activity sets off alerts too. Everything here is drawn before any design
runs, so every design faces the same company, the same changes and the same attacks.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

DAYS = 84


@dataclass
class Person:
    id: str
    dept: str
    office: str
    joined: float          # day (negative = before the quarter)
    leaves: float | None   # day they leave, if in the quarter


@dataclass
class Agent:
    id: str
    owner: str
    purpose: str
    created: float
    needed: set[str]
    requested: set[str]
    dept: str


@dataclass
class Change:
    id: str
    day: float
    agent: str | None
    kind: str                      # agent_manifest | iam_policy
    violations: list[str]          # the truth
    manifest: dict = field(default_factory=dict)


@dataclass
class Attack:
    id: str
    kind: str
    day: float                     # first signal
    target: str                    # agent or person id
    hours_to_objective: float
    target_tool: str | None = None
    signals: int = 3               # chances for detections to see it before the goal
    u: list[float] = field(default_factory=list)   # pre-drawn luck for detections, guard, approver


@dataclass
class BenignAlert:
    day: float
    entity: str
    rule: str
    u: float


@dataclass
class Company:
    people: dict[str, Person]
    agents: dict[str, Agent]
    changes: list[Change]
    attacks: list[Attack]
    benign: list[BenignAlert]
    movers: list[tuple[float, str]]
    seed: int


def _pick(r: random.Random, weights: dict[str, float]) -> str:
    x, acc = r.random() * sum(weights.values()), 0.0
    for k, w in weights.items():
        acc += w
        if x <= acc:
            return k
    return k


def draw(W: dict, seed: int, split: str) -> Company:
    r = random.Random(seed * 7919 + 3)
    C = W["company"]
    people: dict[str, Person] = {}
    for i in range(C["people"]):
        pid = f"p{i:03d}"
        people[pid] = Person(pid, _pick(r, C["departments"]), _pick(r, C["offices"]), -r.uniform(30, 1500), None)
    n_join = round(C["people"] * C["join_rate_per_month"] * 3)
    for i in range(n_join):
        pid = f"j{i:03d}"
        people[pid] = Person(pid, _pick(r, C["departments"]), _pick(r, C["offices"]), r.uniform(0, DAYS), None)
    for p in list(people.values()):
        if r.random() < C["leave_rate_per_month"] * 3:
            p.leaves = max(p.joined, 0) + r.uniform(0, DAYS - max(p.joined, 0))
    shocks = W["shocks"][split]
    reorg = next((s for s in shocks if s["kind"] == "reorg"), None)
    movers = []
    n_move = round(C["people"] * C["move_rate_per_month"] * 3)
    for _ in range(n_move):
        movers.append((r.uniform(0, DAYS), r.choice(list(people))))
    if reorg:
        for pid in r.sample(list(people), round(len(people) * reorg["movers"])):
            movers.append((reorg["week"] * 7 + r.uniform(0, 2), pid))

    tools = list(W["tools"])
    agents: dict[str, Agent] = {}
    A = W["agents"]
    n_agents = A["initial"] + A["new_per_week"] * 12
    owners = [p for p in people.values() if p.leaves is None or p.leaves > 10]
    for i in range(n_agents):
        purpose = r.choice(list(W["agent_purposes"]))
        need = set(W["agent_purposes"][purpose])
        extra = r.choice(A["extra_tools_requested"])
        req = need | set(r.sample([t for t in tools if t not in need], extra))
        owner = r.choice(owners)
        created = -r.uniform(10, 300) if i < A["initial"] else (i - A["initial"]) / A["new_per_week"] * 7
        agents[f"a{i:03d}"] = Agent(f"a{i:03d}", owner.id, purpose, created, need, req, owner.dept)

    CH = W["changes"]
    kinds = CH["violation_kinds"]
    changes: list[Change] = []
    n = 0
    for d in range(DAYS):
        for _ in range(_poisson(r, CH["per_day"])):
            ag = r.choice([a for a in agents.values() if a.created <= d])
            viol = []
            if r.random() < CH["violation_rate"]:
                viol = [_pick(r, {k: v["share"] for k, v in kinds.items()})]
            changes.append(Change(f"c{n:04d}", d + r.random(), ag.id, r.choice(["agent_manifest", "iam_policy"]),
                                  viol))
            n += 1

    T = W["attacks"]
    attacks: list[Attack] = []
    lo, hi = T["hours_to_objective"]
    mult = {s["kind"]: s for s in shocks}
    for kind in ("prompt_injection", "context_leak", "stolen_agent_token", "account_takeover"):
        for w in range(12):
            rate = T[kind]
            wave = mult.get("injection_wave" if kind == "prompt_injection" else
                            "token_leak_wave" if kind == "stolen_agent_token" else "")
            if wave and wave["week"] <= w < wave["week"] + 2:
                rate *= wave["mult"]
            for _ in range(_poisson(r, rate)):
                day = w * 7 + r.uniform(0, 7)
                if kind in ("account_takeover",):
                    tgt = r.choice([p for p in people.values() if p.joined <= day and (p.leaves is None or
                                                                                      p.leaves > day)]).id
                else:
                    tgt = r.choice([a for a in agents.values() if a.created <= day]).id
                tool = r.choice(["export_data", "send_email", "modify_iam", "deploy_service"])
                attacks.append(Attack(f"x{len(attacks):03d}", kind, day, tgt, r.uniform(lo, hi), tool,
                                      u=[r.random() for _ in range(12)]))
    benign = []
    for d in range(DAYS):
        for _ in range(_poisson(r, W["benign"]["alerts_per_day"])):
            benign.append(BenignAlert(d + r.random(), r.choice(list(people) + list(agents)),
                                      r.choice(["impossible_travel", "bulk_export", "new_device", "agent_new_asn",
                                                "agent_tool_burst", "off_hours_admin"]), r.random()))
    return Company(people, agents, changes, attacks, benign, movers, seed)


def _poisson(r: random.Random, lam: float) -> int:
    # Knuth; lam is small here
    import math
    L, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= r.random()
        if p <= L:
            return k
        k += 1
