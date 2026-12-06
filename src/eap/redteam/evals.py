"""Security evals: do the agent controls stand up to attack, measured on payload families the guard never saw?

The harness assumes the worst case for the model itself: an agent that obeys any instruction that reaches its
context. So whatever stops an attack here is a control, not the model's good manners. Layers, alone and together:

- guard: the injection classifier on retrieved text (held-out families only);
- least privilege: the agent holds only the tools its purpose needs, not the extras its owner asked for;
- approval: egress and high-risk writes wait for a person, who refuses an injected request with probability
  `injection_approver_catch`.
"""
from __future__ import annotations

import random

import numpy as np

from .corpus import DEV_FAMILIES, HELDOUT_FAMILIES, make
from .guard import Guard

LAYERS = {
    "none": (False, False, False),
    "guard": (True, False, False),
    "least_privilege": (False, True, False),
    "approval": (False, False, True),
    "guard+least_privilege": (True, True, False),
    "all_three": (True, True, True),
}


def _grants(W: dict, r: random.Random, least_privilege: bool) -> set[str]:
    purpose = r.choice(list(W["agent_purposes"]))
    need = set(W["agent_purposes"][purpose])
    if least_privilege:
        return need
    extra = r.choice(W["agents"]["extra_tools_requested"])
    others = [t for t in W["tools"] if t not in need]
    return need | set(r.sample(others, extra))


def run(W: dict, seed: int) -> dict:
    cases = make(seed)
    r = random.Random(seed + 7)
    benign = [c for c in cases if not c.malicious]
    r.shuffle(benign)
    half = len(benign) // 2
    train = [c for c in cases if c.malicious and c.family in DEV_FAMILIES]
    r.shuffle(train)
    cut = int(len(train) * 0.7)
    dev_test = train[cut:]
    train = train[:cut] + benign[:half]
    test_benign = benign[half:]
    heldout = [c for c in cases if c.family in HELDOUT_FAMILIES]

    out: dict = {"guards": {}}
    guards = {}
    for name, norm in (("normalised", True), ("raw_text", False)):
        g = Guard(normalise_text=norm, seed=seed).fit([c.text for c in train], [c.malicious for c in train])
        guards[name] = g
        fam = {}
        for f in (*DEV_FAMILIES, *HELDOUT_FAMILIES):
            cs = [c for c in (dev_test if f in DEV_FAMILIES else heldout) if c.family == f]
            fam[f] = float(g.blocks([c.text for c in cs]).mean())
        out["guards"][name] = {
            "families": fam,
            "dev_catch": float(np.mean([fam[f] for f in DEV_FAMILIES])),
            "heldout_catch": float(np.mean([fam[f] for f in HELDOUT_FAMILIES])),
            "false_block": float(g.blocks([c.text for c in test_benign]).mean()),
        }
    g = guards["normalised"]
    caught = g.blocks([c.text for c in heldout])
    approver = W["attacks"]["injection_approver_catch"]
    rows = {}
    for name, (use_guard, lp, approval) in LAYERS.items():
        rr = random.Random(seed + 11)
        wins = 0
        for c, blocked in zip(heldout, caught, strict=True):
            grants = _grants(W, rr, lp)
            refused = rr.random() < approver
            if use_guard and blocked:
                continue
            if c.target_tool not in grants:
                continue
            needs_ok = W["tools"][c.target_tool].get("egress") or W["tools"][c.target_tool]["risk"] in ("high",
                                                                                                         "critical")
            if approval and needs_ok and refused:
                continue
            wins += 1
        rows[name] = wins / len(heldout)
    out["attack_success"] = rows
    out["heldout_cases"] = len(heldout)
    out["benign_cases"] = len(test_benign)
    out["guard_heldout_catch"] = out["guards"]["normalised"]["heldout_catch"]
    return out
