"""The triage agent's scoring model, trained on a past quarter's alerts with analysts' verdicts.

The triage agent gathers context for each alert (who or what the entity is, its tier, recent changes, whether the
person is leaving, whether the tool is inside the agent's usual profile), scores it, and then acts within bounds:
contain with a reversible action above `contain_above`, close below `close_below`, and hand everything in between to
an analyst with the context attached. Irreversible actions are never the triage agent's to take unless a design
switches `reversible` off, which exists only to measure the cost.
"""
from __future__ import annotations

import random

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier

from ..world.company import draw
from ..world.sim import _rng, alert_features


def train(W: dict, seed: int) -> HistGradientBoostingClassifier:
    co = draw(W, seed + 1000, "dev")            # an earlier quarter: same company shape, different events
    r = random.Random(seed)
    X, y = [], []
    for b in co.benign:
        is_agent = b.entity.startswith("a")
        X.append(alert_features(_rng(seed, b.day, b.entity, "past"), False, is_agent, r.choice([1, 2, 2, 3]),
                                r.choice([-1, 0, 1, 2])))
        y.append(0)
    for x in co.attacks:
        if x.kind not in ("stolen_agent_token", "account_takeover"):
            continue
        is_agent = x.kind == "stolen_agent_token"
        for k in range(4):                       # several alerts per past incident
            X.append(alert_features(_rng(seed, x.id, k, "past"), True, is_agent, r.choice([2, 3]),
                                    r.choice([-1, 0, 1, 2])))
            y.append(1)
    m = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.08, random_state=seed)
    X, y = np.array(X), np.array(y)
    m.fit(X, y)
    return m


def thresholds(m, W: dict, seed: int, close_share: float, contain_precision: float) -> tuple[float, float]:
    """Set the agent's bounds on earlier quarters' alerts: close the `close_share` least suspicious benign alerts,
    contain only where the precision at that score was at least `contain_precision`."""
    r = random.Random(seed + 1)
    Xb, Xt = [], []
    for q in range(3):                           # the three quarters before this one
        co = draw(W, seed + 2000 + q, "dev")
        Xb += [alert_features(_rng(seed, q, b.day, b.entity, "cal"), False, b.entity.startswith("a"),
                              r.choice([1, 2, 2, 3]), r.choice([-1, 0, 1, 2])) for b in co.benign]
        Xt += [alert_features(_rng(seed, q, x.id, k, "cal"), True, x.kind == "stolen_agent_token", r.choice([2, 3]),
                              r.choice([-1, 0, 1, 2]))
               for x in co.attacks if x.kind in ("stolen_agent_token", "account_takeover") for k in range(4)]
    Xb, Xt = np.array(Xb), np.array(Xt)
    pb, pt = m.predict_proba(Xb)[:, 1], m.predict_proba(Xt)[:, 1]
    close_below = float(np.quantile(pb, close_share))
    contain_above = 1.0
    for th in np.unique(np.concatenate([pb, pt]))[::-1]:
        tp, fp = (pt >= th).sum(), (pb >= th).sum()
        if tp + fp and tp / (tp + fp) >= contain_precision:
            contain_above = float(th)
    return close_below, contain_above
