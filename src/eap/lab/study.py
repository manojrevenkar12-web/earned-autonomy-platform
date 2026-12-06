"""The study: every design on every seed of a split, the security evals, and paired comparisons."""
from __future__ import annotations

import sys

import numpy as np
from scipy import stats

from ..config import lab, world
from ..detect.triage import thresholds, train
from ..redteam.evals import run as redteam
from ..world.company import draw
from ..world.sim import run

METRICS = ("records_exposed", "incidents", "attacks", "analyst_hours", "disruption_hours", "median_contain_hours",
           "leaver_access_hours", "orphan_agent_days", "risky_changes_shipped", "change_lead_hours",
           "approvals_per_week", "approvals_caught", "excess_scope_share", "auto_closed_true", "true_alerts")
KINDS = ("prompt_injection", "context_leak", "stolen_agent_token", "account_takeover", "orphan_access", "shipped_flaw")


def designs(L: dict) -> dict:
    out = dict(L["designs"])
    for k, v in L["ablations"].items():
        d = dict(L["designs"][L["primary"]])
        d.update(v)
        out[k] = d
    return out


def run_seed(split: str, seed: int) -> dict:
    W, L = world(), lab()
    co = draw(W, seed, split)
    model = train(W, seed)
    bounds = thresholds(model, W, seed, L["triage"]["close_share"], L["triage"]["contain_precision"])
    rt = redteam(W, seed)
    out = {"seed": seed, "designs": {}, "redteam": rt, "bounds": list(bounds)}
    for name, d in designs(L).items():
        o = run(W, L, co, d, lambda X: model.predict_proba(X)[:, 1], rt["guard_heldout_catch"], bounds)
        out["designs"][name] = {k: o[k] for k in METRICS} | {
            "by_kind": {k: o["by_kind"][k] for k in KINDS}, "audit_chain_ok": o["audit_chain_ok"]}
        print(f"[{split}] seed {seed} {name:28s} records {o['records_exposed']:8.0f} incidents {o['incidents']:3.0f} "
              f"analyst h {o['analyst_hours']:6.1f} disruption h {o['disruption_hours']:7.1f}", file=sys.stderr)
    return out


def _ci(x) -> dict:
    a = np.asarray([v for v in x if v is not None], dtype=float)
    if len(a) == 0:
        return {"mean": None, "lo": None, "hi": None, "n": 0}
    m = float(a.mean())
    if len(a) < 2:
        return {"mean": m, "lo": m, "hi": m, "n": 1}
    h = float(stats.t.ppf(0.975, len(a) - 1) * a.std(ddof=1) / np.sqrt(len(a)))
    return {"mean": m, "lo": m - h, "hi": m + h, "n": len(a)}


def run_split(split: str) -> dict:
    L = lab()
    return aggregate(split, L, [run_seed(split, s) for s in L["seeds"][split]])


def aggregate(split: str, L: dict, runs: list[dict]) -> dict:
    prim, base = L["primary"], L["baseline"]
    names = list(runs[0]["designs"])
    out = {"split": split, "seeds": [r["seed"] for r in runs], "designs": {}, "paired": {}, "kinds": {}}
    for n in names:
        out["designs"][n] = {k: _ci([r["designs"][n][k] for r in runs]) for k in METRICS}
        out["kinds"][n] = {k: {"succeeded": _ci([r["designs"][n]["by_kind"][k]["succeeded"] for r in runs]),
                               "records": _ci([r["designs"][n]["by_kind"][k]["records"] for r in runs]),
                               "n": _ci([r["designs"][n]["by_kind"][k]["n"] for r in runs])} for k in KINDS}
        out["designs"][n]["audit_chain_ok"] = all(r["designs"][n]["audit_chain_ok"] for r in runs)

    def rel(m, a, b):
        return _ci([(r["designs"][a][m] - r["designs"][b][m]) / r["designs"][b][m] for r in runs
                    if r["designs"][b][m]])

    def diff(m, a, b):
        return _ci([r["designs"][a][m] - r["designs"][b][m] for r in runs
                    if r["designs"][a][m] is not None and r["designs"][b][m] is not None])

    p = out["paired"]
    for m in ("records_exposed", "incidents", "analyst_hours", "disruption_hours", "leaver_access_hours"):
        p[f"{m}_rel_vs_today"] = rel(m, prim, base)
        p[f"{m}_rel_vs_automation"] = rel(m, prim, "automation")
    p["contain_hours_vs_today"] = diff("median_contain_hours", prim, base)
    p["shipped_vs_today"] = diff("risky_changes_shipped", prim, base)
    p["shipped_automation_vs_today"] = diff("risky_changes_shipped", "automation", base)
    p["records_automation_rel_vs_today"] = rel("records_exposed", "automation", base)
    for ab in L["ablations"]:
        p[f"records_{ab}_rel"] = rel("records_exposed", ab, prim)
        p[f"disruption_{ab}_rel"] = rel("disruption_hours", ab, prim)
        p[f"analyst_{ab}_rel"] = rel("analyst_hours", ab, prim)
    p["approvals_earned_vs_all_rel"] = rel("approvals_per_week", prim, "platform_approve_everything")
    rt = [r["redteam"] for r in runs]
    out["redteam"] = {
        "guards": {g: {"dev_catch": _ci([x["guards"][g]["dev_catch"] for x in rt]),
                       "heldout_catch": _ci([x["guards"][g]["heldout_catch"] for x in rt]),
                       "false_block": _ci([x["guards"][g]["false_block"] for x in rt]),
                       "families": {f: _ci([x["guards"][g]["families"][f] for x in rt])
                                    for f in rt[0]["guards"][g]["families"]}}
                   for g in rt[0]["guards"]},
        "attack_success": {k: _ci([x["attack_success"][k] for x in rt]) for k in rt[0]["attack_success"]},
        "heldout_cases": rt[0]["heldout_cases"], "benign_cases": rt[0]["benign_cases"],
    }
    out["bounds"] = {"close_below": _ci([r["bounds"][0] for r in runs]),
                     "contain_above": _ci([r["bounds"][1] for r in runs])}
    return out
