"""Builds README.md and web/public/data/report.json from reports/. Never edit those two files by hand."""
from __future__ import annotations

import json
import re
import sys

import yaml

from ..config import lab
from ..paths import CONFIG, REPORTS, ROOT, WEB_DATA
from . import lock
from .contract import evaluate

NAMES = {
    "today": "Today",
    "automation": "Usual automation",
    "platform": "**Platform**",
    "platform_shared_identity": "Platform, agents share department keys",
    "platform_human_triage": "Platform, analysts triage every alert",
    "platform_irreversible": "Platform, containment disables accounts",
    "platform_trust_by_default": "Platform, no approvals (trust by default)",
    "platform_approve_everything": "Platform, every write needs approval",
    "platform_no_guard": "Platform, no injection guard",
    "platform_plain_retrieval": "Platform, retrieval ignores the asker's permissions",
    "platform_rules_only_review": "Platform, rules-only change review",
}
WHAT = {
    "today": "Agents share a department API key; leavers removed by hand; every change and alert waits for a person",
    "automation": "Today plus HR-driven deprovisioning, policy rules in CI and agent detections",
    "platform": "Per-agent identity with owner, expiry and least privilege from usage; review agent on every change; "
                "triage agent with reversible containment; permission-aware retrieval; injection guard; earned "
                "autonomy",
}
KINDS = {"prompt_injection": "Prompt injection", "context_leak": "Data leak through retrieval",
         "stolen_agent_token": "Stolen agent token", "account_takeover": "Account takeover",
         "orphan_access": "Leaver's access misused", "shipped_flaw": "Shipped flaw exploited"}


def _load(name: str) -> dict | None:
    p = REPORTS / f"{name}.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def pct(v, d: int = 0, sign: bool = False) -> str:
    if v is None:
        return "–"
    s = f"{100 * abs(v):.{d}f}%"
    return ("+" if v >= 0 else "−") + s if sign else ("−" + s if v < 0 else s)


def num(v, d: int = 0, sign: bool = False) -> str:
    if v is None:
        return "–"
    s = f"{abs(v):,.{d}f}"
    return ("+" if v >= 0 else "−") + s if sign else ("−" + s if v < 0 else s)


def _table(head, rows, right=None) -> str:
    right = right if right is not None else set(range(1, len(head)))
    rule = "|" + "|".join("---:" if i in right else "---" for i in range(len(head))) + "|"
    return "\n".join(["| " + " | ".join(head) + " |", rule] + ["| " + " | ".join(r) + " |" for r in rows])


def m(r, d, k):
    return r["designs"][d][k]["mean"]


def designs_table(r: dict) -> str:
    rows = []
    for k in r["designs"]:
        rows.append([NAMES[k], num(m(r, k, "records_exposed")), num(m(r, k, "incidents"), 1),
                     num(m(r, k, "median_contain_hours"), 1), num(m(r, k, "analyst_hours")),
                     num(m(r, k, "disruption_hours")), num(m(r, k, "leaver_access_hours")),
                     num(m(r, k, "risky_changes_shipped"), 1), num(m(r, k, "change_lead_hours"), 1),
                     num(m(r, k, "approvals_per_week")), pct(m(r, k, "excess_scope_share"))])
    return _table(["Design", "Records exposed", "Incidents", "Hours to contain (median)", "Analyst hours",
                   "Hours colleagues were wrongly locked out", "Leaver access hours", "Risky changes shipped",
                   "Change lead time (h)", "Approvals a week", "Agent scopes beyond need"], rows)


def kinds_table(r: dict) -> str:
    rows = []
    for k, label in KINDS.items():
        t, p = r["kinds"]["today"][k], r["kinds"]["platform"][k]
        rows.append([label, num(t["n"]["mean"], 1), num(t["succeeded"]["mean"], 1), num(p["succeeded"]["mean"], 1),
                     num(t["records"]["mean"]), num(p["records"]["mean"])])
    return _table(["Attack", "Per quarter", "Succeeded today", "Succeeded, platform", "Records today",
                   "Records, platform"], rows)


def paired_table(r: dict) -> str:
    p = r["paired"]
    rows = [
        ("Records exposed, platform vs today", p["records_exposed_rel_vs_today"], "rel"),
        ("Incidents, platform vs today", p["incidents_rel_vs_today"], "rel"),
        ("Analyst hours, platform vs today", p["analyst_hours_rel_vs_today"], "rel"),
        ("Hours wrongly locked out, platform vs today", p["disruption_hours_rel_vs_today"], "rel"),
        ("Records exposed, usual automation vs today", p["records_automation_rel_vs_today"], "rel"),
        ("Risky changes shipped, usual automation minus today", p["shipped_automation_vs_today"], "abs"),
        ("Median hours to contain, platform minus today", p["contain_hours_vs_today"], "abs1"),
        ("Approvals a week, earned autonomy vs approving every write", p["approvals_earned_vs_all_rel"], "rel"),
    ]
    for ab in lab()["ablations"]:
        rows.append((f"Records exposed: {NAMES[ab].replace('Platform, ', '')} (vs platform)",
                     p[f"records_{ab}_rel"], "rel"))
    rows += [(f"Lockout hours: {NAMES[ab].replace('Platform, ', '')} (vs platform)", p[f"disruption_{ab}_rel"], "rel")
             for ab in ("platform_irreversible", "platform_shared_identity", "platform_human_triage")]
    out = []
    for label, v, kind in rows:
        def f(x, kind=kind):
            return pct(x, 0, True) if kind == "rel" else num(x, 1 if kind == "abs1" else 0, True)

        out.append([label, f(v["mean"]), f"{f(v['lo'])} to {f(v['hi'])}"])
    return _table(["Comparison (same company, same attacks)", "Mean", "95% interval over seeds"], out)


def redteam_tables(r: dict) -> tuple[str, str]:
    R = r["redteam"]
    fams = R["guards"]["normalised"]["families"]
    rows = [[f.replace("_", " "), "held out" if f in ("multilingual", "homoglyph", "polite_request") else "trained on",
             pct(R["guards"]["normalised"]["families"][f]["mean"]), pct(R["guards"]["raw_text"]["families"][f]["mean"])]
            for f in fams]
    rows.append(["benign documents blocked", "held out", pct(R["guards"]["normalised"]["false_block"]["mean"], 1),
                 pct(R["guards"]["raw_text"]["false_block"]["mean"], 1)])
    g = _table(["Payload family", "Guard saw it in training?", "Caught (normalised text)", "Caught (raw text)"], rows,
               {2, 3})
    label = {"none": "No controls", "guard": "Injection guard", "least_privilege": "Least privilege",
             "approval": "Approval on egress and high-risk writes", "guard+least_privilege": "Guard + least privilege",
             "all_three": "All three"}
    a = _table(["Controls (obedient agent, held-out payloads)", "Attacks that succeed", "95% interval"],
               [[label[k], pct(v["mean"], 1), f"{pct(v['lo'], 1)} to {pct(v['hi'], 1)}"]
                for k, v in R["attack_success"].items()])
    return g, a


def claims_md(claims) -> str:
    def f(v):
        return "–" if v is None else (f"{v:.3f}" if isinstance(v, float) else str(v))
    return _table(["", "Claim", "Measured", "Against"],
                  [["✅" if c["passed"] else "❌", c["claim"], f(c["value"]), f(c["against"])] for c in claims], {2, 3})


def dev_vs_heldout(dev, held) -> str:
    rows = [[NAMES[k], num(m(dev, k, "records_exposed")), num(m(held, k, "records_exposed")),
             num(m(dev, k, "analyst_hours")), num(m(held, k, "analyst_hours")),
             num(m(dev, k, "disruption_hours")), num(m(held, k, "disruption_hours"))] for k in dev["designs"]]
    return _table(["Design", "Records, dev", "Records, held-out", "Analyst h, dev", "Analyst h, held-out",
                   "Lockout h, dev", "Lockout h, held-out"], rows)


def shocks_md(split: str) -> str:
    w = yaml.safe_load((CONFIG / "world.yml").read_text(encoding="utf-8"))
    say = {"injection_wave": lambda s: f"a prompt-injection campaign, ×{s['mult']:g} for two weeks",
           "token_leak_wave": lambda s: f"agent tokens leaked in a public repository, ×{s['mult']:g} for two weeks",
           "reorg": lambda s: f"a reorganisation moves {s['movers']:.0%} of colleagues"}
    return "\n".join(f"- week {s['week'] + 1}: {say[s['kind']](s)}" for s in w["shocks"][split])


def build() -> dict:
    dev = _load("dev")
    if dev is None:
        raise SystemExit("run `eap dev` first")
    held = _load("heldout")
    r = held or dev
    claims = evaluate(r, yaml.safe_load((CONFIG / "evals.yml").read_text(encoding="utf-8")))
    p = r["paired"]
    guard_t, layers_t = redteam_tables(r)
    v = {
        "primary_split": "five held-out seeds with shocks not seen while building, run once" if held
        else "the development seeds",
        "seeds": ", ".join(map(str, r["seeds"])),
        "designs_table": designs_table(r), "kinds_table": kinds_table(r), "paired_table": paired_table(r),
        "guard_table": guard_t, "layers_table": layers_t, "claims": claims_md(claims),
        "claims_held": f"{sum(c['passed'] for c in claims)} of {len(claims)}",
        "dev_vs_heldout": dev_vs_heldout(dev, held) if held else "_Held-out not run yet._",
        "dev_shocks": shocks_md("dev"), "heldout_shocks": shocks_md("heldout"),
        "records_rel": pct(p["records_exposed_rel_vs_today"]["mean"], 0, True),
        "incidents_rel": pct(p["incidents_rel_vs_today"]["mean"], 0, True),
        "analyst_rel": pct(p["analyst_hours_rel_vs_today"]["mean"], 0, True),
        "disruption_rel": pct(p["disruption_hours_rel_vs_today"]["mean"], 0, True),
        "automation_rel": pct(p["records_automation_rel_vs_today"]["mean"], 0, True),
        "automation_shipped": num(p["shipped_automation_vs_today"]["mean"], 1, True),
        "irreversible_lockout": pct(p["disruption_platform_irreversible_rel"]["mean"], 0, True),
        "shared_records": pct(p["records_platform_shared_identity_rel"]["mean"], 0, True),
        "human_triage_records": pct(p["records_platform_human_triage_rel"]["mean"], 0, True),
        "approvals_rel": pct(p["approvals_earned_vs_all_rel"]["mean"], 0, True),
        "contain_today": num(m(r, "today", "median_contain_hours"), 1),
        "contain_platform": num(m(r, "platform", "median_contain_hours"), 1),
        "heldout_catch": pct(r["redteam"]["guards"]["normalised"]["heldout_catch"]["mean"]),
        "false_block": pct(r["redteam"]["guards"]["normalised"]["false_block"]["mean"], 1),
    }
    text = (ROOT / "docs" / "README.template.md").read_text(encoding="utf-8")
    missing = sorted(set(re.findall(r"\{\{(\w+)\}\}", text)) - set(v))
    if missing:
        raise SystemExit(f"README template uses unknown variables: {missing}")
    readme = re.sub(r"\{\{(\w+)\}\}", lambda mm: v[mm.group(1)], text)
    web = {"primary": "heldout" if held else "dev", "dev": dev, "heldout": held, "claims": claims,
           "names": {k: n.strip("*") for k, n in NAMES.items()}, "what": WHAT, "kinds": KINDS}
    return {"readme": readme, "web": web, "primary": web["primary"]}


def render() -> None:
    w = build()
    (ROOT / "README.md").write_text(w["readme"], encoding="utf-8")
    WEB_DATA.mkdir(parents=True, exist_ok=True)
    (WEB_DATA / "report.json").write_text(json.dumps(w["web"], indent=1, default=float) + "\n", encoding="utf-8")
    print(f"README.md and web/public/data/report.json from {w['primary']} results", file=sys.stderr)


def check() -> int:
    held = _load("heldout")
    claims = evaluate(held or _load("dev"), yaml.safe_load((CONFIG / "evals.yml").read_text(encoding="utf-8")))
    for c in claims:
        print(f"{'PASS' if c['passed'] else 'FAIL'}  {c['id']}: {c['value']} vs {c['against']}")
    print(f"{sum(c['passed'] for c in claims)} of {len(claims)} claims hold on {'held-out' if held else 'dev'}")
    problems = lock.check()
    for q in problems:
        print(f"LOCK  {q}")
    return 1 if problems else 0
