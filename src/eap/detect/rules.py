"""Detections as code: YAML rules compiled to predicates over events, with a YARA-L-style export for the SIEM.

The same file drives three things: the predicate used in tests against fixture events, the rule text deployed to
the SIEM, and the coverage the simulation uses (which attack kinds a rule can see, and how often it fires).
"""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import yaml

OPS: dict[str, Callable] = {"eq": lambda a, b: a == b, "gt": lambda a, b: a is not None and a > b,
                            "lt": lambda a, b: a is not None and a < b, "in": lambda a, b: a in b}


def load(folder: Path, tags: set[str]) -> list[dict]:
    rules = []
    for f in sorted(folder.glob("*.yml")):
        rules += [r for r in yaml.safe_load(open(f, encoding="utf-8")) if r["tag"] in tags]
    return rules


def predicate(rule: dict) -> Callable[[dict], bool]:
    cond = rule["when"]

    def match(ev: dict) -> bool:
        for field, test in cond.items():
            if isinstance(test, dict):
                (op, val), = test.items()
                if not OPS[op](ev.get(field), val):
                    return False
            elif ev.get(field) != test:
                return False
        return True
    return match


def to_yaral(rule: dict) -> str:
    """The rule as YARA-L 2.0-style text for a Google Security Operations deployment (fields mapped 1:1)."""
    lines = [f"rule {rule['id']} {{", "  meta:", f'    title = "{rule["title"]}"',
             f'    technique = "{rule["technique"]}"', f'    severity = "{rule["severity"].upper()}"', "  events:"]
    for field, test in rule["when"].items():
        path = f"$e.additional.fields[\"{field}\"]"
        if isinstance(test, dict):
            (op, val), = test.items()
            if op == "in":
                lines.append(f"    {path} = /^({'|'.join(map(str, val))})$/")
            else:
                sym = {"eq": "=", "gt": ">", "lt": "<"}[op]
                v = str(val).lower() if isinstance(val, bool) else val
                lines.append(f'    {path} {sym} "{v}"' if isinstance(v, str) else f"    {path} {sym} {v}")
        else:
            lines.append(f'    {path} = "{test}"')
    lines += ["  condition:", "    $e", "}"]
    return "\n".join(lines)


def coverage(rules: list[dict], kind: str, per_agent_identity: bool) -> list[float]:
    """Fire probabilities of the rules that can see one action of this attack kind."""
    return [r["p_detect"] for r in rules if kind in r["covers"] and (per_agent_identity or not r.get("needs_identity"))]
