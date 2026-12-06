import random

from eap.identity.registry import Registry
from eap.paths import CONFIG
from eap.policy.rules import Baseline, render
from eap.world.company import Agent, Change

RULE = {"wildcard_permission": "no_wildcards", "secret_in_config": "no_secrets_in_config",
        "missing_owner": "named_owner", "no_expiry": "access_expires", "scope_beyond_use": "scopes_match_use",
        "risky_tool_for_tier": "tools_match_tier"}


def _setup(W):
    agent = Agent("a1", "p1", "meeting_notes", -30, {"read_docs", "post_slack"}, {"read_docs", "post_slack"}, "sales")
    reg = Registry(W["tools"])
    ident = reg.issue(-30, "a1", "p1", agent.needed, 90, tier=1)
    for t in agent.needed:
        reg.use(-1, "a1", t)
    return agent, ident, Baseline(CONFIG / "baseline.yml", W["tools"])


def test_clean_change_passes(W):
    agent, ident, b = _setup(W)
    for kind in ("agent_manifest", "iam_policy"):
        m = render(Change("c1", 1, "a1", kind, []), agent, W["tools"], random.Random(0))
        assert b.check(m, ident) == []


def test_each_violation_is_found_by_its_rule(W):
    agent, ident, b = _setup(W)
    for v, rule in RULE.items():
        for kind in ("agent_manifest", "iam_policy"):
            m = render(Change("c1", 1, "a1", kind, [v]), agent, W["tools"], random.Random(1))
            assert rule in {f.rule for f in b.check(m, ident)}, (v, kind)


def test_context_rules_need_the_identity_record(W):
    agent, ident, b = _setup(W)
    for v in ("scope_beyond_use", "risky_tool_for_tier"):
        m = render(Change("c1", 1, "a1", "agent_manifest", [v]), agent, W["tools"], random.Random(2))
        assert b.check(m, ident, with_context=False) == []
