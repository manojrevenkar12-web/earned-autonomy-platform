from eap.detect.rules import coverage, load, predicate, to_yaral
from eap.paths import CONFIG


def _event(rule, match=True):
    ev = {}
    for i, (field, test) in enumerate(rule["when"].items()):
        if isinstance(test, dict):
            (op, val), = test.items()
            v = val if op == "eq" else val + 1 if op == "gt" else val - 1 if op == "lt" else val[0]
        else:
            v = test
        if not match and i == 0:
            v = "no-such-value"
        ev[field] = v
    return ev


def test_every_rule_fires_on_its_fixture_and_not_otherwise():
    rules = load(CONFIG / "detections", {"legacy", "agent"})
    assert len(rules) >= 7
    for r in rules:
        p = predicate(r)
        assert p(_event(r)), r["id"]
        assert not p(_event(r, match=False)), r["id"]


def test_yaral_export_names_every_condition():
    for r in load(CONFIG / "detections", {"legacy", "agent"}):
        text = to_yaral(r)
        assert text.startswith(f"rule {r['id']} {{") and text.rstrip().endswith("}")
        for field in r["when"]:
            assert f'"{field}"' in text


def test_agent_rules_need_per_agent_identity():
    rules = load(CONFIG / "detections", {"legacy", "agent"})
    assert len(coverage(rules, "stolen_agent_token", True)) > len(coverage(rules, "stolen_agent_token", False))
