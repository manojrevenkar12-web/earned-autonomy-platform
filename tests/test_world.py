import pytest

from eap.detect.triage import thresholds, train
from eap.lab.study import designs
from eap.world.company import draw
from eap.world.sim import run


@pytest.fixture(scope="module")
def setup():
    from eap.config import lab, world
    W, L = world(), lab()
    co = draw(W, 7, "dev")
    m = train(W, 7)
    b = thresholds(m, W, 7, L["triage"]["close_share"], L["triage"]["contain_precision"])
    D = designs(L)
    res = {k: run(W, L, co, D[k], lambda X: m.predict_proba(X)[:, 1], 0.9, b) for k in
           ("today", "automation", "platform", "platform_irreversible", "platform_shared_identity")}
    return W, co, res


def test_draw_is_deterministic():
    from eap.config import world
    W = world()
    a, b = draw(W, 3, "dev"), draw(W, 3, "dev")
    assert [x.day for x in a.attacks] == [x.day for x in b.attacks]
    assert [c.violations for c in a.changes] == [c.violations for c in b.changes]


def test_every_design_meets_the_same_attacks(setup):
    _, co, res = setup
    for o in res.values():
        assert o["by_kind"]["prompt_injection"]["n"] == sum(x.kind == "prompt_injection" for x in co.attacks)


def test_least_privilege_and_hr_deprovisioning(setup):
    _, _, res = setup
    assert res["platform"]["excess_scope_share"] < res["today"]["excess_scope_share"]
    assert res["automation"]["leaver_access_hours"] < res["today"]["leaver_access_hours"]


def test_reversible_actions_cost_less_when_wrong(setup):
    _, _, res = setup
    assert res["platform_irreversible"]["disruption_hours"] > res["platform"]["disruption_hours"]
    assert res["platform_irreversible"]["records_exposed"] == res["platform"]["records_exposed"]


def test_audit_chain_holds(setup):
    _, _, res = setup
    assert res["platform"]["audit_chain_ok"] and res["platform"]["audit_records"] > 0
