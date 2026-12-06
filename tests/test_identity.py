import pytest

from eap.identity.registry import Registry


def reg(W):
    return Registry(W["tools"], promote_after_days=14)


def test_identity_needs_an_owner(W):
    with pytest.raises(ValueError):
        reg(W).issue(0, "a1", None, {"read_docs"}, 90)


def test_revoke_and_expiry_stop_use(W):
    r = reg(W)
    r.issue(0, "a1", "p1", {"read_docs", "send_email"}, 90)
    assert r.use(1, "a1", "read_docs")
    assert not r.use(1, "a1", "run_sql")              # never granted
    assert not r.allowed(91, "a1", "read_docs")       # expired
    r.revoke(2, "a1", "token leaked")
    assert not r.allowed(3, "a1", "read_docs")


def test_unused_scopes_are_trimmed_after_the_window(W):
    r = reg(W)
    r.issue(0, "a1", "p1", {"read_docs", "run_sql", "export_data"}, 90)
    r.use(1, "a1", "read_docs")
    assert r.trim_unused(5, "a1", 14) == set()
    assert r.trim_unused(15, "a1", 14) == {"run_sql", "export_data"}
    assert r.ids["a1"].scopes == {"read_docs"}


def test_autonomy_is_earned_and_lost(W):
    r = reg(W)
    r.issue(0, "a1", "p1", {"send_email", "modify_iam", "post_slack"}, 90)
    assert r.needs_approval("a1", "post_slack")      # tier 0: every write
    r.evidence(14, "a1", True)
    assert r.ids["a1"].tier == 1
    assert not r.needs_approval("a1", "post_slack") and r.needs_approval("a1", "send_email")
    r.evidence(28, "a1", True)
    assert r.ids["a1"].tier == 2
    assert r.needs_approval("a1", "modify_iam") and not r.needs_approval("a1", "send_email")
    r.incident(30, "a1")
    assert r.ids["a1"].tier == 0


def test_audit_chain_detects_tampering(W):
    r = reg(W)
    r.issue(0, "a1", "p1", {"read_docs"}, 90)
    r.revoke(1, "a1", "test")
    assert r.verify()
    r.audit[0]["owner"] = "someone-else"
    assert not r.verify()
