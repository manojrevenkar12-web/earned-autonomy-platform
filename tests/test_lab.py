from eap.lab import contract, lock


def test_contract_reads_dotted_keys():
    r = {"paired": {"a": {"mean": -0.5}}}
    c = {"checks": [{"id": "a", "owner": "o", "claim": "c", "metric": "paired.a.mean", "op": "lt", "value": 0}]}
    assert contract.evaluate(r, c)[0]["passed"]


def test_lock_names_every_decision_file():
    names = {p.name for p in lock.decision_files()}
    assert {"world.yml", "lab.yml", "evals.yml", "sim.py", "study.py", "registry.py"} <= names
    assert "report.py" not in names
