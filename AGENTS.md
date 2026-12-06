# AGENTS.md

earned-autonomy-platform: identity, policy, detection and response for AI agents inside a company, tested on a
simulated 320-person company for a quarter against prompt injection, retrieval leaks, stolen agent tokens, account
takeover, leavers' access and risky changes.

## Invariants

1. **The answer key stays in the world.** Whether an alert is a real attack, which change carries a flaw and what an
   attacker is after live in `src/eap/world/`. Review, detection and triage see only what a security team would log
   (`ALERT_FEATURES`, the rendered manifest, the identity record). `tests/test_world.py` checks that no truth field is
   a feature.
2. **Same seed, same luck.** Every design meets the same people, agents, changes and attacks. Randomness inside the
   run is keyed by `_rng(seed, ...)` (crc32), never by Python's `hash()`.
3. **Every agent has an owner.** `Registry.issue` refuses an identity without one. Scopes expire; unused scopes are
   trimmed after the window in `configs/lab.yml`; incidents drop the agent to tier 0.
4. **The audit log is hash-chained.** Every registry action is appended; `Registry.verify()` must hold at the end of
   every run (`audit_chain_ok` in the report).
5. **Automated response is reversible and bounded.** The triage agent may revoke sessions or quarantine a token; it
   acts only above the containment bound and closes only below the close bound, both calibrated on earlier quarters,
   never on the quarter being scored.
6. **The model reads, code decides.** Policy rules, detections and approval tiers are code and YAML; models score.
7. **Settings live in config.** World assumptions in `configs/world.yml`; designs and bounds in `configs/lab.yml`;
   policy in `configs/baseline.yml`; detections in `configs/detections/`; claims in `configs/evals.yml`.
8. **Generated files are never edited by hand:** `README.md` (from `docs/README.template.md`),
   `web/public/data/report.json`, `reports/*.json`, `detections/yaral/*.yaral`.
9. **Held-out runs once.** `eap heldout --confirm` writes `reports/heldout.lock`. Log every attempt in
   `docs/HELDOUT_LOG.md`, failures included. `eap check` fails if a decision file changes after the lock.

## Commands

```bash
pip install -e ".[dev]"
eap dev && eap report && eap check && eap rules
pytest -q && ruff check src tests
cd web && npm ci && npm run fixture && npx tsc -b && npm test && npm run build
```

## Conventions

- Python 3.11+, ruff, line length 120; tests in `tests/`, one file per area.
- Frontend: feature folders under `web/src/features`, tokens in `web/src/shared/theme.css`, every view handles loading,
  error and empty states, motion respects reduced motion, colours follow the design, never its rank.
- Commits: plain imperative subject; author Manoj Kumar Prakash.
