# SKILLS.md

Repeatable tasks in this repository.

## Add a detection

1. Add a rule to `configs/detections/agents.yml` (or `legacy.yml`) with `when`, `covers`, `technique`, `p` and `tag`;
   set `needs_identity: true` if it only works when each agent has its own identity.
2. `pytest tests/test_detect.py -q`, then `eap rules` to regenerate the YARA-L in `detections/yaral/`.
3. `eap dev && eap report` and read the per-attack table before changing any claim.

## Add a policy rule

1. Add the rule to `configs/baseline.yml` with `id`, `check`, `severity`, `message` and `context: true` if it needs the
   identity record.
2. Implement the check in `src/eap/policy/rules.py` and add a passing and a failing manifest to `tests/test_policy.py`.

## Add an ablation

1. Add it under `ablations:` in `configs/lab.yml` as the platform with one switch changed.
2. Add its label to `NAMES` in `src/eap/lab/report.py`. The study and console pick it up from the report.

## Add a claim

1. Add a check to `configs/evals.yml` with `id`, `owner`, `claim`, `metric` (dotted path into the report), `op`,
   and `value` or `compare`.
2. Only before the held-out run. `eap check` prints every claim.

## Refresh the console screenshots

1. `eap report && cd web && npm run fixture && npm run build && npx vite preview --port 4173`.
2. Capture `docs/screenshots/console.png` at 1280 px wide, and one shot per section.
