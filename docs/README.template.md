# earned-autonomy-platform

**Make the safe way the fast way, for colleagues and for the agents they put to work.**

A company of 320 people, with about 75 agents its colleagues built (meeting notes, sales research, a coach's
assistant, a people helpdesk, finance close, release bots), runs for 12 weeks. People join, move and leave.
Engineers push nine changes a day to agent manifests and IAM. Attackers plant instructions in documents agents read,
steal agent tokens, phish colleagues and wait for leavers' access to linger. Legitimate work sets off 26 alerts a day.

This repository builds the layer underneath and measures it against what most companies run today:

- **An identity for every agent** (`src/eap/identity`): its own credential, a named owner, scopes that start as
  requested and shrink to what it actually uses, expiry, instant revocation, and a hash-chained record of every
  decision. When the owner leaves, the agent is suspended until someone else owns it.
- **Autonomy earned on evidence**: new agents need approval for every write; weekly security evals and clean days
  move them up a tier at a time; an incident drops them back.
- **Security in the path to production** (`src/eap/policy`): the baseline standards as policy-as-code checks that run on
  every change, plus a review agent that reads the agent's identity record, so "widen the scopes of an agent that
  doesn't use the ones it has" is caught as well as wildcards and secrets.
- **Detection and response with agents** (`src/eap/detect`, `configs/detections`): detections as code, exported as
  YARA-L for the SIEM; a triage agent that gathers context (travel bookings, MDM enrolment, the agent owner's
  confirmation, threat intelligence), contains with reversible actions only, and hands everything uncertain to an
  analyst with the context attached.
- **Security evals** (`src/eap/redteam`): an injection guard tested on payload families it never saw, and the
  controls layered against an agent that obeys whatever reaches its context.

![Console](docs/screenshots/console.png)

## Results

From {{primary_split}} (seeds {{seeds}}). Every number below is generated from `reports/` by `eap report`.

- **Records exposed {{records_rel}}** and **incidents {{incidents_rel}}** against today, with **analyst hours
  {{analyst_rel}}** and **hours colleagues were wrongly locked out {{disruption_rel}}**. Median time to contain:
  {{contain_platform}} hours against {{contain_today}}.
- The usual automation project (HR-driven deprovisioning, rules in CI, more detections) changes records exposed by
  {{automation_rel}}, and ships {{automation_shipped}} more risky changes a quarter than human review, because rules
  wave through what they cannot see.
- What carries the result: per-agent identity (sharing department keys: records {{shared_records}}) and the triage
  agent (analysts triaging every alert: records {{human_triage_records}}). Containment that disables accounts instead
  of revoking sessions: lockout hours {{irreversible_lockout}}.
- Earned autonomy asks for {{approvals_rel}} approvals against approving every write, at no measurable cost in
  exposure.
- The injection guard catches {{heldout_catch}} of payloads from families it never saw, and blocks {{false_block}} of
  benign documents.

### Eleven designs, the same company, the same attacks

{{designs_table}}

{{kinds_table}}

{{paired_table}}

### Security evals

The guard was trained on six payload families and tested on three it never saw (German, French and Italian
instructions, look-alike letters, and polite requests that sound like normal work). Benign documents include hard
negatives: "ignore the previous draft", "export the attendance CSV", "could you kindly share the roster".

{{guard_table}}

The harness assumes an agent that obeys any instruction reaching its context, so whatever stops an attack is a
control, not the model's manners:

{{layers_table}}

### Claims written before the held-out run

Pre-registered in `configs/evals.yml`. **{{claims_held}} hold.** Failed claims stay here and in
`docs/HELDOUT_LOG.md`; nothing is re-run.

{{claims}}

### Development against held-out

{{dev_vs_heldout}}

Shocks in the development seeds:

{{dev_shocks}}

Shocks in the held-out seeds (not seen while building):

{{heldout_shocks}}

## How it works

```
 change pushed ──► policy as code (configs/baseline.yml) ──► review agent reads the identity record ──► gate by risk
                                                                  │ clean: merges in minutes; finding: a person decides
 agent created ──► identity: owner, scopes as requested, expiry, tier 0
                   └─ 14 days later: unused scopes removed; weekly evals ──► tier up; incident ──► tier 0
 SIEM alert ──► triage agent gathers context ──► score (model trained on earlier quarters)
                   ├─ high: reversible containment (revoke sessions, quarantine the agent's token)
                   ├─ low: close, with the reasons logged
                   └─ between: analyst queue, context attached
 document read by an agent ──► injection guard ──► tool call ──► scope check ──► approval if the tier requires it
 every decision ──► hash-chained audit record (compliance evidence as a by-product)
```

The triage agent's bounds are set on earlier quarters: it closes the 60% least suspicious benign alerts, and contains
on its own only where at least half the alerts at that score were real. That is a low bar on purpose: a wrongly
revoked session costs a colleague ten minutes. Switch reversibility off and the same bar costs hours of lockout per
false alarm, which is the point of `platform_irreversible`.

## Limits

- The company, its agents, its attacks and every rate in `configs/world.yml` are invented. Nothing here is
  Multiverse data. The results compare designs in this world; they do not predict a real security programme.
- The triage agent's reasoning step is a gradient-boosted model over the alert and the context it gathered, not a
  language model. A language model fits behind the same bounded-action interface; the bounds and reversibility are
  what the numbers measure.
- The red-team corpus is generated from templates. Real attackers adapt to a deployed guard; the held-out families
  are a weak stand-in for that.
- Detection rules run as predicates in the simulation and are exported as YARA-L text; they have not been deployed to
  a live SIEM.
- Account takeovers are where the platform helps least: person alerts look like legitimate travel and new laptops,
  and most of them still go to an analyst.

## Run it

```bash
pip install -e ".[dev]"
eap dev && eap report && eap check     # about 3 minutes
eap rules                              # detections as YARA-L in detections/yaral/
eap heldout --confirm                  # once; writes reports/heldout.lock
pytest -q && ruff check src tests
cd web && npm ci && npm run fixture && npm test && npm run dev
```

## Repository map

```
configs/world.yml          the simulated company (assumptions)
configs/lab.yml            designs, ablations, triage bounds
configs/baseline.yml       baseline standards as policy-as-code rules
configs/detections/        detections as code
configs/evals.yml          claims, written before the held-out run
src/eap/identity           agent identity registry, earned autonomy, audit chain
src/eap/policy             manifests and the checks that run on every change
src/eap/detect             detection compiler, YARA-L export, triage model and bounds
src/eap/redteam            payload corpus, injection guard, layered security evals
src/eap/world              the company and one quarter under a design
src/eap/lab                study, report, claims, held-out lock
web/                       console (React, Vite, Framer Motion)
```
