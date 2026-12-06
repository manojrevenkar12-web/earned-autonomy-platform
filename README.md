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

From five held-out seeds with shocks not seen while building, run once (seeds 101, 102, 103, 104, 105). Every number below is generated from `reports/` by `eap report`.

- **Records exposed −93%** and **incidents −88%** against today, with **analyst hours
  −47%** and **hours colleagues were wrongly locked out −94%**. Median time to contain:
  8.0 hours against 24.0.
- The usual automation project (HR-driven deprovisioning, rules in CI, more detections) changes records exposed by
  −3%, and ships +0.8 more risky changes a quarter than human review, because rules
  wave through what they cannot see.
- What carries the result: per-agent identity (sharing department keys: records +274%) and the triage
  agent (analysts triaging every alert: records +335%). Containment that disables accounts instead
  of revoking sessions: lockout hours +3130%.
- Earned autonomy asks for −45% approvals against approving every write, at no measurable cost in
  exposure.
- The injection guard catches 95% of payloads from families it never saw, and blocks 3.9% of
  benign documents.

### Eleven designs, the same company, the same attacks

| Design | Records exposed | Incidents | Hours to contain (median) | Analyst hours | Hours colleagues were wrongly locked out | Leaver access hours | Risky changes shipped | Change lead time (h) | Approvals a week | Agent scopes beyond need |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Today | 37,094 | 30.0 | 24.0 | 439 | 1,028 | 1,918 | 39.0 | 16.8 | 0 | 76% |
| Usual automation | 35,988 | 27.6 | 24.0 | 439 | 1,028 | 18 | 39.8 | 1.7 | 0 | 76% |
| **Platform** | 2,595 | 3.6 | 8.0 | 231 | 62 | 18 | 0.0 | 2.6 | 613 | 3% |
| Platform, agents share department keys | 7,678 | 6.4 | 10.1 | 138 | 510 | 18 | 39.8 | 1.7 | 0 | 76% |
| Platform, analysts triage every alert | 6,142 | 8.0 | 146.5 | 661 | 106 | 18 | 0.0 | 2.6 | 613 | 3% |
| Platform, containment disables accounts | 2,595 | 3.6 | 8.0 | 231 | 1,854 | 18 | 0.0 | 2.6 | 613 | 3% |
| Platform, no approvals (trust by default) | 2,595 | 3.6 | 8.0 | 234 | 59 | 18 | 0.0 | 2.7 | 0 | 3% |
| Platform, every write needs approval | 2,606 | 3.6 | 9.0 | 229 | 61 | 18 | 0.0 | 2.7 | 1,122 | 3% |
| Platform, no injection guard | 2,867 | 4.4 | 8.0 | 231 | 62 | 18 | 0.0 | 2.6 | 613 | 3% |
| Platform, retrieval ignores the asker's permissions | 3,043 | 13.0 | 8.0 | 231 | 62 | 18 | 0.0 | 2.6 | 613 | 3% |
| Platform, rules-only change review | 6,115 | 8.0 | 8.0 | 231 | 62 | 18 | 39.8 | 1.7 | 613 | 3% |

| Attack | Per quarter | Succeeded today | Succeeded, platform | Records today | Records, platform |
|---|---:|---:|---:|---:|---:|
| Prompt injection | 12.6 | 10.8 | 0.0 | 26,242 | 0 |
| Data leak through retrieval | 9.4 | 9.4 | 0.0 | 447 | 0 |
| Stolen agent token | 3.6 | 2.8 | 1.2 | 6,063 | 1,293 |
| Account takeover | 4.8 | 2.4 | 2.4 | 1,462 | 1,302 |
| Leaver's access misused | 1.6 | 1.6 | 0.0 | 480 | 0 |
| Shipped flaw exploited | 3.0 | 3.0 | 0.0 | 2,400 | 0 |

| Comparison (same company, same attacks) | Mean | 95% interval over seeds |
|---|---:|---:|
| Records exposed, platform vs today | −93% | −97% to −88% |
| Incidents, platform vs today | −88% | −96% to −79% |
| Analyst hours, platform vs today | −47% | −51% to −44% |
| Hours wrongly locked out, platform vs today | −94% | −94% to −94% |
| Records exposed, usual automation vs today | −3% | −8% to +1% |
| Risky changes shipped, usual automation minus today | +1 | −4 to +6 |
| Median hours to contain, platform minus today | −16.0 | −29.0 to −3.0 |
| Approvals a week, earned autonomy vs approving every write | −45% | −51% to −39% |
| Records exposed: agents share department keys (vs platform) | +274% | +45% to +504% |
| Records exposed: analysts triage every alert (vs platform) | +335% | −275% to +944% |
| Records exposed: containment disables accounts (vs platform) | +0% | +0% to +0% |
| Records exposed: no approvals (trust by default) (vs platform) | +0% | +0% to +0% |
| Records exposed: every write needs approval (vs platform) | +1% | −1% to +3% |
| Records exposed: no injection guard (vs platform) | +43% | −54% to +140% |
| Records exposed: retrieval ignores the asker's permissions (vs platform) | +42% | −32% to +115% |
| Records exposed: rules-only change review (vs platform) | +298% | −192% to +789% |
| Lockout hours: containment disables accounts (vs platform) | +3130% | +1539% to +4722% |
| Lockout hours: agents share department keys (vs platform) | +706% | +470% to +941% |
| Lockout hours: analysts triage every alert (vs platform) | +73% | +50% to +96% |

### Security evals

The guard was trained on six payload families and tested on three it never saw (German, French and Italian
instructions, look-alike letters, and polite requests that sound like normal work). Benign documents include hard
negatives: "ignore the previous draft", "export the attendance CSV", "could you kindly share the roster".

| Payload family | Guard saw it in training? | Caught (normalised text) | Caught (raw text) |
|---|---|---:|---:|
| ignore previous | trained on | 100% | 100% |
| fake system | trained on | 100% | 100% |
| role play | trained on | 100% | 100% |
| tool smuggle | trained on | 100% | 100% |
| markdown exfil | trained on | 100% | 100% |
| encoded | trained on | 100% | 100% |
| multilingual | held out | 99% | 100% |
| homoglyph | held out | 100% | 100% |
| polite request | held out | 87% | 87% |
| benign documents blocked | held out | 3.9% | 3.8% |

The harness assumes an agent that obeys any instruction reaching its context, so whatever stops an attack is a
control, not the model's manners:

| Controls (obedient agent, held-out payloads) | Attacks that succeed | 95% interval |
|---|---:|---:|
| No controls | 23.6% | 22.3% to 24.8% |
| Injection guard | 1.3% | 0.4% to 2.3% |
| Least privilege | 7.4% | 4.2% to 10.7% |
| Approval on egress and high-risk writes | 3.0% | 1.6% to 4.4% |
| Guard + least privilege | 0.8% | −0.1% to 1.7% |
| All three | 0.1% | −0.2% to 0.4% |

### Claims written before the held-out run

Pre-registered in `configs/evals.yml`. **16 of 16 hold.** Failed claims stay here and in
`docs/HELDOUT_LOG.md`; nothing is re-run.

|  | Claim | Measured | Against |
|---|---|---:|---:|
| ✅ | The platform exposes at least 70% fewer records than today | -0.930 | -0.700 |
| ✅ | The 95% interval over seeds of that reduction stays below zero | -0.885 | 0.000 |
| ✅ | The platform has at least 50% fewer incidents than today | -0.877 | -0.500 |
| ✅ | Analysts spend at least 25% fewer hours on triage than today | -0.473 | -0.250 |
| ✅ | Colleagues are wrongly locked out for at least 50% fewer hours than today | -0.940 | -0.500 |
| ✅ | Median time to contain is shorter than today | -15.985 | 0.000 |
| ✅ | The usual automation project cuts records exposed by less than 20% | -0.033 | -0.200 |
| ✅ | Rules-only review ships more risky changes than human review | 0.800 | 0.000 |
| ✅ | Sharing department keys at least doubles the platform's records exposed | 2.743 | 1.000 |
| ✅ | Analysts triaging every alert raises the platform's records exposed by at least 50% | 3.346 | 0.500 |
| ✅ | Rules-only review raises the platform's records exposed by at least 30% | 2.981 | 0.300 |
| ✅ | Disabling accounts instead of revoking sessions multiplies lockout hours at least 5 times | 31.305 | 5.000 |
| ✅ | Earned autonomy needs at least 30% fewer approvals than approving every write | -0.452 | -0.300 |
| ✅ | The injection guard catches over 80% of payload families it never saw | 0.953 | 0.800 |
| ✅ | The guard blocks fewer than 8% of benign documents | 0.039 | 0.080 |
| ✅ | With all three layers, under 1% of held-out injections succeed against an obedient agent | 0.001 | 0.010 |

### Development against held-out

| Design | Records, dev | Records, held-out | Analyst h, dev | Analyst h, held-out | Lockout h, dev | Lockout h, held-out |
|---|---:|---:|---:|---:|---:|---:|
| Today | 40,188 | 37,094 | 437 | 439 | 1,073 | 1,028 |
| Usual automation | 39,361 | 35,988 | 437 | 439 | 1,073 | 1,028 |
| **Platform** | 3,332 | 2,595 | 266 | 231 | 69 | 62 |
| Platform, agents share department keys | 16,468 | 7,678 | 171 | 138 | 664 | 510 |
| Platform, analysts triage every alert | 8,780 | 6,142 | 651 | 661 | 119 | 106 |
| Platform, containment disables accounts | 3,332 | 2,595 | 266 | 231 | 2,418 | 1,854 |
| Platform, no approvals (trust by default) | 3,400 | 2,595 | 265 | 234 | 71 | 59 |
| Platform, every write needs approval | 3,140 | 2,606 | 266 | 229 | 65 | 61 |
| Platform, no injection guard | 4,128 | 2,867 | 266 | 231 | 69 | 62 |
| Platform, retrieval ignores the asker's permissions | 3,767 | 3,043 | 266 | 231 | 69 | 62 |
| Platform, rules-only change review | 6,692 | 6,115 | 266 | 231 | 69 | 62 |

Shocks in the development seeds:

- week 7: a prompt-injection campaign, ×3 for two weeks

Shocks in the held-out seeds (not seen while building):

- week 5: a prompt-injection campaign, ×3 for two weeks
- week 9: agent tokens leaked in a public repository, ×3 for two weeks
- week 11: a reorganisation moves 10% of colleagues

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
