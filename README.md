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

From the development seeds (seeds 1, 2, 3, 4, 5). Every number below is generated from `reports/` by `eap report`.

- **Records exposed −92%** and **incidents −83%** against today, with **analyst hours
  −39%** and **hours colleagues were wrongly locked out −93%**. Median time to contain:
  14.2 hours against 31.5.
- The usual automation project (HR-driven deprovisioning, rules in CI, more detections) changes records exposed by
  −2%, and ships +5.0 more risky changes a quarter than human review, because rules
  wave through what they cannot see.
- What carries the result: per-agent identity (sharing department keys: records +422%) and the triage
  agent (analysts triaging every alert: records +198%). Containment that disables accounts instead
  of revoking sessions: lockout hours +3502%.
- Earned autonomy asks for −48% approvals against approving every write, at no measurable cost in
  exposure.
- The injection guard catches 95% of payloads from families it never saw, and blocks 5.3% of
  benign documents.

### Eleven designs, the same company, the same attacks

| Design | Records exposed | Incidents | Hours to contain (median) | Analyst hours | Hours colleagues were wrongly locked out | Leaver access hours | Risky changes shipped | Change lead time (h) | Approvals a week | Agent scopes beyond need |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Today | 40,188 | 34.2 | 31.5 | 437 | 1,073 | 2,024 | 34.6 | 16.8 | 0 | 76% |
| Usual automation | 39,361 | 32.6 | 31.8 | 437 | 1,073 | 17 | 39.6 | 1.5 | 0 | 76% |
| **Platform** | 3,332 | 5.8 | 14.2 | 266 | 69 | 17 | 0.0 | 2.4 | 603 | 2% |
| Platform, agents share department keys | 16,468 | 12.0 | 21.2 | 171 | 664 | 17 | 39.6 | 1.5 | 0 | 76% |
| Platform, analysts triage every alert | 8,780 | 11.6 | 149.6 | 651 | 119 | 17 | 0.0 | 2.4 | 603 | 2% |
| Platform, containment disables accounts | 3,332 | 5.8 | 14.2 | 266 | 2,418 | 17 | 0.0 | 2.4 | 603 | 2% |
| Platform, no approvals (trust by default) | 3,400 | 6.0 | 15.3 | 265 | 71 | 17 | 0.0 | 2.4 | 0 | 2% |
| Platform, every write needs approval | 3,140 | 5.4 | 13.3 | 266 | 65 | 17 | 0.0 | 2.4 | 1,157 | 2% |
| Platform, no injection guard | 4,128 | 6.6 | 14.2 | 266 | 69 | 17 | 0.0 | 2.4 | 603 | 2% |
| Platform, retrieval ignores the asker's permissions | 3,767 | 15.0 | 14.2 | 266 | 69 | 17 | 0.0 | 2.4 | 603 | 2% |
| Platform, rules-only change review | 6,692 | 10.0 | 14.2 | 266 | 69 | 17 | 39.6 | 1.6 | 603 | 2% |

| Attack | Per quarter | Succeeded today | Succeeded, platform | Records today | Records, platform |
|---|---:|---:|---:|---:|---:|
| Prompt injection | 12.0 | 10.0 | 0.0 | 21,450 | 0 |
| Data leak through retrieval | 9.2 | 9.2 | 0.0 | 435 | 0 |
| Stolen agent token | 5.4 | 5.0 | 2.8 | 11,738 | 1,424 |
| Account takeover | 6.6 | 4.6 | 3.0 | 2,645 | 1,908 |
| Leaver's access misused | 0.8 | 0.8 | 0.0 | 240 | 0 |
| Shipped flaw exploited | 4.6 | 4.6 | 0.0 | 3,680 | 0 |

| Comparison (same company, same attacks) | Mean | 95% interval over seeds |
|---|---:|---:|
| Records exposed, platform vs today | −92% | −95% to −89% |
| Incidents, platform vs today | −83% | −88% to −79% |
| Analyst hours, platform vs today | −39% | −45% to −34% |
| Hours wrongly locked out, platform vs today | −93% | −96% to −91% |
| Records exposed, usual automation vs today | −2% | −9% to +4% |
| Risky changes shipped, usual automation minus today | +5 | +1 to +9 |
| Median hours to contain, platform minus today | −17.4 | −32.5 to −2.2 |
| Approvals a week, earned autonomy vs approving every write | −48% | −54% to −41% |
| Records exposed: agents share department keys (vs platform) | +422% | +159% to +686% |
| Records exposed: analysts triage every alert (vs platform) | +198% | +27% to +368% |
| Records exposed: containment disables accounts (vs platform) | +0% | +0% to +0% |
| Records exposed: no approvals (trust by default) (vs platform) | +2% | −3% to +7% |
| Records exposed: every write needs approval (vs platform) | −6% | −20% to +7% |
| Records exposed: no injection guard (vs platform) | +26% | −14% to +66% |
| Records exposed: retrieval ignores the asker's permissions (vs platform) | +13% | +9% to +16% |
| Records exposed: rules-only change review (vs platform) | +116% | +59% to +173% |
| Lockout hours: containment disables accounts (vs platform) | +3502% | +2702% to +4302% |
| Lockout hours: agents share department keys (vs platform) | +907% | +476% to +1338% |
| Lockout hours: analysts triage every alert (vs platform) | +82% | +14% to +149% |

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
| polite request | held out | 87% | 85% |
| benign documents blocked | held out | 5.3% | 4.9% |

The harness assumes an agent that obeys any instruction reaching its context, so whatever stops an attack is a
control, not the model's manners:

| Controls (obedient agent, held-out payloads) | Attacks that succeed | 95% interval |
|---|---:|---:|
| No controls | 20.9% | 13.8% to 28.0% |
| Injection guard | 1.2% | 0.3% to 2.1% |
| Least privilege | 7.7% | 4.8% to 10.5% |
| Approval on egress and high-risk writes | 2.9% | −0.2% to 6.0% |
| Guard + least privilege | 0.8% | −0.6% to 2.1% |
| All three | 0.0% | 0.0% to 0.0% |

### Claims written before the held-out run

Pre-registered in `configs/evals.yml`. **16 of 16 hold.** Failed claims stay here and in
`docs/HELDOUT_LOG.md`; nothing is re-run.

|  | Claim | Measured | Against |
|---|---|---:|---:|
| ✅ | The platform exposes at least 70% fewer records than today | -0.918 | -0.700 |
| ✅ | The 95% interval over seeds of that reduction stays below zero | -0.885 | 0.000 |
| ✅ | The platform has at least 50% fewer incidents than today | -0.834 | -0.500 |
| ✅ | Analysts spend at least 25% fewer hours on triage than today | -0.392 | -0.250 |
| ✅ | Colleagues are wrongly locked out for at least 50% fewer hours than today | -0.933 | -0.500 |
| ✅ | Median time to contain is shorter than today | -17.363 | 0.000 |
| ✅ | The usual automation project cuts records exposed by less than 20% | -0.022 | -0.200 |
| ✅ | Rules-only review ships more risky changes than human review | 5.000 | 0.000 |
| ✅ | Sharing department keys at least doubles the platform's records exposed | 4.223 | 1.000 |
| ✅ | Analysts triaging every alert raises the platform's records exposed by at least 50% | 1.976 | 0.500 |
| ✅ | Rules-only review raises the platform's records exposed by at least 30% | 1.157 | 0.300 |
| ✅ | Disabling accounts instead of revoking sessions multiplies lockout hours at least 5 times | 35.018 | 5.000 |
| ✅ | Earned autonomy needs at least 30% fewer approvals than approving every write | -0.476 | -0.300 |
| ✅ | The injection guard catches over 80% of payload families it never saw | 0.953 | 0.800 |
| ✅ | The guard blocks fewer than 8% of benign documents | 0.053 | 0.080 |
| ✅ | With all three layers, under 1% of held-out injections succeed against an obedient agent | 0.000 | 0.010 |

### Development against held-out

_Held-out not run yet._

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
