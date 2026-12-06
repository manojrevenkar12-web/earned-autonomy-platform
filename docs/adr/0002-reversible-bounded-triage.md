# 2. Reversible, bounded triage

## Context
Two analysts cannot read every alert within business hours; real attacks wait in the queue. Letting a model act on
every alert locks innocent people out.

## Decision
A scorer over alert features and gathered context (travel booked, device enrolled, owner confirms, threat-intel match)
sorts alerts into three lanes. Below the close bound (the 60% least suspicious benign alerts in three earlier quarters)
it closes; above the containment bound (precision at least 50% in those quarters) it contains with reversible actions
only: revoke sessions, quarantine a token. Everything between goes to people.

## Consequences
Containment is fast and a wrong call costs a re-login, not a disabled account; the ablation that disables accounts
instead multiplies lockout hours by more than thirty. The bounds are fixed before the scored quarter, so they can
drift; they are recalibrated on new quarters, never the one being scored. The scorer is a gradient-boosted model, not
an LLM; an LLM would gather the context, not make the call.
