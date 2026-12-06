# Held-out log

Every run of `eap heldout`, in order. Failed claims are recorded here and are not re-run.

## 2026-12-06, run 1 (seeds 101–105)

Decision files locked in `reports/heldout.lock` before the run. Held-out shocks: an injection wave in week 4, a token
leak wave in week 8 and a reorg moving 10% of people in week 10, none of them seen in development.

**16 of 16 claims hold.** Records exposed −93% against today (interval −98% to −89%), incidents −88%, analyst hours
−47%, lockout hours −94%, containment 16 hours faster. Guard catch on unseen families 95.3%, false blocks 3.9%.

What is weaker than the headline:

- The ablation intervals are wide on five seeds. Analysts triaging every alert (+335% records) and rules-only review
  (+298%) both have intervals that cross zero; only shared department keys (+274%, 45% to 504%) and disabling
  accounts instead of revoking sessions (lockouts ×31) are clear on held-out.
- "Rules wave flaws through" holds on the mean (0.8 more risky changes shipped a quarter) but its interval
  (−4.0 to +5.6) crosses zero. The dev claim was stronger than the held-out evidence.
- With all three layers, 0.1% of held-out injections still succeed against the obedient agent (0% on dev). Under the
  1% bar, but not zero.
- Account takeover is where the platform helps least: 1,302 records against 1,462 today. Per-agent identity does not
  help a person whose password is phished; that needs phishing-resistant MFA, which is outside this model.
- A stolen agent token still exposes 1,293 records (6,063 today): the triage agent contains it, but only after the
  first alert.
