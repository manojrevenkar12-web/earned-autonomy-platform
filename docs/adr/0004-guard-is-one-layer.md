# 4. The injection guard is one layer, not the defence

## Context
A classifier trained on known injection payloads overstates itself on payloads like the ones it saw.

## Decision
The guard (normalisation, then character and word TF-IDF with logistic regression, threshold set for false blocks) is
trained on six payload families and scored on three it never saw. It is evaluated against an obedient agent together
with least privilege and approval on risky writes, layer by layer.

## Consequences
The guard alone lets about 1% of held-out payloads through and blocks about 5% of benign documents; least privilege and
approval close the rest. The payloads are template-generated, so the held-out families are still easier than a real
attacker. A real deployment would add a red-team run on new families each quarter.
