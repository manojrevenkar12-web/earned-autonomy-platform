# 3. Change review that reads the identity

## Context
A rules linter catches what is visible in the change alone: wildcards, secrets, missing owner, missing expiry. The
flaws that ship are the ones that need context: a scope the agent never uses, a high-risk tool for an agent that has
not earned it.

## Decision
Every change to an agent's access is rendered as a manifest and checked against the baseline in
`configs/baseline.yml`, including context rules that read the identity record (scopes in use, tier). Critical tools
are never added by a change, only by a reviewed exception.

## Consequences
Rules-only review ships flaws the review agent catches (the ablation exposes about twice the records). The review is
deterministic code over YAML, so the same change always gets the same answer and the findings can be audited.
