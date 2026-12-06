# 1. Per-agent identity, least privilege from usage

## Context
Today each department's agents share one API key, scoped to the union of what every agent there asked for. A stolen
key, an injected agent or a leaver's forgotten agent then acts with all of it, and the audit log cannot say which agent
did what.

## Decision
Every agent gets its own identity: an owner, scopes, an expiry and a tier. Scopes not used within 14 days are trimmed.
When the owner leaves (HR event), the agent is suspended and reassigned within two days. Every registry action is
appended to a hash-chained log.

## Consequences
The ablation that goes back to shared keys exposes about five times the records (dev seeds). Agent detections that
compare a token's use with its own profile only work with per-agent identity, so they are marked `needs_identity`.
Trimming can remove a scope an agent needs rarely; the agent asks again and the request goes through review.
