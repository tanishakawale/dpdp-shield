# Threat model — milestone 1

## Boundaries and assets

The request body contains potentially sensitive text. The service operates locally. The provider interface receives only the transformed string, and the dry-run provider has no network transport. Candidates are never identity verification results.

## Threats and current controls

| Threat | Current control | Residual risk |
| --- | --- | --- |
| Unicode obfuscation | NFKC, decimal conversion, format-control removal | Multicodepoint normalization, homoglyphs, arbitrary separators and semantic evasions are incomplete |
| Raw payload sent upstream | Policy boundary, transform and recheck | Detection can miss PII; recheck uses the same detector |
| Sensitive provider output | Scan and redact response | Same detection limitations |
| Unauthorized calls | Server-configured bearer key | Single shared key; no roles, rotation, tenant separation or TLS termination |
| Validation error echoes | Generic invalid request response | Reverse proxies, observability agents and crash dumps must also be configured |
| Request resource abuse | Bounded JSON body and text size | No rate limit or distributed overload protection |
| Audit mutation | Process-local HMAC-chain verification | Not durable, no independent anchor, process administrators can reset or delete it |

## Next milestones

1. Independent synthetic + curated legally reusable labeled dataset; multilingual NER fine-tuning and exact/partial span benchmarks.
2. Conservative hybrid decision policy, adversarial corpus, leakage regression coverage and load testing.
3. PostgreSQL tenant/role controls; isolated reversible pseudonym vault with authenticated encryption and key lifecycle, deletion and retention workflows.
4. Explicitly configured external LLM transport only after the local detection/policy checks are documented; no arbitrary URL input or raw-payload logs.
5. React dashboard, authorization and audit UI, Docker and CI integration; test deployment with fake data.
6. Review applicable DPDP obligations separately with qualified legal/security reviewers before claiming compliance or processing real data.

Never use real Aadhaar, PAN, financial data or secrets in fixtures or commit history.

## Milestone 2 residual risks
Locally loaded model weights are trusted deployment artifacts; never let an API
caller select a model path. Hybrid startup aborts if its model is missing; no
silent downgrade. Gateway uses the same configured detector on input and output.
Model false negatives still escape a same-detector recheck, while false positives
can cause blocked or over-redacted output. This is an experimental synthetic-data
service, not a safe live transmission boundary. The expanded evaluation measures
exact spans and not-fully-covered gold spans; it does not establish real-world
privacy or legal compliance.

## Milestone 3
See STORAGE.md for tenant, vault, outbox and vector-index controls and residual
risks. RLS does not protect against app role compromise; a shared service key
cannot enforce per-tenant Qdrant isolation directly. The vault is opt-in,
synthetic-only; no automatic raw PII retention. Deletion and key lifecycle
management are not implemented yet.

## Milestone 4
External calls are disabled unless configured explicitly, require an administrator
and confirmation, and accept only checked-in fictional fixture IDs. General
chat stays local. Fixed hosts, disabled redirects, bounded output and response
size, process-local attempt budget, audited intent and safe generic errors limit
demo exposure. The output detector is not perfect. Provider account terms and
retention are outside application control. This is not a production PII gateway.
