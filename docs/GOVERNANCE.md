# Milestone 5 — Synthetic consent and erasure

This is a privacy engineering prototype, not a compliance certification or a
production data-subject system. Use fictional data only. Consent records are
administrator attestations for a demo purpose, not verified consent from real
people. The notice is a demo, not a legally sufficient production notice.

## Upgrade existing PostgreSQL without resetting volumes

Stop the Python backend; keep Docker running. From the repository root:

```powershell
docker compose up -d --wait
Get-Content -Raw infra/schema.sql | docker compose exec -T postgres psql -U shield_owner -d shield -v ON_ERROR_STOP=1 -1 -f -
```

The existing schema is reapplied idempotently in one transaction, adding two
tables, nullable linkage columns, constraints, indexes, RLS and limited app
permissions. Existing rows retain NULL subject links. Do not run
`docker compose down -v`, regenerate credentials or delete .env files.
A failed migration rolls back; investigate before starting the new version.
Fresh volumes apply the same schema through the existing init script.

```powershell
..\.venv\Scripts\python.exe -m shield.storage_smoke
..\.venv\Scripts\python.exe -m shield.run_local
```

The smoke tests use synthetic tenants and require no provider API keys or live
AI calls. Fresh CI initializes the same schema.

## API workflow

All governance endpoints require persistent storage. Ordinary unlinked
inspect/chat/vault endpoints stay available for earlier **synthetic** demos;
they do not record consent and cannot retroactively identify a subject.

| Endpoint | Role | Meaning |
|---|---|---|
| GET /v1/consent/notice | authenticated | fixed demo notice |
| POST /v1/subjects | admin | create opaque subject and grant consent |
| GET /v1/subjects/{id} | admin/auditor | status and erasure receipt |
| POST /v1/subjects/{id}/inspect | admin/operator | local masking, linked risk event |
| POST /v1/subjects/{id}/vault | admin | explicit synthetic encrypted record |
| POST /v1/subjects/{id}/withdraw | admin | withdraw permanently and initiate erasure |
| POST /v1/subjects/{id}/erase | admin | initiate/retry erasure |
| POST /v1/retention/sweep | admin | process expired or pending subjects, bounded batch |

The consent body is:
```json
{"purpose":"support_demo","notice_version":"demo-v1","consent":true,"synthetic_only":true,"retention_days":30}
```
Subject inspection body: `{"text":"Email demo@example.test"}`.
Vault body: `{"label":"EMAIL","value":"fictional@example.test","synthetic_only":true}`.
Erasure body: `{"confirm_erasure":true}`. Sweep body:
`{"confirm_erasure":true,"limit":10}`.
A missing or other-tenant subject returns 404; an inactive subject returns 409.
The existing vault-read API also denies expired/withdrawn linked records.
Consent can't be reactivated; a new grant creates a new opaque subject.

## Erasure protocol

1. Acquire the PostgreSQL tenant advisory transaction lock. Transition the
   subject to pending, copy vector request IDs to durable deletion targets,
   remove linked ciphertext and indexing outbox rows, and append a start event.
   Commit before any external index call. No later subject operations allowed.
2. With the same tenant lock, remove up to 100 exact stable Qdrant point IDs
   using wait=true. Retrieve those IDs and require absent results; only then
   remove their durable retry targets. A failure rolls back that progress,
   not the first SQL deletion. 202 indicates pending, not successful erasure.
3. When no targets remain, mark erased and record a separate completion event
   whose request ID matches the erasure receipt. Retrying is idempotent.
4. Sync shares the same DB lock and only selects active subject rows; it
   cannot resurrect already-deleted points through the normal API. Search
   rechecks the SQL outbox and consent expiry, hiding pending/deleted points
   even if Qdrant is unavailable to the deletion worker. Filtering can return
   fewer than the requested number of matches.

The receipt reports counts of deleted live vault rows and targeted outbox
rows (not necessarily existing vector points), state, completion timestamp and
erasure ID. The audit chain can verify integrity of the matching completion
event; it is not independent proof against a malicious system operator.

## Boundaries

Access expiry is enforced immediately on read, inspect, sync and search;
physical erasure needs an explicit sweep or administrator request. No
background scheduler, real identity verification, purpose-specific
business/legally required retention exceptions, or legal-hold implementation.
The audit chain retains event IDs, timestamps and entity counts; after erasure
the subject UUID, grant and minimal completion receipt remain as a tombstone.
This metadata may be linkable and is not guaranteed anonymous.
Historical unlinked records, backups, replicas, PostgreSQL WAL, deleted
disk blocks, external providers, exports, and user devices are outside this
scope. SQL deletion is logical deletion from the live database; it is not
cryptographic destruction or guaranteed physical erasure. No claim of full
DPDP compliance is made.
