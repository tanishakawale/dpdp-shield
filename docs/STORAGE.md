# Milestone 3 — storage architecture
The default memory-only mode remains available. Select persistent mode using
the generated local configuration; it refuses to start without the database,
non-owner role, required row-level security flags, keys and vector index.

## Windows quickstart
With Docker Desktop running, from the repository root (adjust Python path to
your environment):
```powershell
python -m pip install -r requirements-storage.txt
python -m shield.local_setup
docker compose up -d --wait
python -m shield.storage_smoke
python -m shield.run_local
```
Keep the generated .env and .env.demo-keys private; credentials are random and
regenerating them would break existing encrypted data/audit signatures.
The second file contains alpha admin, operator, auditor and beta admin API keys.
Use the value only in Swagger Authorize. Do not include credentials in screenshots.
The services bind host ports 5435 and 6335 to loopback. Docker named volumes
retain data across normal stop/start. Stop with `docker compose stop`; avoid
`down -v` unless you intend to erase both demo databases.

## Authorization
| Operation | operator | auditor | admin |
|---|---|---|---|
| inspect/chat | yes | no | yes |
| read audit/search index | no | yes | yes |
| store/read explicit synthetic vault record | no | no | yes |
| synchronize pending index records | no | no | yes |

Tenant selection is server-derived from the bearer credential hash.
Every data access sets the transaction-local tenant in PostgreSQL and uses
explicit tenant conditions; RLS prevents accidental cross-tenant query leakage.
App credentials cannot update/delete audit records. The chain serializes appends
with transaction-level advisory locks and verifies metadata signatures across
process restarts. The API returns only the newest 100, with full-chain verification.

## Vault
No automatic retention of detected personal information. The explicit vault API
requires a synthetic_only confirmation and administrator access. Each record uses
AES-256-GCM with a random 96-bit nonce, tenant/record/label/version bound as
authenticated associated data. A separate key signs audit records.
No real data: the confirmation does not verify that data actually is synthetic.
Real deployment needs centralized key management, rotation, per-tenant keys or
envelope encryption, access reviews, signed external anchors, retention and deletion.
Browser users authorized to read the vault see decrypted values; keep demos fictional.

## Vector index
Qdrant receives a 9-dimensional vector of log-transformed counts of detected
entity types, plus tenant and request ID. No raw or masked text or text embeddings
are indexed. Similarity means similar **risk profiles**, not semantic text search.
A transactional PostgreSQL outbox queues events, and the explicit sync endpoint
retries idempotent upserts using stable tenant-scoped point IDs. Search always
filters by tenant. Direct database access is trusted and must not be exposed
to tenants. Index rebuild and deletion orchestration come in later milestones.
Index synchronization is explicit rather than a continuously running worker.

## Verification
55 automated tests passed using actual PostgreSQL 16 and Qdrant's local
implementation, including disk persistence, cross-tenant denial, concurrent
HMAC-chain append, a retryable outbox, and cryptographic tamper detection.
The Docker/HTTP smoke command additionally tests the remote Qdrant service;
this was not executed in the authoring machine (Docker unavailable).
The storage CI job runs this command with fresh volumes.

## Residual risks
RLS depends on a trusted application role setting the correct tenant, and is
not protection against compromised app DB credentials (which can set the tenant).
Qdrant uses application-enforced tenant filtering, not per-tenant database credentials.
Local files and loopback traffic are not a deployment security baseline; production
requires TLS, network segmentation, key custody, resource limits, connection pooling,
measured scaling, retention/deletion and real independent privacy evaluations.
