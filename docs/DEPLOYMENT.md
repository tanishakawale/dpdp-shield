# Milestone 8 — Containerized local deployment

**Synthetic data only. This is a portfolio prototype, not a public production
service or legal compliance certification.** The Phase 7 benchmark demonstrates
residual leakage and false positives, including under block policy.

## Architecture

```mermaid
flowchart LR
    browser["Browser / React dashboard"] -->|"127.0.0.1:8080"| proxy["Non-root Nginx / static React bundle"]
    subgraph private["Private Docker network"]
      proxy -->|"/api → HTTP :8000"| backend["FastAPI / bounded admission / RBAC"]
      backend --> detector["Local Presidio + spaCy + rules"]
      backend --> pg["PostgreSQL 16 / tenant-scoped audit, vault, consent"]
      backend --> qdrant["Qdrant / entity-count vectors only"]
    end
```

The frontend additionally joins an edge network so Docker can publish its
loopback port. Backend, PostgreSQL and Qdrant publish no host ports. This
profile omits vendor API keys and disables live provider demos. It does not
change the original Windows development mode.

## Start on Windows

1. Keep Docker Desktop running. Stop the manually launched FastAPI and Vite
   terminals using Ctrl+C. From the same repository root as earlier milestones:

```powershell
cd F:\DPDP-Shield-v0.1\dpdp-shield
docker compose -f compose.deploy.yaml config --quiet
docker compose -f compose.deploy.yaml build backend
docker compose -f compose.deploy.yaml build frontend
docker compose -f compose.deploy.yaml up -d --wait --wait-timeout 240
docker compose -f compose.deploy.yaml ps
```

The build downloads dependencies/base images, so the first run can take several
minutes. Both Compose profiles use the same project directory and named volumes
(`shield_postgres`, `shield_qdrant`). With the same project name this switches
the existing services to a private network, retaining records and local
credentials. Do not use a different project name, recreate credentials or
run `down -v`. If an earlier schema migration is missing the app fails rather
than downgrading storage. Keep a separate encrypted backup if data matters.

2. Open http://127.0.0.1:8080 and sign in with the existing local gateway
   key. Copy it without printing it:

```powershell
((Get-Content .env.demo-keys | Where-Object { $_ -like "alpha_admin=*" }) -split "=",2)[1] | Set-Clipboard
```

3. Run the real HTTP deployment smoke test from the repository root:

```powershell
..\.venv\Scripts\python.exe -m shield.deployment_smoke
```

It reads keys locally, tests frontend headers, authentication, tenant
separation, RBAC, request size limit, disabled provider, consent creation,
encrypted synthetic storage, linked inspection, metadata sync, erasure receipt,
inaccessible deleted vault record, inactive consent, and audit integrity. It
creates one synthetic subject and erases its eligible linked data. Audit
metadata and the receipt remain. Index sync may also process previously queued
synthetic metadata for the alpha tenant. If a check fails, cleanup is attempted
for the created subject only; no broad deletion is performed.

## Stop or return to development

```powershell
docker compose -f compose.deploy.yaml down
docker compose -f compose.yaml up -d --wait
..\.venv\Scripts\python.exe -m shield.run_local
```

No `-v` flag: local named volumes remain. Reopen the former Vite terminal when
needed. The deploy profile intentionally has no public Swagger UI; development
mode still exposes localhost documentation. Never run the CI-only volume cleanup
on your workstation. If a backend container is recreated independently, restart
the frontend to refresh its upstream DNS address.

## Controls and limits

- Explicit loopback publication and local hostname allowlist. HTTP only on
  localhost, no TLS or public ingress. Do not change the binding to 0.0.0.0.
- Non-root backend and proxy, read-only root filesystem for those two services,
  bounded temporary filesystems, dropped Linux capabilities, no-new-privileges.
  Database images retain their normal writable volumes/entrypoints.
- Same-origin API proxy with a restrictive content-security policy (inline
  styles are required for chart widths), no-store, nosniff, frame denial, no
  referrer, and no forwarding of client-supplied IP headers or cookies.
  No public API docs or generic proxy route. Backend validation remains active.
- 128,000-byte proxy/body limit, request timeouts, connection limits and
  single-worker application admission: global 30-token burst, refill two
  requests/second, up to eight admitted API requests in flight. Over-limit
  replies use HTTP 429 and a one-second retry hint at the app layer. Health
  bypasses this bucket; the proxy and server still bound connections.
- The bucket covers authenticated and unauthenticated API requests, does not
  retain credentials, is process-local and resets at restart. It is not a
  distributed or per-tenant quota, and local traffic can exhaust the shared
  bucket. A public deployment requires a different admission design.
- Production bundle built and tested in Node. Backend uses existing pinned
  direct NLP/storage requirements and compatible Python base image. Base tags
  and transitive Python dependencies are not digest/lock pinned; this is a
  repeatable build recipe, not bit-for-bit reproducibility.
- No request body logging in deployment proxy/access logs. Runtime error logs
  and Docker-host access still require protection. Secrets are supplied through
  the existing ignored environment file and are visible to authorized Docker
  operators; never share compose config output (use --quiet) or inspect dumps.
  Internal database/Qdrant traffic is HTTP/plain within the private network,
  not a cryptographic isolation guarantee. No key management service, backup
  erasure, vulnerability audit or public production security review is included.
- Healthcheck probes app configuration, app-role PostgreSQL connectivity and
  authenticated Qdrant collections. Startup waits for both dependencies.
  Docker CI uses a fresh isolated project and runs the same HTTP smoke;
  only CI deletes its temporary volumes on completion.

## Final validation

```powershell
..\.venv\Scripts\python.exe -m unittest tests.test_deploy_security -v
..\.venv\Scripts\python.exe -m shield.deployment_smoke
```

Report all actual failures and skipped tests. The synthetic prototype's
functional deployment does not mean its detector is safe for real customer
data; consult the measured benchmark and threat model.
