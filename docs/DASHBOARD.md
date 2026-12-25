# Milestone 6 — React + TypeScript dashboard

This is a local synthetic-data privacy engineering workspace, not a production
deployment or legal compliance certification. It uses the existing v0.5 API,
including PostgreSQL, Qdrant and the locally installed detector model; no
additional DB migration or external AI provider is needed.

## Windows installation and run

Use Node.js 22.13+ or 24+ and npm. From the repository root:

```powershell
node --version
docker compose up -d --wait
..\.venv\Scripts\python.exe -m shield.run_local
```

Keep the backend terminal open. In a second PowerShell window:

```powershell
cd F:\DPDP-Shield-v0.1\dpdp-shield\dashboard
npm.cmd ci
npm.cmd test
npm.cmd run build
npm.cmd run dev
```

Open **http://127.0.0.1:5173**. Use the local gateway bearer key, not a
provider API key. In another terminal in the repository root:

```powershell
cd F:\DPDP-Shield-v0.1\dpdp-shield
((Get-Content .env.demo-keys | Where-Object { $_ -like "alpha_admin=*" }) -split "=",2)[1] | Set-Clipboard
```

Paste directly into the sign-in field. Do not share the key or show
.env.demo-keys in a screenshot. The key stays in React session memory; sign-out
or tab reload removes it. Other tenant/role keys can be used in the same way.

## Views

- **Overview**: actual audit event totals, returned-window detection counts,
  failure/blocked counts and nearest-rank p95 event latency. Values are not
  a full traffic benchmark; a single request can generate multiple audit
  events. Counts include labels from vault and other operations. Integrity
  status comes from the backend.
- **Privacy playground**: local inspection or echo chat. Inspection can
  optionally link to a consent subject UUID. Synthetic English, Hindi and
  Hinglish examples are editable. Results use actual returned candidates.
- **Consent & erasure**: grant demo consent, look up subjects, link vault
  records and confirm permanent withdrawal. Pending receipts remain pending
  until the backend verifies point absence. Admin retention sweeps are explicit.
- **Risk index**: search by entity counts, not text. Administrators can sync
  the durable outbox. Qdrant responses are tenant-filtered and checked by SQL.
- **Audit log**: filter metadata in the newest returned audit entries; no
  raw prompts are displayed. No export or background external transmissions.
- **AI providers**: read the server catalog. Only when enabled on the server,
  explicitly confirm a fixed synthetic fixture to invoke a configured provider.
  No automatic external requests. Gemini/OpenAI keys never enter this UI.
  Provider mode is disabled by default in the existing configuration.

Role-specific navigation is for usability; FastAPI enforces actual access
server-side. The frontend intentionally does not expose arbitrary provider
configuration, arbitrary deletion targets, a raw vault read UI, real identity
verification, or a subject listing endpoint.

## Architecture and security boundary

Vite listens on 127.0.0.1:5173 and proxies /api to
http://127.0.0.1:8000 using a fixed target. This keeps browser requests same-origin,
avoids adding permissive CORS, and does not expose ports on the LAN. The proxy
is a development/local-demo mechanism, not production TLS or access control.
The API client rejects unexpected paths and redirects; aborts/timeout failures
are surfaced. UI state is ephemeral, no local/session storage or analytics.
Data displayed is synthetic, but browser/OS/extension logs and clipboard are
outside application control. No external imagery/fonts are loaded.

## Tests and build

```powershell
npm.cmd test
npm.cmd run typecheck
npm.cmd run build
```

Six Node tests cover metrics, empty data, UUID validation, bearer request
construction, backend error handling, and external-path rejection.
The production bundle builds from the locked dependency graph. Dashboard CI
runs npm ci, tests and the production build. A production reverse proxy,
authentication hardening, independent privacy evaluation and deployment are
future milestones. The local preview is not a publicly hosted application.
