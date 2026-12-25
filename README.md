# DPDP Shield

**Milestone 8 — Containerized local privacy gateway (experimental)**

An AI privacy engineering prototype designed to explore protecting personal data before it is sent to large language models. The ordinary chat route uses a local simulated provider. Optional, explicitly enabled fixed-fixture demos can call configured external providers. Use fictional data only. It is neither production-ready nor a legally certified DPDP compliance product.

**Docker deployment:** see [local deployment and security controls](docs/DEPLOYMENT.md). A single loopback dashboard port serves the built React application and the private FastAPI/DB services. Live providers remain disabled in this profile. The original development setup is preserved.

See [synthetic privacy evaluation](docs/EVALUATION.md) for the frozen 396-case challenge, three-detector comparison, leakage and overmask metrics, mock provider-boundary checks, and reproducible reporting. Scores measure this synthetic stress suite, not real-world accuracy.

## New in v0.6

- React and TypeScript dashboard for the existing FastAPI v0.5 endpoints.
- Tenant-role navigation, in-memory bearer authentication and same-origin local Vite proxy.
- Live audit summary, inspection playground, consent and erasure receipts, metadata-only risk search, and opt-in provider fixture controls.
- No fabricated activity, no browser-persisted keys, no external assets or automatic provider calls.
- Pinned npm dependencies, frontend type checking, build and API/metric unit tests.

See [dashboard quickstart](docs/DASHBOARD.md). The backend remains the v0.5 API; no database migration is required for this milestone.

## New in v0.5

- Tenant-scoped synthetic consent receipts, fixed notice/version/purpose and 1–90-day retention.
- Consent-gated inspection and encrypted vault routes; expired or withdrawn subjects fail closed.
- Transactional PostgreSQL deletion plus durable Qdrant deletion targets, bounded resumable batches, verified point absence and metadata-only completion receipts.
- Tenant-serialized index synchronization and deletion; search suppresses expired or erased points even while remote deletion is pending.
- Explicit retention sweep and live cross-store smoke test. Legacy unlinked synthetic records and audit metadata remain outside subject erasure.

See [governance setup and limitations](docs/GOVERNANCE.md). Existing installations must apply the non-destructive schema migration before starting v0.5.

## New in v0.4

- OpenAI Responses API and Gemini generateContent adapters for explicitly approved, fixed fictional fixtures.
- Admin-only, default-disabled, bounded external demos; ordinary text stays local.
- Fixture coverage verification, response redaction, pre-send durable audit, no retries or redirects.
- Reported token usage and latency, mocked API contract tests and local demo key rotation.

See [provider setup](docs/PROVIDERS.md) for requirements and limitations. A live Gemini 3.6 Flash synthetic-email test completed on 25 December 2026; 53 total tokens, 59.91 s provider latency, one input email and one output person detected. OpenAI is mock-tested. This is one observed result, not a performance benchmark.

## New in v0.3

- PostgreSQL durable audit chains, role-based API keys, enforced tenant row-level security.
- Explicit synthetic-data AES-256-GCM vault, with tenant and record authenticated metadata.
- Qdrant similarity search over entity counts only, never text embeddings.
- Transactional indexing outbox with retry-safe point IDs.
- Docker Compose for the two databases, local credential generation, and integration tests.

See [storage setup and architecture](docs/STORAGE.md) for complete instructions.
All operation remains synthetic-only. External provider demos are disabled by default.

## New in v0.2

- A compact locally trained spaCy named-entity model, integrated via Microsoft Presidio, for PERSON and ADDRESS candidates in English, Hindi and Hinglish.
- Contextual spaced PAN and bracket-obfuscated email recognition; conservative span fusion.
- Original rule-only mode remains supported; hybrid mode explicitly enabled.
- Actual trained weights, synthetic training corpus, checkpoint selection history, comparative exact-span evaluation and coverage checks.
- Added model integration tests and separate CI job using pinned NLP packages.

### Run hybrid mode

From the repository directory, with Python 3.11/3.12:

~~~powershell
# Use the Python executable from your project's virtual environment.
python -m pip install -r requirements-nlp.txt
$env:DPDP_API_KEY = [guid]::NewGuid().ToString("N")
$env:DPDP_DETECTOR = "hybrid"
python -m uvicorn shield.main:app --host 127.0.0.1 --port 8000
~~~

The included model is already trained. To reproduce training, run
`python -m shield.train_ner --epochs 12` in the repository root. To compare
the detectors, run `python -m benchmarks.hybrid_evaluate`.
With no `DPDP_DETECTOR` set, the original rules detector is selected.
Hybrid startup fails if local model weights are missing or invalid.

Example: `{"text":"Mera naam Kiran Demo hai. PAN: QWERT 1234 Z"}`.
Check GET /health for the active detector. No external provider is invoked.

### Exploratory comparison (77 synthetic messages)

| Detector | Precision | Recall | F1 | Gold spans not fully covered |
|---|---:|---:|---:|---:|
| Original ID rules | 91.67% | 28.95% | 44.00% | 54 |
| Enhanced ID rules | 92.31% | 31.58% | 47.06% | 52 |
| Presidio + local NER + enhanced rules | 86.96% | 78.95% | 82.76% | 15 |

This wider benchmark includes labels unsupported by the original rules and is
not comparable to the original 35-case F1. Results are exploratory: training
was refined after observing the initial exploratory set. It still leaks some gold
spans, increases false positives and cannot safely protect real personal data.
See [NLP model card](docs/NLP_MODEL_CARD.md) for dataset design and limitations.

## Implemented (original foundation)

- Candidate detection for Aadhaar, PAN, Indian mobile numbers, email, UPI, contextual bank account numbers and IFSC.
- Rule + context matching in English, Hindi and Hinglish for supported labels.
- Unicode normalization, Devanagari decimal conversion and zero-width character handling, with original codepoint offsets.
- Typed redaction placeholders with overlap-safe span merging.
- Provider abstraction, server-selected redact/block policy, input and output screening, and failure handling.
- FastAPI request validation, bounded request body, bearer API key, sanitized error responses and no-store responses.
- Process-local bounded audit log that stores only request IDs, labels/counts, timestamps, outcome and timing; HMAC-chained entries detect modification within the retained buffer.
- 31 executable unit and integration tests, plus a small synthetic exact-span benchmark.
- GitHub Actions test workflow (to be run on the remote repository).

## Quick start (Windows PowerShell)

Extract the zip and open PowerShell in the dpdp-shield folder.

~~~powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:DPDP_API_KEY = [guid]::NewGuid().ToString("N")
$env:DPDP_API_KEY
.\.venv\Scripts\python.exe -m uvicorn shield.main:app --host 127.0.0.1 --port 8000
~~~

Open **http://127.0.0.1:8000/docs**. Click **Authorize**, enter the API key printed in PowerShell (without the word Bearer), then try POST /v1/inspect or POST /v1/chat using this synthetic example:

~~~json
{"text":"PAN QWERT1234Z, email person@example.test; मेरा मोबाइल नंबर ९८७६५४३२०१"}
~~~

The inspection returns sanitized text, candidate labels, reasons, counts, and original codepoint offsets — not matched raw values. The chat endpoint sends transformed text to a local echo provider and screens its response. No actual external model is invoked.

For block mode, stop and restart the server after setting $env:DPDP_POLICY = "block". The gateway won't invoke its provider when it detects candidates. This does **not** guarantee protection for undetected data.

Run tests and the benchmark in a second PowerShell:

~~~powershell
.\.venv\Scripts\python.exe -m unittest discover -v
.\.venv\Scripts\python.exe -m benchmarks.evaluate
~~~

## Architecture

~~~mermaid
flowchart LR
    A[Authorized client] --> B[FastAPI validation]
    B --> C[Request detection]
    C --> D{Policy}
    D -->|Block| E[Blocked response]
    D -->|Redact| F[Redaction and recheck]
    F --> G[Local simulated provider]
    G --> H[Response detection]
    H --> I[Redacted response]
    C --> J[Metadata-only audit]
    H --> J
~~~

## Structure

- shield/detection.py — normalization, contextual matching, overlap resolution and redaction.
- shield/gateway.py — policy and provider boundary.
- shield/audit.py — bounded HMAC chain.
- shield/main.py — protected API and request validation.
- tests/test_shield.py — detection, gateway, authorization, error and audit tests.
- benchmarks/evaluate.py — labeled synthetic evaluation with deliberate failure cases.
- docs/THREAT_MODEL.md — trust boundaries, known weaknesses and next milestones.

## Initial benchmark results

35 hand-authored synthetic cases, exact entity label and codepoint-span matching.

| Precision | Recall | F1 | False positives | False negatives |
|---:|---:|---:|---:|---:|
| 91.7% | 88.0% | 89.8% | 2 | 3 |

Three misses include spaced PAN, text-obfuscated email and an unknown UPI handle without context. Two false positives are identifier-shaped business references. The benchmark deliberately records these failures for the next milestone. It is a smoke benchmark designed alongside the rules, not a representative or independent test set.

## Limitations

The original detector uses heuristics; the optional hybrid detector adds a small synthetic-trained NER model with limited generalization. It does not verify ID authenticity, find all names/addresses, recognize arbitrary obfuscation, or ensure every sensitive value is removed. Labels and confidence levels are heuristic. Use only synthetic data in this version. Synthetic metrics are not real-world accuracy. The in-memory audit key and entries disappear on restart, and chaining cannot prove an administrator did not delete the entire log. Persistent mode adds database-backed audit, RBAC, tenant isolation and an explicit synthetic-data vault. Only fixed fictional demos may call external providers when enabled. No legal compliance guarantee is made.

Future work: independently collected privacy evaluation, detector improvements, distributed limits, external security review, credential management and production deployment. This repository remains a synthetic-data engineering prototype.
