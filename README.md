# DPDP Shield

**Milestone 1 — Indian personal-data detection and privacy gateway foundation**

An AI privacy engineering prototype designed to explore protecting personal data before it is sent to large language models. This release uses a local simulated provider: it makes no external LLM requests. Use fictional data only. It is neither production-ready nor a legally certified DPDP compliance product.

## Implemented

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

The detector uses heuristics; it is not NER or a trained multilingual model yet. It does not verify ID authenticity, find all names/addresses, recognize arbitrary obfuscation, or ensure every sensitive value is removed. Labels and confidence levels are heuristic. Use only synthetic data in this version. Synthetic metrics are not real-world accuracy. The in-memory audit key and entries disappear on restart, and chaining cannot prove an administrator did not delete the entire log. There is no external provider integration, database, encryption vault, RBAC, multi-tenant isolation or legal compliance guarantee in this milestone.

Next milestone: train and evaluate an independent multilingual NER layer, compare it against this baseline, and integrate it before enabling an external provider.
