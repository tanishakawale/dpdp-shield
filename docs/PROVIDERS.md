# Milestone 4 — external provider integration (controlled synthetic fixture demos)

The ordinary /v1/chat route **always stays local** in the standard server setup.
The new /v1/provider/demo endpoint accepts only the IDs of three built-in
fictional fixtures. No caller-supplied prompts, URL, model, credentials, tools
or extra fields can be forwarded. The configured hybrid detector must fully
cover every annotated secret before the call, then the gateway rechecks the
transformed input and sanitizes the output. Default is disabled. Admin-only,
explicit confirm_external=true, persistent audit, and hybrid detection required.
Live mode is a controlled proof of integration, not safe processing of real PII.

## Setup
With the v0.3 database services running, stop the backend first. To rotate a
demo bearer key without changing the encryption, database or audit keys:
```powershell
python -m shield.rotate_demo_key beta admin
```

Configure an available API model using the secure interactive prompt:
```powershell
python -m shield.configure_provider gemini
# Optional, if you have separate OpenAI API access:
python -m shield.configure_provider openai
python -m shield.run_local
```
Keys are entered locally and kept in .env. Get credentials at
https://aistudio.google.com/apikey or https://platform.openai.com/api-keys.
Provider API access, cost and limits are separate from ChatGPT subscription
usage. No provider call is required to run automated tests. Use an inexpensive
text model available in your account; defaults (Gemini Helium and GPT-5.4 mini)
are configurable, not guarantees of free-tier availability. Keep a low provider
budget. Configure API-side spend and rate controls if available.

Authorize with alpha_admin in Swagger and execute GET /v1/providers to view
configured model names and fixtures (never credentials). Then POST /v1/provider/demo:

```json
{"provider":"gemini","fixture":"hinglish_pan","confirm_external":true}
```

Returns redacted synthetic input, sanitized output, model, reported token
counts and transport latency. Unknown token counts are null when not supplied.
No cost claim is made: actual billing can differ, including thinking, cache,
minimums or provider pricing. A bounded output-token setting (256 for OpenAI; 1024 for Gemini) and 3 attempts
per configured provider per process limit experimentation; this is not a
durable quota or billing cap. Restart resets the counter. No retries or
fallbacks on failures. No model downloads, tools, conversation storage or
redirects are requested. OpenAI requests store=false, which is not a guarantee
of zero retention. Gemini provider retention depends on the account/terms.
Audit records intent and outcome with provider-specific operation, but no
prompt, content or key. If audit intent fails, the transport never runs.
Provider invocation and final audit are not an atomic transaction; the intent
record documents an attempted operation.

Disable external demos by setting DPDP_ALLOW_PROVIDER_DEMO=false in .env and
restarting; /v1/chat remains local in either mode.

## API reference
OpenAI Responses API: https://developers.openai.com/api/reference/python/resources/responses/methods/create
Gemini generateContent: https://ai.google.dev/api/generate-content
Model IDs checked against the respective official model catalogs.

## Verification
HTTP contract and failure tests use httpx MockTransport; they do not call paid
providers. Actual provider response behavior and model availability must be
verified with one opted-in fictional demo on your own API account.

Live Gemini verification (25 December 2026): PASSED using gemini-3.6-flash. One email masked in input, one person masked in output, 53 total tokens and 59.91 seconds provider latency. OpenAI remains mock-tested.
