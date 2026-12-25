# Milestone 7 — Privacy evaluation

Run from the existing project root on Windows:

```powershell
..\.venv\Scripts\python.exe -m unittest discover -v
..\.venv\Scripts\python.exe -m benchmarks.challenge_evaluate
```

No server, database, API key, or network access is required. The default run
requires the existing locally installed hybrid detector and model. If unavailable
it fails instead of silently substituting rules. Explicit `--rules-only` runs
only the two rule baselines. Outputs are `benchmarks/challenge_results.json`
(machine-readable) and `benchmarks/challenge_report.md` (human-readable).
Commit the actual reports from your run, not invented precision/recall values.

## Experimental design

- 396 deterministic synthetic cases: 132 each in English, Hindi and Hinglish.
- 432 gold spans; nine labels; 36 no-PII negatives, including hard ambiguous
  identifiers. 36 multi-entity cases mix and repeat annotated spans.
- Newly authored contexts and fictional values are separate from the original
  training corpus, but created with knowledge of the system; not a truly
  independent or representative holdout. No real personal data or identity
  validation. Never use these values for authentication, payments or contact.
- Seven structured identifier classes include standard, separator, Unicode and
  irregular forms. Four lexical/context variants for each NER label represent
  unfamiliar names and addresses rather than literal obfuscation categories.
- Labels and Unicode codepoint boundaries are annotated as each fixture is
  rendered, including repeats. No detector-derived labels.
- Compare original rules, enhanced rules and existing hybrid NER without
  changing their implementation or tuning on challenge results.
- Fixed SHA-256 corpus fingerprint, local model-file tree fingerprint and
  package versions for reproducibility. Timing results vary by host.
- Exact-span precision/recall/F1, label-independent full span coverage,
  residual gold codepoints, positive-message leakage, negative-message false
  positives, non-gold overmasking, per-label/language/scenario breakdown.
- Warm sequential detector p50/p95/p99 and observed detector-only rate.
  Separate near-limit input stress checks for Unicode, punctuation, and long
  prefixes; no hard timing guarantee.
- Actual gateway policy boundary exercised with an in-process recording
  provider, never a live LLM. Count forwarded fixtures with incomplete gold
  coverage, including responses that are later rejected. Payload mismatches are
  tracked separately. All captures discarded; reports contain only failure
  case IDs, labels and aggregate counts, never captured text.
- Ten regression tests verify gold offsets, leakage accounting, exact metrics,
  redaction/block policy behavior, provider-side errors and output masking.

## Limitations and how to improve

The coverage rate is a conservative codepoint proxy and partial coverage is
treated as leakage. No guarantee of anonymization, legal compliance or safety
for real data is implied. Redaction may block useful non-sensitive context.
Predicting no spans can pass a self-rescan despite misses, even under block
policy. The corpus intentionally includes ambiguous negatives and unusual
formats, so aggregate scores reflect this stress mix, not real traffic rates.
No statistical population confidence intervals are claimed on correlated
generated templates. Timing excludes HTTP, PostgreSQL, Qdrant and vendor
generation. External API calls and charges are zero for this benchmark; no
vendor cost estimate is asserted. Previous live fixture latency remains a
separate observation.

Freeze this suite as v1. Inspect errors by ID for a remediation backlog; create
a new independently authored blind suite before evaluating subsequent detector
changes. Missing or ambiguous categories are findings, not failures of the
evaluation machinery. Do not lower the denominator by dropping difficult cases.
