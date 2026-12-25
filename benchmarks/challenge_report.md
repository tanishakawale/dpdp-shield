# DPDP Shield — synthetic privacy evaluation

Corpus: challenge-v1 · 396 cases · 432 annotated spans.
Dataset SHA-256: `02de59ad9b21299d9f0db98dc62f7c6410ab84684431baafe031c2ce14b38476`

This is a fixed, developer-authored synthetic challenge, not an independently collected or representative dataset. Models are not trained or tuned here.

| Detector | Precision | Recall | F1 | Full gold-span coverage | Message leakage | Negative FP rate | p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| baseline_rules | 96.05% | 50.69% | 66.36% | 50.69% | 54.17% | 25.00% | 0.1992 |
| enhanced_rules | 96.37% | 55.32% | 70.29% | 55.32% | 49.17% | 25.00% | 0.2526 |
| hybrid | 47.44% | 64.35% | 54.62% | 75.00% | 27.22% | 50.00% | 4.3033 |

## Provider-boundary stress test (local capture only)

| Detector | Policy | Calls | Calls with uncovered gold | Payload mismatches | Blocked | Unavailable |
|---|---|---:|---:|---:|---:|---:|---:|
| baseline_rules | redact | 396 | 195 | 0 | 0 | 0 |
| baseline_rules | block | 189 | 162 | 0 | 207 | 0 |
| enhanced_rules | redact | 396 | 177 | 0 | 0 | 0 |
| enhanced_rules | block | 174 | 147 | 0 | 222 | 0 |
| hybrid | redact | 393 | 96 | 0 | 0 | 3 |
| hybrid | block | 37 | 19 | 0 | 359 | 0 |

## Breakdown by language (exact F1 / full span coverage)

- baseline_rules: en: 64.52% / 48.61%, hi: 68.16% / 52.78%, mix: 66.36% / 50.69%
- enhanced_rules: en: 66.97% / 51.39%, hi: 72.73% / 58.33%, mix: 71.05% / 56.25%
- hybrid: en: 45.92% / 70.14%, hi: 56.11% / 75.69%, mix: 61.77% / 79.17%

## Long-input stress (separate from accuracy corpus)

| Detector | Case | Codepoints | Time (ms) | Gold spans not fully masked |
|---|---|---:|---:|---:|
| baseline_rules | long_prefix | 19823 | 20.1257 | 0 |
| baseline_rules | long_unicode | 18614 | 22.6121 | 0 |
| baseline_rules | repeated_symbols | 19016 | 19.2739 | 0 |
| baseline_rules | empty | 0 | 0.0114 | 0 |
| enhanced_rules | long_prefix | 19823 | 35.0763 | 0 |
| enhanced_rules | long_unicode | 18614 | 36.3733 | 0 |
| enhanced_rules | repeated_symbols | 19016 | 44.6558 | 0 |
| enhanced_rules | empty | 0 | 0.0211 | 0 |
| hybrid | long_prefix | 19823 | 503.8932 | 0 |
| hybrid | long_unicode | 18614 | 163.5915 | 0 |
| hybrid | repeated_symbols | 19016 | 46781.1633 | 0 |
| hybrid | empty | 0 | 0.2888 | 0 |

## Interpretation

- Exact match requires the correct label and both original codepoint offsets. Coverage measures masking regardless of predicted label.
- Message leakage means at least one annotated gold span is not fully covered; whitespace within spans is included. This is a conservative proxy, not a measurement of real disclosures.
- Ambiguous negatives deliberately penalize catching product or ticket codes; some are indistinguishable from identifier shapes without context.
- Timings measure warmed sequential detector calls only on this host. No network, database or actual model provider calls are included.
- No paid API calls were made. Provider token cost is not estimated.
- A detector can pass the gateway's own rescan and still miss personal information. The mock results expose that limitation rather than claiming a guarantee.
- See challenge_results.json for label/scenario breakdowns, failure IDs, and environment metadata.
