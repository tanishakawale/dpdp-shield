# Local multilingual privacy NER — experimental model
This custom spaCy multilingual blank model learns two labels (PERSON and ADDRESS)
from randomly initialized weights. It is not an instruction model or a general-
purpose multilingual NER system. Presidio loads this local spaCy model with an
explicit recognizer registry and no predefined unrelated recognizers. Identifier
detection remains deterministic and uses the original Unicode normalization layer.

## Reproduction
Python 3.11 or 3.12, install requirements-nlp.txt, then
`python -m shield.train_ner --epochs 12`.
Seed 42, dropout 0.15, minibatches of 16, checkpoint chosen by development exact
span F1. The model directory includes actual weights and training history.
Training does not contact an external inference provider or fetch a pretrained model.

## Data and evaluation
All examples are invented templates and fictional values defined in shield/corpus.py.
Train, development and exploratory test templates are distinct. The initial
exploratory scores showed poor generalization, especially on mixed-script contexts;
training templates were expanded after observing them. Therefore the final
exploratory set is **not an untouched benchmark**. The legacy identifier cases
were authored alongside the original rules. Neither is a representative sample.
See benchmarks/hybrid_exploratory_v1.json and benchmarks/hybrid_results.json.
Do not interpret the model's candidates as verified identities or the library's
default NER score as a calibrated probability. The API exposes categorical
confidence only.

## Known limits
Unseen naming conventions, informal text, addresses, mixed script, code-switching,
case variation and arbitrary obfuscation can be missed. Names and addresses can
be over-redacted. Unknown UPI handles without context remain difficult. No external
LLM calls are enabled; use only fictional data. Production needs independent
evaluation, monitoring, hardened policies, access controls and security review.
