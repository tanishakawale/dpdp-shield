"""Train a compact spaCy NER model locally; no model downloads or external API."""
import argparse
import json
from pathlib import Path
import random
import spacy
from spacy.training import Example
from spacy.util import fix_random_seed, minibatch
from .corpus import corpus

def examples(nlp, split):
    for text, spans, _ in corpus(split):
        doc = nlp.make_doc(text)
        if any(doc.char_span(a,b) is None for a,b,_ in spans):
            raise ValueError("Corpus span is not token-aligned")
        yield Example.from_dict(doc, {"entities":spans})

def train(dest, epochs=24):
    fix_random_seed(42)
    dest.mkdir(parents=True,exist_ok=True)
    rng = random.Random(42)
    nlp = spacy.blank("xx")
    ner = nlp.add_pipe("ner")
    for label in ("PERSON", "ADDRESS"):
        ner.add_label(label)
    training = list(examples(nlp,"train"))
    optimizer = nlp.initialize(get_examples=lambda: iter(training))
    best = -1
    history = []
    for epoch in range(epochs):
        rng.shuffle(training)
        losses = {}
        for batch in minibatch(training,size=16):
            nlp.update(batch,sgd=optimizer,drop=0.15,losses=losses)
        scores = nlp.evaluate(list(examples(nlp,"dev")))
        f1 = scores["ents_f"]
        history.append({"epoch":epoch+1,"loss":round(float(losses.get("ner",0)),3),"dev_f1":round(float(f1),4)})
        if f1 > best:
            best = f1
            nlp.to_disk(dest)
        print(f"Epoch {epoch+1:02d}: loss={losses.get('ner',0):.2f}, dev F1={f1:.3f}")
    Path(dest,"training_summary.json").write_text(json.dumps({
        "train_cases":len(training),"dev_cases":len(corpus("dev")),
        "selection":"highest synthetic development exact-span F1; first tie",
        "seed":42,"epochs":epochs,"history":history
    },indent=2),encoding="utf-8")

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--output",default="models/privacy_ner")
    p.add_argument("--epochs",type=int,default=24)
    args=p.parse_args()
    train(Path(args.output),args.epochs)
