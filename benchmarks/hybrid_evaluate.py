"""Paired exact-span and leakage evaluation on synthetic samples, by language."""
import argparse
import json
import statistics
from collections import Counter
from pathlib import Path
from time import perf_counter_ns
from shield.corpus import corpus
from shield.detection import detect, redact
from shield.hybrid import enhanced_rules, HybridDetector
from .evaluate import CASES, expected_spans, metrics

def evaluate(detector, rows):
    tp,fp,fn=Counter(),Counter(),Counter()
    langs={}
    times=[]
    leaks=0
    for text,gold,lang in rows:
        start=perf_counter_ns()
        hits=detector(text)
        times.append((perf_counter_ns()-start)/1e6)
        observed={(h.label,h.start,h.end) for h in hits}
        a,b,c=observed&gold,observed-gold,gold-observed
        for counts,spans in [(tp,a),(fp,b),(fn,c)]:
            for label,_,_ in spans: counts[label]+=1
        totals=langs.setdefault(lang,[0,0,0])
        for i,spans in enumerate((a,b,c)): totals[i]+=len(spans)
        # Coverage checks every original gold span, including partial misses.
        for _,s,e in gold:
            if not all(any(h.start<=i<h.end for h in hits) for i in range(s,e)):
                leaks+=1
        redact(text,hits) # validate spans
    return {"micro":metrics(sum(tp.values()),sum(fp.values()),sum(fn.values())),
            "per_label":{l:metrics(tp[l],fp[l],fn[l]) for l in sorted(set(tp)|set(fp)|set(fn))},
            "by_group":{l:metrics(*v) for l,v in sorted(langs.items())},
            "gold_spans_not_fully_covered":leaks,
            "latency_ms":{"p50":round(statistics.median(times),4),"p95":round(sorted(times)[int(.95*(len(times)-1))],4)}}
def main(model_path):
    rows=[(t,{(l,a,b) for a,b,l in e},lang) for t,e,lang in corpus("test")]
    rows += [(t,expected_spans(t,e),"legacy_ids") for t,e in CASES]
    hybrid=HybridDetector(model_path)
    hybrid("Warmup message.")
    report={"dataset":"synthetic distinct templates and entity values plus original rule-design smoke cases; exploratory set observed during refinement; not independent or representative",
            "cases":len(rows),"split_counts":{s:len(corpus(s)) for s in ("train","dev","test")},
            "baseline_rules":evaluate(detect,rows),"enhanced_rules":evaluate(enhanced_rules,rows),
            "hybrid":evaluate(hybrid,rows)}
    print(json.dumps(report,indent=2))
    Path("benchmarks/hybrid_results.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--model",default="models/privacy_ner")
    main(p.parse_args().model)
