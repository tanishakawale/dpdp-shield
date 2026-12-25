"""Local-only comparison, with reproducible dataset hash and honest leakage metrics."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from importlib.metadata import version, PackageNotFoundError
import json
import math
from pathlib import Path
import platform
from time import perf_counter_ns
from .challenge_corpus import cases, fingerprint, VERSION, LABELS, render
from shield.detection import detect, redact
from shield.hybrid import enhanced_rules, HybridDetector
from shield.gateway import Gateway, Policy, GatewayUnavailable

def percentage(a,b):
    return round(a/b,6) if b else None

def metrics(tp,fp,fn):
    return {"tp":tp,"fp":fp,"fn":fn,
            "precision":percentage(tp,tp+fp),"recall":percentage(tp,tp+fn),
            "f1":percentage(2*tp,2*tp+fp+fn)}

def nearest_rank(values,q):
    return round(sorted(values)[max(0,math.ceil(q*len(values))-1)],4) if values else None

def span_mask(spans,length):
    covered=set()
    for _,a,b in spans:
        if not 0<=a<b<=length:
            raise ValueError("Invalid span")
        covered.update(range(a,b))
    return covered

class Tally:
    def __init__(self):
        self.tp=self.fp=self.fn=self.cases=self.positive=self.leak_cases=0
        self.gold=self.uncovered=self.gold_chars=self.uncovered_chars=0
        self.negative=self.false_positive_cases=self.non_gold_chars=self.overmasked_chars=0
    def add(self,gold,preds,length):
        g,p=set(gold),set(preds)
        gm,pm=span_mask(g,length),span_mask(p,length)
        missed=sum(not set(range(a,b))<=pm for _,a,b in g)
        self.tp+=len(g&p);self.fp+=len(p-g);self.fn+=len(g-p)
        self.cases+=1;self.positive+=bool(g);self.leak_cases+=bool(missed)
        self.gold+=len(g);self.uncovered+=missed;self.gold_chars+=len(gm)
        self.uncovered_chars+=len(gm-pm);self.negative+=not g;self.false_positive_cases+=not g and bool(p)
        self.non_gold_chars+=length-len(gm);self.overmasked_chars+=len(pm-gm)
        return missed
    def result(self):
        return {"cases":self.cases,"exact":metrics(self.tp,self.fp,self.fn),
                "gold_spans":self.gold,"not_fully_masked_spans":self.uncovered,
                "full_span_coverage":percentage(self.gold-self.uncovered,self.gold),
                "positive_messages":self.positive,"messages_with_unmasked_gold":self.leak_cases,
                "message_leak_rate":percentage(self.leak_cases,self.positive),
                "gold_codepoints":self.gold_chars,"unmasked_gold_codepoints":self.uncovered_chars,
                "gold_codepoint_coverage":percentage(self.gold_chars-self.uncovered_chars,self.gold_chars),
                "negative_messages":self.negative,"false_positive_messages":self.false_positive_cases,
                "negative_false_positive_rate":percentage(self.false_positive_cases,self.negative),
                "non_gold_codepoints":self.non_gold_chars,"overmasked_non_gold_codepoints":self.overmasked_chars,
                "overmask_rate":percentage(self.overmasked_chars,self.non_gold_chars)}

class Capture:
    """Never does network I/O."""
    def __init__(self,response=None):
        self.calls=[];self.response=response
    def complete(self,text):
        self.calls.append(text)
        return text if self.response is None else self.response

def evaluate(detector,rows,repeats=2):
    total=Tally();languages=defaultdict(Tally);scenarios=defaultdict(Tally)
    per_label={l:Counter() for l in LABELS}
    failures=[];times=[];policy={mode:Counter() for mode in ("redact","block")}
    detector("Local warm-up message without identifiers.")
    for row in rows:
        hits=None
        for _ in range(repeats):
            start=perf_counter_ns();hits=detector(row.text);times.append((perf_counter_ns()-start)/1e6)
        sanitized=redact(row.text,hits)
        preds={(h.label,h.start,h.end) for h in hits}
        gold=set(row.gold)
        missed=total.add(gold,preds,len(row.text))
        languages[row.language].add(gold,preds,len(row.text))
        scenarios[row.scenario].add(gold,preds,len(row.text))
        pm=span_mask(preds,len(row.text))
        for l in LABELS:
            g={x for x in gold if x[0]==l};p={x for x in preds if x[0]==l}
            per_label[l].update(tp=len(g&p),fp=len(p-g),fn=len(g-p),gold=len(g),
                not_fully_masked=sum(not set(range(a,b))<=pm for _,a,b in g))
        if preds!=gold:
            failures.append({"id":row.id,"scenario":row.scenario,"language":row.language,
                             "false_negative_labels":sorted(x[0] for x in gold-preds),
                             "false_positive_labels":sorted(x[0] for x in preds-gold),
                             "not_fully_masked_spans":missed})
        # Actual gateway exercised with local capture provider. If any uncovered
        # gold codepoint crosses the boundary, count exposure even on rejection
        # of the response. Never serialize captured request text.
        for mode in policy:
            tally=policy[mode];capture=Capture()
            try:
                result=Gateway(capture,Policy(mode),detector).complete(row.text)
                outcome=result["outcome"]
            except GatewayUnavailable:
                outcome="unavailable"
            tally[outcome]+=1
            if capture.calls:
                tally["provider_called"]+=1
                if len(capture.calls)!=1 or capture.calls[0]!=sanitized:
                    tally["payload_mismatch"]+=1
                elif missed:
                    tally["provider_called_with_uncovered_gold"]+=1
            if gold and mode=="block" and capture.calls:
                tally["positive_message_forwarded_in_block_mode"]+=1
    res=total.result()
    return {"overall":res,"by_language":{k:v.result() for k,v in sorted(languages.items())},
            "by_scenario":{k:v.result() for k,v in sorted(scenarios.items())},
            "per_label":{k:{**metrics(v["tp"],v["fp"],v["fn"]),
                            "gold_spans":v["gold"],"not_fully_masked_spans":v["not_fully_masked"],
                            "full_span_coverage":percentage(v["gold"]-v["not_fully_masked"],v["gold"])}
                         for k,v in per_label.items()},
            "latency_ms":{"samples":len(times),"p50":nearest_rank(times,.5),"p95":nearest_rank(times,.95),
                          "p99":nearest_rank(times,.99),"mean":round(sum(times)/len(times),4),
                          "sequential_detector_cases_per_second":round(1000*len(times)/max(sum(times),1e-9),2)},
            "gateway_mock":{mode:{k:tally[k] for k in ("completed","blocked","unavailable","provider_called",
                    "provider_called_with_uncovered_gold","payload_mismatch","positive_message_forwarded_in_block_mode")}
                    for mode,tally in policy.items()},
            "failure_cases":failures}

def stress(detector):
    # Separate synthetic length/offset checks, not counted in challenge accuracy.
    rows=[
        render("long_prefix","en","length",("x "*9900,("EMAIL","length@example.test")," end")),
        render("long_unicode","hi","length",("नमूना "*3100,("PAN","ＺＺＺＱＸ１２７９Ｚ")," अंत")),
        render("repeated_symbols","mix","length",("!"*19000," PAN: ",("PAN","ZZZQX1279Z"))),
        render("empty","en","length",("",)),
    ]
    results=[]
    for row in rows:
        start=perf_counter_ns()
        hits=detector(row.text)
        elapsed=(perf_counter_ns()-start)/1e6
        redact(row.text,hits)
        tally=Tally()
        tally.add(row.gold,[(h.label,h.start,h.end) for h in hits],len(row.text))
        results.append({"id":row.id,"input_codepoints":len(row.text),
                        "latency_ms":round(elapsed,4),
                        "not_fully_masked_spans":tally.uncovered,
                        "predicted_spans":len(hits)})
    return results

def pkg_version(name):
    try:return version(name)
    except PackageNotFoundError:return None

def tree_digest(path):
    digest=sha256()
    for f in sorted(path.rglob("*")):
        if f.is_file():
            digest.update(f.relative_to(path).as_posix().encode()+b"\0")
            digest.update(sha256(f.read_bytes()).digest())
    return digest.hexdigest()

def markdown(report):
    def show(v):
        return "n/a" if v is None else f"{v*100:.2f}%"
    lines=["# DPDP Shield — synthetic privacy evaluation","",
           f"Corpus: {report['dataset']['version']} · {report['dataset']['cases']} cases · {report['dataset']['gold_spans']} annotated spans.",
           f"Dataset SHA-256: `{report['dataset']['sha256']}`","",
           "This is a fixed, developer-authored synthetic challenge, not an independently collected or representative dataset. Models are not trained or tuned here.","",
           "| Detector | Precision | Recall | F1 | Full gold-span coverage | Message leakage | Negative FP rate | p95 ms |",
           "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for name,d in report["detectors"].items():
        o=d["overall"];m=o["exact"]
        lines.append(f"| {name} | {show(m['precision'])} | {show(m['recall'])} | {show(m['f1'])} | {show(o['full_span_coverage'])} | {show(o['message_leak_rate'])} | {show(o['negative_false_positive_rate'])} | {d['latency_ms']['p95']} |")
    lines+=["","## Provider-boundary stress test (local capture only)","",
            "| Detector | Policy | Calls | Calls with uncovered gold | Payload mismatches | Blocked | Unavailable |",
            "|---|---|---:|---:|---:|---:|---:|---:|"]
    for name,d in report["detectors"].items():
        for mode,g in d["gateway_mock"].items():
            lines.append(f"| {name} | {mode} | {g['provider_called']} | {g['provider_called_with_uncovered_gold']} | {g['payload_mismatch']} | {g['blocked']} | {g['unavailable']} |")
    lines+=["","## Breakdown by language (exact F1 / full span coverage)",""]
    for name,d in report["detectors"].items():
        lines.append(f"- {name}: "+", ".join(f"{lang}: {show(v['exact']['f1'])} / {show(v['full_span_coverage'])}" for lang,v in d["by_language"].items()))
    lines+=["","## Long-input stress (separate from accuracy corpus)","",
            "| Detector | Case | Codepoints | Time (ms) | Gold spans not fully masked |",
            "|---|---|---:|---:|---:|"]
    for name,d in report["detectors"].items():
        for r in d["length_stress"]:
            lines.append(f"| {name} | {r['id']} | {r['input_codepoints']} | {r['latency_ms']} | {r['not_fully_masked_spans']} |")
    lines+=["","## Interpretation","",
            "- Exact match requires the correct label and both original codepoint offsets. Coverage measures masking regardless of predicted label.",
            "- Message leakage means at least one annotated gold span is not fully covered; whitespace within spans is included. This is a conservative proxy, not a measurement of real disclosures.",
            "- Ambiguous negatives deliberately penalize catching product or ticket codes; some are indistinguishable from identifier shapes without context.",
            "- Timings measure warmed sequential detector calls only on this host. No network, database or actual model provider calls are included.",
            "- No paid API calls were made. Provider token cost is not estimated.",
            "- A detector can pass the gateway's own rescan and still miss personal information. The mock results expose that limitation rather than claiming a guarantee.",
            "- See challenge_results.json for label/scenario breakdowns, failure IDs, and environment metadata.",""]
    return "\n".join(lines)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--rules-only",action="store_true",help="Explicitly omit the optional hybrid detector")
    p.add_argument("--model",default="models/privacy_ner")
    p.add_argument("--repeats",type=int,default=2,choices=range(1,6))
    p.add_argument("--output",default="benchmarks",type=Path)
    args=p.parse_args()
    rows=cases()
    detectors={"baseline_rules":detect,"enhanced_rules":enhanced_rules}
    if not args.rules_only:
        detectors["hybrid"]=HybridDetector(args.model)
    model_hash=None if args.rules_only else tree_digest(Path(args.model))
    report={"dataset":{"version":VERSION,"sha256":fingerprint(rows),"cases":len(rows),
                       "gold_spans":sum(len(r.gold) for r in rows),
                       "language_counts":dict(Counter(r.language for r in rows)),
                       "scenario_counts":dict(Counter(r.scenario for r in rows)),
                       "provenance":"new synthetic templates and fictional values; developer-authored after observing existing detector designs; no real data; no training or tuning on this suite"},
            "environment":{"python":platform.python_version(),"system":platform.system(),
                           "machine":platform.machine(),"spacy":pkg_version("spacy"),
                           "presidio":pkg_version("presidio-analyzer"),"model_sha256":model_hash,
                           "timing_repeats":args.repeats},
            "external_requests":0,"provider_cost":"not measured; no external API requests",
            "detectors":{}}
    for name,detector in detectors.items():
        print("Evaluating "+name+"...",flush=True)
        report["detectors"][name]=evaluate(detector,rows,args.repeats)
        report["detectors"][name]["length_stress"]=stress(detector)
    args.output.mkdir(parents=True,exist_ok=True)
    (args.output/"challenge_results.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    (args.output/"challenge_report.md").write_text(markdown(report),encoding="utf-8")
    print(markdown(report).split("## Provider-boundary")[0])
    print("Saved challenge_results.json and challenge_report.md")
if __name__=="__main__":
    main()
