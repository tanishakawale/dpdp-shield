"""Small synthetic smoke benchmark; not population-level accuracy evidence."""
from __future__ import annotations
import json, time, statistics
from collections import Counter
from pathlib import Path
from shield.detection import detect, LABELS

# Each expected tuple is (label, exact synthetic value); all strings are invented.
# Deliberate coverage gaps and ambiguous negatives are included.
CASES=[
 ("ID आधार: ३४५६ ७८९० १२३४",[("AADHAAR","३४५६ ७८९० १२३४")]),
 ("Mera Aadhaar 3456-7890-1234",[("AADHAAR","3456-7890-1234")]),
 ("UID: 3 4 5 6 7 8 9 0 1 2 3 4",[("AADHAAR","3 4 5 6 7 8 9 0 1 2 3 4")]),
 ("UID 3456\u200b78901234",[("AADHAAR","3456\u200b78901234")]),
 ("PAN: QWERT1234Z",[("PAN","QWERT1234Z")]),
 ("मेरा PAN ＱＷＥＲＴ１２３４Ｚ",[("PAN","ＱＷＥＲＴ１２３４Ｚ")]),
 ("PAN: QWERT 1234 Z",[("PAN","QWERT 1234 Z")]),
 ("मेरा मोबाइल नंबर ९८७६५४३२०१",[("PHONE","९८७६५४३२०१")]),
 ("phone +91-98765-43201",[("PHONE","+91-98765-43201")]),
 ("contact: 9 8 7 6 5 4 3 2 0 1",[("PHONE","9 8 7 6 5 4 3 2 0 1")]),
 ("contact 987-654-3201",[("PHONE","987-654-3201")]),
 ("Email person@example.test",[("EMAIL","person@example.test")]),
 ("मेल: person+test@example.test",[("EMAIL","person+test@example.test")]),
 ("mail person [at] example [dot] test",[("EMAIL","person [at] example [dot] test")]),
 ("UPI account demo_user@ybl",[("UPI","demo_user@ybl")]),
 ("यूपीआई demo_user@testbank",[("UPI","demo_user@testbank")]),
 ("demo@unlistedbank",[("UPI","demo@unlistedbank")]),
 ("खाता संख्या: १२३४५६७८९०",[("BANK_ACCOUNT","१२३४५६७८९०")]),
 ("bank account: 000012345678",[("BANK_ACCOUNT","000012345678")]),
 ("khata number 1234-5678-90",[("BANK_ACCOUNT","1234-5678-90")]),
 ("account no: 123456789",[("BANK_ACCOUNT","123456789")]),
 ("IFSC DUMM0123456",[("IFSC","DUMM0123456")]),
 ("ifsc: dumm0123456",[("IFSC","dumm0123456")]),
 ("email sample@example.test, PAN QWERT1234Z",[("EMAIL","sample@example.test"),("PAN","QWERT1234Z")]),
 ("I paid 100 rupees",[]),("बैठक सुबह 10 बजे",[]),("order 12345",[]),
 ("invoice reference 345678901234",[]),("ticket code QWERT1234Z",[]),
 ("Release 2026-12-24",[]),("team handle @everyone",[]),
 ("सुप्रभात, आपकी बैठक कब है?",[]),("₹1500 payment",[]),
 ("No customer information here",[]),("Account balance 12000",[]),
]
def expected_spans(text, entities):
    return {(label,text.index(value),text.index(value)+len(value)) for label,value in entities}
def metrics(tp,fp,fn):
    p=tp/(tp+fp) if tp+fp else 0
    r=tp/(tp+fn) if tp+fn else 0
    return {"tp":tp,"fp":fp,"fn":fn,"precision":round(p,4),"recall":round(r,4),"f1":round(2*p*r/(p+r),4) if p+r else 0}

def run(repeats=30):
    tp,fp,fn=Counter(),Counter(),Counter()
    failures=[]
    times=[]
    for i,(text,entities) in enumerate(CASES):
        gold=expected_spans(text,entities)
        observed={(f.label,f.start,f.end) for f in detect(text)}
        for label,_,_ in observed&gold: tp[label]+=1
        for label,_,_ in observed-gold: fp[label]+=1
        for label,_,_ in gold-observed: fn[label]+=1
        if observed!=gold:
            failures.append({"case":i+1,"expected_labels":sorted(x[0] for x in gold),
                             "predicted_labels":sorted(x[0] for x in observed)})
    for _ in range(repeats):
        for text,_ in CASES:
            start=time.perf_counter_ns()
            detect(text)
            times.append((time.perf_counter_ns()-start)/1e6)
    result={"dataset":"35 hand-authored synthetic cases; overlap with rule design; not independent",
            "cases":len(CASES),"method":"exact label and original codepoint span",
            "micro":metrics(sum(tp.values()),sum(fp.values()),sum(fn.values())),
            "per_label":{label:metrics(tp[label],fp[label],fn[label]) for label in LABELS},
            "latency_ms":{"p50":round(statistics.median(times),4),"p95":round(sorted(times)[int(.95*(len(times)-1))],4),
                          "scope":"detector only, this machine, short synthetic strings"},
            "failure_cases":failures}
    return result
if __name__=="__main__":
    report=run()
    print(json.dumps(report,indent=2))
    Path("benchmarks/results.json").write_text(json.dumps(report,indent=2)+"\n")
