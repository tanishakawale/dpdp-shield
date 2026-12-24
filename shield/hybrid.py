"""Presidio + local spaCy NER + conservative Indian identifier rules."""
from pathlib import Path
import re
from threading import Lock
from .detection import Finding, detect, normalize

EXTRA_LABELS = ("PERSON","ADDRESS")
# Preserve whitespace separators within IDs; only match contextual spaced PAN.
PAN_SPACED = re.compile(r"(?:\bpan\b|पैन)\s*(?:number|no\.?|नंबर)?\s*[:=\-]?\s*(?P<value>[A-Z]{5}[ -]+[0-9]{4}[ -]*[A-Z])(?![A-Z0-9])",re.I)
OBF_EMAIL = re.compile(r"(?<![\w.+-])[A-Z0-9._%+\-]{1,64}\s*(?:\[at\]|\(at\))\s*[A-Z0-9\-]{1,63}(?:\s*(?:\[dot\]|\(dot\)|\.)\s*[A-Z0-9\-]{1,63})+\b",re.I)
PLACEHOLDER = re.compile(r"\[(?:AADHAAR|PAN|PHONE|EMAIL|UPI|BANK_ACCOUNT|IFSC|PERSON|ADDRESS)_\d+\]")
ID_PRIORITY = {"BANK_ACCOUNT":8,"AADHAAR":7,"EMAIL":6,"UPI":5,"PAN":4,"IFSC":3,"PHONE":2}
def fuse(candidates):
    """Union overlapping intervals so no partly covered PII escapes."""
    groups = []
    for hit in sorted(candidates,key=lambda f:(f.start,f.end)):
        if groups and hit.start < max(x.end for x in groups[-1]):
            groups[-1].append(hit)
        else:
            groups.append([hit])
    out=[]
    for group in groups:
        best=max(group,key=lambda f:(f.label in ID_PRIORITY,f.confidence=="contextual",
                                     ID_PRIORITY.get(f.label,0),f.end-f.start))
        out.append(Finding(best.label,min(x.start for x in group),max(x.end for x in group),best.confidence,best.reason))
    return out

def enhanced_rules(text):
    hits=detect(text)
    normalized,offsets=normalize(text)
    for pattern,label,reason,group in ((PAN_SPACED,"PAN","contextual_spaced_pan","value"),
                                        (OBF_EMAIL,"EMAIL","obfuscated_email",0)):
        for match in pattern.finditer(normalized):
            a,b=match.span(group)
            hits.append(Finding(label,offsets[a],offsets[b-1]+1,"contextual",reason))
    return fuse(hits)

class HybridDetector:
    """Explicit model loading: missing/broken model aborts startup, never silently downgrades."""
    def __init__(self, model_path):
        from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
        from presidio_analyzer.nlp_engine import SpacyNlpEngine, NerModelConfiguration
        from presidio_analyzer.predefined_recognizers import SpacyRecognizer
        model_path=Path(model_path).resolve(strict=True)
        # A caller cannot choose this path via the API.
        if not (model_path/"config.cfg").is_file():
            raise ValueError("Invalid local model directory")
        config=NerModelConfiguration(model_to_presidio_entity_mapping={"PERSON":"PERSON","ADDRESS":"ADDRESS"},
                                     labels_to_ignore=[],low_score_entity_names=[])
        engine=SpacyNlpEngine(models=[{"lang_code":"xx","model_name":str(model_path)}],
                              ner_model_configuration=config)
        registry=RecognizerRegistry(supported_languages=["xx"])
        registry.add_recognizer(SpacyRecognizer(supported_language="xx",supported_entities=list(EXTRA_LABELS)))
        self.analyzer=AnalyzerEngine(registry=registry,nlp_engine=engine,supported_languages=["xx"],
                                    log_decision_process=False)
        self.lock=Lock()

    def __call__(self,text):
        hits=enhanced_rules(text)
        # Hide existing rule hits and generated placeholders from the model.
        # Keep exact original offsets; spaCy runs on original-script text.
        protected=[(f.start,f.end) for f in hits]+[m.span() for m in PLACEHOLDER.finditer(text)]
        chars=list(text)
        for a,b in protected:
            chars[a:b]=" "*(b-a)
        with self.lock:
            predictions=self.analyzer.analyze(text="".join(chars),language="xx",entities=list(EXTRA_LABELS))
        for p in predictions:
            if p.entity_type not in EXTRA_LABELS or not 0<=p.start<p.end<=len(text):
                raise ValueError("Unexpected model prediction")
            if any(p.start<b and a<p.end for a,b in protected):
                # Protect the whole predicted span including an overlapping rule hit.
                # Generated placeholders should not be consumed by model predictions.
                if any(p.start<m.end() and m.start()<p.end for m in PLACEHOLDER.finditer(text)):
                    continue
            hits.append(Finding(p.entity_type,p.start,p.end,"model_candidate","local_spacy_ner_v1"))
        return fuse(hits)
