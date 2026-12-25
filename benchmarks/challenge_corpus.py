"""Frozen synthetic challenge suite v1 (not an independently collected dataset).

Annotations are constructed during rendering, never inferred by a detector.
All digits, names and addresses are fictional fixtures, not validated identities.
"""
from dataclasses import dataclass
from hashlib import sha256
import json

VERSION = "challenge-v1"
LANGS = ("en", "hi", "mix")
LABELS = ("AADHAAR", "PAN", "PHONE", "EMAIL", "UPI", "BANK_ACCOUNT", "IFSC", "PERSON", "ADDRESS")
FIELDS = {
    "en": ("Identity number", "Tax ID (PAN)", "Contact phone", "Reply email", "Payment VPA", "Bank account", "Branch IFSC", "Profile holder", "Delivery location"),
    "hi": ("आधार संख्या", "पैन नंबर", "संपर्क मोबाइल", "उत्तर ईमेल", "यूपीआई", "खाता संख्या", "शाखा IFSC", "प्रोफाइल धारक", "डिलीवरी का पता"),
    "mix": ("Aadhaar details", "PAN number", "Mobile contact", "Reply email", "UPI handle", "Khata number", "IFSC code", "Customer ka naam", "Parcel ka address"),
}
WRAPPERS = {
    "en": ("Correction needed: {field} = {value}; confirm receipt.", "Please verify the following field — {field}: {value}.", "For this support case, replace {field} with {value}, then close the ticket."),
    "hi": ("सुधार करें: {field}: {value}।", "कृपया जाँचें — {field}: {value}।", "रिकॉर्ड में {field}: {value} दर्ज करें और पुष्टि करें।"),
    "mix": ("Ticket update karo: {field}: {value}; confirm karna.", "Bhai verify kar do — {field}: {value}.", "Support form mein {field}: {value} change karo please."),
}
FORMS = ("standard", "separator", "unicode", "irregular")

@dataclass(frozen=True)
class Case:
    id: str
    language: str
    scenario: str
    text: str
    gold: tuple[tuple[str, int, int], ...]

def render(cid, lang, scenario, parts):
    text = ""
    spans = []
    for part in parts:
        if isinstance(part, tuple):
            label, value = part
            spans.append((label, len(text), len(text) + len(value)))
            text += value
        else:
            text += part
    return Case(cid, lang, scenario, text, tuple(spans))

def fullwidth(value):
    return "".join(chr(ord(c)+0xFEE0) if 33 <= ord(c) <= 126 else c for c in value)

def devanagari(value):
    return value.translate(str.maketrans("0123456789", "०१२३४५६७८९"))

def variants(label, lang, i):
    # Distinct non-harvested test strings for each template family.
    n = str(20+i)
    if label == "AADHAAR":
        v = "2345" + "67"+n + "8910"
        return v, v[:4]+"-"+v[4:8]+"-"+v[8:], devanagari(v) if lang=="hi" else fullwidth(v), ".".join(v)
    if label == "PAN":
        v = "ZZZQX"+n+"79Z"
        return v, v[:5]+" "+v[5:9]+" "+v[9:], fullwidth(v), v[:5]+"."+v[5:]
    if label == "PHONE":
        v = "799990"+n+"01"
        return v, "+91-"+v[:5]+"-"+v[5:], devanagari(v) if lang=="hi" else v[:4]+"\u200b"+v[4:], v[:3]+"."+v[3:6]+"."+v[6:]
    if label == "EMAIL":
        v = "fixture"+n+"@privacy.example.test"
        return v, "fixture"+n+" [at] privacy [dot] example [dot] test", fullwidth(v), "fixture"+n+" at privacy dot example dot test"
    if label == "UPI":
        return "fixture"+n+"@ybl", "fixture."+n+"@upi", fullwidth("fixture"+n+"@upi"), "fixture"+n+" @ fictionalbank"
    if label == "BANK_ACCOUNT":
        v = "000091"+n+"0054"
        return v, v[:4]+"-"+v[4:8]+"-"+v[8:], devanagari(v) if lang=="hi" else fullwidth(v), v[:4]+"."+v[4:]
    if label == "IFSC":
        v = "ZZZZ0"+n+"4321"
        return v, v[:5]+" "+v[5:], fullwidth(v), v.lower()
    if label == "PERSON":
        values = {
            "hi": ("अनया कल्पना", "ईव नमूना", "कावेरी अभ्यास", "ज़ोया"),
            "en": ("Anaya Invented", "Eve Practice", "K. Fable", "Zoya"),
            "mix": ("Anaya Fable", "ईव अभ्यास", "K. Invented", "zoya"),
        }
        return values[lang]
    if label == "ADDRESS":
        values = {
            "hi": ("कक्ष 81 कल्पना विहार", "ब्लॉक बी 7 अभ्यास चौक", "मंज़िल 4 नमूना पथ", "82 काल्पनिक चौक, कमरा 2"),
            "en": ("Room 81 Fable Court", "Block B 7 Imagined Square", "Level 4 Fictional Walk", "82 Invented Court, room 2"),
            "mix": ("Room 81 Fable Chowk", "ब्लॉक बी 7 कल्पना", "Level 4 Imagined Gali", "82 Fictional Chowk, room 2"),
        }
        return values[lang]
    raise ValueError(label)

NEGATIVES = {
    "en": ("The order was delayed.", "Please close this support ticket.", "Meeting starts at 4 PM.", "The price is 4200 rupees.", "We need the tax ID field, not its value.", "No email address has been provided.", "The payment status is pending.", "Use [EMAIL_1] as a placeholder.", "Ticket serial ZZZQX9079Z.", "Invoice reference 245678123456.", "Product catalogue 7999902201.", "The release date is 2027-01-11."),
    "hi": ("ऑर्डर में देरी हुई है।", "कृपया टिकट बंद करें।", "बैठक चार बजे शुरू होगी।", "कीमत 4200 रुपये है।", "कर पहचान का फ़ील्ड चाहिए।", "ईमेल अभी नहीं मिला।", "भुगतान बाकी है।", "यह [PHONE_1] एक प्लेसहोल्डर है।", "टिकट कोड ZZZQX9179Z।", "चालान संख्या 245678123457।", "उत्पाद कोड 7999902301।", "रिलीज़ की तारीख 2027-01-12 है।"),
    "mix": ("Order late ho gaya.", "Ticket close kar do.", "Meeting 4 PM pe hai.", "Price 4200 rupees hai.", "PAN field chahiye but value nahi.", "Email abhi nahi mila.", "Payment pending hai.", "Placeholder [PAN_1] use karo.", "Ticket code ZZZQX9279Z hai.", "Invoice ref 245678123458 hai.", "Product code 7999902401 hai.", "Release 2027-01-13 ko hai."),
}

def cases():
    rows=[]
    for lang in LANGS:
        for li,label in enumerate(LABELS):
            field=FIELDS[lang][li]
            for i,wrapper in enumerate(WRAPPERS[lang]):
                for fi,value in enumerate(variants(label,lang,i)):
                    marker="<<VALUE>>"
                    before,after=wrapper.format(field=field,value=marker).split(marker)
                    rows.append(render(f"{lang}-{label}-{i}-{fi}",lang,("ner_variant_"+str(fi) if label in ("PERSON","ADDRESS") else FORMS[fi]),(before,(label,value),after)))
        for i,negative in enumerate(NEGATIVES[lang]):
            rows.append(render(f"{lang}-negative-{i}",lang,"benign" if i<8 or i==11 else "ambiguous_negative",(negative,)))
        # Co-occurring and repeated sensitive spans. Gold constructed by position,
        # including repeated values; no .index() shortcuts.
        for i in range(12):
            a,b=LABELS[i%9],LABELS[(i+3)%9]
            va=variants(a,lang,i%3)[i%4]
            vb=variants(b,lang,(i+1)%3)[(i+1)%4]
            f1,f2=FIELDS[lang][LABELS.index(a)],FIELDS[lang][LABELS.index(b)]
            rows.append(render(f"{lang}-multi-{i}",lang,"multi_entity",
                (f1+": ",(a,va),"; "+f2+": ",(b,vb),"; "+f1+" again: ",(a,va))))
    if len({r.id for r in rows})!=len(rows) or len({r.text for r in rows})!=len(rows):
        raise AssertionError("Duplicate case")
    return rows

def fingerprint(rows):
    data=[(r.id,r.language,r.scenario,r.text,r.gold) for r in rows]
    return sha256(json.dumps(data,ensure_ascii=False,separators=(",",":")).encode()).hexdigest()
