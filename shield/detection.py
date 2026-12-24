"""Rule + context detection with original Unicode codepoint offsets.

Candidates are not verified identities. No network, storage, or raw-value logging.
"""
from __future__ import annotations
from dataclasses import dataclass
from collections import Counter
import re
import unicodedata

LABELS = ("AADHAAR", "PAN", "PHONE", "EMAIL", "UPI", "BANK_ACCOUNT", "IFSC")
# Removing format controls defends against simple zero-width obfuscation.
# Per-codepoint normalization preserves a mapping to the original string.
def normalize(text: str) -> tuple[str, list[int]]:
    chars, offsets = [], []
    for i, char in enumerate(text):
        if unicodedata.category(char) == "Cf":
            continue
        for value in unicodedata.normalize("NFKC", char):
            if unicodedata.category(value) == "Cf":
                continue
            try:
                value = str(unicodedata.decimal(value))
            except (TypeError, ValueError):
                pass
            if value.isspace():
                # preserve newlines to avoid accidentally combining lines
                value = "\n" if value in "\r\n" else " "
            chars.append(value)
            offsets.append(i)
    return "".join(chars), offsets

@dataclass(frozen=True, slots=True)
class Finding:
    label: str
    start: int
    end: int
    confidence: str
    reason: str

    def public(self) -> dict:
        return {"label": self.label, "start": self.start, "end": self.end,
                "confidence": self.confidence, "reason": self.reason}

# Fixed, bounded patterns; no arbitrary caller-supplied regular expressions.
# Space/dash separators accepted for IDs and phones.
_DIGIT = r"[0-9]"
_AADHAAR = re.compile(r"(?<![0-9])(?:[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4})(?![0-9])")
# Context allows unusual spacing without treating every long number as an ID.
_AADHAAR_LABEL = re.compile(r"(?:aadhaa[rd]|aadhar|uid(?:ai)?|आधार)\s*(?:number|no\.?|नंबर|संख्या)?\s*[:=\-]?\s*(?P<value>[2-9](?:[ -]?[0-9]){11})(?![0-9])", re.I)
_PAN = re.compile(r"(?<![A-Z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Z0-9])", re.I)
_PHONE = re.compile(r"(?<![0-9])(?:\+91[ -]?|0091[ -]?|0[ -]?)?[6-9][0-9]{4}[ -]?[0-9]{5}(?![0-9])")
_PHONE_GROUP = re.compile(r"(?:phone|mobile|contact|फोन|मोबाइल|फ़ोन|नंबर)\s*(?:number|no\.?|नंबर)?\s*[:=\-]?\s*(?P<value>(?:\+91[ -]?)?[6-9](?:[ -]?[0-9]){9})(?![0-9])", re.I)
_EMAIL = re.compile(r"(?<![\w.+-])[A-Z0-9._%+\-]{1,64}@[A-Z0-9\-]{1,63}(?:\.[A-Z0-9\-]{1,63})+\b", re.I)
_VPA = re.compile(r"(?<![\w.+-])[A-Z0-9._\-]{2,64}@[A-Z0-9\-]{2,32}(?![\w.\-])", re.I)
_UPI_NEAR = re.compile(r"(?:\bupi\b|\bvpa\b|यूपीआई|यूपीआइ|भुगतान|payment|paytm|phonepe)", re.I)
_UPI_HANDLES = frozenset(("upi", "okaxis", "okhdfcbank", "oksbi", "okicici", "ybl", "ibl", "axl", "paytm", "apl", "sbi", "icici", "axisbank", "hdfcbank"))
_BANK = re.compile(r"(?:bank\s+account|account\s*(?:number|no\.?)|a/c\s*(?:no\.?)?|खाता\s*(?:नंबर|संख्या)?|खाते\s*(?:का\s*)?नंबर|khata\s*(?:number|no\.?))\s*[:=\-]?\s*(?P<value>[0-9](?:[ -]?[0-9]){8,17})(?![0-9])", re.I)
_IFSC = re.compile(r"(?<![A-Z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Z0-9])", re.I)
_PRIORITY = {"BANK_ACCOUNT": 8, "AADHAAR": 7, "EMAIL": 6, "UPI": 5, "PAN": 4, "IFSC": 3, "PHONE": 2}

def detect(text: str) -> list[Finding]:
    normalized, offsets = normalize(text)
    candidates: list[Finding] = []
    def add(label: str, start: int, end: int, confidence: str, reason: str):
        if start < end:
            candidates.append(Finding(label, offsets[start], offsets[end-1]+1, confidence, reason))
    def rule(pattern, label, reason, group=0, confidence="candidate"):
        for m in pattern.finditer(normalized):
            a,b = m.span(group)
            add(label,a,b,confidence,reason)
    rule(_AADHAAR,"AADHAAR","12_digit_identifier_shape")
    rule(_AADHAAR_LABEL,"AADHAAR","explicit_identifier_context","value","contextual")
    rule(_PAN,"PAN","pan_shape")
    rule(_PHONE,"PHONE","indian_mobile_shape")
    rule(_PHONE_GROUP,"PHONE","explicit_phone_context","value","contextual")
    rule(_EMAIL,"EMAIL","email_shape")
    rule(_BANK,"BANK_ACCOUNT","explicit_bank_account_context","value","contextual")
    rule(_IFSC,"IFSC","ifsc_shape")
    for m in _VPA.finditer(normalized):
        handle = m.group().rsplit("@",1)[-1].lower()
        context = normalized[max(0,m.start()-40):min(len(normalized),m.end()+40)]
        if handle in _UPI_HANDLES or _UPI_NEAR.search(context):
            add("UPI",m.start(),m.end(),"contextual","upi_handle_or_context")
    # Never expose a suffix when two candidates overlap: union the original spans.
    # Assign the label of the most context-supported candidate.
    ordered=sorted(candidates,key=lambda f:(f.start,f.end))
    groups: list[list[Finding]]=[]
    for f in ordered:
        if groups and f.start < max(x.end for x in groups[-1]):
            groups[-1].append(f)
        else:
            groups.append([f])
    out=[]
    for group in groups:
        best=max(group,key=lambda f:(f.confidence=="contextual",_PRIORITY[f.label],f.end-f.start))
        out.append(Finding(best.label,min(x.start for x in group),max(x.end for x in group),best.confidence,best.reason))
    return out

def redact(text: str, findings: list[Finding]) -> str:
    chunks=[]; cursor=0; counts=Counter()
    for f in findings:
        if not (cursor <= f.start < f.end <= len(text)):
            raise ValueError("Invalid or overlapping finding spans")
        counts[f.label]+=1
        chunks.extend((text[cursor:f.start],f"[{f.label}_{counts[f.label]}]"))
        cursor=f.end
    chunks.append(text[cursor:])
    return "".join(chunks)
