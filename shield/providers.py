"""Fixed-host, text-only live demo adapters. No caller-supplied prompt or URL."""
from dataclasses import dataclass
from threading import Lock
from time import perf_counter
import re
import httpx
from .gateway import Gateway, GatewayUnavailable

FIXTURES={
    "hinglish_pan":("Mera naam Kiran Demo hai. PAN: QWERT 1234 Z",("Kiran Demo","QWERT 1234 Z")),
    "english_email":("Email demo@example.test",("demo@example.test",)),
    "hindi_name":("मेरा नाम आशा डेमो है।",("आशा डेमो",)),
}
INSTRUCTIONS="Write one short acknowledgement of this fictional support message. Preserve redaction placeholders verbatim. Do not guess, restore, request or invent personal details."
class DemoUnavailable(Exception): pass
class DemoBudgetExceeded(Exception): pass

@dataclass(frozen=True)
class ProviderConfig:
    name:str
    model:str
    key:str
    def __post_init__(self):
        if self.name not in ("openai","gemini") or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}",self.model) or not self.key:
            raise ValueError("Invalid provider configuration")

def token_count(value):
    return value if type(value)==int and value>=0 else None

class TextAdapter:
    """No redirects, no proxy trust, no automatic retries, bounded response body."""
    def __init__(self,config,transport=None):
        self.config=config
        self.transport=transport
        self.usage={}
        self.latency_ms=None
    def complete(self,text):
        cfg=self.config
        if len(text)>1000: raise DemoUnavailable("Input limit")
        if cfg.name=="openai":
            url="https://api.openai.com/v1/responses"
            headers={"Authorization":"Bearer "+cfg.key}
            data={"model":cfg.model,"instructions":INSTRUCTIONS,"input":text,"store":False,"max_output_tokens":256}
        else:
            url="https://generativelanguage.googleapis.com/v1beta/models/"+cfg.model+":generateContent"
            headers={"x-goog-api-key":cfg.key}
            data={"systemInstruction":{"parts":[{"text":INSTRUCTIONS}]},
                  "contents":[{"role":"user","parts":[{"text":text}]}],
                  "generationConfig":{"maxOutputTokens":1024}}
            if cfg.model in ("gemini-3.8-flash","gemini-helium","gemini-3.6-flash"):
                data["generationConfig"]["thinkingConfig"]={"thinkingLevel":"MINIMAL" if cfg.model=="gemini-3.6-flash" else "LOW"}
        start=perf_counter()
        try:
            with httpx.Client(timeout=httpx.Timeout(60,connect=5),follow_redirects=False,
                              trust_env=False,transport=self.transport) as client:
                with client.stream("POST",url,headers=headers,json=data) as response:
                    if response.status_code!=200: raise DemoUnavailable(f"Provider HTTP {response.status_code}")
                    buf=bytearray()
                    for chunk in response.iter_bytes():
                        buf.extend(chunk)
                        if len(buf)>512_000: raise DemoUnavailable("Provider response too large")
                    import json
                    payload=json.loads(buf)
            if cfg.name=="openai":
                if payload.get("status")!="completed": raise DemoUnavailable("Incomplete provider response")
                pieces=[part["text"] for message in payload.get("output",[]) if message.get("type")=="message"
                        for part in message.get("content",[]) if part.get("type")=="output_text"]
                usage=payload.get("usage") or {}
                self.usage={"input_tokens":token_count(usage.get("input_tokens")),"output_tokens":token_count(usage.get("output_tokens")),
                            "total_tokens":token_count(usage.get("total_tokens"))}
            else:
                candidates=payload.get("candidates") or []
                reason = candidates[0].get("finishReason") if candidates else payload.get("promptFeedback", {}).get("blockReason")
                print("Gemini finish:", reason, flush=True)
                if not candidates or candidates[0].get("finishReason")!="STOP": raise DemoUnavailable("Incomplete provider response")
                pieces=[p["text"] for p in candidates[0]["content"]["parts"] if "text" in p and not p.get("thought")]
                usage=payload.get("usageMetadata") or {}
                visible=token_count(usage.get("candidatesTokenCount"))
                thoughts=token_count(usage.get("thoughtsTokenCount"))
                self.usage={"input_tokens":token_count(usage.get("promptTokenCount")),
                            "output_tokens":visible+thoughts if visible is not None and thoughts is not None else visible,
                            "total_tokens":token_count(usage.get("totalTokenCount")),
                            "thinking_tokens":thoughts}
            result="".join(pieces)
            if not result.strip() or len(result)>40000: raise DemoUnavailable("Empty or invalid provider response")
            return result
        except Exception as exc:
            print("DPDP diagnostic:", type(exc).__name__, str(exc) if isinstance(exc, DemoUnavailable) else "", flush=True)
            # Never propagate raw HTTP bodies, URLs, prompts or API credentials.
            raise DemoUnavailable("External provider unavailable") from None
        finally:
            self.latency_ms=round((perf_counter()-start)*1000,3)

class ProviderDemo:
    def __init__(self,configs,gateway,budget=3,transport=None):
        self.configs=configs
        self.gateway=gateway
        self.transport=transport
        self.budget=budget
        self.counts={}
        self.lock=Lock()
    def catalog(self):
        return {"fixtures":list(FIXTURES),"providers":[{"name":n,"model":c.model} for n,c in self.configs.items()],
                "max_attempts_per_provider_per_process":self.budget}
    def run(self,name,fixture,*,before_send):
        if name not in self.configs or fixture not in FIXTURES: raise DemoUnavailable("Demo unavailable")
        text,secret_values=FIXTURES[fixture]
        clean,hits=self.gateway.inspect(text)
        # Verify every known annotated synthetic span is fully covered.
        for value in secret_values:
            a=text.index(value)
            if any(not any(f.start<=i<f.end for f in hits) for i in range(a,a+len(value))) or value in clean:
                raise DemoUnavailable("Fixture coverage check failed")
        with self.lock:
            n=self.counts.get(name,0)
            if n>=self.budget: raise DemoBudgetExceeded()
            self.counts[name]=n+1
        # Audit intent before network; if audit fails the provider is never invoked.
        before_send()
        adapter=TextAdapter(self.configs[name],self.transport)
        result=Gateway(adapter,self.gateway.policy,self.gateway.detector).complete(text)
        return {**result,"provider":name,"model":self.configs[name].model,"fixture":fixture,
                "usage":adapter.usage,"provider_latency_ms":adapter.latency_ms,
                "sanitized_input":clean}
