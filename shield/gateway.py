"""Privacy-policy boundary. Live LLM transport deliberately not enabled in this phase."""
from dataclasses import dataclass
from collections import Counter
from typing import Protocol
from .detection import detect, redact

class Provider(Protocol):
    def complete(self, sanitized_text: str) -> str: ...

class LocalEchoProvider:
    def complete(self,sanitized_text: str) -> str:
        return sanitized_text

class PolicyBlocked(Exception):
    pass
class GatewayUnavailable(Exception):
    pass

@dataclass(frozen=True)
class Policy:
    mode: str = "redact"
    def __post_init__(self):
        if self.mode not in ("redact","block"):
            raise ValueError("unsupported policy")

class Gateway:
    def __init__(self, provider: Provider, policy: Policy, detector=None):
        self.provider=provider
        self.policy=policy
        self.detector=detector
    def _detect(self,text):
        return (self.detector or detect)(text)
    def inspect(self,text):
        hits=self._detect(text)
        return redact(text,hits),hits
    def complete(self,text):
        try:
            sanitized,hits=self.inspect(text)
            counts=Counter(f.label for f in hits)
            if hits and self.policy.mode=="block":
                return {"outcome":"blocked","counts":dict(counts),"response":None}
            # Check transformed input again before crossing the provider boundary.
            if self._detect(sanitized):
                raise GatewayUnavailable("sanitization verification failed")
            result=self.provider.complete(sanitized)
            if not isinstance(result,str) or len(result)>40_000:
                raise GatewayUnavailable("invalid provider response")
            clean,output_hits=self.inspect(result)
            if self._detect(clean):
                raise GatewayUnavailable("response sanitization verification failed")
            return {"outcome":"completed","counts":dict(counts),
                    "output_counts":dict(Counter(f.label for f in output_hits)),
                    "response":("Local dry-run (no external AI call): "+clean
                                if type(self.provider) is LocalEchoProvider else clean)}
        except GatewayUnavailable:
            raise
        except Exception:
            # Never propagate provider errors that could include payload fragments.
            raise GatewayUnavailable("privacy gateway unavailable") from None
