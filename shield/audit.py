"""Process-local bounded audit log. HMAC chain detects alteration, not deletion by an administrator."""
from __future__ import annotations
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from threading import RLock
import hashlib
import hmac
import json
import secrets

def canonical(payload: dict) -> bytes:
    return json.dumps(payload,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()

@dataclass(frozen=True)
class AuditEntry:
    payload: dict
    previous: str
    digest: str

class AuditLog:
    def __init__(self, capacity=500):
        if capacity < 1: raise ValueError("capacity must be positive")
        self._key=secrets.token_bytes(32)
        self._anchor="0"*64
        self._entries=deque(maxlen=capacity)
        self._lock=RLock()
    def _digest(self,payload,previous):
        return hmac.new(self._key,previous.encode()+canonical(payload),hashlib.sha256).hexdigest()
    def append(self,request_id: str,operation: str,outcome: str,counts: dict,latency_ms: float):
        # Whitelist fields. No prompts, values, provider messages, or headers.
        payload={"request_id":request_id,"operation":operation,"outcome":outcome,
                 "counts":dict(counts),"latency_ms":round(latency_ms,3),
                 "timestamp":datetime.now(timezone.utc).isoformat()}
        with self._lock:
            prev=self._entries[-1].digest if self._entries else self._anchor
            if len(self._entries)==self._entries.maxlen:
                self._anchor=self._entries[0].digest
            self._entries.append(AuditEntry(payload,prev,self._digest(payload,prev)))
    def verify(self):
        with self._lock:
            prev=self._anchor
            for entry in self._entries:
                if entry.previous!=prev or not hmac.compare_digest(entry.digest,self._digest(entry.payload,prev)):
                    return False
                prev=entry.digest
            return True
    def snapshot(self):
        with self._lock:
            return {"integrity_verified":self.verify(),"entries":[
                {"payload":json.loads(canonical(e.payload)),"previous":e.previous,"digest":e.digest}
                for e in self._entries],"retention":"process-local bounded buffer"}
