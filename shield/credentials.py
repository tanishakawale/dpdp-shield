"""Tenant/role identity is bound to server configured random credentials."""
from dataclasses import dataclass
import hashlib
import hmac
import json
import re

ROLES={"operator","auditor","admin"}
@dataclass(frozen=True)
class Principal:
    tenant: str
    role: str

class KeyRegistry:
    def __init__(self, config):
        items=json.loads(config)
        if not isinstance(items,list) or not items:
            raise ValueError("Missing credential configuration")
        self._keys=[]
        for item in items:
            tenant, role, digest=item["tenant"],item["role"],item["sha256"]
            if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,39}",tenant) or role not in ROLES or not re.fullmatch("[0-9a-f]{64}",digest):
                raise ValueError("Invalid credential entry")
            if any(hmac.compare_digest(digest,h) for h,_ in self._keys):
                raise ValueError("Duplicate credential")
            self._keys.append((digest,Principal(tenant,role)))
    def verify(self, key):
        if not isinstance(key,str) or len(key)>256:
            return None
        digest=hashlib.sha256(key.encode()).hexdigest()
        found=None
        for h,p in self._keys:
            if hmac.compare_digest(h,digest):
                found=p
        return found
