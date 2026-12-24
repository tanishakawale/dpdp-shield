"""Explicit synthetic-data vault. No automatic retention of detected PII."""
import json
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class VaultCipher:
    def __init__(self,key:bytes):
        if len(key)!=32: raise ValueError("AES-256 key required")
        self.cipher=AESGCM(key)
    @staticmethod
    def aad(tenant,record_id,label,version=1):
        return json.dumps(["dpdp-vault",tenant,str(record_id),label,version],
                          separators=(",",":")).encode()
    def seal(self,tenant,record_id,label,value):
        nonce=secrets.token_bytes(12)
        return nonce,self.cipher.encrypt(nonce,value.encode(),self.aad(tenant,record_id,label))
    def open(self,tenant,record_id,label,nonce,ciphertext,version=1):
        if version!=1: raise ValueError("Unknown key version")
        return self.cipher.decrypt(nonce,ciphertext,self.aad(tenant,record_id,label,version)).decode()
