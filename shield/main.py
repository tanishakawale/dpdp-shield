from __future__ import annotations
from collections import Counter
from dataclasses import dataclass
import hmac
import os
from time import perf_counter
from uuid import uuid4, UUID
from .credentials import KeyRegistry, Principal
from typing import Literal
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, ConfigDict, Field
from .audit import AuditLog
from .gateway import Gateway, GatewayUnavailable, LocalEchoProvider, Policy

class Input(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    text: str=Field(min_length=1,max_length=20_000)

@dataclass(frozen=True)
class Settings:
    api_key: str
    policy: str="redact"
    detector: str="rules"
    model_path: str="models/privacy_ner"
    storage: str="memory"
    key_config: str=""
    database_url: str=""
    audit_key: str=""
    vault_key: str=""
    qdrant_url: str=""
    qdrant_key: str=""

class VaultInput(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    label: Literal["AADHAAR","PAN","PHONE","EMAIL","UPI","BANK_ACCOUNT","IFSC","PERSON","ADDRESS"]
    value: str=Field(min_length=1,max_length=2000)
    synthetic_only: Literal[True]

class RiskInput(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    counts: dict[str,int]=Field(min_length=1,max_length=9)
    limit: int=Field(default=10,ge=1,le=50)


class BodyLimit:
    """Bound request size before parsing JSON (including chunked requests)."""
    def __init__(self,app,max_bytes=128_000):
        self.app=app; self.max_bytes=max_bytes
    async def __call__(self,scope,receive,send):
        if scope["type"]!="http" or scope["method"] not in ("POST","PUT","PATCH"):
            return await self.app(scope,receive,send)
        chunks=[]; total=0
        while True:
            message=await receive()
            if message["type"]=="http.disconnect":
                return
            if message["type"]!="http.request":
                continue
            body=message.get("body",b"")
            total+=len(body)
            if total>self.max_bytes:
                return await JSONResponse({"detail":"Request too large"},status_code=413)(scope,receive,send)
            chunks.append(body)
            if not message.get("more_body",False):
                break
        delivered=False
        async def replay():
            nonlocal delivered
            if not delivered:
                delivered=True
                return {"type":"http.request","body":b"".join(chunks),"more_body":False}
            return await receive()
        await self.app(scope,replay,send)

def create_app(settings: Settings|None=None, provider=None):
    if settings is None:
        settings=Settings(os.getenv("DPDP_API_KEY",""),os.getenv("DPDP_POLICY","redact"),
                          os.getenv("DPDP_DETECTOR","rules"),os.getenv("DPDP_MODEL_PATH","models/privacy_ner"),
                          os.getenv("DPDP_STORAGE","memory"),os.getenv("DPDP_API_KEYS",""),
                          os.getenv("DPDP_DATABASE_URL",""),os.getenv("DPDP_AUDIT_KEY",""),
                          os.getenv("DPDP_VAULT_KEY",""),os.getenv("DPDP_QDRANT_URL",""),
                          os.getenv("DPDP_QDRANT_KEY",""))
    if settings.detector not in ("rules","hybrid"):
        raise ValueError("Unknown detector mode")
    detector=None
    if settings.detector=="hybrid":
        from .hybrid import HybridDetector
        detector=HybridDetector(settings.model_path)
    gateway=Gateway(provider or LocalEchoProvider(),Policy(settings.policy),detector)
    audit=AuditLog()
    store=index=key_registry=None
    if settings.storage not in ("memory","postgres"):
        raise ValueError("Unknown storage mode")
    if settings.storage=="postgres":
        from .storage import PostgresStore, RiskIndex
        from qdrant_client import QdrantClient
        if not settings.database_url or not settings.qdrant_url or not settings.qdrant_key:
            raise ValueError("Persistent storage requires database and index configuration")
        if settings.audit_key==settings.vault_key:
            raise ValueError("Vault and audit must use separate keys")
        key_registry=KeyRegistry(settings.key_config)
        store=PostgresStore(settings.database_url,bytes.fromhex(settings.audit_key),bytes.fromhex(settings.vault_key))
        index=RiskIndex(QdrantClient(url=settings.qdrant_url,api_key=settings.qdrant_key,timeout=5,check_compatibility=False))
    def append(principal,*args):
        if store:
            store.append(principal.tenant,*args)
        else:
            audit.append(*args)

    app=FastAPI(title="DPDP Shield",version="0.3.0",
                description="Local, synthetic-data privacy engineering prototype. No live LLM transmission.")
    app.add_middleware(BodyLimit)
    app.state.audit=audit
    bearer=HTTPBearer(auto_error=False)
    def authorize(credentials: HTTPAuthorizationCredentials|None=Depends(bearer)):
        if key_registry:
            principal=key_registry.verify(credentials.credentials if credentials else None)
            if principal is None:
                raise HTTPException(401,"Unauthorized",headers={"WWW-Authenticate":"Bearer"})
            return principal
        if not settings.api_key:
            raise HTTPException(503,"Set DPDP_API_KEY before using protected endpoints")
        if credentials is None or not hmac.compare_digest(credentials.credentials.encode(), settings.api_key.encode()):
            raise HTTPException(401,"Unauthorized",headers={"WWW-Authenticate":"Bearer"})
        return Principal("local","admin")

    def require(principal,roles):
        if principal.role not in roles:
            raise HTTPException(403,"Forbidden")
        return principal

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request,exc: RequestValidationError):
        # FastAPI's normal validation details can echo supplied input.
        return JSONResponse(status_code=422,content={"detail":"Invalid request body"})

    @app.middleware("http")
    async def prevent_caching(request,call_next):
        try:
            response=await call_next(request)
        except Exception:
            response=JSONResponse(status_code=500,content={"detail":"Internal error"})
        response.headers["Cache-Control"]="no-store"
        response.headers["X-Content-Type-Options"]="nosniff"
        return response

    @app.get("/health")
    def health():
        return {"status":"ok","mode":"local_dry_run","configured":bool(key_registry or settings.api_key),"detector":settings.detector,"storage":settings.storage}

    @app.post("/v1/inspect")
    def inspect(body: Input,principal: Principal=Depends(authorize)):
        require(principal,{"operator","admin"})
        started=perf_counter(); rid=str(uuid4())
        clean,hits=gateway.inspect(body.text)
        counts=dict(Counter(f.label for f in hits))
        append(principal,rid,"inspect","completed",counts,(perf_counter()-started)*1000)
        return {"request_id":rid,"sanitized_text":clean,"findings":[f.public() for f in hits],"counts":counts}

    @app.post("/v1/chat")
    def chat(body: Input,principal: Principal=Depends(authorize)):
        require(principal,{"operator","admin"})
        started=perf_counter(); rid=str(uuid4())
        try:
            result=gateway.complete(body.text)
        except GatewayUnavailable:
            append(principal,rid,"chat","failed",{},(perf_counter()-started)*1000)
            raise HTTPException(503,"Privacy gateway unavailable") from None
        append(principal,rid,"chat",result["outcome"],result["counts"],(perf_counter()-started)*1000)
        return {"request_id":rid,**result}

    @app.get("/v1/audit")
    def audit_log(principal: Principal=Depends(authorize)):
        require(principal,{"auditor","admin"})
        return store.snapshot(principal.tenant) if store else audit.snapshot()

    @app.get("/v1/me")
    def me(principal: Principal=Depends(authorize)):
        return {"tenant":principal.tenant,"role":principal.role}

    if store:
        @app.post("/v1/vault",status_code=201)
        def vault_store(body: VaultInput,principal: Principal=Depends(authorize)):
            require(principal,{"admin"})
            return {"id":store.store_secret(principal.tenant,body.label,body.value),"label":body.label}
        @app.get("/v1/vault/{record_id}")
        def vault_read(record_id: UUID,principal: Principal=Depends(authorize)):
            require(principal,{"admin"})
            row=store.read_secret(principal.tenant,record_id)
            if row is None: raise HTTPException(404,"Not found")
            return row
        @app.post("/v1/index/sync")
        def index_sync(principal: Principal=Depends(authorize)):
            require(principal,{"admin"})
            return {"indexed":index.sync(store,principal.tenant)}
        @app.post("/v1/index/search")
        def index_search(body: RiskInput,principal: Principal=Depends(authorize)):
            require(principal,{"auditor","admin"})
            try:
                return {"matches":index.search(principal.tenant,body.counts,body.limit),"feature_type":"entity_counts_only"}
            except ValueError:
                raise HTTPException(422,"Invalid risk query") from None
    return app

app=create_app()
