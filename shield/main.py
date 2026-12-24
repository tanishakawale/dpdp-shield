from __future__ import annotations
from collections import Counter
from dataclasses import dataclass
import hmac
import os
from time import perf_counter
from uuid import uuid4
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
                          os.getenv("DPDP_DETECTOR","rules"),os.getenv("DPDP_MODEL_PATH","models/privacy_ner"))
    if settings.detector not in ("rules","hybrid"):
        raise ValueError("Unknown detector mode")
    detector=None
    if settings.detector=="hybrid":
        from .hybrid import HybridDetector
        detector=HybridDetector(settings.model_path)
    gateway=Gateway(provider or LocalEchoProvider(),Policy(settings.policy),detector)
    audit=AuditLog()
    app=FastAPI(title="DPDP Shield",version="0.2.0",
                description="Local, synthetic-data privacy engineering prototype. No live LLM transmission.")
    app.add_middleware(BodyLimit)
    app.state.audit=audit
    bearer=HTTPBearer(auto_error=False)
    def authorize(credentials: HTTPAuthorizationCredentials|None=Depends(bearer)):
        if not settings.api_key:
            raise HTTPException(503,"Set DPDP_API_KEY before using protected endpoints")
        if credentials is None or not hmac.compare_digest(credentials.credentials.encode(), settings.api_key.encode()):
            raise HTTPException(401,"Unauthorized",headers={"WWW-Authenticate":"Bearer"})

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
        return {"status":"ok","mode":"local_dry_run","configured":bool(settings.api_key),"detector":settings.detector}

    @app.post("/v1/inspect",dependencies=[Depends(authorize)])
    def inspect(body: Input):
        started=perf_counter(); rid=str(uuid4())
        clean,hits=gateway.inspect(body.text)
        counts=dict(Counter(f.label for f in hits))
        audit.append(rid,"inspect","completed",counts,(perf_counter()-started)*1000)
        return {"request_id":rid,"sanitized_text":clean,"findings":[f.public() for f in hits],"counts":counts}

    @app.post("/v1/chat",dependencies=[Depends(authorize)])
    def chat(body: Input):
        started=perf_counter(); rid=str(uuid4())
        try:
            result=gateway.complete(body.text)
        except GatewayUnavailable:
            audit.append(rid,"chat","failed",{},(perf_counter()-started)*1000)
            raise HTTPException(503,"Privacy gateway unavailable") from None
        audit.append(rid,"chat",result["outcome"],result["counts"],(perf_counter()-started)*1000)
        return {"request_id":rid,**result}

    @app.get("/v1/audit",dependencies=[Depends(authorize)])
    def audit_log():
        return audit.snapshot()
    return app

app=create_app()
