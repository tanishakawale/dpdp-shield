"""Single-process bounded admission control for the local container deployment."""
from threading import Lock
from time import monotonic
from starlette.responses import JSONResponse

SECURITY_HEADERS={b"cache-control":b"no-store", b"x-content-type-options":b"nosniff",
                  b"x-frame-options":b"DENY", b"referrer-policy":b"no-referrer"}

class Admission:
    """Global token bucket; no per-key cache, client headers or raw credentials."""
    def __init__(self, burst=30, per_second=2.0, concurrency=8, clock=monotonic):
        if burst<1 or per_second<=0 or concurrency<1:
            raise ValueError("Invalid admission limits")
        self.burst=burst;self.rate=per_second;self.capacity=concurrency
        self.clock=clock;self.last=clock();self.tokens=float(burst)
        self.active=0;self.lock=Lock()
    def enter(self):
        with self.lock:
            now=self.clock()
            self.tokens=min(self.burst,self.tokens+max(0,now-self.last)*self.rate)
            self.last=now
            if self.active>=self.capacity or self.tokens<1:
                return False
            self.tokens-=1;self.active+=1
            return True
    def leave(self):
        with self.lock:self.active-=1

class DeploymentGuard:
    """Applied before body parsing/authentication. Health bypasses the bucket."""
    def __init__(self,app,admission=None):
        self.app=app;self.admission=admission or Admission()
    async def __call__(self,scope,receive,send):
        if scope["type"]!="http":
            return await self.app(scope,receive,send)
        async def secure_send(message):
            if message["type"]=="http.response.start":
                message=dict(message)
                headers=[(k,v) for k,v in message.get("headers",[]) if k.lower() not in SECURITY_HEADERS]
                message["headers"]=headers+list(SECURITY_HEADERS.items())
            await send(message)
        path=scope["path"]
        if path=="/health":
            return await self.app(scope,receive,secure_send)
        if not path.startswith("/v1/"):
            return await JSONResponse({"detail":"Not found"},status_code=404)(scope,receive,secure_send)
        if not self.admission.enter():
            return await JSONResponse({"detail":"Gateway busy; retry later"},status_code=429,
                    headers={"Retry-After":"1"})(scope,receive,secure_send)
        try:
            await self.app(scope,receive,secure_send)
        finally:
            self.admission.leave()
