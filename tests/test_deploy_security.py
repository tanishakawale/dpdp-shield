"""Local deterministic checks for the container admission boundary."""
import asyncio
import unittest
from shield.deploy_security import Admission, DeploymentGuard

async def invoke(app,path="/v1/test",headers=()):
    out=[]
    async def receive():
        return {"type":"http.request","body":b"","more_body":False}
    async def send(message):
        out.append(message)
    await app({"type":"http","path":path,"method":"GET","headers":headers},receive,send)
    first=out[0]
    return first["status"],dict(first["headers"]),out[1]["body"]

async def echo(scope,receive,send):
    await send({"type":"http.response.start","status":200,"headers":[(b"cache-control",b"public")]})
    await send({"type":"http.response.body","body":b"ok"})

class DeploySecurityTests(unittest.TestCase):
    def test_capacity_and_refill(self):
        clock=[0.]
        a=Admission(burst=2,per_second=1,concurrency=2,clock=lambda:clock[0])
        self.assertTrue(a.enter());self.assertTrue(a.enter());self.assertFalse(a.enter())
        a.leave();self.assertFalse(a.enter());clock[0]=1
        self.assertTrue(a.enter())
        a.leave();a.leave()
        self.assertEqual(a.active,0)
    def test_concurrency_bound(self):
        a=Admission(burst=100,concurrency=1)
        self.assertTrue(a.enter());self.assertFalse(a.enter())
        a.leave();self.assertTrue(a.enter());a.leave()
    def test_rate_limited_before_app_and_headers(self):
        calls=[]
        async def counted(*args):
            calls.append(1);await echo(*args)
        guard=DeploymentGuard(counted,Admission(burst=1,clock=lambda:0))
        first=asyncio.run(invoke(guard))
        second=asyncio.run(invoke(guard,headers=[(b"x-forwarded-for",b"spoof")]))
        self.assertEqual(first[0],200)
        self.assertEqual(second[0],429)
        self.assertEqual(second[1][b"retry-after"],b"1")
        self.assertEqual(second[1][b"cache-control"],b"no-store")
        self.assertEqual(second[1][b"x-frame-options"],b"DENY")
        self.assertEqual(len(calls),1)
    def test_health_bypass_docs_denied(self):
        guard=DeploymentGuard(echo,Admission(burst=1,clock=lambda:0))
        asyncio.run(invoke(guard))
        self.assertEqual(asyncio.run(invoke(guard,"/health"))[0],200)
        self.assertEqual(asyncio.run(invoke(guard,"/docs"))[0],404)
        self.assertEqual(asyncio.run(invoke(guard,"/openapi.json"))[0],404)
    def test_exception_releases_slot(self):
        async def broken(*args):raise RuntimeError("synthetic")
        limiter=Admission(burst=2,concurrency=1)
        with self.assertRaises(RuntimeError):
            asyncio.run(invoke(DeploymentGuard(broken,limiter)))
        self.assertEqual(limiter.active,0)
        self.assertTrue(limiter.enter());limiter.leave()
    def test_no_store_replaces_cache_header(self):
        result=asyncio.run(invoke(DeploymentGuard(echo)))
        self.assertEqual(result[1][b"cache-control"],b"no-store")
        self.assertEqual(result[1][b"x-content-type-options"],b"nosniff")
