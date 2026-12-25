import hashlib
import importlib.util
import json
import os
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from fastapi.testclient import TestClient
from shield.credentials import KeyRegistry
from shield.main import Settings,create_app

HAS_STORAGE=all(importlib.util.find_spec(p) is not None for p in ("cryptography","psycopg","qdrant_client"))
DSN=os.getenv("DPDP_TEST_DATABASE_URL")
def key_config():
    return json.dumps([{"tenant":t,"role":r,"sha256":hashlib.sha256(k.encode()).hexdigest()} for t,r,k in [
        ("alpha","admin","a"),("alpha","operator","o"),("alpha","auditor","u"),("beta","admin","b")]])

class CredentialTests(unittest.TestCase):
    def test_roles(self):
        r=KeyRegistry(key_config())
        self.assertEqual(r.verify("o").role,"operator")
        self.assertEqual(r.verify("b").tenant,"beta")
        self.assertIsNone(r.verify("bad"))
    def test_duplicate_key(self):
        items=json.loads(key_config())
        items.append(items[0])
        with self.assertRaises(ValueError):KeyRegistry(json.dumps(items))
    def test_invalid_tenant(self):
        items=json.loads(key_config())
        items[0]["tenant"]="alpha;DROP"
        with self.assertRaises(ValueError):KeyRegistry(json.dumps(items))

@unittest.skipUnless(HAS_STORAGE,"install storage requirements")
class CryptoVectorTests(unittest.TestCase):
    def test_encryption_and_tamper(self):
        from shield.vault import VaultCipher
        from cryptography.exceptions import InvalidTag
        v=VaultCipher(b"x"*32)
        record=uuid4()
        n,c=v.seal("alpha",record,"PAN","fictional-value")
        self.assertNotIn(b"fictional-value",c)
        self.assertEqual(v.open("alpha",record,"PAN",n,c),"fictional-value")
        self.assertNotEqual(n,v.seal("alpha",record,"PAN","fictional-value")[0])
        for t,r,l,ct in [("beta",record,"PAN",c),("alpha",uuid4(),"PAN",c),("alpha",record,"EMAIL",c),("alpha",record,"PAN",c[:-1]+bytes([c[-1]^1]))]:
            with self.assertRaises(InvalidTag):v.open(t,r,l,n,ct)
    def test_risk_vectors(self):
        from shield.storage import risk_vector
        self.assertEqual(len(risk_vector({"PAN":1})),9)
        for counts in [{"raw_text":1},{"PAN":-1},{"PAN":True},{"PAN":1.5},{"PAN":20001}]:
            with self.assertRaises(ValueError):risk_vector(counts)
    def test_qdrant_isolation_and_disk_persistence(self):
        from shield.storage import RiskIndex
        from qdrant_client import QdrantClient
        with TemporaryDirectory() as d:
            client=QdrantClient(path=d)
            index=RiskIndex(client)
            a,b=uuid4(),uuid4()
            index.upsert("alpha",a,{"PAN":1})
            index.upsert("alpha",a,{"PAN":1})
            index.upsert("beta",b,{"PAN":1})
            client.close()
            client=QdrantClient(path=d)
            index=RiskIndex(client)
            self.assertEqual([x["request_id"] for x in index.search("alpha",{"PAN":1})],[str(a)])
            self.assertEqual([x["request_id"] for x in index.search("beta",{"PAN":1})],[str(b)])
            self.assertEqual(client.count(index.collection).count,2)
            client.close()

@unittest.skipUnless(HAS_STORAGE and DSN,"requires fresh test PostgreSQL schema and app-role DSN")
class PostgresIntegrationTests(unittest.TestCase):
    def setUp(self):
        from shield.storage import PostgresStore
        self.store=PostgresStore(DSN,b"a"*32,b"b"*32)
        self.alpha="test-"+uuid4().hex
        self.beta="test-"+uuid4().hex
    def test_database_rls(self):
        rid=uuid4()
        self.store.append(self.alpha,rid,"inspect","completed",{"PAN":1},1.0)
        with self.store.tx(self.beta) as c:
            self.assertEqual(c.execute("SELECT count(*) AS n FROM shield.audit WHERE request_id=%s",(rid,)).fetchone()["n"],0)
        import psycopg
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with self.store.tx(self.beta) as c:
                c.execute("INSERT INTO shield.vault(tenant,id,label,nonce,ciphertext,key_version) VALUES (%s,%s,'PAN',%s,%s,1)",(self.alpha,uuid4(),b"x"*12,b"cipher"))
        with self.store.tx(self.alpha) as c:
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                c.execute("UPDATE shield.audit SET digest=%s WHERE tenant=%s",("0"*64,self.alpha))
    def test_chain_restart_and_concurrent_writes(self):
        from shield.storage import PostgresStore
        def append(i):
            self.store.append(self.alpha,uuid4(),"chat","completed",{"PHONE":1},i)
        with ThreadPoolExecutor(max_workers=5) as pool:
            list(pool.map(append,range(12)))
        restarted=PostgresStore(DSN,b"a"*32,b"b"*32)
        snap=restarted.snapshot(self.alpha)
        self.assertEqual(snap["total_entries"],12)
        self.assertTrue(snap["integrity_verified"])
        self.assertEqual(restarted.snapshot(self.beta)["total_entries"],0)
    def test_vault_ciphertext_and_cross_tenant(self):
        rid=self.store.store_secret(self.alpha,"PAN","FICTIONAL_VALUE")
        with self.store.tx(self.alpha) as c:
            row=c.execute("SELECT ciphertext FROM shield.vault WHERE id=%s",(rid,)).fetchone()
            self.assertNotIn(b"FICTIONAL_VALUE",row["ciphertext"])
        self.assertEqual(self.store.read_secret(self.alpha,rid)["value"],"FICTIONAL_VALUE")
        self.assertIsNone(self.store.read_secret(self.beta,rid))
        self.assertNotIn("FICTIONAL_VALUE",json.dumps(self.store.snapshot(self.alpha)))
    def test_outbox_retry_and_search(self):
        from shield.storage import RiskIndex
        from qdrant_client import QdrantClient
        index=RiskIndex(QdrantClient(":memory:"))
        rid=uuid4()
        self.store.append(self.alpha,rid,"inspect","completed",{"PAN":1},0.1)
        self.assertEqual(len(self.store.pending(self.alpha)),1)
        with patch.object(index,"upsert",side_effect=RuntimeError("unavailable")):
            with self.assertRaises(RuntimeError):index.sync(self.store,self.alpha)
        self.assertEqual(len(self.store.pending(self.alpha)),1)
        self.assertEqual(index.sync(self.store,self.alpha),1)
        self.assertEqual(index.sync(self.store,self.alpha),0)
        self.assertEqual(index.search(self.beta,{"PAN":1}),[])
        self.assertEqual(index.search(self.alpha,{"PAN":1})[0]["request_id"],str(rid))
    def test_api_roles_and_tenant_vault(self):
        from qdrant_client import QdrantClient
        cfg=json.loads(key_config())
        for entry in cfg: entry["tenant"]=self.alpha if entry["tenant"]=="alpha" else self.beta
        settings=Settings("",storage="postgres",key_config=json.dumps(cfg),database_url=DSN,
                          audit_key=(b"a"*32).hex(),vault_key=(b"b"*32).hex(),qdrant_url="http://localhost:6335",qdrant_key="test")
        with patch("qdrant_client.QdrantClient",return_value=QdrantClient(":memory:")):
            client=TestClient(create_app(settings))
        auth=lambda k:{"Authorization":"Bearer "+k}
        self.assertEqual(client.get("/v1/me",headers=auth("o")).json()["role"],"operator")
        self.assertEqual(client.get("/v1/audit",headers=auth("o")).status_code,403)
        self.assertEqual(client.post("/v1/inspect",json={"text":"PAN QWERT1234Z"},headers=auth("u")).status_code,403)
        r=client.post("/v1/inspect",json={"text":"PAN QWERT1234Z"},headers=auth("o"))
        self.assertEqual(r.status_code,200)
        self.assertEqual(client.get("/v1/audit",headers=auth("b")).json()["total_entries"],0)
        self.assertEqual(client.get("/v1/audit",headers=auth("u")).json()["total_entries"],1)
        body={"label":"PAN","value":"FICTIONAL","synthetic_only":True}
        self.assertEqual(client.post("/v1/vault",json=body,headers=auth("o")).status_code,403)
        r=client.post("/v1/vault",json=body,headers=auth("a"))
        self.assertEqual(r.status_code,201)
        path="/v1/vault/"+r.json()["id"]
        self.assertEqual(client.get(path,headers=auth("a")).json()["value"],"FICTIONAL")
        self.assertEqual(client.get(path,headers=auth("b")).status_code,404)
        self.assertEqual(client.post("/v1/index/sync",headers=auth("a")).json()["indexed"],1)
        self.assertEqual(client.post("/v1/index/search",json={"counts":{"PAN":1}},headers=auth("b")).json()["matches"],[])
        self.assertEqual(len(client.post("/v1/index/search",json={"counts":{"PAN":1}},headers=auth("u")).json()["matches"]),1)
    def test_live_fixture_api_is_admin_only_and_audited(self):
        import httpx
        from qdrant_client import QdrantClient
        cfg=json.loads(key_config())
        for entry in cfg: entry["tenant"]=self.alpha if entry["tenant"]=="alpha" else self.beta
        settings=Settings("",detector="hybrid",storage="postgres",key_config=json.dumps(cfg),database_url=DSN,
                          audit_key=(b"a"*32).hex(),vault_key=(b"b"*32).hex(),qdrant_url="http://localhost:6335",qdrant_key="test",
                          allow_provider_demo=True,openai_key="fake",openai_model="fake-model")
        calls=[]
        def fake_http(req):
            body=json.loads(req.content)
            calls.append(body["input"])
            self.assertNotIn("Kiran Demo",body["input"])
            self.assertNotIn("QWERT 1234 Z",body["input"])
            audit=self.store.snapshot(self.alpha)
            self.assertTrue(any(e["payload"]["operation"]=="openai_demo" and e["payload"]["outcome"]=="started" for e in audit["entries"]))
            return httpx.Response(200,json={"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"Done."}]}],
                                            "usage":{"input_tokens":12,"output_tokens":3,"total_tokens":15}})
        with patch("qdrant_client.QdrantClient",return_value=QdrantClient(":memory:")):
            client=TestClient(create_app(settings,demo_transport=httpx.MockTransport(fake_http)))
        auth=lambda k:{"Authorization":"Bearer "+k}
        body={"provider":"openai","fixture":"hinglish_pan","confirm_external":True}
        self.assertEqual(client.post("/v1/provider/demo",headers=auth("o"),json=body).status_code,403)
        self.assertEqual(calls,[])
        r=client.post("/v1/provider/demo",headers=auth("a"),json=body)
        self.assertEqual(r.status_code,200,r.json())
        self.assertEqual(r.json()["usage"]["total_tokens"],15)
        self.assertEqual(len(calls),1)
        self.assertEqual(self.store.snapshot(self.beta)["total_entries"],0)
        self.assertTrue(self.store.snapshot(self.alpha)["integrity_verified"])
