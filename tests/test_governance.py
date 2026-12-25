import json
import os
import unittest
from uuid import uuid4
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from fastapi.testclient import TestClient
from shield.main import create_app,Settings
from shield.gateway import Gateway,Policy,LocalEchoProvider
from shield.governance import Governance,SubjectMissing,SubjectInactive
from tests.test_storage import HAS_STORAGE,DSN,key_config

class GovernanceLocalTests(unittest.TestCase):
    def test_memory_mode_has_no_governance(self):
        app=TestClient(create_app(Settings("test")))
        self.assertEqual(app.post("/v1/subjects",json={},headers={"Authorization":"Bearer test"}).status_code,404)

    def test_strict_notice_and_retention(self):
        from shield.main import ConsentInput
        from pydantic import ValidationError
        body={"purpose":"support_demo","notice_version":"demo-v1","consent":True,"synthetic_only":True,"retention_days":30}
        self.assertEqual(ConsentInput(**body).retention_days,30)
        for changes in ({"retention_days":0},{"retention_days":91},{"consent":False},{"synthetic_only":False},{"notice_version":"unknown"},{"name":"do not store"}):
            with self.assertRaises(ValidationError):
                ConsentInput(**{**body,**changes})

@unittest.skipUnless(HAS_STORAGE and DSN,"requires migrated PostgreSQL and storage dependencies")
class GovernanceIntegrationTests(unittest.TestCase):
    def setUp(self):
        from shield.storage import PostgresStore,RiskIndex
        from qdrant_client import QdrantClient
        self.store=PostgresStore(DSN,b"a"*32,b"b"*32)
        self.client=QdrantClient(":memory:")
        self.addCleanup(self.client.close)
        self.index=RiskIndex(self.client)
        self.gov=Governance(self.store,self.index)
        self.alpha="test-"+uuid4().hex
        self.beta="test-"+uuid4().hex
        self.gateway=Gateway(LocalEchoProvider(),Policy("redact"))

    def subject(self,t=None):
        return self.gov.grant(t or self.alpha,30)["subject_id"]
    def inspect(self,t,subject):
        return self.gov.inspect(t,subject,"Email demo@example.test",self.gateway)["request_id"]

    def test_withdraw_erases_vault_and_index_and_keeps_receipt(self):
        s=self.subject()
        vault=self.gov.vault(self.alpha,s,"EMAIL","fictional@example.test")["id"]
        req=self.inspect(self.alpha,s)
        self.assertEqual(self.index.sync(self.store,self.alpha),1)
        self.assertEqual(self.index.visible_search(self.store,self.alpha,{"EMAIL":1})[0]["request_id"],req)
        self.assertIsNotNone(self.store.read_secret(self.alpha,vault))
        receipt=self.gov.erase(self.alpha,s)
        self.assertEqual(receipt["status"],"erased")
        self.assertEqual(receipt["vault_records_deleted"],1)
        self.assertEqual(receipt["vector_targets"],1)
        self.assertIsNone(self.store.read_secret(self.alpha,vault))
        self.assertEqual(self.index.search(self.alpha,{"EMAIL":1}),[])
        self.assertEqual(self.index.sync(self.store,self.alpha),0)
        with self.assertRaises(SubjectInactive): self.inspect(self.alpha,s)
        self.assertEqual(self.gov.erase(self.alpha,s),receipt)
        snap=self.store.snapshot(self.alpha)
        self.assertTrue(snap["integrity_verified"])
        self.assertTrue(any(e["payload"]["request_id"]==receipt["erasure_id"] and e["payload"]["operation"]=="erasure_completed" for e in snap["entries"]))
        self.assertNotIn("fictional@example.test",json.dumps(snap))
        self.assertNotIn(s,json.dumps(snap))

    def test_pending_retry_after_qdrant_failure_and_no_resurrection(self):
        s=self.subject()
        rid=self.inspect(self.alpha,s)
        self.index.sync(self.store,self.alpha)
        with patch.object(self.index,"delete_verified",side_effect=RuntimeError("offline")):
            receipt=self.gov.erase(self.alpha,s)
        self.assertEqual(receipt["status"],"erasure_pending")
        self.assertTrue(receipt["retry_required"])
        self.assertEqual(self.index.visible_search(self.store,self.alpha,{"EMAIL":1}),[])
        self.assertEqual(self.index.sync(self.store,self.alpha),0)
        self.assertEqual(self.index.search(self.alpha,{"EMAIL":1})[0]["request_id"],rid)
        # A fresh service instance retries from durable records.
        restarted=Governance(self.store,self.index)
        done=restarted.erase(self.alpha,s)
        self.assertEqual(done["status"],"erased")
        self.assertEqual(done["erasure_id"],receipt["erasure_id"])
        self.assertEqual(self.index.search(self.alpha,{"EMAIL":1}),[])

    def test_tenant_and_unlinked_records_are_preserved(self):
        a,b=self.subject(),self.subject(self.beta)
        self.inspect(self.alpha,a)
        other=self.inspect(self.beta,b)
        legacy=uuid4()
        self.store.append(self.alpha,legacy,"inspect","completed",{"EMAIL":1},1)
        self.index.sync(self.store,self.alpha)
        self.index.sync(self.store,self.beta)
        with self.assertRaises(SubjectMissing): self.gov.erase(self.beta,a)
        with self.store.tx(self.beta) as c:
            self.assertEqual(c.execute("SELECT count(*) AS n FROM shield.subject WHERE id=%s",(a,)).fetchone()["n"],0)
        self.gov.erase(self.alpha,a)
        self.assertEqual([m["request_id"] for m in self.index.search(self.beta,{"EMAIL":1})],[other])
        self.assertEqual([m["request_id"] for m in self.index.search(self.alpha,{"EMAIL":1})],[str(legacy)])

    def test_expired_consent_blocks_and_sweep_removes(self):
        s=uuid4()
        with self.store.tx(self.alpha) as c:
            c.execute("INSERT INTO shield.subject(tenant,id,purpose,notice_version,expires_at) VALUES (%s,%s,'support_demo','demo-v1',now()-interval '1 day')",(self.alpha,s))
        # Seed already-retained rows for an expired synthetic subject (test only).
        rid,record=uuid4(),uuid4()
        nonce,cipher=self.store.vault.seal(self.alpha,record,"EMAIL","old@example.test")
        with self.store.tx(self.alpha) as c:
            c.execute("INSERT INTO shield.vault(tenant,id,label,nonce,ciphertext,key_version,subject_id) VALUES (%s,%s,'EMAIL',%s,%s,1,%s)",(self.alpha,record,nonce,cipher,s))
            self.gov._event(c,self.alpha,"inspect",rid,{"EMAIL":1},subject=s)
        self.index.upsert(self.alpha,rid,{"EMAIL":1})
        self.assertEqual(self.index.sync(self.store,self.alpha),0)
        self.assertIsNone(self.store.read_secret(self.alpha,record))
        self.assertEqual(self.index.visible_search(self.store,self.alpha,{"EMAIL":1}),[])
        self.assertEqual(self.gov.status(self.alpha,s)["status"],"expired")
        with self.assertRaises(SubjectInactive): self.inspect(self.alpha,s)
        with self.assertRaises(SubjectInactive): self.gov.vault(self.alpha,s,"EMAIL","demo")
        result=self.gov.sweep(self.alpha,10)
        self.assertEqual(result["completed"],1)
        self.assertEqual(self.gov.status(self.alpha,s)["status"],"erased")
        self.assertEqual(self.index.search(self.alpha,{"EMAIL":1}),[])
        self.assertEqual(self.gov.sweep(self.alpha,10)["processed"],0)

    def test_batch_resume(self):
        s=self.subject()
        self.inspect(self.alpha,s)
        self.inspect(self.alpha,s)
        self.index.sync(self.store,self.alpha)
        self.gov.begin_erasure(self.alpha,s)
        first=self.gov.finish_erasure(self.alpha,s,batch=1)
        self.assertEqual(first["status"],"erasure_pending")
        self.assertEqual(self.gov.finish_erasure(self.alpha,s,batch=1)["status"],"erased")
        self.assertEqual(self.index.search(self.alpha,{"EMAIL":1}),[])

    def test_sync_and_erase_serialized(self):
        s=self.subject()
        self.inspect(self.alpha,s)
        original=self.index.upsert
        reached,release=Event(),Event()
        def paused(*args,**kwargs):
            reached.set()
            if not release.wait(3): raise RuntimeError("test timed out")
            return original(*args,**kwargs)
        with patch.object(self.index,"upsert",side_effect=paused):
            with ThreadPoolExecutor(max_workers=2) as pool:
                sync=pool.submit(self.index.sync,self.store,self.alpha)
                try:
                    self.assertTrue(reached.wait(2))
                    erase=pool.submit(self.gov.erase,self.alpha,s)
                finally: release.set()
                self.assertEqual(sync.result(timeout=5),1)
                self.assertEqual(erase.result(timeout=5)["status"],"erased")
        self.assertEqual(self.index.search(self.alpha,{"EMAIL":1}),[])
        self.assertEqual(self.index.sync(self.store,self.alpha),0)

    def test_api_consent_roles_and_workflow(self):
        cfg=json.loads(key_config())
        for entry in cfg: entry["tenant"]=self.alpha if entry["tenant"]=="alpha" else self.beta
        settings=Settings("",storage="postgres",key_config=json.dumps(cfg),database_url=DSN,
                          audit_key=(b"a"*32).hex(),vault_key=(b"b"*32).hex(),qdrant_url="http://localhost:6335",qdrant_key="test")
        with patch("qdrant_client.QdrantClient",return_value=self.client):
            api=TestClient(create_app(settings))
        auth=lambda k:{"Authorization":"Bearer "+k}
        consent={"purpose":"support_demo","notice_version":"demo-v1","consent":True,"synthetic_only":True,"retention_days":30}
        self.assertEqual(api.post("/v1/subjects",headers=auth("o"),json=consent).status_code,403)
        res=api.post("/v1/subjects",headers=auth("a"),json=consent)
        self.assertEqual(res.status_code,201,res.json())
        path="/v1/subjects/"+res.json()["subject_id"]
        self.assertEqual(api.get(path,headers=auth("b")).status_code,404)
        self.assertEqual(api.post(path+"/inspect",headers=auth("o"),json={"text":"Email demo@example.test"}).status_code,200)
        self.assertEqual(api.post(path+"/withdraw",headers=auth("o"),json={"confirm_erasure":True}).status_code,403)
        self.assertEqual(api.post(path+"/withdraw",headers=auth("a"),json={"confirm_erasure":False}).status_code,422)
        self.assertEqual(api.post(path+"/withdraw",headers=auth("a"),json={"confirm_erasure":True}).json()["status"],"erased")
        self.assertEqual(api.post(path+"/inspect",headers=auth("o"),json={"text":"Email demo@example.test"}).status_code,409)
