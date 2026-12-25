"""Tenant-scoped PostgreSQL repository and metadata-only Qdrant index."""
from contextlib import contextmanager
from datetime import datetime,timezone
import hashlib
import hmac
import math
from threading import Lock
from uuid import UUID,uuid4
from .audit import canonical
from .detection import LABELS
from .vault import VaultCipher
from .governance import lock_tenant

FEATURES=(*LABELS,"PERSON","ADDRESS")
ZERO="0"*64
def risk_vector(counts):
    if set(counts)-set(FEATURES) or any(type(n)!=int or not 0<=n<=20000 for n in counts.values()):
        raise ValueError("invalid risk counts")
    return [float(math.log1p(counts.get(label,0))) for label in FEATURES]

class PostgresStore:
    def __init__(self,dsn,audit_key,vault_key):
        import psycopg
        if len(audit_key)!=32: raise ValueError("Audit key must be 32 bytes")
        self.dsn=dsn
        self.audit_key=audit_key
        self.vault=VaultCipher(vault_key)
        # Explicit persistent mode may not silently downgrade or use owner credentials.
        with self.tx("startup-check") as conn:
            role=conn.execute("SELECT rolname,rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user").fetchone()
            if role["rolname"]!="shield_app" or role["rolsuper"] or role["rolbypassrls"]:
                raise ValueError("Use the unprivileged shield_app database role")
            flags=conn.execute("SELECT relname,relrowsecurity,relforcerowsecurity FROM pg_class WHERE oid IN ('shield.audit'::regclass,'shield.vault'::regclass,'shield.vector_outbox'::regclass,'shield.subject'::regclass,'shield.erase_target'::regclass)").fetchall()
            if len(flags)!=5 or any(not r["relrowsecurity"] or not r["relforcerowsecurity"] for r in flags):
                raise ValueError("Tenant RLS is missing")

    @contextmanager
    def tx(self,tenant):
        import psycopg
        from psycopg.rows import dict_row
        with psycopg.connect(self.dsn,connect_timeout=5,row_factory=dict_row) as conn:
            conn.execute("SELECT set_config('shield.tenant',%s,true)",(tenant,))
            conn.execute("SET LOCAL statement_timeout = '5s'")
            yield conn

    def digest(self,tenant,payload,previous):
        return hmac.new(self.audit_key,canonical({"tenant":tenant,"previous":previous,"payload":payload}),hashlib.sha256).hexdigest()

    def append(self,tenant,request_id,operation,outcome,counts,latency_ms):
        from psycopg.types.json import Jsonb
        risk_vector(counts)
        if operation not in {"inspect","chat","vault_store","vault_read","openai_demo","gemini_demo"} or outcome not in {"completed","blocked","failed","started"}:
            raise ValueError("invalid audit fields")
        payload={"request_id":str(UUID(str(request_id))),"operation":operation,"outcome":outcome,
                 "counts":dict(counts),"latency_ms":round(latency_ms,3),"timestamp":datetime.now(timezone.utc).isoformat()}
        with self.tx(tenant) as conn:
            self._append(conn,tenant,payload,Jsonb)

    def _append(self,conn,tenant,payload,Jsonb,subject_id=None):
        # Transaction lock serializes appends for a given tenant, including when empty.
        lock_tenant(conn,tenant)
        last=conn.execute("SELECT digest FROM shield.audit WHERE tenant=%s ORDER BY seq DESC LIMIT 1",(tenant,)).fetchone()
        previous=last["digest"] if last else ZERO
        conn.execute("INSERT INTO shield.audit(tenant,request_id,payload,previous,digest) VALUES (%s,%s,%s,%s,%s)",
                     (tenant,payload["request_id"],Jsonb(payload),previous,self.digest(tenant,payload,previous)))
        if payload["operation"] in {"inspect","chat"} and any(payload["counts"].values()):
            conn.execute("INSERT INTO shield.vector_outbox(tenant,request_id,counts,subject_id) VALUES (%s,%s,%s,%s)",
                         (tenant,payload["request_id"],Jsonb(payload["counts"]),subject_id))

    def snapshot(self,tenant):
        # Bound returned rows; verification streams the full tenant chain.
        from collections import deque
        recent=deque(maxlen=100)
        previous=ZERO
        valid=True
        count=0
        with self.tx(tenant) as conn:
            with conn.cursor(name="audit_verify") as cur:
                cur.execute("SELECT payload,previous,digest FROM shield.audit WHERE tenant=%s ORDER BY seq",(tenant,))
                for row in cur:
                    if row["previous"]!=previous or not hmac.compare_digest(row["digest"],self.digest(tenant,row["payload"],previous)):
                        valid=False
                    previous=row["digest"]
                    recent.append(row)
                    count+=1
        return {"integrity_verified":valid,"entries":list(recent),"total_entries":count,
                "retention":"durable; last 100 returned; no automatic expiry yet"}

    def store_secret(self,tenant,label,value):
        from psycopg.types.json import Jsonb
        if label not in FEATURES: raise ValueError("invalid label")
        rec=uuid4()
        nonce,ciphertext=self.vault.seal(tenant,rec,label,value)
        with self.tx(tenant) as conn:
            conn.execute("INSERT INTO shield.vault(tenant,id,label,nonce,ciphertext,key_version) VALUES (%s,%s,%s,%s,%s,1)",(tenant,rec,label,nonce,ciphertext))
            self._append(conn,tenant,{"request_id":str(uuid4()),"operation":"vault_store","outcome":"completed",
                                      "counts":{label:1},"latency_ms":0.0,"timestamp":datetime.now(timezone.utc).isoformat()},Jsonb)
        return str(rec)

    def read_secret(self,tenant,record_id):
        from psycopg.types.json import Jsonb
        with self.tx(tenant) as conn:
            lock_tenant(conn,tenant)
            row=conn.execute("""SELECT v.id,v.label,v.nonce,v.ciphertext,v.key_version FROM shield.vault v
                             WHERE v.tenant=%s AND v.id=%s AND (v.subject_id IS NULL OR EXISTS
                             (SELECT 1 FROM shield.subject s WHERE s.tenant=v.tenant AND s.id=v.subject_id
                              AND s.state='active' AND s.expires_at>clock_timestamp()))""",
                             (tenant,record_id)).fetchone()
            if not row: return None
            value=self.vault.open(tenant,row["id"],row["label"],row["nonce"],row["ciphertext"],row["key_version"])
            self._append(conn,tenant,{"request_id":str(uuid4()),"operation":"vault_read","outcome":"completed",
                                      "counts":{row["label"]:1},"latency_ms":0.0,"timestamp":datetime.now(timezone.utc).isoformat()},Jsonb)
        return {"id":str(record_id),"label":row["label"],"value":value}

    def pending(self,tenant,limit=100):
        with self.tx(tenant) as conn:
            return conn.execute("SELECT request_id,counts FROM shield.vector_outbox WHERE tenant=%s AND NOT indexed ORDER BY request_id LIMIT %s",(tenant,limit)).fetchall()

    def mark_indexed(self,tenant,request_id):
        with self.tx(tenant) as conn:
            conn.execute("UPDATE shield.vector_outbox SET indexed=true WHERE tenant=%s AND request_id=%s",(tenant,request_id))

class RiskIndex:
    collection="privacy_risk_v1"
    def __init__(self,client):
        from qdrant_client import models
        self.client=client
        self.lock=Lock()
        if not client.collection_exists(self.collection):
            client.create_collection(self.collection,vectors_config=models.VectorParams(size=len(FEATURES),distance=models.Distance.COSINE))
    @staticmethod
    def point_id(tenant,request_id):
        from uuid import uuid5,NAMESPACE_URL
        return str(uuid5(NAMESPACE_URL,"dpdp-risk:"+tenant+":"+str(request_id)))
    def upsert(self,tenant,request_id,counts):
        from qdrant_client import models
        with self.lock:
            self.client.upsert(self.collection,[models.PointStruct(id=self.point_id(tenant,request_id),
                vector=risk_vector(counts),payload={"tenant":tenant,"request_id":str(request_id)})],wait=True)
    def search(self,tenant,counts,limit=10):
        from qdrant_client import models
        vector=risk_vector(counts)
        if not any(vector): raise ValueError("risk query cannot be empty")
        condition=models.Filter(must=[models.FieldCondition(key="tenant",match=models.MatchValue(value=tenant))])
        with self.lock:
            results=self.client.query_points(self.collection,query=vector,query_filter=condition,limit=limit,with_payload=True).points
        return [{"request_id":p.payload["request_id"],"similarity":round(p.score,5)} for p in results
                if p.payload and p.payload.get("tenant")==tenant and p.payload.get("request_id")]

    def sync(self,store,tenant,limit=100):
        # Serialize against erasure for this tenant across processes, not only threads.
        with store.tx(tenant) as conn:
            lock_tenant(conn,tenant)
            rows=conn.execute("""SELECT o.request_id,o.counts FROM shield.vector_outbox o
                WHERE o.tenant=%s AND NOT o.indexed AND (o.subject_id IS NULL OR EXISTS
                (SELECT 1 FROM shield.subject s WHERE s.tenant=o.tenant AND s.id=o.subject_id
                 AND s.state='active' AND s.expires_at>clock_timestamp()))
                ORDER BY o.request_id LIMIT %s""",(tenant,limit)).fetchall()
            for row in rows:
                self.upsert(tenant,row["request_id"],row["counts"])
                conn.execute("UPDATE shield.vector_outbox SET indexed=true WHERE tenant=%s AND request_id=%s",(tenant,row["request_id"]))
            return len(rows)

    def visible_search(self,store,tenant,counts,limit=10):
        # Suppress expired, erased or orphaned index points even when Qdrant is behind.
        with store.tx(tenant) as conn:
            lock_tenant(conn,tenant)
            matches=self.search(tenant,counts,limit)
            ids=[UUID(m["request_id"]) for m in matches]
            if not ids: return []
            visible=conn.execute("""SELECT o.request_id FROM shield.vector_outbox o
                WHERE o.tenant=%s AND o.request_id=ANY(%s) AND (o.subject_id IS NULL OR EXISTS
                (SELECT 1 FROM shield.subject s WHERE s.tenant=o.tenant AND s.id=o.subject_id
                 AND s.state='active' AND s.expires_at>clock_timestamp()))""",(tenant,ids)).fetchall()
            allowed={str(r["request_id"]) for r in visible}
            return [m for m in matches if m["request_id"] in allowed]

    def delete_verified(self,tenant,request_ids):
        from qdrant_client import models
        ids=[self.point_id(tenant,rid) for rid in request_ids]
        if not ids: return
        with self.lock:
            self.client.delete(self.collection,points_selector=models.PointIdsList(points=ids),wait=True)
            remaining=self.client.retrieve(self.collection,ids=ids,with_payload=False,with_vectors=False)
            if remaining: raise RuntimeError("index deletion not verified")
