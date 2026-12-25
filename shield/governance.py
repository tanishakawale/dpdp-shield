"""Tenant-scoped consent and crash-resumable synthetic erasure workflows."""
from collections import Counter
from datetime import datetime, timezone
from time import perf_counter
from uuid import uuid4

class SubjectMissing(Exception): pass
class SubjectInactive(Exception): pass

def lock_tenant(conn,tenant):
    # Shared with the audit writer, vector sync, read and search paths.
    conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",(tenant,))

def public(row):
    status=row["state"]
    if status=="active" and not row["unexpired"]: status="expired"
    return {"subject_id":str(row["id"]),"status":status,"purpose":row["purpose"],
            "notice_version":row["notice_version"],"expires_at":row["expires_at"].isoformat(),
            "erasure_id":str(row["erasure_id"]) if row["erasure_id"] else None,
            "vault_records_deleted":row["vault_deleted"],"vector_targets":row["vectors_targeted"],
            "completed_at":row["completed_at"].isoformat() if row["completed_at"] else None,
            "audit_metadata_retained":True}

class Governance:
    def __init__(self,store,index): self.store,self.index=store,index

    def _row(self,c,t,subject):
        r=c.execute("SELECT *, expires_at > clock_timestamp() AS unexpired FROM shield.subject WHERE tenant=%s AND id=%s",(t,subject)).fetchone()
        if not r: raise SubjectMissing()
        return r

    def _active(self,c,t,subject):
        row=self._row(c,t,subject)
        if row["state"]!="active" or not row["unexpired"]: raise SubjectInactive()

    def _event(self,c,t,op,rid=None,counts=None,ms=0,subject=None):
        from psycopg.types.json import Jsonb
        payload={"request_id":str(rid or uuid4()),"operation":op,"outcome":"completed",
                 "counts":counts or {},"latency_ms":round(ms,3),"timestamp":datetime.now(timezone.utc).isoformat()}
        self.store._append(c,t,payload,Jsonb,subject_id=subject)

    def grant(self,t,days):
        if type(days)!=int or not 1<=days<=90: raise ValueError("invalid retention")
        subject=uuid4()
        with self.store.tx(t) as c:
            lock_tenant(c,t)
            c.execute("INSERT INTO shield.subject(tenant,id,purpose,notice_version,expires_at) VALUES (%s,%s,'support_demo','demo-v1',clock_timestamp()+make_interval(days=>%s))",(t,subject,days))
            self._event(c,t,"consent_granted")
            return public(self._row(c,t,subject))

    def status(self,t,subject):
        with self.store.tx(t) as c: return public(self._row(c,t,subject))

    def inspect(self,t,subject,text,gateway):
        start=perf_counter()
        with self.store.tx(t) as c:
            lock_tenant(c,t)
            self._active(c,t,subject)
            clean,hits=gateway.inspect(text)
            # An expiry that occurs during computation also fails closed.
            self._active(c,t,subject)
            rid=uuid4()
            counts=dict(Counter(f.label for f in hits))
            self._event(c,t,"inspect",rid,counts,(perf_counter()-start)*1000,subject)
            return {"request_id":str(rid),"sanitized_text":clean,"counts":counts,
                    "findings":[f.public() for f in hits]}

    def vault(self,t,subject,label,value):
        from .storage import FEATURES
        if label not in FEATURES: raise ValueError("invalid label")
        rid=uuid4()
        with self.store.tx(t) as c:
            lock_tenant(c,t)
            self._active(c,t,subject)
            nonce,ciphertext=self.store.vault.seal(t,rid,label,value)
            c.execute("INSERT INTO shield.vault(tenant,id,label,nonce,ciphertext,key_version,subject_id) VALUES (%s,%s,%s,%s,%s,1,%s)",(t,rid,label,nonce,ciphertext,subject))
            self._event(c,t,"vault_store",counts={label:1})
            return {"id":str(rid),"label":label}

    def begin_erasure(self,t,subject):
        # The entire transition, outbox tombstones and SQL deletion commit together.
        # The network is never called until this transaction commits.
        with self.store.tx(t) as c:
            lock_tenant(c,t)
            row=self._row(c,t,subject)
            if row["state"]!="active": return public(row)
            job=uuid4()
            c.execute("INSERT INTO shield.erase_target(tenant,subject_id,request_id) SELECT tenant,subject_id,request_id FROM shield.vector_outbox WHERE tenant=%s AND subject_id=%s",(t,subject))
            nv=c.execute("DELETE FROM shield.vault WHERE tenant=%s AND subject_id=%s",(t,subject)).rowcount
            nq=c.execute("DELETE FROM shield.vector_outbox WHERE tenant=%s AND subject_id=%s",(t,subject)).rowcount
            c.execute("UPDATE shield.subject SET state='erasure_pending',erasure_id=%s,vault_deleted=%s,vectors_targeted=%s WHERE tenant=%s AND id=%s",(job,nv,nq,t,subject))
            self._event(c,t,"erasure_started")
            return public(self._row(c,t,subject))

    def finish_erasure(self,t,subject,batch=100):
        # A failed or interrupted Qdrant operation rolls back progress only, not
        # the previously committed SQL deletion. Stable IDs allow safe replay.
        with self.store.tx(t) as c:
            lock_tenant(c,t)
            row=self._row(c,t,subject)
            if row["state"]!="erasure_pending": return public(row)
            targets=c.execute("SELECT request_id FROM shield.erase_target WHERE tenant=%s AND subject_id=%s ORDER BY request_id LIMIT %s",(t,subject,batch)).fetchall()
            ids=[r["request_id"] for r in targets]
            if ids:
                self.index.delete_verified(t,ids)
                c.execute("DELETE FROM shield.erase_target WHERE tenant=%s AND subject_id=%s AND request_id=ANY(%s)",(t,subject,ids))
            remaining=c.execute("SELECT EXISTS(SELECT 1 FROM shield.erase_target WHERE tenant=%s AND subject_id=%s) AS pending",(t,subject)).fetchone()["pending"]
            if not remaining:
                c.execute("UPDATE shield.subject SET state='erased',completed_at=clock_timestamp() WHERE tenant=%s AND id=%s",(t,subject))
                self._event(c,t,"erasure_completed",rid=row["erasure_id"])
            return public(self._row(c,t,subject))

    def erase(self,t,subject):
        result=self.begin_erasure(t,subject)
        if result["status"]=="erased": return result
        try:
            return self.finish_erasure(t,subject)
        except Exception:
            # No exception details, target IDs or user identifiers in logs.
            result=self.status(t,subject)
            return {**result,"retry_required":result["status"]!="erased"}

    def sweep(self,t,limit):
        with self.store.tx(t) as c:
            rows=c.execute("SELECT id FROM shield.subject WHERE tenant=%s AND (state='erasure_pending' OR (state='active' AND expires_at<=clock_timestamp())) ORDER BY expires_at,id LIMIT %s",(t,limit)).fetchall()
        results=[self.erase(t,r["id"]) for r in rows]
        return {"processed":len(results),"completed":sum(r["status"]=="erased" for r in results),
                "pending":sum(r["status"]=="erasure_pending" for r in results),"receipts":results}
