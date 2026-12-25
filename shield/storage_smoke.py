"""Run all tests against PostgreSQL and exercise the actual Qdrant HTTP service.
Requires generated local configuration. Uses random synthetic test tenants.
"""
import os
from pathlib import Path
from uuid import uuid4
import unittest
import time

def main():
    values=dict(line.split("=",1) for line in Path(".env").read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.startswith("#"))
    os.environ["DPDP_TEST_DATABASE_URL"]=values["DPDP_DATABASE_URL"]
    from shield.storage import PostgresStore,RiskIndex
    from qdrant_client import QdrantClient
    # Wait for container health; do not echo connection strings or keys.
    store=client=None
    for attempt in range(20):
        try:
            store=PostgresStore(values["DPDP_DATABASE_URL"],bytes.fromhex(values["DPDP_AUDIT_KEY"]),
                                bytes.fromhex(values["DPDP_VAULT_KEY"]))
            client=QdrantClient(url=values["DPDP_QDRANT_URL"],api_key=values["DPDP_QDRANT_KEY"],timeout=3)
            client.get_collections()
            break
        except Exception:
            if client: client.close()
            client=None
            if attempt==19: raise SystemExit("Database or Qdrant unavailable; check docker compose ps and logs locally.") from None
            time.sleep(2)
    # The unittest suite uses the app-role database and Qdrant local mode.
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.discover("tests"))
    if not result.wasSuccessful():
        raise SystemExit(1)
    index=RiskIndex(client)
    tenant="smoke-"+uuid4().hex
    other="smoke-"+uuid4().hex
    rid=uuid4()
    try:
        store.append(tenant,rid,"inspect","completed",{"PAN":1,"PERSON":1},0.1)
        assert index.sync(store,tenant)==1
        assert index.sync(store,tenant)==0
        assert index.search(tenant,{"PAN":1,"PERSON":1})[0]["request_id"]==str(rid)
        assert index.search(other,{"PAN":1,"PERSON":1})==[]
        assert store.snapshot(tenant)["integrity_verified"]
        print("Live PostgreSQL + Qdrant HTTP smoke test: PASS")
        from shield.governance import Governance
        from shield.gateway import Gateway,Policy,LocalEchoProvider
        gov=Governance(store,index)
        subject=gov.grant(tenant,1)["subject_id"]
        record=gov.vault(tenant,subject,"EMAIL","fictional@example.test")["id"]
        req=gov.inspect(tenant,subject,"Email demo@example.test",Gateway(LocalEchoProvider(),Policy("redact")))["request_id"]
        assert index.sync(store,tenant)==1
        assert any(m["request_id"]==req for m in index.visible_search(store,tenant,{"EMAIL":1}))
        receipt=gov.erase(tenant,subject)
        assert receipt["status"]=="erased" and receipt["vault_records_deleted"]==1
        assert store.read_secret(tenant,record) is None
        assert not any(m["request_id"]==req for m in index.search(tenant,{"EMAIL":1}))
        assert store.snapshot(tenant)["integrity_verified"]
        print("Live cross-store consent and erasure smoke test: PASS")
    finally:
        client.close()

if __name__=="__main__":
    main()
