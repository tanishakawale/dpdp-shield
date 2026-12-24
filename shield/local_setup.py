"""Generate local-only credentials once. Files are ignored by Git."""
import hashlib
import json
from pathlib import Path
import secrets

def create():
    env=Path(".env")
    keyfile=Path(".env.demo-keys")
    if env.exists() or keyfile.exists():
        print("Local configuration already exists (or incomplete). Not overwriting any credentials.")
        return
    owner,app,qdrant= [secrets.token_hex(24) for _ in range(3)]
    users=[]
    private=[]
    for tenant,role in (("alpha","admin"),("alpha","operator"),("alpha","auditor"),("beta","admin")):
        key=secrets.token_hex(32)
        users.append({"tenant":tenant,"role":role,"sha256":hashlib.sha256(key.encode()).hexdigest()})
        private.append(f"{tenant}_{role}={key}")
    values={"DPDP_DB_OWNER_PASSWORD":owner,"DPDP_DB_APP_PASSWORD":app,
            "DPDP_QDRANT_KEY":qdrant,"DPDP_DATABASE_URL":f"postgresql://shield_app:{app}@127.0.0.1:5435/shield",
            "DPDP_QDRANT_URL":"http://127.0.0.1:6335","DPDP_AUDIT_KEY":secrets.token_hex(32),
            "DPDP_VAULT_KEY":secrets.token_hex(32),"DPDP_API_KEYS":json.dumps(users,separators=(",",":")),
            "DPDP_STORAGE":"postgres","DPDP_DETECTOR":"hybrid"}
    with env.open("x",encoding="utf-8") as f:
        f.write("".join(f"{k}={v}\n" for k,v in values.items()))
    with keyfile.open("x",encoding="utf-8") as f:
        f.write("\n".join(private)+"\n")
    print("Created .env and .env.demo-keys. Keep both local, never commit or share.")
if __name__=="__main__":
    create()
