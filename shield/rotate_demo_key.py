"""Rotate a single local bearer credential; preserve DB, encryption and audit keys."""
import argparse
import hashlib
import json
from pathlib import Path
import secrets

def rotate(tenant,role,env=Path(".env"),keys=Path(".env.demo-keys")):
    config=env.read_text(encoding="utf-8").splitlines()
    labels=keys.read_text(encoding="utf-8").splitlines()
    prefix=tenant+"_"+role
    found=[i for i,s in enumerate(labels) if s.partition("=")[0]==prefix]
    cidx=[i for i,s in enumerate(config) if s.partition("=")[0]=="DPDP_API_KEYS"]
    if len(found)!=1 or len(cidx)!=1:raise ValueError("Local key configuration does not match")
    items=json.loads(config[cidx[0]].partition("=")[2])
    oldhash=hashlib.sha256(labels[found[0]].partition("=")[2].encode()).hexdigest()
    entries=[entry for entry in items if entry["tenant"]==tenant and entry["role"]==role and entry["sha256"]==oldhash]
    if len(entries)!=1:raise ValueError("Credential mismatch; not modifying files")
    key=secrets.token_hex(32)
    entries[0]["sha256"]=hashlib.sha256(key.encode()).hexdigest()
    labels[found[0]]=prefix+"="+key
    config[cidx[0]]="DPDP_API_KEYS="+json.dumps(items,separators=(",",":"))
    env.write_text("\n".join(config)+"\n",encoding="utf-8")
    keys.write_text("\n".join(labels)+"\n",encoding="utf-8")
    print("Credential rotated. Restart the backend before using the new key.")
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("tenant")
    p.add_argument("role")
    a=p.parse_args()
    rotate(a.tenant,a.role)
