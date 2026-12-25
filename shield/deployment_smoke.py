"""Host-side, synthetic-only HTTP smoke test for the loopback deployment."""
import json
from pathlib import Path
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler
from urllib.error import HTTPError

BASE="http://127.0.0.1:8080"

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

opener=build_opener(ProxyHandler({}),NoRedirect())

def request(path,key=None,body=None,expected=200,host=None,raw=None):
    assert path.startswith("/") and not path.startswith("//")
    headers={}
    if key:headers["Authorization"]="Bearer "+key
    if host:headers["Host"]=host
    if body is not None or raw is not None:
        headers["Content-Type"]="application/json"
    data=raw if raw is not None else json.dumps(body).encode() if body is not None else None
    try:
        with opener.open(Request(BASE+path,data=data,headers=headers),timeout=85) as r:
            status=r.status; result=r.read(); h=r.headers
    except HTTPError as e:
        status=e.code; result=e.read();h=e.headers
    if status!=expected:
        raise AssertionError(f"{path.split('/')[1]} HTTP status {status}; expected {expected}")
    return result,h

def api(path,key=None,body=None,expected=200):
    value,_=request("/api"+path,key,body,expected)
    return json.loads(value)

def main():
    keys=dict(line.split("=",1) for line in Path(".env.demo-keys").read_text(encoding="utf-8").splitlines() if "=" in line)
    alpha,beta,operator=keys["alpha_admin"],keys["beta_admin"],keys["alpha_operator"]
    html,h=request("/")
    assert b"DPDP Shield" in html and "frame-ancestors 'none'" in h["Content-Security-Policy"]
    assert h["X-Content-Type-Options"]=="nosniff" and h["Cache-Control"]=="no-store"
    request("/",expected=421,host="untrusted.example.test")
    request("/api/docs",expected=404)
    health=api("/health")
    assert health["storage"]=="postgres" and health["detector"]=="hybrid" and not health["live_fixture_demo"]
    api("/v1/me",expected=401)
    assert api("/v1/me",alpha)=={"tenant":"alpha","role":"admin"}
    assert api("/v1/me",beta)=={"tenant":"beta","role":"admin"}
    api("/v1/audit",operator,expected=403)
    request("/api/v1/inspect",alpha,expected=413,raw=b'{"text":"'+b'x'*128001+b'"}')
    assert not api("/v1/providers",alpha)["enabled"]
    print("Deployment routing, headers, auth, RBAC, body limit and disabled provider: PASS")
    sid=None;erased=False
    try:
        subject=api("/v1/subjects",alpha,{"purpose":"support_demo","notice_version":"demo-v1",
                   "consent":True,"synthetic_only":True,"retention_days":1},201)
        sid=subject["subject_id"];path="/v1/subjects/"+sid
        api(path,beta,expected=404)
        rec=api(path+"/vault",alpha,{"label":"EMAIL","value":"deployment@example.test","synthetic_only":True},201)["id"]
        result=api(path+"/inspect",alpha,{"text":"Email deployment@example.test"})
        assert "deployment@example.test" not in result["sanitized_text"] and result["counts"]["EMAIL"]==1
        # The existing sync API processes pending metadata for alpha, including
        # any earlier synthetic inspections. It never forwards raw text.
        api("/v1/index/sync",alpha,{})
        receipt=api(path+"/withdraw",alpha,{"confirm_erasure":True})
        erased=receipt["status"]=="erased"
        assert erased and receipt["vault_records_deleted"]==1 and receipt["vector_targets"]==1
        api("/v1/vault/"+rec,alpha,expected=404)
        api(path+"/inspect",alpha,{"text":"Another synthetic message"},409)
        assert api("/v1/audit",alpha)["integrity_verified"]
        print("Deployment consent, tenant separation, linked masking, cross-store erasure and audit: PASS")
    finally:
        if sid and not erased:
            try:api("/v1/subjects/"+sid+"/withdraw",alpha,{"confirm_erasure":True})
            except Exception:print("Synthetic smoke subject cleanup incomplete: use the consent dashboard.")
    print("All deployment smoke checks passed. No external provider calls.")

if __name__=="__main__":
    try:main()
    except Exception as exc:
        # Never include credentials, response payloads, or connection URLs.
        print("Deployment smoke failed:",type(exc).__name__)
        if isinstance(exc,AssertionError) and str(exc):print(str(exc))
        raise SystemExit(1) from None
