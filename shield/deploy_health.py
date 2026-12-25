"""Readiness check used inside the backend container; never prints secrets."""
import json
import os
from urllib.request import build_opener, ProxyHandler, Request

def dependencies_ready():
    try:
        import psycopg
        with psycopg.connect(os.environ["DPDP_DATABASE_URL"],connect_timeout=3,options="-c statement_timeout=3000") as conn:
            if conn.execute("SELECT current_user").fetchone()[0]!="shield_app":return False
        opener=build_opener(ProxyHandler({}))
        request=Request(os.environ["DPDP_QDRANT_URL"].rstrip("/")+"/collections",
                        headers={"api-key":os.environ["DPDP_QDRANT_KEY"]})
        with opener.open(request,timeout=3) as response:
            return json.load(response).get("status")=="ok"
    except Exception:
        return False

def main():
    try:
        with build_opener(ProxyHandler({})).open("http://127.0.0.1:8000/health",timeout=3) as response:
            data=json.load(response)
        if not (data["status"]=="ok" and data["configured"] and data["storage"]=="postgres"
                and data["detector"]=="hybrid" and not data["live_fixture_demo"]):
            return 1
        return 0 if dependencies_ready() else 1
    except Exception:
        return 1

if __name__=="__main__":
    raise SystemExit(main())
