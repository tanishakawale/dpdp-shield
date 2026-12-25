"""Wait for both storage services before importing the main ASGI application."""
import os
import sys
import time
from .deploy_health import dependencies_ready

def main():
    for _ in range(30):
        if dependencies_ready():break
        time.sleep(2)
    else:
        raise SystemExit("Storage unavailable; container startup aborted.")
    os.execv(sys.executable,[sys.executable,"-m","uvicorn","shield.deploy_app:app",
                "--host","0.0.0.0","--port","8000","--workers","1","--no-access-log",
                "--no-proxy-headers","--timeout-keep-alive","5","--limit-concurrency","32"])
if __name__=="__main__":
    main()
