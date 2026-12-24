"""Load locally generated values without printing them."""
import os
from pathlib import Path
import uvicorn

def main():
    for line in Path(".env").read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"): continue
        k,sep,v=line.partition("=")
        if not sep or not k.startswith("DPDP_"): raise ValueError("Invalid local configuration")
        os.environ[k]=v
    uvicorn.run("shield.main:app",host="127.0.0.1",port=8000)
if __name__=="__main__":
    main()
