"""Interactive local setup. Keys are never printed or passed on the command line."""
from pathlib import Path
from getpass import getpass
import argparse
from .providers import ProviderConfig

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("provider",choices=["openai","gemini"])
    args=parser.parse_args()
    p=Path(".env")
    if not p.is_file():raise SystemExit("Run shield.local_setup first.")
    default={"openai":"gpt-5.4-mini","gemini":"gemini-helium"}[args.provider]
    model=input(f"Model ID [{default}]: ").strip() or default
    key=getpass("Provider API key (hidden): ").strip()
    if "\n" in key or "\r" in key or any(c.isspace() for c in key):raise SystemExit("Invalid key")
    ProviderConfig(args.provider,model,key)
    prefix="DPDP_"+args.provider.upper()
    new={prefix+"_MODEL":model,prefix+"_KEY":key,"DPDP_ALLOW_PROVIDER_DEMO":"true"}
    lines=[line for line in p.read_text(encoding="utf-8").splitlines() if line.partition("=")[0] not in new]
    lines.extend(f"{k}={v}" for k,v in new.items())
    p.write_text("\n".join(lines)+"\n",encoding="utf-8")
    print("Provider configured locally. Restart backend; do not share .env.")
if __name__=="__main__":main()
