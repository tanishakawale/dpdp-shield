"""Container-only ASGI entry point. The original Windows dev server is unchanged."""
import os

def validate_environment(env):
    if env.get("DPDP_STORAGE")!="postgres" or env.get("DPDP_DETECTOR")!="hybrid":
        raise ValueError("Deployment requires persistent storage and hybrid detection")
    if env.get("DPDP_ALLOW_PROVIDER_DEMO","false").lower()!="false":
        raise ValueError("External provider demos are disabled in the container profile")
    for key in ("DPDP_DATABASE_URL","DPDP_QDRANT_URL","DPDP_QDRANT_KEY",
                "DPDP_API_KEYS","DPDP_AUDIT_KEY","DPDP_VAULT_KEY"):
        if not env.get(key):
            raise ValueError("Deployment configuration incomplete")

validate_environment(os.environ)
from .main import app as core
from .deploy_security import DeploymentGuard
app=DeploymentGuard(core)
