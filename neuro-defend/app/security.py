import hashlib, hmac, os, secrets
from datetime import datetime, timezone
from fastapi import Request, HTTPException

SECRET = os.getenv("APP_SECRET", "development-only-change-me")

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return "scrypt$" + salt.hex() + "$" + digest.hex()

def verify_password(password: str, stored: str) -> bool:
    try:
        algo, salt_hex, digest_hex = stored.split("$")
        if algo != "scrypt": return False
        digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1)
        return hmac.compare_digest(digest.hex(), digest_hex)
    except Exception: return False

def canonical_hash(payload: dict) -> str:
    import json
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

def audit_hash(actor: str, action: str, target: str, details: dict, previous: str = "") -> str:
    return canonical_hash({"actor":actor,"action":action,"target":target,"details":details,"previous":previous})

def current_user(request: Request):
    user = request.session.get("user")
    if not user: raise HTTPException(401, "Authentication required")
    return user

def require_role(*roles):
    def dependency(request: Request):
        user = current_user(request)
        if user.get("role") not in roles: raise HTTPException(403, "Insufficient role")
        return user
    return dependency
