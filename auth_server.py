"""STEP 3 - Mini authorization server (stands in for Okta / Microsoft Entra ID / Keycloak).

WHY: MCP's authorization model is OAuth 2.1. The MCP server is a *resource server*:
it never handles passwords, it only checks signed access tokens issued by a separate
*authorization server* (the bank's identity provider). This file plays that identity
provider so you can learn token issuing and validation without installing anything.

What it publishes (same shapes a real IdP publishes):
  /.well-known/oauth-authorization-server  -> metadata (where the endpoints are)
  /.well-known/jwks.json                   -> public keys to verify token signatures
  /token                                   -> issues short-lived JWT access tokens

HONEST NOTE: to keep the lab simple, /token accepts a demo username + password.
That "password grant" is NOT allowed in OAuth 2.1 production. A real MCP client uses
the Authorization Code flow with PKCE (browser login + consent). Step 3b in the guide
shows how to swap this file for a real IdP; nothing else in the lab changes.

Run:  python auth_server.py   ->  http://127.0.0.1:9000/.well-known/jwks.json
"""
import json
import time
import uuid
from pathlib import Path

import jwt
import uvicorn
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Form, HTTPException
from jwt.algorithms import RSAAlgorithm

from settings import AUTH_URL, TOKEN_AUDIENCE, TOKEN_ISSUER, TOKEN_TTL_SECONDS

KEY_FILE = Path(__file__).parent / "keys" / "signing_key.pem"
KEY_ID = "lab-key-1"

# Fictional users and the scopes (permissions) their role gets.
# WHY scopes: least privilege. An analyst can read; only a supervisor can write.
USERS = {
    "asha.analyst":    {"password": "demo", "role": "kyc_analyst",    "scopes": ["kyc.read"]},
    "ravi.supervisor": {"password": "demo", "role": "kyc_supervisor", "scopes": ["kyc.read", "case.write"]},
    "ian.intern":      {"password": "demo", "role": "intern",         "scopes": []},
}


def load_or_create_key():
    """Create an RSA signing key once and reuse it. Real IdPs rotate keys regularly."""
    KEY_FILE.parent.mkdir(exist_ok=True)
    if KEY_FILE.exists():
        return serialization.load_pem_private_key(KEY_FILE.read_bytes(), password=None)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    KEY_FILE.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return key


PRIVATE_KEY = load_or_create_key()
app = FastAPI(title="Mini Authorization Server (lab only)")


@app.get("/.well-known/oauth-authorization-server")
def metadata():
    return {
        "issuer": TOKEN_ISSUER,
        "token_endpoint": f"{AUTH_URL}/token",
        "jwks_uri": f"{AUTH_URL}/.well-known/jwks.json",
        "scopes_supported": ["kyc.read", "case.write"],
        "grant_types_supported": ["password (lab only)", "authorization_code (production)"],
        "code_challenge_methods_supported": ["S256"],
    }


@app.get("/.well-known/jwks.json")
def jwks():
    """Public key only. Anyone may download it to VERIFY tokens; nobody can SIGN with it."""
    public_jwk = json.loads(RSAAlgorithm.to_jwk(PRIVATE_KEY.public_key()))
    public_jwk.update({"kid": KEY_ID, "use": "sig", "alg": "RS256"})
    return {"keys": [public_jwk]}


@app.post("/token")
def token(username: str = Form(...), password: str = Form(...), client_id: str = Form("lab-client")):
    user = USERS.get(username)
    if not user or user["password"] != password:
        raise HTTPException(401, "invalid_grant")
    now = int(time.time())
    claims = {
        "iss": TOKEN_ISSUER,             # who issued it
        "sub": username,                 # who the user is
        "aud": TOKEN_AUDIENCE,           # which API it is meant for (prevents token reuse elsewhere)
        "scope": " ".join(user["scopes"]),
        "role": user["role"],
        "client_id": client_id,          # which app requested it
        "iat": now, "exp": now + TOKEN_TTL_SECONDS,  # short-lived
        "jti": str(uuid.uuid4()),        # unique id, useful for audit / revocation
    }
    access_token = jwt.encode(claims, PRIVATE_KEY, algorithm="RS256", headers={"kid": KEY_ID})
    return {"access_token": access_token, "token_type": "Bearer",
            "expires_in": TOKEN_TTL_SECONDS, "scope": claims["scope"]}


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=9000)
