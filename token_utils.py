"""Shared token validation used by BOTH the gateway and the MCP server.

WHY validate in two places? Defence in depth. The gateway is the front door, but if
someone reaches the MCP server directly (misconfigured network, insider), the server
must still refuse calls without a valid token. Banks expect zero-trust like this.

Checks performed on every token:
  1. signature  -> really issued by our identity provider (public key from JWKS)
  2. issuer     -> from the IdP we trust
  3. audience   -> issued for THIS API, not stolen from another app
  4. expiry     -> not expired
"""
import jwt

from settings import AUTH_URL, TOKEN_AUDIENCE, TOKEN_ISSUER

_jwks_client = jwt.PyJWKClient(f"{AUTH_URL}/.well-known/jwks.json", cache_keys=True)


class InvalidToken(Exception):
    pass


def validate_token(token: str) -> dict:
    """Return the token's claims if valid, otherwise raise InvalidToken."""
    try:
        signing_key = _jwks_client.get_signing_key_from_jwt(token)
        return jwt.decode(token, signing_key.key, algorithms=["RS256"],
                          audience=TOKEN_AUDIENCE, issuer=TOKEN_ISSUER)
    except Exception as exc:  # expired, wrong signature, wrong audience, malformed...
        raise InvalidToken(str(exc)) from exc


def scopes_of(claims: dict) -> set[str]:
    return set(claims.get("scope", "").split())
