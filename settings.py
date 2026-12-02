"""Central settings for the lab.

WHY: in production every service reads its URLs, secrets and policies from
configuration (env vars / a vault), never hard-coded inside business logic.
Keeping them in one place mirrors that habit and makes the lab easy to change.
"""
import os
from pathlib import Path

# Load a local .env file if present (simple parser, no extra dependency).
_env = Path(__file__).parent / ".env"
if _env.exists():
    for line in _env.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip())

# --- Service addresses (all local, all on your own machine) ---
BANK_API_URL = os.getenv("BANK_API_URL", "http://127.0.0.1:8001")   # mock core banking
AUTH_URL = os.getenv("AUTH_URL", "http://127.0.0.1:9000")           # mock identity provider
MCP_SERVER_URL = os.getenv("MCP_SERVER_URL", "http://127.0.0.1:8002")  # KYC MCP server
GATEWAY_URL = os.getenv("GATEWAY_URL", "http://127.0.0.1:8080")     # MCP gateway (agents call this)

# --- Secrets (demo values; in production these live in a vault) ---
BANK_API_KEY = os.getenv("BANK_API_KEY", "dev-internal-key-change-me")

# --- OAuth token settings ---
TOKEN_ISSUER = AUTH_URL
TOKEN_AUDIENCE = os.getenv("TOKEN_AUDIENCE", "bank-kyc-mcp")  # who the token is meant for
TOKEN_TTL_SECONDS = 15 * 60                                    # short-lived tokens

# --- Tool policy: which scope each tool needs (used by gateway AND server) ---
# WHY: an explicit allow-list. A tool that is not listed here is blocked by the gateway.
TOOL_SCOPES = {
    "get_customer_profile": "kyc.read",
    "list_kyc_documents": "kyc.read",
    "screen_sanctions": "kyc.read",
   "check_document_expiry": "kyc.read",
    "create_case_note": "case.write",   # write action -> stronger scope
}
WRITE_TOOLS = {"create_case_note"}       # write tools need human approval in the agent

# --- Gateway limits ---
RATE_LIMIT_PER_MINUTE = int(os.getenv("RATE_LIMIT_PER_MINUTE", "30"))
