# Bank KYC MCP Lab — a production-style MCP reference setup

![Smoke test](https://github.com/<your-github-username>/bank-kyc-mcp-lab/actions/workflows/smoke-test.yml/badge.svg)

A working model of how a retail bank could let AI agents use internal systems safely through the **Model Context Protocol (MCP)**: a remote MCP server, OAuth 2.1-style access tokens, an MCP gateway with tool-level authorisation, a programmatic MCP client, and a LangChain agent with human-in-the-loop approval. All data is **fictional**.

## What this demonstrates

| Capability | Where |
|---|---|
| Remote MCP server (Streamable HTTP) exposing tools, a resource and a prompt | `kyc_mcp_server.py` |
| OAuth 2.1 resource-server pattern: JWT validation (signature, issuer, audience, expiry) + per-tool scopes | `auth_server.py`, `token_utils.py` |
| MCP gateway: authentication, tool allow-list, `tools/list` filtering by role, rate limiting, prompt-injection flagging, PII masking, central audit | `mcp_gateway.py` |
| Zero trust: the server re-checks tokens even behind the gateway | smoke test check 2 |
| Programmatic MCP client (official Python SDK) | `client_demo.py` |
| LangChain agent via `langchain-mcp-adapters`, human approval before write tools | `agent_demo.py` |
| Automated security checks in CI (GitHub Actions) | `tests/smoke_test.py` |

![Architecture](docs/architecture.png)

## Architecture (text)

```
 KYC analyst / supervisor
        │
        ▼
 Agent app (agent_demo.py / client_demo.py)  ── holds the MCP CLIENT
        │  ① gets a short-lived JWT access token
        ├────────────────────────────────►  Auth server :9000  (stands in for Okta / Entra ID / Keycloak)
        │  ② MCP over HTTPS (Streamable HTTP) + "Authorization: Bearer <token>"
        ▼
 MCP Gateway :8080   authN · tool allow-list · scope check · tools/list filtering
        │            rate limit · prompt-injection flag · PII mask · audit log
        ▼
 KYC MCP server :8002  tools · resource · prompt · token re-check · input validation
        │              PII masking · audit log · holds the bank API key
        ▼
 Mock core banking API :8001  (fictional customers, KYC cases, documents, sanctions list)
```

## Quick start

```bash
copy .env.example .env           # Windows   (Mac/Linux: cp .env.example .env)
python -m venv .venv
.venv\Scripts\activate            # Windows   (Mac/Linux: source .venv/bin/activate)
pip install -r requirements.txt
python check_setup.py             # Step 0: is this laptop ready?
python start_all.py               # starts all 4 services; leave this terminal open
```

In a second terminal (activate the venv again):

```bash
python client_demo.py --user asha.analyst      # analyst: can read, write is DENIED
python client_demo.py --user ravi.supervisor   # supervisor: can also write a case note
python client_demo.py --user ian.intern        # no scopes: 403 Forbidden
python client_demo.py --no-token               # no token: 401 Unauthorized
python agent_demo.py --user asha.analyst --list-tools   # agent tool loading (no API key)
```

With an LLM API key (`ANTHROPIC_API_KEY` or `OPENAI_API_KEY`):

```bash
python agent_demo.py --user ravi.supervisor --case K2002 --customer C1002
```

Audit logs appear in `logs/`.

### Run the automated checks

With the services running:

```bash
python tests/smoke_test.py      # 9 security checks: 401/403, scopes, masking, injection flag, audit
```

The same test runs automatically on every push via GitHub Actions (`.github/workflows/smoke-test.yml`).

## Files

| File | Step | Plays the role of |
|---|---|---|
| `check_setup.py` | 0 | Laptop readiness check |
| `bank_api.py` | 1 | Core banking / KYC / screening systems (fictional) |
| `kyc_mcp_server.py` | 2 | The KYC MCP server (remote, Streamable HTTP) |
| `auth_server.py`, `token_utils.py` | 3 | Identity provider + token validation |
| `mcp_gateway.py` | 4 | MCP gateway |
| `client_demo.py` | 5 | Programmatic MCP client (official Python SDK) |
| `agent_demo.py` | 6 | LangChain agent with human-in-the-loop |
| `pii.py` | – | PII masking + prompt-injection detection |
| `settings.py` | – | URLs, secrets, tool → scope policy (reads `.env`) |
| `tests/smoke_test.py` | – | Automated security checks (also run in CI) |

## Demo users (password `demo`)

| User | Role | Scopes |
|---|---|---|
| asha.analyst | KYC analyst | kyc.read |
| ravi.supervisor | KYC supervisor | kyc.read, case.write |
| ian.intern | Intern | (none) |

## Lab shortcuts vs production

| Lab | Production |
|---|---|
| `auth_server.py` issues tokens from a username/password form | Real IdP (Entra ID, Okta, Keycloak) with Authorization Code + PKCE login |
| Plain HTTP on localhost | HTTPS/TLS everywhere, private network |
| Gateway forwards the user's token to the server | Token exchange / on-behalf-of so each hop gets a token meant for it |
| Secrets in `settings.py` / env vars | Vault (HashiCorp, Azure Key Vault, AWS Secrets Manager) |
| Logs to local JSON files | Central SIEM / log platform, retained per bank policy |
| Single instance of each service | Containers on Kubernetes, multiple replicas, health checks |
| Regex-based injection and PII checks | Dedicated DLP and guardrail services |

Uses MCP Python SDK v1 (`mcp<2`). SDK v2 renamed `FastMCP` to `MCPServer`.

## Author

Built by Krishna Kumar as a hands-on reference for delivering enterprise MCP and agentic AI in regulated industries. Feedback welcome via issues.
