"""Smoke test: proves the security controls work end to end.

Start the services first (python start_all.py), then run:
    python tests/smoke_test.py
Exit code 0 = all checks passed (used by GitHub Actions CI).
"""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from mcp.shared.exceptions import McpError

from settings import AUTH_URL, GATEWAY_URL, MCP_SERVER_URL

results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail and not ok else ""))


def token(user):
    r = httpx.post(f"{AUTH_URL}/token", data={"username": user, "password": "demo"})
    r.raise_for_status()
    return r.json()["access_token"]


async def session_for(user):
    headers = {"Authorization": f"Bearer {token(user)}"} if user else {}
    return streamablehttp_client(f"{GATEWAY_URL}/mcp", headers=headers)


async def run_as(user, fn):
    async with await session_for(user) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()
            return await fn(s)


async def main():
    # 1. No token -> 401 at the gateway
    r = httpx.post(f"{GATEWAY_URL}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    check("Gateway rejects requests without a token (401)", r.status_code == 401, r.status_code)

    # 2. Direct call to the MCP server without a token -> 401 (zero trust)
    r = httpx.post(f"{MCP_SERVER_URL}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                   headers={"accept": "application/json, text/event-stream"})
    check("MCP server rejects direct calls without a token (401)", r.status_code == 401, r.status_code)

    # 3. Intern (no scopes) -> 403
    try:
        await run_as("ian.intern", lambda s: s.list_tools())
        check("User without kyc.read scope is refused (403)", False, "connected")
    except Exception as e:
        check("User without kyc.read scope is refused (403)", "403" in repr(e), repr(e)[:120])

    # 4. Analyst sees 3 tools, write is denied, PII masked, injection flagged
    async def analyst(s):
        tools = [t.name for t in (await s.list_tools()).tools]
        check("Analyst sees only the 4 read tools", sorted(tools) == sorted(
            ["get_customer_profile", "list_kyc_documents", "screen_sanctions", "check_document_expiry"]), tools)
        prof = (await s.call_tool("get_customer_profile", {"customer_id": "C1002"})).content[0].text
        check("Account number is masked before reaching the AI", "50100987654321" not in prof
              and "XXXXXXXXXX4321" in prof)
        docs = (await s.call_tool("list_kyc_documents", {"case_id": "K2002"})).content[0].text
        check("Prompt injection in document is flagged by gateway", "GATEWAY WARNING" in docs)
        try:
            await s.call_tool("create_case_note", {"case_id": "K2002", "note": "test"})
            check("Analyst cannot call write tool", False, "write succeeded")
        except McpError as e:
            check("Analyst cannot call write tool", "case.write" in e.error.message)
    await run_as("asha.analyst", analyst)

    # 5. Supervisor can write
    async def supervisor(s):
        res = await s.call_tool("create_case_note", {"case_id": "K2002", "note": "Smoke test note"})
        check("Supervisor can write a case note", not res.isError and "Smoke test note" in res.content[0].text)
    await run_as("ravi.supervisor", supervisor)

    # 6. Audit log exists
    log = Path(__file__).resolve().parents[1] / "logs" / "audit_gateway.jsonl"
    check("Gateway audit log is written", log.exists() and log.stat().st_size > 0)

    print(f"\n{sum(results)}/{len(results)} checks passed")
    sys.exit(0 if all(results) else 1)


asyncio.run(main())
