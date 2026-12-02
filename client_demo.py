"""STEP 5 - A programmatic MCP client (this answers "which client did you use?").

WHY: In enterprise agents the MCP client lives INSIDE your own application code,
not in a desktop app. This uses the official MCP Python SDK client:
  streamablehttp_client  -> the transport (HTTP to the gateway)
  ClientSession          -> the MCP client: initialize, list, call

Flow:  get OAuth token (as a user) -> connect to GATEWAY -> initialize (capability negotiation)
       -> tools/list (filtered by your role) -> resources/read -> tools/call

Run:  python client_demo.py --user asha.analyst      (read-only analyst)
      python client_demo.py --user ravi.supervisor   (can write case notes)
      python client_demo.py --user ian.intern        (no scopes -> sees nothing)
      python client_demo.py --no-token               (shows 401 Unauthorized)
"""
import argparse
import asyncio
import json

import httpx
from mcp import ClientSession
from mcp.shared.exceptions import McpError
from mcp.client.streamable_http import streamablehttp_client

from settings import AUTH_URL, GATEWAY_URL


def get_token(user: str) -> str:
    r = httpx.post(f"{AUTH_URL}/token", data={"username": user, "password": "demo",
                                              "client_id": "client-demo"})
    r.raise_for_status()
    return r.json()["access_token"]


async def call(session, label, tool, args):
    """Call one tool; a denial is printed instead of crashing the demo."""
    try:
        show(label, await session.call_tool(tool, args))
    except McpError as e:
        print(f"\n--- {label} ---\nDENIED BY GATEWAY: {e.error.message}")


def show(label, result):
    print(f"\n--- {label} ---")
    if getattr(result, "isError", False):
        print("ERROR:", result.content[0].text if result.content else result)
        return
    for item in result.content:
        text = getattr(item, "text", None)
        print(text if text is not None else item)


async def main(user: str | None):
    headers = {"Authorization": f"Bearer {get_token(user)}"} if user else {}
    print(f"Connecting to {GATEWAY_URL}/mcp as {user or 'NO TOKEN'}")
    async with streamablehttp_client(f"{GATEWAY_URL}/mcp", headers=headers) as (read, write, _):
        async with ClientSession(read, write) as session:
            init = await session.initialize()   # capability negotiation
            print("Server:", init.serverInfo.name, "| protocol:", init.protocolVersion)

            tools = await session.list_tools()
            print("Tools you can see:", [t.name for t in tools.tools])

            policy = await session.read_resource("policy://kyc/address-proof")
            print("\nPolicy resource:", policy.contents[0].text[:90], "...")

            await call(session, "get_customer_profile(C1002)", "get_customer_profile", {"customer_id": "C1002"})
            await call(session, "list_kyc_documents(K2002)", "list_kyc_documents", {"case_id": "K2002"})
            await call(session, "screen_sanctions('Viktor Petrov')", "screen_sanctions", {"full_name": "Viktor Petrov"})
            await call(session, "check_document_expiry(K2001)", "check_document_expiry", {"case_id": "K2001"})
            await call(session, "create_case_note(K2002)  [WRITE]", "create_case_note",
                       {"case_id": "K2002", "note": "Sanctions match - escalate to Compliance."})


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--user", default="asha.analyst")
    p.add_argument("--no-token", action="store_true")
    a = p.parse_args()
    try:
        asyncio.run(main(None if a.no_token else a.user))
    except Exception as e:
        text = repr(e)
        if "401" in text:
            print("\nREFUSED: 401 Unauthorized - no valid OAuth token.")
        elif "403" in text:
            print("\nREFUSED: 403 Forbidden - token is valid but lacks the minimum scope (kyc.read).")
        else:
            print("\nERROR:", text[:300])
