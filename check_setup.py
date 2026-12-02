"""STEP 0 - Check whether this laptop can run the lab (company laptops often block things).

Run:  python check_setup.py
"""
import importlib
import socket
import sys

ok = True
print(f"Python {sys.version.split()[0]}", "OK" if sys.version_info >= (3, 10) else "-> need 3.10+")
ok &= sys.version_info >= (3, 10)

for pkg in ["mcp", "fastapi", "uvicorn", "httpx", "jwt", "cryptography"]:
    try:
        importlib.import_module(pkg)
        print(f"package {pkg:13} OK")
    except ImportError:
        ok = False
        print(f"package {pkg:13} MISSING -> pip install -r requirements.txt")

for name, port in [("bank API", 8001), ("MCP server", 8002), ("gateway", 8080), ("auth server", 9000)]:
    with socket.socket() as s:
        free = s.connect_ex(("127.0.0.1", port)) != 0
    print(f"port {port} ({name:11}) {'free' if free else 'IN USE -> stop that program or change the port in settings.py'}")
    ok &= free

print("\nREADY - run: python start_all.py" if ok else "\nFix the items above first.")
