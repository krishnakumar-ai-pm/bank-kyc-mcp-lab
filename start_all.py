"""Start all four services in one terminal (works on Windows, Mac, Linux).

Order matters: bank API -> auth server -> MCP server -> gateway.
Press Ctrl+C to stop everything.
"""
import subprocess
import sys
import time

SERVICES = [
    ("Mock bank API      :8001", ["bank_api.py"]),
    ("Auth server        :9000", ["auth_server.py"]),
    ("KYC MCP server     :8002", ["kyc_mcp_server.py"]),
    ("MCP gateway        :8080", ["mcp_gateway.py"]),
]

procs = []
try:
    for name, args in SERVICES:
        procs.append(subprocess.Popen([sys.executable, *args]))
        print(f"started {name}")
        time.sleep(2)  # give each service time to come up before the next depends on it
    print("\nAll services running. In a NEW terminal run:  python client_demo.py --user asha.analyst")
    print("Press Ctrl+C here to stop.")
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    pass
finally:
    for p in procs:
        p.terminate()
    print("stopped")
