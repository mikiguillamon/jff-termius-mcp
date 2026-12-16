"""Authenticated private-network entrypoint; never publish plain HTTP."""
import os
import uvicorn
from gateway.http_auth import BearerGate
from gateway.server import build

def main():
    token = os.environ["JFF_MCP_TOKEN"]
    app = BearerGate(build().streamable_http_app(), token)
    uvicorn.run(app, host="0.0.0.0", port=8000, access_log=False,
                proxy_headers=False)

if __name__ == "__main__":
    main()
