"""Authenticated private-network entrypoint; never publish plain HTTP."""
import os
import uvicorn
from gateway.http_auth import BearerGate
from gateway.server import build, load_config
from gateway.identity import grants_for

def main():
    token = os.environ["JFF_MCP_TOKEN"]
    config = load_config()
    app = BearerGate(build(config).streamable_http_app(), token, grants_for(config))
    uvicorn.run(app, host="0.0.0.0", port=8000, access_log=False,
                proxy_headers=False)

if __name__ == "__main__":
    main()
