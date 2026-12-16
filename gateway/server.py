"""Private Termius gateway. Use gateway.remote for authenticated ingress."""
import json
import os
from pathlib import Path
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from termius.runtime import Runtime
from mcp.types import ToolAnnotations
from gateway.probe import Probe
from gateway.hosts import Endpoint
from gateway.termius_adapter import TermiusAdapter
from gateway.service import Service

def build():
    config = json.loads(Path(os.environ["JFF_CONFIG"]).read_text())
    allowed = frozenset(Endpoint(**row) for row in config["allowed_hosts"])
    runtime = Runtime(os.environ["TERMIUS_DATA"])
    adapter = TermiusAdapter(runtime, allowed, Probe.parse(os.getenv("JFF_SSH_PROBE")))
    service = Service(adapter, Path(config["known_hosts"]))
    mcp = FastMCP("jff-termius", host="127.0.0.1", port=8000,
                  transport_security=TransportSecuritySettings(
                      enable_dns_rebinding_protection=True,
                      allowed_hosts=["127.0.0.1:8000", "localhost:8000", "termius-gateway:8000"],
                      allowed_origins=["http://127.0.0.1:8000", "http://localhost:8000", "http://termius-gateway:8000"]))

    mcp._mcp_server.version = "1.0.0"
    read = ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                           idempotentHint=True, openWorldHint=True)

    @mcp.tool(annotations=read)
    def termius_hosts() -> list[dict]:
        """List explicitly authorized hosts only."""
        try:
            return adapter.hosts()
        except Exception:
            raise RuntimeError("Inventory unavailable") from None

    @mcp.tool(annotations=read)
    def ssh_inspect(host_id: str, operation: str) -> dict:
        """Run uptime, disk or memory diagnostics on an authorized host."""
        try:
            return service.inspect(host_id, operation)
        except Exception:
            raise RuntimeError("Diagnostic unavailable") from None

    return mcp

if __name__ == "__main__":
    build().run(transport="streamable-http")
