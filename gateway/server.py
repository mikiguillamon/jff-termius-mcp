"""Private Termius gateway. Use gateway.remote for authenticated ingress."""
import json
import os
from pathlib import Path
from mcp.server.fastmcp import FastMCP, Context
from gateway.identity import grants_for
from anyio import to_thread
from mcp.server.transport_security import TransportSecuritySettings
from termius.runtime import Runtime
from termius.core.api import API
from mcp.types import ToolAnnotations
from gateway.probe import Probe
from gateway.hosts import Endpoint
from gateway.termius_adapter import TermiusAdapter
from gateway.service import Service

def load_config():
    return json.loads(Path(os.environ["JFF_CONFIG"]).read_text())


def build(config=None):
    config = load_config() if config is None else config
    allowed = frozenset(Endpoint(**row) for row in config["allowed_hosts"])
    API.timeout = (5, 15)
    runtime = Runtime(os.environ["TERMIUS_DATA"])
    adapter = TermiusAdapter(runtime, allowed, Probe.parse(os.getenv("JFF_SSH_PROBE")))
    grants = grants_for(config)
    service = Service(adapter, Path(config["known_hosts"]), Path(os.environ["TERMIUS_DATA"]).parent, grants)
    mcp = FastMCP("jff-termius", host="127.0.0.1", port=8000,
                  stateless_http=True, max_request_body_size=65536,
                  transport_security=TransportSecuritySettings(
                      enable_dns_rebinding_protection=True,
                      allowed_hosts=["127.0.0.1:8000", "localhost:8000", "termius-gateway:8000"],
                      allowed_origins=["http://127.0.0.1:8000", "http://localhost:8000", "http://termius-gateway:8000"]))

    mcp._mcp_server.version = "1.1.0" if grants else "1.0.0"
    read = ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                           idempotentHint=True, openWorldHint=True)

    @mcp.tool(annotations=read)
    async def termius_hosts() -> list[dict]:
        """List explicitly authorized hosts only."""
        try:
            return await to_thread.run_sync(service.hosts)
        except Exception:
            raise RuntimeError("Inventory unavailable") from None

    @mcp.tool(annotations=read)
    async def ssh_inspect(host_id: str, operation: str) -> dict:
        """Run uptime, disk, memory, inodes, kernel, cpu_count, clock, load or vmstat. Probe only permits the first three."""
        try:
            return await to_thread.run_sync(service.inspect, host_id, operation)
        except Exception:
            raise RuntimeError("Diagnostic unavailable") from None

    if grants:
        async def reviewed(ctx, host_id, command, token):
            try:
                actor = ctx.request_context.request.scope["jff_actor"]
                return await to_thread.run_sync(service.reviewed, actor, host_id, command, token)
            except Exception:
                raise RuntimeError("Command unavailable or approval invalid") from None

        @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False,
                                             idempotentHint=False, openWorldHint=False))
        async def ssh_request(ctx: Context, host_id: str, command: str) -> dict:
            """Request local human review. Never include secrets. Does not execute SSH."""
            return await reviewed(ctx, host_id, command, None)

        @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True,
                                             idempotentHint=False, openWorldHint=True))
        async def ssh_execute(ctx: Context, host_id: str, command: str, request_id: str) -> dict:
            """Run once after local approval of this exact command. Returns status only."""
            return await reviewed(ctx, host_id, command, request_id)

    return mcp

if __name__ == "__main__":
    build().run(transport="streamable-http")
