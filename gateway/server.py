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
from gateway.trust import Trust
from gateway.managed import Principal
from gateway.wordpress import sites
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
    directory = Path(os.environ["TERMIUS_DATA"]).parent
    user = os.getenv("JFF_TERMIUS_USER")
    managed = Principal(user, os.getenv("JFF_TERMIUS_READERS", "")) if user else None
    adapter = TermiusAdapter(runtime, allowed, Probe.parse(os.getenv("JFF_SSH_PROBE")),
                             Trust(directory) if managed else None)
    grants = grants_for(config)
    chat_commands = os.getenv("JFF_SSH_CHAT_COMMANDS", "false") == "true"
    if chat_commands and (not managed or grants):
        raise ValueError("Chat commands require the managed operator profile only")
    chat_timeout = int(os.getenv("JFF_SSH_TIMEOUT", "25"))
    if not 1 <= chat_timeout <= 120:
        raise ValueError("JFF_SSH_TIMEOUT must be between 1 and 120")
    service = Service(adapter, Path(config["known_hosts"]), directory, grants, managed,
                      sites(os.getenv("JFF_WP_SITES", "")),
                      chat_timeout=chat_timeout, chat_commands=chat_commands)
    mcp = FastMCP("jff-termius", host="127.0.0.1", port=8000,
                  stateless_http=True, max_request_body_size=65536,
                  transport_security=TransportSecuritySettings(
                      enable_dns_rebinding_protection=True,
                      allowed_hosts=["127.0.0.1:8000", "localhost:8000", "termius-gateway:8000"],
                      allowed_origins=["http://127.0.0.1:8000", "http://localhost:8000", "http://termius-gateway:8000"]))

    mcp._mcp_server.version = "1.4.0" if chat_commands else "1.2.0" if managed else "1.1.0" if grants else "1.0.0"
    read = ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                           idempotentHint=True, openWorldHint=True)

    def principal(ctx, read=True):
        return managed.verify(ctx, read=read) if managed else "hub"

    @mcp.tool(annotations=read)
    async def termius_hosts(ctx: Context) -> list[dict]:
        """List explicitly authorized hosts only."""
        try:
            return await to_thread.run_sync(service.hosts, principal(ctx))
        except Exception:
            raise RuntimeError("Inventory unavailable") from None

    @mcp.tool(annotations=read)
    async def ssh_inspect(ctx: Context, host_id: str, operation: str) -> dict:
        """Run uptime, disk, memory, inodes, kernel, cpu_count, clock, load, vmstat, processes, services, containers, identity or os. Legacy probe only permits the first three."""
        try:
            return await to_thread.run_sync(service.inspect, host_id, operation, principal(ctx))
        except Exception:
            raise RuntimeError("Diagnostic unavailable") from None

    if managed:
        @mcp.tool(annotations=read)
        async def termius_inventory(ctx: Context, query: str = "") -> dict:
            """Search Termius by label, ID or hostname. Empty query lists all. Only pinned hosts support SSH."""
            try:
                return await to_thread.run_sync(service.inventory, principal(ctx), query)
            except Exception as exc:
                print("Inventory unavailable", type(exc).__name__, flush=True)
                raise RuntimeError("Inventory unavailable") from None

        @mcp.tool(annotations=read)
        async def wp_plugin_list(ctx: Context, host_id: str, site: str) -> dict:
            """List WordPress plugins via WP-CLI for a configured domain, e.g. example.com. No updates."""
            try:
                return await to_thread.run_sync(service.wordpress, principal(ctx), host_id, site)
            except Exception:
                raise RuntimeError("Check authorized host, site, WordPress path and SSH trust") from None

    if chat_commands:
        @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True,
                                             idempotentHint=False, openWorldHint=True))
        async def ssh_execute(ctx: Context, host_id: str, command: str) -> dict:
            """Execute an exact SSH command after the user confirms it in chat. Returns bounded stdout, stderr and status. Never include secrets. No automatic retries."""
            try:
                return await to_thread.run_sync(service.chat_execute, principal(ctx, read=False), host_id, command)
            except Exception:
                raise RuntimeError("SSH command unavailable or uncertain; do not retry automatically") from None

        @mcp.tool(annotations=read)
        async def sftp_list(ctx: Context, host_id: str, path: str = ".") -> dict:
            """List up to 100 remote directory entries. Authenticated operator only. No symlink traversal."""
            try:
                return await to_thread.run_sync(service.sftp, principal(ctx, read=False), host_id, "list", path)
            except Exception:
                raise RuntimeError("SFTP listing unavailable") from None

        @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True,
                                             idempotentHint=False, openWorldHint=True))
        async def sftp_read(ctx: Context, host_id: str, path: str, encoding: str = "utf8") -> dict:
            """Download a regular file up to 32 KiB after chat confirmation. utf8 or base64. Never retrieve secrets."""
            try:
                return await to_thread.run_sync(service.sftp, principal(ctx, read=False), host_id, "read", path, "", encoding)
            except Exception:
                raise RuntimeError("SFTP download unavailable; check path, encoding and size") from None

        @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True,
                                             idempotentHint=False, openWorldHint=True))
        async def sftp_write(ctx: Context, host_id: str, path: str, content: str, encoding: str = "utf8", overwrite: bool = False) -> dict:
            """Upload up to 32 KiB after chat confirmation. utf8 or base64. Existing file requires overwrite=true. No automatic retries."""
            try:
                return await to_thread.run_sync(service.sftp, principal(ctx, read=False), host_id, "write", path, content, encoding, overwrite)
            except Exception:
                raise RuntimeError("SFTP upload failed or uncertain; inspect destination before retry") from None

    elif grants or managed:
        async def reviewed(ctx, host_id, command, token):
            try:
                actor = principal(ctx, read=False) if managed else ctx.request_context.request.scope["jff_actor"]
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

