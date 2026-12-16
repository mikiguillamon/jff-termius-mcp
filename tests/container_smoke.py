"""Run inside the built image with no network or real credentials."""
import asyncio
import json
import os
import tempfile
from pathlib import Path
from gateway.server import build

async def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        config = root / "config.json"
        config.write_text(json.dumps({"allowed_hosts": [], "known_hosts": str(root/"known_hosts")}))
        os.environ["JFF_CONFIG"] = str(config)
        os.environ["TERMIUS_DATA"] = str(root/"termius")
        server = build()
        tools = await server.list_tools()
        assert {tool.name for tool in tools} == {"termius_hosts", "ssh_inspect"}
        try:
            await server.call_tool("ssh_inspect", {"host_id":"unknown","operation":"rm"})
        except Exception:
            pass
        else:
            raise AssertionError("Unexpected successful unauthorized command")
asyncio.run(main())
