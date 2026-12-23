"""Export the reviewed public MCP contract without a vault."""
import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch
from gateway.server import build


async def contract(operators=False, managed=False, chat=False):
    with tempfile.TemporaryDirectory() as tmp, patch("gateway.server.Runtime"), patch.dict(
        os.environ, JFF_CONFIG=tmp+"/config", TERMIUS_DATA=tmp, JFF_SSH_PROBE="", JFF_TERMIUS_USER="demo" if managed or chat else "", JFF_SSH_CHAT_COMMANDS="true" if chat else "false"
    ):
        Path(tmp+"/config").write_text('{"allowed_hosts":[],"known_hosts":"unused"}')
        if operators:
            config = {"allowed_hosts": [], "known_hosts": "unused",
                      "operators":{"demo":{"sha256":"0"*64, "hosts":[]}}}
            server = build(config)
        else:
            server = build()
        info = server._mcp_server.create_initialization_options().server_name
        version = server._mcp_server.create_initialization_options().server_version
        return {"serverInfo": {"name": info, "version": version},
                "tools": [dict(name=t.name, inputSchema=t.inputSchema,
                               annotations=t.annotations.model_dump(exclude_none=True))
                          for t in await server.list_tools()]}


if __name__ == "__main__":
    print(json.dumps(asyncio.run(contract('--operators' in sys.argv, '--managed' in sys.argv, '--chat' in sys.argv)), indent=2))

