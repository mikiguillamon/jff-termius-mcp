"""Contract and transport checks for the opt-in chat mode."""
import json
import os
import tempfile
import unittest
from unittest.mock import patch
import httpx
from gateway.http_auth import BearerGate
from gateway.server import build


class ChatTransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_authenticated_operator_only(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,
                TERMIUS_DATA=tmp+"/vault", JFF_SSH_PROBE="", JFF_TERMIUS_USER="worker",
                JFF_TERMIUS_READERS="reader", JFF_SSH_CHAT_COMMANDS="true"), \
                patch("gateway.server.Runtime"), \
                patch("gateway.service.Service.chat_execute", return_value={"exit_code":0}) as fn:
            server = build({"allowed_hosts":[], "known_hosts":"unused"})
            tools = {t.name:t for t in await server.list_tools()}
            self.assertNotIn("ssh_request", tools)
            self.assertTrue(tools["ssh_execute"].annotations.destructiveHint)
            self.assertEqual(set(tools["ssh_execute"].inputSchema["required"]), {"host_id", "command"})
            app = server.streamable_http_app()
            async with app.router.lifespan_context(app), httpx.AsyncClient(
                transport=httpx.ASGITransport(app=BearerGate(app,"x"*64)),
                base_url="http://termius-gateway:8000"
            ) as client:
                for user in ["reader","other","worker"]:
                    response = await client.post("/mcp", headers={
                        "Authorization":"Bearer "+"x"*64,"Accept":"application/json, text/event-stream"},
                        json=dict(jsonrpc="2.0",id=1,method="tools/call",params=dict(
                            name="ssh_execute",_meta={"jffPrincipal":user},
                            arguments={"host_id":"1","command":"id"})))
                    data = next(line[6:] for line in response.text.splitlines() if line.startswith("data: "))
                    self.assertEqual(json.loads(data)["result"]["isError"],user!="worker")
                fn.assert_called_once_with("smart/worker","1","id")
