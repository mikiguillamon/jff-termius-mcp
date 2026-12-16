"""Authenticated MCP over an in-process ASGI transport, no live credentials."""
import os
import tempfile
import unittest
from unittest.mock import patch
import httpx
from gateway.audit import digest
from gateway.http_auth import BearerGate
from gateway.identity import grants_for
from gateway.server import build


class TransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_principal_from_bearer_only(self):
        hub = "h"*64
        operator = "a"*64
        config = dict(known_hosts="unused", allowed_hosts=[],
                      operators={"alice":dict(sha256=digest(operator), hosts=[])})
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, TERMIUS_DATA=tmp+"/vault",
                                                              JFF_SSH_PROBE=""), patch("gateway.server.Runtime"):
            server = build(config)
            app = server.streamable_http_app()
            gate = BearerGate(app, hub, grants_for(config))
            async with app.router.lifespan_context(app), httpx.AsyncClient(
                transport=httpx.ASGITransport(app=gate), base_url="http://termius-gateway:8000"
            ) as client:
                body = dict(jsonrpc="2.0", id=1, method="tools/call",
                            params=dict(name="ssh_request", arguments=dict(
                                host_id="1", command="true", actor="alice")))
                for token, actor in [(hub, "hub"), (operator, "alice:"+digest(operator))]:
                    with patch("gateway.service.Service.reviewed", return_value={"ok":True}) as fn:
                        r = await client.post("/mcp", json=body, headers={
                            "Authorization":"Bearer "+token, "Accept":"application/json, text/event-stream"})
                        self.assertEqual(r.status_code, 200)
                        fn.assert_called_once_with(actor,"1","true",None)
