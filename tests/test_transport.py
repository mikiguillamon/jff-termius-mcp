"""Authenticated MCP over an in-process ASGI transport, no live credentials."""
import os
import tempfile
import unittest
from unittest.mock import patch
import httpx
from gateway.audit import Audit, digest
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

    async def test_operator_round_trip(self):
        import json
        from pathlib import Path
        import paramiko
        from gateway.admin import decide
        from gateway.hosts import Endpoint

        hub, operator = "h"*64, "a"*64
        endpoint = Endpoint("1", "demo.invalid", 22, "tester")
        command = "printf sample"
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, TERMIUS_DATA=tmp+"/vault",
                                                              JFF_SSH_PROBE=""), patch("gateway.server.Runtime"):
            key = paramiko.RSAKey.generate(2048)
            path = Path(tmp)/"known_hosts"
            path.write_text(f"demo.invalid ssh-rsa {key.get_base64()}\n")
            config = dict(known_hosts=str(path), allowed_hosts=[vars(endpoint)],
                          operators={"alice":dict(sha256=digest(operator), hosts=["1"])})
            app = build(config).streamable_http_app()
            gate = BearerGate(app, hub, grants_for(config))
            async with app.router.lifespan_context(app), httpx.AsyncClient(
                transport=httpx.ASGITransport(app=gate), base_url="http://termius-gateway:8000"
            ) as client:
                async def call(token, request_id=None):
                    args = dict(host_id="1", command=command)
                    if request_id:
                        args.update(request_id=request_id)
                    body = dict(jsonrpc="2.0", id=1, method="tools/call", params=dict(
                        name="ssh_execute" if request_id else "ssh_request", arguments=args))
                    response = await client.post("/mcp", json=body, headers={
                        "Authorization":"Bearer "+token, "Accept":"application/json, text/event-stream"})
                    data = next(line[6:] for line in response.text.splitlines() if line.startswith("data: "))
                    result = json.loads(data)["result"]
                    return result

                def execute(target, trust, raw, consume):
                    self.assertEqual(raw, command)
                    consume(key.fingerprint)
                    return {"exit_code":0, "uncertain": False}

                with patch("gateway.termius_adapter.TermiusAdapter.resolve", return_value=(endpoint, None)), \
                     patch("gateway.service.execute", side_effect=execute) as run:
                    self.assertTrue((await call(hub))["isError"])
                    request = json.loads((await call(operator))["content"][0]["text"])["request_id"]
                    self.assertTrue((await call(operator, request))["isError"])
                    run.assert_not_called()
                    log = Audit(Path(tmp) / "audit.jsonl")
                    with patch("gateway.admin.Audit", return_value=log), \
                         patch("sys.stdin.isatty", return_value=True), patch("sys.stdout.isatty", return_value=True), \
                         patch("getpass.getpass", return_value=command), patch("builtins.input", return_value="APPROVE"), \
                         patch("builtins.print"):
                        decide(request, True)
                    self.assertIsNone(log.handler.stream)
                    self.assertIn('"action": "approved"', (Path(tmp) / "audit.jsonl").read_text())
                    self.assertTrue((await call(hub, request))["isError"])
                    self.assertEqual(json.loads((await call(operator, request))["content"][0]["text"])["exit_code"], 0)
                    self.assertTrue((await call(operator, request))["isError"])
                    run.assert_called_once()
