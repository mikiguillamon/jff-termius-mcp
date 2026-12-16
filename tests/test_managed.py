import base64
import os
import tempfile
import unittest
from unittest.mock import patch
import httpx
import paramiko
from gateway.hosts import Endpoint
from gateway.trust import Trust, parse_key
from gateway.wordpress import sites, plugins, plugin_command
from gateway.server import build
from gateway.http_auth import BearerGate


class ManagedTests(unittest.TestCase):
    def test_existing_public_key_only(self):
        blob = paramiko.Message()
        blob.add_string("ssh-ed25519")
        blob.add_string(b"x"*32)
        row = dict(hostname="example.invalid", key=base64.b64encode(blob.asbytes()).decode())
        dest, key = parse_key(row)
        self.assertEqual(dest, ("example.invalid",22))
        self.assertIsNone(parse_key(dict(row, deleted=True)))
        self.assertIsNone(parse_key(dict(row, hostname="*")))
        with tempfile.TemporaryDirectory() as d:
            trust = Trust(d)
            host = Endpoint("1", *dest, "alice")
            self.assertIsNone(trust.pin(host))
            trust.keys = {dest:key}
            self.assertEqual(trust.pin(host), key)
            self.assertIsNone(trust.pin(Endpoint("1", *dest, "bob")))
            trust.keys.clear()
            self.assertIsNone(trust.pin(host))

    def test_wp(self):
        for path in ["../other","a;b","a$(date)","~/wordpress","-i","a b","a\n"]:
            with self.assertRaises(ValueError):
                sites("demo.test:demo.test:"+path)
        cmd = plugin_command("demo.test","www")
        self.assertIn("plugin list --skip-update-check",cmd)
        self.assertIn("--skip-plugins",cmd)
        result = dict(exit_code=0, uncertain=False, truncated=False,timed_out=False,
                      stdout='https://demo.test/\n[{"name":"abc","status":"active","secret":"omit"}]')
        item = plugins(result, "demo.test")["plugins"][0]
        self.assertNotIn("secret",item)
        with self.assertRaises(PermissionError):
            plugins(result,"another.test")
        self.assertEqual(plugins(dict(result,truncated=True),"demo.test")["error"],"wp_unavailable")


class ProxyTest(unittest.IsolatedAsyncioTestCase):
    async def test_principal_from_proxy_metadata(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,
                TERMIUS_DATA=tmp+"/vault",JFF_SSH_PROBE="",JFF_TERMIUS_USER="worker"), \
                patch("gateway.server.Runtime"), patch("gateway.service.Service.inventory",return_value={"total":0}) as fn:
            server = build({"allowed_hosts":[],"known_hosts":"unused"})
            app = server.streamable_http_app()
            async with app.router.lifespan_context(app), httpx.AsyncClient(
                transport=httpx.ASGITransport(app=BearerGate(app,"x"*64)),
                base_url="http://termius-gateway:8000"
            ) as client:
                for user in ["admin","other","worker"]:
                    response = await client.post("/mcp", headers={
                        "Authorization":"Bearer "+"x"*64,"Accept":"application/json, text/event-stream"},
                        json=dict(jsonrpc="2.0",id=1,method="tools/call",params=dict(
                            name="termius_inventory",_meta={"jffPrincipal":user},arguments={"query":"demo","actor":"worker"})))
                    self.assertEqual(response.status_code,200)
                    self.assertEqual('"isError":true' in response.text, user!="worker")
                fn.assert_called_once_with("smart/worker","demo")
