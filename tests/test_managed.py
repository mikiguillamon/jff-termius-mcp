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


class CloudTests(unittest.TestCase):
    @patch("gateway.trust.sync.require_signed_in",return_value=(b"a",b"b"))
    @patch("gateway.trust.sync.require_vault",return_value="test")
    @patch("gateway.trust.sync.UnifiedCryptor")
    @patch("gateway.trust.sync.ApiController")
    @patch("gateway.trust.VaultKeyRing")
    def test_existing_session_single_sync(self, ring, api, crypt, vault, account):
        from gateway.trust import cloud_keys
        from unittest.mock import MagicMock
        runtime = MagicMock()
        ring.return_value.private_key = None
        api.return_value.api.get.return_value = {"knownhost_set":[]}
        self.assertEqual(cloud_keys(runtime), {})
        ring.return_value.restore.assert_called_once_with(runtime.config)
        ring.return_value.persist.assert_not_called()
        ring.return_value.generate_and_wrap_personal.assert_not_called()
        runtime.config.set.assert_not_called()
        api.return_value.api.get.assert_called_once()
        api.return_value._create_transformer.return_value.to_model.assert_called_once()


class ReaderTests(unittest.TestCase):
    def test_explicit_readers_cannot_submit_or_execute(self):
        from gateway.managed import Principal
        from types import SimpleNamespace
        mode = Principal("worker", "admin")
        req = SimpleNamespace(request=SimpleNamespace(scope={"jff_actor":"hub"}),
                              meta=SimpleNamespace(jffPrincipal="admin"))
        ctx = SimpleNamespace(request_context=req)
        self.assertEqual(mode.verify(ctx,read=True), "reader/admin")
        with self.assertRaises(PermissionError):
            mode.verify(ctx)
        req.meta.jffPrincipal = "worker"
        self.assertEqual(mode.verify(ctx), "smart/worker")
        req.meta.jffPrincipal = "other"
        with self.assertRaises(PermissionError):
            mode.verify(ctx,read=True)


class CloudCompatibilityTests(unittest.TestCase):
    def test_personal_inventory_and_unsupported_sync_version(self):
        from gateway.trust import ApiError, cloud_keys
        from unittest.mock import MagicMock
        runtime = MagicMock()
        runtime.config.get_safe.return_value = "no"
        with patch("gateway.trust.VaultKeyRing"), patch("gateway.trust.sync.UnifiedCryptor"), \
             patch("gateway.trust.sync.ApiController") as controller, \
             patch("gateway.trust.sync.require_signed_in",return_value=(b"a",b"b")), \
             patch("gateway.trust.sync.require_vault",return_value="test"):
            get = controller.return_value.api.get
            get.side_effect = [ApiError("unsupported", status=404), {}]
            self.assertEqual(cloud_keys(runtime), {})
            self.assertEqual(get.call_count, 2)
            get.reset_mock()
            get.side_effect = ApiError("unauthorized", status=403)
            with self.assertRaises(ApiError):
                cloud_keys(runtime)
            get.assert_called_once()


class AliasesTests(unittest.TestCase):
    def test_exact_known_host_aliases_and_conflicts(self):
        from gateway.trust import known_keys
        from unittest.mock import Mock
        controller = Mock()
        controller.crypto_controller.decrypt_payload.side_effect = lambda row, fields: row
        def row(byte, aliases):
            blob = paramiko.Message()
            blob.add_string("ssh-ed25519")
            blob.add_string(byte*32)
            return {"hostnames":aliases, "key":"ssh-ed25519 "+base64.b64encode(blob.asbytes()).decode()}
        rows = [row(b"x",["demo.test","[test.invalid]:2222","*.invalid"]),
                row(b"y","demo.test,other.test")]
        keys = known_keys(controller,{"knownhost_set":rows})
        self.assertEqual(set(keys),{("test.invalid",2222),("other.test",22)})


class WPErrorTests(unittest.TestCase):
    def test_errors_never_expose_server_text(self):
        result = dict(exit_code=44,uncertain=False,truncated=False,timed_out=False,
                      stdout="Fatal error: private data /home/other/db")
        info = plugins(result, "demo.test")
        self.assertEqual(info["stage"],"home")
        self.assertEqual(info["indicators"],["fatal error"])
        self.assertNotIn("private", str(info))
