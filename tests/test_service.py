import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
import paramiko
from gateway.admin import change
from gateway.audit import digest
from gateway.execution import redact
from gateway.hosts import Endpoint
from gateway.identity import grants_for, identify
from gateway.service import Service


class ServiceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        key = paramiko.RSAKey.generate(2048)
        self.pin = key.fingerprint
        path = root/"known_hosts"
        path.write_text(f"example.invalid ssh-rsa {key.get_base64()}\n")
        adapter = Mock(probe=None)
        adapter.hosts.return_value = []
        adapter.resolve.return_value = (Endpoint("1", "example.invalid", 22, "user"), Mock())
        self.service = Service(adapter, path, root, {"alice": {"1"}})
        self.addCleanup(self.service.audit.handler.close)
        self.args = ("alice", "1", "printf hello")
        self.request = self.service.reviewed(*self.args)["request_id"]

    @patch("gateway.service.execute")
    def test_denies_before_ssh(self, execute):
        for args in [self.args, ("hub","1","printf hello"), ("alice","2","printf hello")]:
            with self.assertRaises(PermissionError):
                self.service.reviewed(*args, self.request)
        self.service.approvals.decide(self.request, "console", True)
        with self.assertRaises(PermissionError):
            self.service.reviewed("alice","1","printf hello ",self.request)
        execute.assert_not_called()

    @patch("gateway.service.execute")
    def test_verify_consume_then_execute(self, execute):
        self.service.approvals.decide(self.request,"console",True)
        execute.side_effect = lambda t,k,c,consume: consume("wrong")
        with self.assertRaises(PermissionError):
            self.service.reviewed(*self.args, self.request)
        execute.side_effect = lambda t,k,c,consume: consume(self.pin) or {"uncertain": False, "exit_code": 0}
        self.service.reviewed(*self.args, self.request)
        with self.assertRaises(PermissionError):
            self.service.reviewed(*self.args, self.request)
        for file in self.service.known_hosts.parent.iterdir():
            self.assertNotIn(b"printf hello",file.read_bytes())

    def test_probe_restriction(self):
        self.service.adapter.probe = Mock()
        with self.assertRaises(PermissionError):
            self.service.reviewed(*self.args)
        with self.assertRaises(PermissionError):
            self.service.inspect("1","kernel")

    def test_bounds_and_redaction(self):
        self.assertEqual(redact(b"line\nAPI_KEY=foo"), "[redacted]")
        self.assertEqual(redact(b"\x1bhello"), "hello")
        for _ in range(3):
            self.service.slots.acquire()
        with self.assertRaises(PermissionError):
            self.service.hosts()

    def test_rate_limit(self):
        for _ in range(29):
            self.service.hosts()
        with self.assertRaises(PermissionError):
            self.service.hosts()

    def test_group_snapshot_and_revocation(self):
        config = {"allowed_hosts":[]}
        row = dict(host_id="1",address="example.invalid",username="test",port=22,group_id="2")
        change(config,"allow","2",True,[row,dict(row,group_id="3",host_id="2")])
        self.assertEqual(len(config["allowed_hosts"]),1)
        token = os.urandom(32).hex()
        config["operators"] = {"user":{"sha256":digest(token),"hosts":["1"]}}
        grants = grants_for(config)
        self.assertIsNone(identify(b"Bearer wrong", grants))
        self.assertEqual(identify(b"Bearer "+token.encode(), grants), "user:"+digest(token))
        change(config,"revoke","2",True,[])
        self.assertEqual(config["allowed_hosts"],[])
        self.assertEqual(config["operators"]["user"]["hosts"],[])
