import unittest
from unittest.mock import patch, Mock
from types import SimpleNamespace
import paramiko
from nacl.signing import SigningKey
from gateway.probe import Probe
from gateway.hosts import Endpoint
from gateway.ssh_security import configure_client
from gateway.termius_adapter import TermiusAdapter


class ProbeTests(unittest.TestCase):
    def setUp(self):
        message = paramiko.Message()
        message.add_string("ssh-ed25519")
        message.add_string(bytes(SigningKey.generate().verify_key))
        key = paramiko.Ed25519Key(data=message.asbytes())
        self.probe = Probe.parse("test.invalid:user:" + key.get_base64())

    def test_strict_pin(self):
        client = configure_client(paramiko.SSHClient(), self.probe)
        self.assertIsInstance(client._policy, paramiko.RejectPolicy)
        self.assertTrue(client.get_host_keys().check("test.invalid", self.probe.key))
        self.assertFalse(client.get_host_keys().check("other.invalid", self.probe.key))
        self.assertFalse(self.probe.matches(Endpoint("1", "test.invalid", 2222, "user")))
        self.assertFalse(self.probe.matches(Endpoint("1", "test.invalid", 22, "root")))

    @patch("termius.sync.ensure_fresh")
    @patch("termius.core.ssh_merge.get_merged_ssh_config")
    def test_exactly_one_match(self, merge, fresh):
        runtime = Mock()
        adapter = TermiusAdapter(runtime, [], self.probe)
        merge.return_value = SimpleNamespace(port=22, identity=SimpleNamespace(username="user"))
        row = SimpleNamespace(id=1, address="test.invalid")
        for count in (0, 1, 2):
            runtime.storage.get_all.return_value = [row] * count
            self.assertEqual(len(list(adapter._entries())), int(count == 1))
