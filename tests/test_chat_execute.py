"""Chat-mode authorization tests: no live vault or SSH destinations."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
import paramiko
from gateway.hosts import Endpoint
from gateway.managed import Principal
from gateway.service import Service


class ChatCommandTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.key = paramiko.RSAKey.generate(2048)
        self.path = self.root / "known_hosts"
        self.path.write_text(f"example.invalid ssh-rsa {self.key.get_base64()}\n")
        self.adapter = Mock()
        self.adapter.resolve.return_value = (Endpoint("1", "example.invalid", 22, "user"), Mock(), None)
        self.service = Service(self.adapter, self.path, self.root, {},
                               managed=Principal("worker", "reader"), chat_commands=True)
        self.addCleanup(self.service.audit.close)

    @patch("gateway.service.execute")
    def test_exact_command_and_pin(self, execute):
        command = "printf sample\nprintf second"
        def run(target, trust, raw, check, **opts):
            self.assertEqual(raw, command)
            self.assertTrue(opts["reviewed_output"])
            check(self.key.fingerprint)
            return {"stdout": "sample", "stderr": "", "exit_code": 0, "uncertain": False}
        execute.side_effect = run
        self.assertEqual(self.service.chat_execute("smart/worker", "1", command)["stdout"], "sample")
        execute.assert_called_once()
        self.adapter.resolve.assert_called_once_with("1", managed=True)
        self.assertIsNone(self.service.approvals)
        self.assertNotIn("printf sample", (self.root / "audit.jsonl").read_text())

    @patch("gateway.service.execute")
    def test_denied_actors_invalid_commands_and_hosts(self, execute):
        for actor in ("hub", "reader/reader", "smart/other"):
            with self.assertRaises(PermissionError):
                self.service.chat_execute(actor, "1", "id")
        for value in ("", "a\x00b", "x"*4097):
            with self.assertRaises(ValueError):
                self.service.chat_execute("smart/worker", "1", value)
        self.adapter.resolve.side_effect = PermissionError("Host unavailable")
        with self.assertRaises(PermissionError):
            self.service.chat_execute("smart/worker", "2", "id")
        execute.assert_not_called()

    @patch("gateway.service.execute")
    def test_missing_and_changed_key(self, execute):
        execute.side_effect = lambda t, k, c, check, **opts: check(b"wrong")
        with self.assertRaises(PermissionError):
            self.service.chat_execute("smart/worker", "1", "id")
        execute.reset_mock()
        self.path.write_text("")
        with self.assertRaises(PermissionError):
            self.service.chat_execute("smart/worker", "1", "id")
        execute.assert_not_called()

    @patch("gateway.service.execute")
    def test_mode_off(self, execute):
        self.service.chat_commands = False
        with self.assertRaises(PermissionError):
            self.service.chat_execute("smart/worker", "1", "id")
        execute.assert_not_called()

    @patch("gateway.service.transfer")
    def test_sftp_operator_scope(self, transfer):
        with self.assertRaises(PermissionError):
            self.service.sftp("reader/reader", "1", "list", ".")
        transfer.assert_not_called()
        transfer.return_value = {"size": 6}
        self.assertEqual(self.service.sftp("smart/worker", "1", "write", "/tmp/file", "sample")["size"], 6)
        args, kwargs = transfer.call_args
        self.assertEqual(args[2], self.key.fingerprint)
        self.assertEqual(kwargs["content"], "sample")
        self.assertNotIn("sample", (self.root / "audit.jsonl").read_text())
