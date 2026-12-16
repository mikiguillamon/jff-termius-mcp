import unittest
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from gateway.ssh_security import connect

class SSHSecurityTests(unittest.TestCase):
    def test_missing_credentials(self):
        target = SimpleNamespace(password=None, pkey=None)
        with self.assertRaises(ValueError):
            connect(Mock(), target, Path("missing"))
    def test_timeout_bounds(self):
        for timeout in (0, 31, True, "15"):
            with self.assertRaises(ValueError):
                connect(Mock(), None, Path("missing"), timeout)
    def test_explicit_credentials_and_no_fallback(self):
        client = Mock()
        target = SimpleNamespace(address="example.invalid", port=22, username="test", password="dummy", pkey=None)
        with patch("gateway.ssh_security.configure_client"):
            connect(client, target, Path("unused"))
        self.assertFalse(client.connect.call_args.kwargs["allow_agent"])
        self.assertFalse(client.connect.call_args.kwargs["look_for_keys"])
    def test_failed_connection_closes(self):
        client = Mock()
        client.connect.side_effect = OSError("test")
        target = SimpleNamespace(address="example.invalid", port=22, username="test", password="dummy", pkey=None)
        with patch("gateway.ssh_security.configure_client"):
            with self.assertRaises(OSError):
                connect(client, target, Path("unused"))
        client.close.assert_called_once()
