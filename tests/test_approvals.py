import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from gateway.approvals import Approvals

class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Approvals(Path(self.tmp.name)/"test.db")
        self.args = ("agent", "host:22:user", "test command")
        self.token = self.store.request(*self.args)

    def test_pending_and_replay(self):
        with self.assertRaises(PermissionError):
            self.store.consume(self.token, *self.args)
        self.store.decide(self.token, "human", True)
        self.store.consume(self.token, *self.args)
        with self.assertRaises(PermissionError):
            self.store.consume(self.token, *self.args)

    def test_binding(self):
        self.store.decide(self.token, "human", True)
        for args in (("other", *self.args[1:]), ("agent", "other", self.args[2]),
                     (*self.args[:2], "different")):
            with self.assertRaises(PermissionError):
                self.store.consume(self.token, *args)
        self.store.consume(self.token, *self.args)

    def test_rejected(self):
        self.store.decide(self.token, "human", False)
        with self.assertRaises(PermissionError):
            self.store.consume(self.token, *self.args)

    def test_expired(self):
        with patch("gateway.approvals.time.time", return_value=10**12):
            with self.assertRaises(PermissionError):
                self.store.decide(self.token, "human", True)
