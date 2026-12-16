import unittest
from gateway.hosts import Endpoint, authorize

class HostTests(unittest.TestCase):
    def test_exact_endpoint(self):
        host = Endpoint("id1", "example.invalid", 22, "reader")
        self.assertEqual(authorize(host, frozenset({host})), host)
        for other in (Endpoint("id2", host.address, 22, "reader"),
                      Endpoint("id1", "other.invalid", 22, "reader"),
                      Endpoint("id1", host.address, 2222, "reader"),
                      Endpoint("id1", host.address, 22, "root")):
            with self.assertRaises(PermissionError):
                authorize(other, frozenset({host}))
