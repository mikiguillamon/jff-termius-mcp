import unittest
from gateway.policy import diagnostic_command

class PolicyTests(unittest.TestCase):
    def test_allowed(self):
        self.assertEqual(diagnostic_command("disk"), "/usr/bin/df -h")

    def test_extended_operations_are_fixed_and_managed_only(self):
        for operation in ("processes", "services", "containers", "identity", "os"):
            self.assertTrue(diagnostic_command(operation).startswith("/usr/bin/"))
            with self.assertRaises(ValueError):
                diagnostic_command(operation, extended=False)

    def test_denied(self):
        for value in ("disk; id", "disk\nwhoami", "rm", "", None, [], "uptime > file"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    diagnostic_command(value)

if __name__ == "__main__":
    unittest.main()

