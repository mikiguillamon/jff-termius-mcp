import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from gateway.approvals import Approvals

class ConcurrencyTests(unittest.TestCase):
    def test_only_one_consumer(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Approvals(Path(tmp) / "approvals.db")
            args = ("agent", "host", "command")
            token = store.request(*args)
            store.decide(token, "human", True)
            def attempt(_):
                try:
                    store.consume(token, *args)
                    return True
                except PermissionError:
                    return False
            with ThreadPoolExecutor(max_workers=8) as pool:
                self.assertEqual(sum(pool.map(attempt, range(16))), 1)
