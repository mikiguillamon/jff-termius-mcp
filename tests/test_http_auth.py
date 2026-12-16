import asyncio
import unittest
from gateway.http_auth import BearerGate

class AuthTests(unittest.TestCase):
    def test_requests(self):
        async def run(headers):
            events = []
            async def send(event):
                events.append(event)
            async def app(scope, receive, send):
                await send({"type":"http.response.start","status":200})
            gate = BearerGate(app, "x"*64)
            await gate({"type":"http","headers":headers}, None, send)
            return events[0]["status"]
        valid = (b"authorization", b"Bearer "+b"x"*64)
        for headers in ([], [(b"authorization",b"Bearer wrong")], [valid,valid]):
            self.assertEqual(asyncio.run(run(headers)),401)
        self.assertEqual(asyncio.run(run([valid])),200)
    def test_short_token(self):
        with self.assertRaises(ValueError):
            BearerGate(None,"short")
