"""Bearer authentication for private MCP ingress."""
import hmac
from gateway.identity import identify

class BearerGate:
    def __init__(self, app, token, grants=()):
        self.grants = grants
        if not isinstance(token, str) or len(token) < 32 or not token.isascii():
            raise ValueError("A strong ASCII MCP token is required")
        self.app = app
        self.expected = ("Bearer " + token).encode("ascii")

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        if scope["type"] != "http":
            return
        values = [v for k, v in scope["headers"] if k.lower() == b"authorization"]
        actor = None
        if len(values) == 1:
            actor = ("hub" if hmac.compare_digest(values[0], self.expected)
                     else identify(values[0], self.grants))
        if not actor:
            await send({"type":"http.response.start","status":401,
                        "headers":[(b"www-authenticate",b"Bearer"),(b"cache-control",b"no-store")]})
            await send({"type":"http.response.body","body":b"Unauthorized"})
            return
        await self.app(dict(scope, jff_actor=actor), receive, send)
