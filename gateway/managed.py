"""Trust the configured private MCPHub as identity proxy, never model arguments."""
import re


class Principal:
    def __init__(self, value):
        if not re.fullmatch("[a-z0-9_-]{1,48}", value) or value in {"admin","hub"}:
            raise ValueError("Invalid SMART principal")
        self.name = value
        self.actor = "smart/" + value

    def verify(self, ctx):
        request = ctx.request_context
        if (request.request.scope["jff_actor"] != "hub"
                or getattr(request.meta, "jffPrincipal", None) != self.name):
            raise PermissionError("Unverified SMART principal")
        return self.actor
