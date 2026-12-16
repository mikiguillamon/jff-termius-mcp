"""Trust the configured private MCPHub as identity proxy, never model arguments."""
import re


class Principal:
    def __init__(self, value, readers=""):
        self.readers = set(filter(None, readers.split(",")))
        if any(not re.fullmatch("[a-z0-9_-]{1,48}", name) or name == "hub" for name in self.readers):
            raise ValueError("Invalid SMART reader")
        if not re.fullmatch("[a-z0-9_-]{1,48}", value) or value in {"admin","hub"}:
            raise ValueError("Invalid SMART principal")
        self.name = value
        self.actor = "smart/" + value

    def verify(self, ctx, *, read=False):
        request = ctx.request_context
        user = getattr(request.meta, "jffPrincipal", None)
        if request.request.scope["jff_actor"] == "hub":
            if user == self.name:
                return self.actor
            if read and user in self.readers:
                return "reader/" + user
        raise PermissionError("Unverified SMART principal")
