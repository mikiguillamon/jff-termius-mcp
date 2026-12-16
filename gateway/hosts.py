"""Default-deny host authorization. Inventory adapter must supply stable IDs."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Endpoint:
    host_id: str
    address: str
    port: int
    username: str

def authorize(endpoint: Endpoint, allowed: frozenset[Endpoint]) -> Endpoint:
    if endpoint not in allowed:
        raise PermissionError("Host or endpoint not authorized")
    return endpoint
