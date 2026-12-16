"""Optional read-only bootstrap from a trusted public ED25519 key."""
import base64
import re
from dataclasses import dataclass
import paramiko


@dataclass(frozen=True)
class Probe:
    address: str
    username: str
    key: paramiko.Ed25519Key

    @classmethod
    def parse(cls, value):
        if not value:
            return None
        address, username, public = value.split(":")
        if not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", address) or not re.fullmatch(
                r"[a-zA-Z0-9_.-]{1,64}", username):
            raise ValueError("Invalid probe endpoint")
        key = paramiko.Ed25519Key(data=base64.b64decode(public, validate=True))
        if key.get_base64() != public:
            raise ValueError("Invalid public key")
        return cls(address, username, key)

    def matches(self, endpoint):
        return (endpoint.address, endpoint.username, endpoint.port) == (
            self.address, self.username, 22)
