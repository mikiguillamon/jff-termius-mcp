"""Write identities are explicit per-operator token digests, never MCP arguments."""
import re
import hashlib
import hmac


def grants_for(config):
    grants = {}
    seen = set()
    allowed = {row["host_id"] for row in config["allowed_hosts"]}
    for name, row in config.get("operators", {}).items():
        digest = row["sha256"]
        ids = row["hosts"]
        if (not re.fullmatch(r"[a-z0-9_-]{1,48}", name) or name == "hub"
                or not re.fullmatch("[0-9a-f]{64}", digest) or digest in seen
                or type(ids) is not list or not set(ids) <= allowed):
            raise ValueError("Invalid operator")
        seen.add(digest)
        grants[name + ":" + digest] = frozenset(ids)
    return grants


def identify(value, grants):
    if not value.startswith(b"Bearer ") or len(value) < 39:
        return None
    digest = hashlib.sha256(value[7:]).hexdigest()
    for actor in grants:
        if hmac.compare_digest(digest, actor.split(":")[1]):
            return actor
    return None
