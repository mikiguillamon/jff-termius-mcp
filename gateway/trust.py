"""Read existing cloud known hosts independently of SSH. Never learn keys from the network peer."""
import base64
import hashlib
import json
import logging
from pathlib import Path
import re
import time
import paramiko
from termius import sync
from termius.core.exceptions import ApiError
from termius.cloud.client.keyring import VaultKeyRing

LOG = logging.getLogger(__name__)


def parse_key(row):
    if row.get("_undecryptable") or row.get("deleted") or row.get("deleted_at"):
        return
    address = row.get("hostname") or row.get("host") or row.get("address") or row.get("name")
    port = int(row.get("port") or 22)
    if not isinstance(address, str):
        return
    bracket = re.fullmatch(r"\[([^\]]+)\]:(\d+)", address)
    if bracket:
        address, port = bracket[1], int(bracket[2])
    if not re.fullmatch(r"[a-zA-Z0-9.:-]{1,253}", address) or not 1 <= port <= 65535:
        return
    body = row.get("key") or row.get("public_key") or row.get("host_key") or row.get("value")
    if isinstance(body, dict):
        body = body.get("key") or body.get("data") or body.get("base64")
    if not isinstance(body, str) or len(body) > 8192:
        return
    parts = body.strip().split()
    if len(parts) == 3 and parts[0] == address:
        parts = parts[1:]
    if len(parts) >= 2 and parts[0].startswith(("ssh-", "ecdsa-")):
        parts = parts[:2]
    raw = base64.b64decode(parts[-1] + "=" * (-len(parts[-1]) % 4), validate=True)
    kind = paramiko.Message(raw).get_text()
    if len(parts) > 1 and parts[:-1] != [kind]:
        return
    if kind not in {"ssh-ed25519","ecdsa-sha2-nistp256","ecdsa-sha2-nistp384","ecdsa-sha2-nistp521","ssh-rsa"}:
        return
    key = paramiko.PKey.from_type_string(kind, raw)
    if key.asbytes() != raw or (kind == "ssh-rsa" and key.get_bits() < 2048):
        return
    return (address, port), key


def cloud_keys(runtime):
    config = runtime.config
    cryptor = sync.UnifiedCryptor(sync.require_vault(runtime), *sync.require_signed_in(config))
    controller = sync.ApiController(runtime.storage, config, cryptor)
    # Reuse the keyring of the authenticated session in memory only. Avoid
    # upstream load_keyring(), which also rewrites stored authentication material.
    cryptor.keyring = VaultKeyRing()
    cryptor.keyring.restore(config)
    if cryptor.keyring.private_key and config.get_safe("User", "is_team", default="no") == "yes":
        cryptor.keyring.load_vault_keys(controller.api.get("v4/team/vault/keys/"))
    cryptor._sodium = None
    with runtime.storage:
        controller.get_settings()
        mapping = controller.mapping["bulk"]
        try:
            payload = controller.api.get(mapping["url"])
        except ApiError as exc:
            if exc.status not in (400, 404, 405, 410, 422):
                raise
            mapping = controller.mapping["bulk_legacy"]
            payload = controller.api.get(mapping["url"])
        controller._create_transformer(mapping).to_model(payload)
    return known_keys(controller, payload)


def known_keys(controller, payload):
    rows = payload.get("knownhost_set") or payload.get("known_host_set") or []
    keys = {}
    shapes = set()
    for item in rows:
        try:
            row = controller.crypto_controller.decrypt_payload(item, {
                "hostnames","hostname","address","host","name","key","public_key","host_key","value"})
            aliases = row.get("hostnames")
            if isinstance(aliases,str):
                aliases = json.loads(aliases) if aliases.startswith("[") else aliases.split(",")
            if not isinstance(aliases,list):
                aliases = [row.get("hostname") or row.get("address") or row.get("host")]
            body = row.get("key")
            shapes.add((type(aliases[0]).__name__ if aliases else "empty", type(body).__name__,
                        len(body.split()) if isinstance(body,str) else 0))
            for alias in aliases:
                if isinstance(alias,dict):
                    alias = alias.get("hostname") or alias.get("address")
                if not isinstance(alias,str):
                    continue
                parsed = parse_key(dict(row, hostname=alias.strip()))
                if parsed:
                    endpoint, key = parsed
                    keys.setdefault(endpoint, {})[key.fingerprint] = key
        except Exception:
            continue
    LOG.info("Known hosts records=%d usable=%d formats=%s", len(rows),len(keys),sorted(shapes)[:8])
    return {e:next(iter(v.values())) for e,v in keys.items() if len(v)==1}


class Trust:
    def __init__(self, directory):
        self.directory = Path(directory)/"verified-hosts"
        self.directory.mkdir(mode=0o700, exist_ok=True)
        self.refresh = 0
        self.keys = {}

    def update(self, runtime):
        if time.monotonic() >= self.refresh:
            self.keys = {}
            try:
                self.keys = cloud_keys(runtime)
            except Exception as exc:
                LOG.warning("Known hosts unavailable (%s, HTTP %s)", type(exc).__name__, getattr(exc, "status", None))
                raise
            self.refresh = time.monotonic() + (300 if self.keys else 45)

    def pin(self, endpoint):
        key = self.keys.get((endpoint.address, endpoint.port))
        if not key:
            return None
        slot = self.directory / hashlib.sha256(endpoint.host_id.encode()).hexdigest()
        match = json.dumps([endpoint.address, endpoint.port, endpoint.username, key.fingerprint])
        try:
            with slot.open("x") as f:
                f.write(match)
        except FileExistsError:
            if slot.read_text() != match:
                return None
        return key
