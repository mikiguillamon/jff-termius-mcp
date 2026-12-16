"""Local-only administration. Run from a trusted container terminal."""
import argparse
import json
import os
import tempfile
from pathlib import Path
from termius.runtime import Runtime
from termius.sync import ensure_fresh
from termius.core.models.terminal import Host
from termius.core.ssh_merge import get_merged_ssh_config

def inventory():
    runtime = Runtime(os.environ["TERMIUS_DATA"])
    with runtime.lock:
        ensure_fresh(runtime, ttl=0)
        rows = []
        for host in runtime.storage.get_all(Host):
            cfg = get_merged_ssh_config(host)
            if cfg.identity and cfg.identity.username:
                rows.append(dict(host_id=str(host.id), label=host.label,
                                 address=host.address, port=int(cfg.port or 22),
                                 username=cfg.identity.username))
        return rows

def save(path, config):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(config, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["list","allow","revoke"])
    parser.add_argument("host_id", nargs="?")
    args = parser.parse_args()
    path = Path(os.environ["JFF_CONFIG"])
    if args.action == "list":
        print(json.dumps(inventory(), indent=2))
        return
    if not args.host_id:
        parser.error("host_id required")
    config = json.loads(path.read_text())
    rows = [r for r in config["allowed_hosts"] if r["host_id"] != args.host_id]
    if args.action == "allow":
        matches = [r for r in inventory() if r["host_id"] == args.host_id]
        if len(matches) != 1:
            raise SystemExit("Host unavailable or ambiguous")
        row = matches[0]
        row.pop("label")
        rows.append(row)
    config["allowed_hosts"] = rows
    save(path, config)
    print("Saved. Restart gateway to apply. Trusted known_hosts still required.")

if __name__ == "__main__":
    main()
