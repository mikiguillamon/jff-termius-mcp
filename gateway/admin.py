"""Local-only administration. Run from a trusted container terminal."""
import argparse
from contextlib import closing
import getpass
import sys
from gateway.approvals import Approvals
from gateway.audit import Audit, digest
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
            if host.id is not None and host.address and cfg.identity and cfg.identity.username:
                rows.append(dict(host_id=str(host.id), label=host.label,
                                 group_id=str(host.group.id) if host.group else None,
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

def decide(token, approve):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise SystemExit("Use an authenticated interactive terminal")
    directory = Path(os.environ["TERMIUS_DATA"]).parent
    store = Approvals(directory / "approvals.db")
    actor, target, expected, expiry = store.pending(token)
    print(json.dumps(dict(actor=actor.split(":")[0], endpoint=json.loads(target),
                          expires_unix=expiry, sha256=expected), indent=2))
    if approve:
        command = getpass.getpass("Enter exact command from trusted change request: ")
        if digest(command) != expected:
            raise SystemExit("Command mismatch")
        print(json.dumps(command, ensure_ascii=True))
        if input("Type APPROVE to run once: ") != "APPROVE":
            raise SystemExit("Cancelled")
    approver = "terminal:" + str(os.getuid())
    store.decide(token, approver, approve)
    with closing(Audit(directory / "audit.jsonl")) as audit:
        audit.record(approver, "approved" if approve else "rejected",
                     json.loads(target)["host_id"], token)


def change(config, action, selector, group, inventory_rows):
    if group and action == "allow":
        matches = [r for r in inventory_rows if r["group_id"] == selector]
        if not matches:
            raise SystemExit("Empty or unavailable group")
    elif action == "allow":
        matches = [r for r in inventory_rows if r["host_id"] == selector]
        if len(matches) != 1:
            raise SystemExit("Host unavailable or ambiguous")
    else:
        matches = []
    groups = config.setdefault("group_snapshots", {})
    ids = {r["host_id"] for r in matches}
    if group:
        removed = set(groups.pop(selector, []))
        if matches:
            groups[selector] = sorted(ids)
    else:
        removed = {selector}
    rows = [r for r in config["allowed_hosts"] if r["host_id"] not in removed | ids]
    for operator in config.get("operators", {}).values():
        operator["hosts"] = sorted(set(operator["hosts"]) - (removed | ids))
    config["allowed_hosts"] = rows + [
        {k: row[k] for k in ("host_id", "address", "port", "username")} for row in matches]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["list","allow","revoke","approve","reject"])
    parser.add_argument("selector", nargs="?")
    parser.add_argument("--group", action="store_true")
    args = parser.parse_args()
    if args.action == "list":
        print(json.dumps(inventory(), indent=2))
        return
    if not args.selector:
        parser.error("ID required")
    if args.action in {"approve", "reject"}:
        return decide(args.selector, args.action == "approve")
    path = Path(os.environ["JFF_CONFIG"])
    config = json.loads(path.read_text())
    change(config, args.action, args.selector, args.group, inventory() if args.action == "allow" else [])
    save(path, config)
    print("Saved. Restart gateway to apply. Trusted known_hosts still required.")


if __name__ == "__main__":
    main()
