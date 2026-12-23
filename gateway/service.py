"""Diagnostic reads, chat-authorized operator commands and legacy reviewed commands."""
import json
import time
from collections import deque
from contextlib import contextmanager
from dataclasses import asdict
from threading import BoundedSemaphore, Lock
import paramiko
from gateway.approvals import Approvals
from gateway.audit import Audit, digest
from gateway.execution import execute
from gateway.sftp import transfer
from gateway.wordpress import plugin_command, plugins
from gateway.policy import diagnostic_command


class Service:
    def __init__(self, adapter, known_hosts, directory, grants, managed=None, sites=None,
                 chat_timeout=25, chat_commands=False):
        self.managed = managed
        self.chat_commands = chat_commands
        self.chat_timeout = chat_timeout
        self.sites = sites or {}
        self.adapter = adapter
        self.known_hosts = known_hosts
        self.slots = BoundedSemaphore(3)
        self.recent = deque()
        self.lock = Lock()
        self.audit = Audit(directory / "audit.jsonl")
        self.grants = grants
        self.approvals = Approvals(directory / "approvals.db") if grants or (managed and not chat_commands) else None

    @contextmanager
    def bounded(self, actor, action, host="", command=""):
        with self.lock:
            now = time.monotonic()
            while self.recent and self.recent[0] <= now - 60:
                self.recent.popleft()
            if len(self.recent) >= 30:
                raise PermissionError("Rate limited")
            self.recent.append(now)
        if not self.slots.acquire(blocking=False):
            raise PermissionError("Busy")
        try:
            self.audit.record(actor, action, host, command)
            try:
                yield
            except Exception as exc:
                self.audit.record(actor, action, host, command, type(exc).__name__)
                raise
            else:
                self.audit.record(actor, action, host, command, "finished")
        finally:
            self.slots.release()

    def run(self, actor, host_id, target, trust, command, consume=None):
        result = execute(target, trust, command, consume)
        outcome = "uncertain" if result["uncertain"] else "exit:" + str(result["exit_code"])
        self.audit.record(actor, "ssh", host_id, command, outcome)
        return result

    def inventory(self, actor, query):
        with self.bounded(actor, "inventory"):
            return self.adapter.inventory(query)

    def wordpress(self, actor, host_id, site):
        with self.bounded(actor, "wp_plugin_list", host_id, site):
            address, path = self.sites[site]
            endpoint, target, trust = self.adapter.resolve(host_id, managed=True)
            if address != endpoint.address or endpoint.port != 22:
                raise PermissionError("Wrong site")
            command = plugin_command(site, path)
            result = execute(target, trust or self.known_hosts, command, limit=131072)
            self.audit.record(actor, "wp", host_id, command, str(result["exit_code"]))
            return plugins(result, site)

    def hosts(self, actor="hub"):
        with self.bounded(actor, "hosts"):
            return self.adapter.hosts()[:200]

    def inspect(self, host_id, operation, actor="hub"):
        with self.bounded(actor, "inspect", host_id, operation):
            command = diagnostic_command(operation, extended=bool(self.managed))
            if self.managed and actor != "hub":
                endpoint, target, trust = self.adapter.resolve(host_id, managed=True)
                return self.run(actor, host_id, target, trust or self.known_hosts, command)
            endpoint, target = self.adapter.resolve(host_id)
            trust = self.known_hosts
            if self.adapter.probe and self.adapter.probe.matches(endpoint):
                if operation not in {"uptime", "disk", "memory"}:
                    raise PermissionError("Probe restricted")
                trust = self.adapter.probe
            return self.run("hub", host_id, target, trust, command)

    def chat_execute(self, actor, host_id, command):
        """The authenticated SMART client owns conversational confirmation."""
        if not self.chat_commands or not self.managed or actor != self.managed.actor:
            raise PermissionError("Chat commands unavailable")
        if (not isinstance(command, str) or not command.strip() or
                len(command.encode("utf-8")) > 4096 or
                any(not c.isprintable() and c not in "\n\t" for c in command)):
            raise ValueError("Invalid command")
        with self.bounded(actor, "chat_execute", host_id, command):
            endpoint, target, trust = self.adapter.resolve(host_id, managed=True)
            trust = trust or self.known_hosts
            address = endpoint.address if endpoint.port == 22 else f"[{endpoint.address}]:{endpoint.port}"
            keys = (trust if isinstance(trust, paramiko.HostKeys)
                    else paramiko.HostKeys(str(trust))).lookup(address)
            if not keys or len(keys) != 1:
                raise PermissionError("Pin exactly one trusted host key")
            fingerprint = list(keys.values())[0].fingerprint

            def check_key(actual):
                if actual != fingerprint:
                    raise PermissionError("Key changed")

            # The callback verifies the transport pin before command dispatch.
            # It does not claim that a person confirmed this invocation.
            result = execute(target, trust, command, check_key,
                             reviewed_output=True, timeout=self.chat_timeout)
            outcome = "uncertain" if result["uncertain"] else "exit:" + str(result["exit_code"])
            self.audit.record(actor, "ssh", host_id, command, outcome)
            return result

    def sftp(self, actor, host_id, operation, path, content="", encoding="utf8", overwrite=False):
        if not self.chat_commands or not self.managed or actor != self.managed.actor:
            raise PermissionError("SFTP unavailable")
        with self.bounded(actor, "sftp_"+operation, host_id, path):
            endpoint, target, trust = self.adapter.resolve(host_id, managed=True)
            trust = trust or self.known_hosts
            address = endpoint.address if endpoint.port == 22 else f"[{endpoint.address}]:{endpoint.port}"
            keys = (trust if isinstance(trust, paramiko.HostKeys)
                    else paramiko.HostKeys(str(trust))).lookup(address)
            if not keys or len(keys) != 1:
                raise PermissionError("Pin exactly one trusted host key")
            fingerprint = list(keys.values())[0].fingerprint
            return transfer(target, trust, fingerprint, operation, path,
                            timeout=self.chat_timeout, content=content, encoding=encoding, overwrite=overwrite)

    def reviewed(self, actor, host_id, command, token=None):
        with self.bounded(actor, "request" if token is None else "execute", host_id, command):
            managed = self.managed and actor == self.managed.actor
            if (not self.approvals or (not managed and host_id not in self.grants.get(actor, ()))
                    or not command.strip() or
                    not command.isprintable() or len(command.encode()) > 4096):
                raise PermissionError("Command unavailable")
            trust = None
            if managed:
                endpoint, target, trust = self.adapter.resolve(host_id, managed=True)
            else:
                endpoint, target = self.adapter.resolve(host_id)
                if self.adapter.probe and self.adapter.probe.matches(endpoint):
                    raise PermissionError("Probe restricted")
            address = endpoint.address if endpoint.port == 22 else f"[{endpoint.address}]:{endpoint.port}"
            keys = (trust or paramiko.HostKeys(str(self.known_hosts))).lookup(address)
            if not keys or len(keys) != 1:
                raise PermissionError("Pin exactly one trusted host key")
            fingerprint = list(keys.values())[0].fingerprint
            destination = json.dumps(dict(**asdict(endpoint), key=fingerprint), sort_keys=True)
            binding = (actor, destination, digest(command))
            if token is None:
                return {"request_id": self.approvals.request(*binding), "expires_in": 300}

            self.approvals.check(token, *binding)

            def consume(actual):
                if actual != fingerprint:
                    raise PermissionError("Key changed")
                self.approvals.consume(token, *binding)

            return self.run(actor, host_id, target, trust or self.known_hosts, command, consume)

