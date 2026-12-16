"""Restricted adapter to the pinned upstream Termius runtime."""
from gateway.execution import redact
from gateway.hosts import Endpoint, authorize

class TermiusAdapter:
    def __init__(self, runtime, allowed, probe=None):
        self.probe = probe
        self.runtime = runtime
        self.allowed = frozenset(allowed)

    def _entries(self):
        from termius.core.models.terminal import Host
        from termius.core.ssh_merge import get_merged_ssh_config
        from termius.sync import ensure_fresh
        ensure_fresh(self.runtime, ttl=60)
        candidates = []
        for host in self.runtime.storage.get_all(Host):
            config = get_merged_ssh_config(host)
            identity = config.identity
            if host.id is None or not host.address or not identity or not identity.username:
                continue
            endpoint = Endpoint(str(host.id), host.address,
                                int(config.port or 22), identity.username)
            if self.probe and self.probe.matches(endpoint):
                candidates.append((endpoint, host, config))
            elif endpoint in self.allowed:
                yield endpoint, host, config

        if len(candidates) == 1:
            yield candidates[0]

    def hosts(self):
        with self.runtime.lock:
            return [{"id": e.host_id, "label": redact((h.label or e.address).encode())[:120],
                     "group_id": str(h.group.id) if h.group else None}
                    for e, h, _ in self._entries()]

    def resolve(self, host_id):
        from termius.core.ssh_exec import ssh_target
        with self.runtime.lock:
            matches = [(e,h,c) for e,h,c in self._entries() if e.host_id == host_id]
            if len(matches) != 1:
                raise PermissionError("Host unavailable")
            endpoint, host, config = matches[0]
            if not self.probe or not self.probe.matches(endpoint):
                authorize(endpoint, self.allowed)
            return endpoint, ssh_target(host, config)
