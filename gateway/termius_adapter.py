"""Restricted adapter to the pinned upstream Termius runtime."""
from gateway.execution import redact
from gateway.hosts import Endpoint, authorize

class TermiusAdapter:
    def __init__(self, runtime, allowed, probe=None, trust=None):
        self.trust = trust
        self.probe = probe
        self.runtime = runtime
        self.allowed = frozenset(allowed)

    def _entries(self, inventory=False):
        from termius.core.models.terminal import Host
        from termius.core.ssh_merge import get_merged_ssh_config
        from termius.sync import ensure_fresh
        ensure_fresh(self.runtime, ttl=300 if self.trust else 60)
        if self.trust:
            self.trust.update(self.runtime)
        candidates = []
        for host in self.runtime.storage.get_all(Host):
            config = get_merged_ssh_config(host)
            identity = config.identity
            if host.id is None or not host.address or not identity or not identity.username:
                continue
            endpoint = Endpoint(str(host.id), host.address,
                                int(config.port or 22), identity.username)
            if inventory and self.trust:
                yield endpoint, host, config
            elif self.probe and self.probe.matches(endpoint):
                candidates.append((endpoint, host, config))
            elif endpoint in self.allowed or (self.trust and self.trust.pin(endpoint)):
                yield endpoint, host, config

        if len(candidates) == 1:
            yield candidates[0]

    def inventory(self, query):
        with self.runtime.lock:
            rows = []
            for endpoint, host, _ in self._entries(inventory=True):
                label = redact((host.label or endpoint.address).encode())[:120]
                if query.casefold() not in (label+" "+endpoint.address+" "+endpoint.host_id).casefold():
                    continue
                key = self.trust.pin(endpoint)
                if self.probe and self.probe.matches(endpoint):
                    key = self.probe.key
                rows.append(dict(id=endpoint.host_id, label=label,
                                 group_id=str(host.group.id) if host.group else None,
                                 key_status="pinned" if key else "manual" if endpoint in self.allowed else "unverified"))
            return {"total":len(rows), "hosts":rows[:200]}

    def hosts(self):
        with self.runtime.lock:
            return [{"id": e.host_id, "label": redact((h.label or e.address).encode())[:120],
                     "group_id": str(h.group.id) if h.group else None}
                    for e, h, _ in self._entries()]

    def resolve(self, host_id, managed=False):
        from termius.core.ssh_exec import ssh_target
        with self.runtime.lock:
            matches = [(e,h,c) for e,h,c in self._entries() if e.host_id == host_id]
            if len(matches) != 1:
                raise PermissionError("Host unavailable")
            endpoint, host, config = matches[0]
            if managed and self.trust:
                import paramiko
                key = self.probe.key if self.probe and self.probe.matches(endpoint) else self.trust.pin(endpoint)
                if key:
                    keys = paramiko.HostKeys()
                    name = endpoint.address if endpoint.port == 22 else f"[{endpoint.address}]:{endpoint.port}"
                    keys.add(name, key.get_name(), key)
                    return endpoint, ssh_target(host, config), keys
                authorize(endpoint, self.allowed)
                return endpoint, ssh_target(host, config), None
            if not self.probe or not self.probe.matches(endpoint):
                authorize(endpoint, self.allowed)
            return endpoint, ssh_target(host, config)
