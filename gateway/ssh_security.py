"""Strict SSH client configuration for the Termius adapter."""
from pathlib import Path

def configure_client(client, known_hosts: Path):
    import paramiko
    from gateway.probe import Probe
    if isinstance(known_hosts, paramiko.HostKeys):
        for name, keys in known_hosts.items():
            for kind, key in keys.items():
                client.get_host_keys().add(name, kind, key)
    elif isinstance(known_hosts, Probe):
        client.get_host_keys().add(known_hosts.address, "ssh-ed25519", known_hosts.key)
    elif not known_hosts.is_file():
        raise ValueError("Trusted known_hosts file required")
    else:
        client.load_host_keys(str(known_hosts))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    return client

def connect(client, target, known_hosts: Path, timeout: int = 15):
    if type(timeout) is not int or not 1 <= timeout <= 30:
        raise ValueError("Invalid timeout")
    if not target.password and target.pkey is None:
        raise ValueError("Explicit Termius credential required")
    try:
        configure_client(client, known_hosts)
        client.connect(hostname=target.address, port=target.port,
                       username=target.username, password=target.password,
                       pkey=target.pkey, allow_agent=False, look_for_keys=False,
                       timeout=timeout, banner_timeout=timeout, auth_timeout=timeout)
    except Exception:
        client.close()
        raise
    return client
