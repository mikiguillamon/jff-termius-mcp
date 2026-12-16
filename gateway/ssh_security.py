"""Strict SSH client configuration for the future Termius adapter."""
from pathlib import Path

def configure_client(client, known_hosts: Path):
    import paramiko
    if not known_hosts.is_file():
        raise ValueError("Trusted known_hosts file required")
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
