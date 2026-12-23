"""Only complete, fixed diagnostic invocations are eligible for automatic execution."""
from types import MappingProxyType

LEGACY_COMMANDS = MappingProxyType({
    "uptime": "/usr/bin/uptime",
    "disk": "/usr/bin/df -h",
    "memory": "/usr/bin/free -m",
    "inodes": "/usr/bin/df -i -l",
    "kernel": "/usr/bin/uname -sr",
    "cpu_count": "/usr/bin/nproc",
    "clock": "/usr/bin/date -u",
    "load": "/usr/bin/cat /proc/loadavg",
    "vmstat": "/usr/bin/vmstat 1 2",
})

COMMANDS = MappingProxyType({
    **LEGACY_COMMANDS,
    "processes": "/usr/bin/ps -eo pid,ppid,stat,comm",
    "services": "/usr/bin/systemctl list-units --type=service --no-pager --plain --no-legend",
    "containers": "/usr/bin/docker ps --format '{{.Names}}\\t{{.Status}}'",
    "identity": "/usr/bin/id",
    "os": "/usr/bin/uname -srm",
})


def diagnostic_command(operation: str, *, extended=True) -> str:
    commands = COMMANDS if extended else LEGACY_COMMANDS
    if type(operation) is not str or operation not in commands:
        raise ValueError("Unsupported diagnostic")
    return commands[operation]

