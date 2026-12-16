"""Only complete, fixed diagnostic invocations are eligible for automatic execution."""
from types import MappingProxyType

COMMANDS = MappingProxyType({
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


def diagnostic_command(operation: str) -> str:
    if type(operation) is not str or operation not in COMMANDS:
        raise ValueError("Unsupported diagnostic")
    return COMMANDS[operation]
