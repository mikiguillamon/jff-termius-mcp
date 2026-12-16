"""Initial fail-closed diagnostic command builder; not an SSH transport."""
from types import MappingProxyType

COMMANDS = MappingProxyType({
    "uptime": "/usr/bin/uptime",
    "disk": "/usr/bin/df -h",
    "memory": "/usr/bin/free -m",
})

def diagnostic_command(operation: str) -> str:
    if type(operation) is not str or operation not in COMMANDS:
        raise ValueError("Unsupported diagnostic")
    return COMMANDS[operation]
