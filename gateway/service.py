"""Read-only staging service. No arbitrary command or write tool."""
from gateway.policy import diagnostic_command
from gateway.ssh_security import connect

class Service:
    def __init__(self, adapter, known_hosts):
        self.adapter = adapter
        self.known_hosts = known_hosts

    def inspect(self, host_id, operation):
        import paramiko
        from termius.core.ssh_exec import _exec_command
        from termius.core.ssh_control import Deadline
        command = diagnostic_command(operation)
        _, target = self.adapter.resolve(host_id)
        client = connect(paramiko.SSHClient(), target, self.known_hosts, 15)
        try:
            result = _exec_command(client, target, target.username,
                                   command, Deadline(15), None)
            return {k: result[k] for k in ("stdout", "stderr", "exit_code",
                                            "truncated", "timed_out")}
        finally:
            client.close()
