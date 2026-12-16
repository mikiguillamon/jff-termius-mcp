"""Single bounded non-interactive SSH channel per invocation."""
import re
import threading
import time
import paramiko
from gateway.ssh_security import connect

MAX_BYTES = 8192
SECRET = re.compile(r"(?i)authorization|bearer\s|password|token|secret|private key|api[_-]?key|://[^/\s]*@")


def redact(data):
    text = data.decode("utf-8", "replace")
    if SECRET.search(text):
        return "[redacted]"
    return "".join(c for c in text if c.isprintable() or c in "\n\t")


def execute(target, trust, command, consume=None, *, limit=MAX_BYTES):
    client = paramiko.SSHClient()
    deadline = time.monotonic() + 25
    timer = threading.Timer(25, client.close)
    timer.start()
    try:
        connect(client, target, trust, 6)
        transport = client.get_transport()
        channel = transport.open_session(timeout=4)
        channel.settimeout(4)
        if time.monotonic() >= deadline:
            raise TimeoutError()
        if consume is not None:
            consume(transport.get_remote_server_key().fingerprint)
        channel.exec_command(command)
        channel.shutdown_write()
        output = bytearray()
        code = None
        truncated = False
        while time.monotonic() < deadline:
            if channel.recv_ready():
                chunk = channel.recv(4096)
                output.extend(chunk)
                if len(output) > limit:
                    truncated = True
                    break
            elif channel.recv_stderr_ready():
                channel.recv_stderr(4096)
            elif channel.exit_status_ready() and (channel.closed or channel.eof_received):
                code = channel.recv_exit_status()
                break
            else:
                time.sleep(0.025)
        return dict(stdout=redact(output) if consume is None and not truncated else "",
                    exit_code=code, truncated=truncated, timed_out=time.monotonic() >= deadline,
                    uncertain=code in (None, -1))
    finally:
        timer.cancel()
        client.close()
