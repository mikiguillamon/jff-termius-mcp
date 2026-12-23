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


def execute(target, trust, command, consume=None, *, limit=MAX_BYTES,
            timeout=25, reviewed_output=False):
    if type(timeout) is not int or not 1 <= timeout <= 120:
        raise ValueError("Invalid execution timeout")
    if type(limit) is not int or not 1 <= limit <= 131072:
        raise ValueError("Invalid output limit")
    client = paramiko.SSHClient()
    started = time.monotonic()
    deadline = started + timeout
    timer = threading.Timer(timeout, client.close)
    timer.start()
    try:
        connect(client, target, trust, min(6, timeout))
        transport = client.get_transport()
        channel = transport.open_session(timeout=min(4, timeout))
        channel.settimeout(min(4, timeout))
        if time.monotonic() >= deadline:
            raise TimeoutError()
        if consume is not None:
            consume(transport.get_remote_server_key().fingerprint)
        if time.monotonic() >= deadline:
            raise TimeoutError()
        channel.exec_command(command)
        channel.shutdown_write()
        output, errors = bytearray(), bytearray()
        code = None
        truncated = stderr_truncated = False
        # Drain both streams fairly. Bounded retention is independent of draining:
        # noisy output must not close a still-running remote command prematurely.
        while time.monotonic() < deadline:
            progressed = False
            if channel.recv_ready():
                chunk = channel.recv(4096)
                remaining = limit - len(output)
                output.extend(chunk[:remaining])
                truncated |= len(chunk) > remaining
                progressed = True
            if channel.recv_stderr_ready():
                chunk = channel.recv_stderr(4096)
                remaining = limit - len(errors)
                errors.extend(chunk[:remaining])
                stderr_truncated |= len(chunk) > remaining
                progressed = True
            if not progressed:
                if channel.exit_status_ready() and (channel.closed or channel.eof_received):
                    code = channel.recv_exit_status()
                    break
                time.sleep(0.025)
        visible = (consume is None or reviewed_output) and code not in (None, -1)
        # Do not expose partial output: the redactor may miss a split secret marker.
        return dict(stdout=redact(output) if visible and not truncated else "",
                    stderr=redact(errors) if visible and not stderr_truncated else "",
                    exit_code=code, truncated=truncated, stderr_truncated=stderr_truncated,
                    timed_out=time.monotonic() >= deadline, uncertain=code in (None, -1),
                    duration_ms=round((time.monotonic()-started)*1000))
    finally:
        timer.cancel()
        client.close()
