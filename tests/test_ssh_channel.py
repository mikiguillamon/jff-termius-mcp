"""SSH integration over a local socket pair with ephemeral host keys."""
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import paramiko
from gateway.execution import execute


class Server(paramiko.ServerInterface):
    def __init__(self):
        self.commands = []

    def check_auth_password(self, username, password):
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_exec_request(self, channel, command):
        self.commands.append(command)
        channel.send(b"uptime sample")
        channel.send_exit_status(0)
        channel.shutdown_write()
        return True


class ChannelTests(unittest.TestCase):
    def run_ssh(self, correct, consume=None):
        with tempfile.TemporaryDirectory() as tmp:
            server = Server()
            secret = paramiko.RSAKey.generate(2048)
            key = secret if correct else paramiko.RSAKey.generate(2048)
            path = Path(tmp)/"known_hosts"
            path.write_text(f"example.invalid ssh-rsa {key.get_base64()}\n")
            left, right = socket.socketpair()
            self.addCleanup(left.close)
            self.addCleanup(right.close)
            transport = paramiko.Transport(right)
            self.addCleanup(transport.close)
            transport.add_server_key(secret)
            transport.start_server(event=threading.Event(), server=server)
            target = SimpleNamespace(address="example.invalid", port=22, username="test",
                                     password="dummy", pkey=None)
            original = paramiko.SSHClient.connect
            def connect(client, **kwargs):
                return original(client, sock=left, **kwargs)
            with patch.object(paramiko.SSHClient, "connect", connect):
                result = execute(target, path, "/usr/bin/uptime", consume)
            self.assertEqual(server.commands, [b"/usr/bin/uptime"])
            self.assertEqual(result["exit_code"], 0)
            return result

    def test_strict_channel(self):
        self.assertEqual(self.run_ssh(True)["stdout"], "uptime sample")
        self.assertEqual(self.run_ssh(True, lambda pin: None)["stdout"], "")
        with self.assertRaises(paramiko.BadHostKeyException):
            self.run_ssh(False)
