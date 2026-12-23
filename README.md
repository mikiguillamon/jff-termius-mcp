# JFF Termius MCP

This gateway lets JFF use approved Termius hosts from MCPHub. Each operation opens its own SSH channel and verifies the host key. Desktop sessions, passwords, private keys and the complete vault stay outside MCP.

- [Install, operate and restore the gateway](docs/operations.md)
- [Verify the first SSH host](docs/first-ssh.md)
- [Review the security boundaries](docs/security-gates.md)

In [managed SMART mode](docs/operations.md#managed-smart-mode), sign in with the existing work account to search the synchronized inventory, inspect approved hosts or list WordPress plugins. Managed mode adds fixed process, service, container, identity and OS queries. [Chat-authorized SSH (1.3.0)](docs/ssh-roadmap.md) is an opt-in alternative for the authenticated operator, returning bounded command output without terminal approval. [SFTP (1.4.0)](docs/sftp.md) adds bounded list, download and upload tools on that profile. Without this opt-in, an authorized person must approve each command in the protected container terminal.

The legacy gateway offers `termius_hosts` and `ssh_inspect`. MCPHub treats them as reads once it matches the internal URL, implementation, version and tool fingerprints. Command requests and single-use execution require the operator configuration described in the [operations guide](docs/operations.md). Approval happens in the terminal.

To run the tests, create a Python 3.12 environment, install `requirements.lock` with `python -m pip install -r requirements.lock` and run `python -m unittest discover -s tests -v`. The SSH integration test uses temporary keys and a local socket pair.

