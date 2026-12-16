# JFF Termius MCP

Private MCP gateway for Termius Cloud inventory and credentials. Each operation opens a fresh, verified SSH channel. Interactive desktop sessions are not reused. The gateway never exports passwords, private keys or the full vault over MCP.

* [Installation, administration, recovery and upgrades](docs/operations.md)
* [SSH bootstrap](docs/first-ssh.md)
* [Security review and boundaries](docs/security-gates.md)

In [managed SMART mode](docs/operations.md#managed-smart-mode) the existing work account can search the synchronized inventory, inspect trusted hosts, list WordPress plugins and request reviewed commands. No new operator credentials are needed.

The legacy gateway advertises only `termius_hosts` and `ssh_inspect`. MCPHub reviews these as reads for the exact internal URL, implementation, version and tool fingerprints. A separate operator configuration enables local approval requests and single-use execution. No MCP method can approve a command.

Run the suite in an isolated Python 3.12 environment with `python -m pip install -r requirements.lock` and `python -m unittest discover -s tests -v`. The SSH integration test uses ephemeral keys and a socket pair without external network access.
