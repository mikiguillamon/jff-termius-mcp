# First SSH test

Use the trusted Coolify container terminal. Do not send inventory or credentials to chat.

1. Stop other vault writers. Run python -m gateway.admin list to inspect host IDs locally.
2. Select a disposable or low-risk test host. Independently verify its SSH host key using an existing trusted connection or server console. Install the verified public host key in /data/known_hosts (OpenSSH format, [host]:port for nonstandard ports). Never trust ssh-keyscan alone.
3. Run python -m gateway.admin allow HOST_ID.
4. Restart the gateway to reload the allowlist. The volume and encryption passphrase must remain unchanged.
5. Test only uptime, disk and memory through the MCP. Revoke with python -m gateway.admin revoke HOST_ID and restart.

The admin CLI is not exposed as an MCP tool. Do not enable remote ingress until network and authentication tests pass. No arbitrary commands are available.
