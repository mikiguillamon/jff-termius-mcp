# Staging (not production)

Build with docker compose build. Create a private config directory with config.json based on config.example.json and a known_hosts file verified out of band. Do not commit this directory. The default allowlist is empty.

The MCP binds loopback inside its container. No port is published. Do not change the bind address or publish it until authenticated ingress and authorization tests are complete. No write tools are registered.

Pending: dependency lock and vulnerability audit, upstream login workflow verification, real vault sync, SSH integration tests, independent approval UI, output redaction, rate limiting, remote authentication, Coolify and MCPHub validation.
