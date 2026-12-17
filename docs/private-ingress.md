# Private MCP ingress

Coolify uses the `gateway.remote` entrypoint to accept requests from MCPHub. Set `JFF_MCP_TOKEN` to a separate token generated with `openssl rand -hex 32`. The gateway listens on port 8000 and checks the token on each HTTP request, including session requests. The default local deployment stays on loopback.

Do not publish port 8000 to the Internet. Connect through a dedicated private Docker network or authenticated TLS ingress. Configure MCPHub with the /mcp endpoint and Authorization: Bearer <token>. Verify the SDK host/origin protections with the actual internal hostname before enabling ingress.

The shared bearer is for diagnostics. Before enabling an operator, follow the approval and access rules in the [operations guide](operations.md).
