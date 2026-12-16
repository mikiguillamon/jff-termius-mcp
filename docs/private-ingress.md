# Private MCP ingress

The optional gateway.remote entrypoint requires JFF_MCP_TOKEN (generate with openssl rand -hex 32). It binds port 8000 and checks every HTTP request, including session requests. The default deployment remains loopback-only.

Do not publish port 8000 to the Internet. Connect through a dedicated private Docker network or authenticated TLS ingress. Configure MCPHub with the /mcp endpoint and Authorization: Bearer <token>. Verify the SDK host/origin protections with the actual internal hostname before enabling ingress. This is a single service identity, not per-user authorization.

Never reuse TERMIUS_SECRETS_KEY as the MCP token. Do not commit either. The remote entrypoint is not enabled by default and must pass integration tests before deployment.
