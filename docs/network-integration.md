# Dedicated network integration (staging)

Create a dedicated Docker network on the Coolify host: docker network create jff-termius-private

Attach only the hub and gateway services using an external network named jff-termius-private. Give gateway the alias termius-gateway. Keep their existing default networks for outbound access. Do not publish ports or configure a public domain. Preserve the existing Termius volume and encryption key.

The hub endpoint will be http://termius-gateway:8000/mcp with Authorization: Bearer <JFF_MCP_TOKEN>. Validate the SDK Host/Origin checks and authenticated initialize/list calls before authorizing any host. Do not disable DNS rebinding protection globally.

This network must be provisioned before changing either deployment. The existing hub compose generator must preserve the extra network on regeneration. Do not redeploy the hub until its generated configuration is reviewed.

The current default gateway remains loopback-only.
