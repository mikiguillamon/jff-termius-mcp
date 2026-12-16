# Private network

Follow [operations](operations.md) for network ownership and deployment order. Both projects reference the same externally managed internal bridge. Preserve the existing network on upgrade. Provision a separate internal bridge per new tenant before deployment. The internal address is http://termius-gateway:8000/mcp. Keep Host and Origin checks enabled. Never publish port 8000.
