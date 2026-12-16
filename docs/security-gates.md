# Production release gates

Upstream tree: ae0e83f50a8c8c152e22e58dba8cd68805caeb6b. Resolve and pin the corresponding commit before building.

Status: staging only; no real vault credentials until source and dependency review is complete.

## Mandatory controls
- Reject unknown or changed SSH host keys; provision known_hosts out of band.
- Disable agent and local-key fallback.
- Do not expose upstream login, sync, inventory, exec or SFTP tools directly.
- Default-deny host authorization using stable IDs and verified endpoint identity.
- Structured read operations only; arbitrary shell commands require external human approval.
- Approval binds actor, target, command, expiry and nonce; atomically consume once.
- Never expose vault secrets or raw exception details. Restrict output and audit access.
- Separate approval identity from MCP service identity.
- Timeout does not guarantee remote process termination; report uncertain outcomes.
- Test against a disposable SSH host and restricted Termius vault before production.

## Release evidence
Source review, pinned dependency lock, vulnerability scan, container build, adversarial policy tests, real sync and SSH test, MCPHub integration and revocation test are all required.
