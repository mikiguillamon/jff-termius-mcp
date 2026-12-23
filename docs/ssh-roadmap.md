# Chat-authorized SSH administration (1.3.0)

The managed operator can use SSH without the old local approval queue.
Enable this deliberately with JFF_SSH_CHAT_COMMANDS=true on the private
gateway, only after deploying the compatible MCPHub version. The default
remains the existing terminal-review contract (1.2.0). Standalone modes
remain unchanged. The new contract has ssh_execute(host_id, command),
routed exclusively through the destructive SMART executor. No approval
endpoint, token, or client-supplied confirmation flag is introduced.

The trusted authenticated client is responsible for showing the exact
destination/command and obtaining the user's confirmation before dispatch.
MCPHub does not independently verify the human action: possession of an
authorized client session is sufficient to invoke the destructive executor.
Do not enable this mode for shared accounts or untrusted clients. Reader
identities, private bearer authentication, destination authorization and
SSH host-key pinning remain enforced by the gateway. Never automatically
retry a command after an uncertain result.

Commands up to 4096 UTF-8 bytes may include newlines and tabs. Each invocation
returns bounded stdout and stderr (8 KiB per stream), exit code, duration,
truncation, timeout and uncertainty flags. Incomplete/truncated streams
are withheld; common secret markers are filtered but redaction is heuristic.
Never pass credentials in command text or request secret files. The audit
file stores digests and outcomes, not streams or plaintext commands.
Verify the Hub/client retention configuration before enabling this mode:
the gateway cannot control persistence by other components.

JFF_SSH_TIMEOUT sets the watchdog for chat commands (default 25 seconds,
1–120 allowed). Keep it below actual client deadlines. Closing SSH does not
guarantee remote process termination. There is no interactive terminal.

Rollout: deploy the compatible Hub first, with 1.2.0 still supported. Confirm
metadata-only logging, check access scopes and test the 1.3.0 contract on
a disposable account. Verify a successful diagnostic and harmless command,
denial for readers, key changes, truncation and rollback. Roll back by clearing
JFF_SSH_CHAT_COMMANDS and redeploying the gateway; retain its vault.

SFTP is a separate capability: implement bounded transfers with scoped
paths, symlink/traversal protection, overwrite confirmation, and no secret
file exposure by default. It is not part of this release.
