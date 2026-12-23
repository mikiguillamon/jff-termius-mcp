# Operations

## Independent installation

Set up a separate hub, gateway and private network for each customer. Give the installation its own project, Termius account, restricted vault, volume, trust file, console access, encryption key and bearer token. Keep each gateway on a single replica with one writer per volume. If two gateways use the same Docker alias, connect the hub only to its own network.

1. For a new installation create an internal bridge once, for example `docker network create --driver bridge --internal jff-termius-private`. For an existing installation inspect the network and its members before reuse. Both Compose files now treat the network as external. Set JFF_TERMIUS_NETWORK identically in both projects if customizing it. Never remove the network while either application is attached. Separate default networks provide necessary egress.
2. Build compose.coolify.yaml in Coolify, without a public domain, host port or proxy. Configure TERMIUS_SECRETS_KEY and JFF_MCP_TOKEN as runtime secrets only. Use separate high-entropy values, at least 32 ASCII characters for the bearer. Preserve the existing /data mount and key. For a new volume only, follow authentication.md. The initial config denies every host.
3. Deploy the corresponding hub variant compose.smart.fourvenues.dinahosting.termius.yaml. In the hub repository run `node connectors/dinahosting/scripts/compose.mjs --write` to regenerate and run without the flag to validate. Register a streamable-http server at `http://termius-gateway:8000/mcp` with its hidden Authorization bearer. Restrict its group to intended users. All members of the shared connection have the same diagnostic permissions.
4. Via SMART search for Termius, describe each tool and require reviewed / call_read_tool. Verify the empty allowlist before granting access. Follow first-ssh.md. A contract mismatch must stay blocked. Check the URL, version, hashes and tenant restrictions before any change.

## Host permissions

Use the trusted gateway console. Keep cloud sync and admin inventory from writing concurrently. For offline maintenance stop the service and run a one-off container with the same volume and runtime settings. Do not initialize a second vault. List locally with `python -m gateway.admin list`. It includes private addresses and usernames. Never paste the inventory into chat.

Grant one host with `python -m gateway.admin allow HOST_ID`, or grant a snapshot of a direct group with `python -m gateway.admin allow GROUP_ID --group`. No descendants or future additions are included. Review the current membership first. Explicitly provision each server key in /data/known_hosts. Use revoke in place of allow to remove access. Revocation of a snapshot removes all its entries even if also granted elsewhere. Regranting or revoking clears command privileges on affected entries. Restart to apply. For emergency revocation stop the service first. The optional bootstrap variable is independent and must be removed separately.

Inventory returns up to 200 authorized IDs, labels and direct group IDs. Treat labels and output as untrusted data. Structured Linux diagnostics are uptime, disk, memory, inodes, kernel, cpu_count, clock, load and vmstat. Managed mode additionally permits processes, services, containers, identity and os. Availability depends on server utilities and remote account permissions.

## Managed SMART mode

Set JFF_TERMIUS_USER to the exact existing work username to opt into contract 1.2.0 by default. Deploy its matching hub policy and identity adapter first. MCPHub replaces caller metadata with the authenticated work identity. The private gateway checks this metadata and the existing hub bearer together. The bearer holder is trusted as the identity proxy. Never distribute it to clients. A holder with direct gateway access could assert the configured username. Do not mix this mode with dedicated operator tokens. JFF_TERMIUS_READERS optionally names existing read-only principals separated by commas. They keep separate identities and cannot request or execute custom commands. Clear JFF_TERMIUS_USER and restart to return to the previous access model.

* Search termius_inventory by query or use the empty string for all entries. The response omits addresses, usernames and authentication material. termius_hosts lists authorized destinations. The cloud inventory and Known Hosts are refreshed every five minutes. A missing, invalid or ambiguous cloud key never grants SSH. For a trusted entry the gateway retains only a digest of the destination tuple and public fingerprint under /data/verified-hosts. It checks the association again after refresh. A changed tuple or key requires administrator investigation. Never reset a pin just to clear an error.
* This mode authorizes the named operator across the vault's existing trusted destinations, including the previously verified bootstrap host. Individual manual grants and the bootstrap variable remain independent sources of trust. Removing a manual grant alone does not remove a cloud authorization. To stop all access immediately stop the gateway, then review the active mode and each grant.
* Use ssh_inspect with a listed ID and a fixed diagnostic. Add approved WordPress sites to JFF_WP_SITES as comma-separated domain:hostname:directory entries. Paths are absolute or relative to the SSH home, with no interpolation or spaces. wp_plugin_list accepts a host ID and the exact domain. It checks the configured hostname on port 22, skips regular plugins, themes, packages and update checks, and validates the home domain before returning selected JSON fields. WP-CLI still loads WordPress configuration and must-use code. Only register trusted installations. PHP output over 128 KiB is rejected.
* For other commands use steps 1–3 below with the existing SMART account. No dedicated token is required in managed mode. Human review remains mandatory. No remote approval tool exists. To use chat authorization instead, see ssh-roadmap.md and the opt-in 1.3.0 contract.

## Optional reviewed commands

For standalone 1.1.0 deployments only, do not give a write-capable bearer to a shared hub account. Use a dedicated authenticated operator route restricted to one person and a separate long random bearer generated and stored privately. Configure only its SHA-256 digest (raw token bytes without newline) under operators in /data/config.json. Example fragment with placeholders follows.

```json
{"operators":{"operator1":{"sha256":"<64 lowercase hex characters>","hosts":["<already authorized ID>"]}}}
```

Restart and check the operator contract (1.1.0) in the hub. Each operator can read the instance's authorized hosts. Use separate instances for different read scopes. Only listed IDs can receive commands and only one verified key per destination is allowed. The hub's original bearer can never execute them. Remove the operator entry and restart to revoke its access. Rotate a compromised operator token and its digest immediately.

1. Request `ssh_request` through call_write_tool with host_id and command. Never place secrets in commands. The client or hub might retain arguments. Keep the returned request_id private.
2. An authorized human on the protected container terminal runs `python -m gateway.admin approve -- REQUEST_ID`, checks identity, target, key and expiry, re-enters the exact command independently, reviews the escaped text and types APPROVE. Use `reject` to refuse. Terminal access is the approval boundary. Keep individual operator attribution in Coolify access logs since container users may share a UID.
3. Call `ssh_execute` through call_destructive_tool with the same bearer, exact host_id, command and request_id within 300 seconds of requesting. Approval is consumed before dispatch and cannot be replayed. A disconnect can leave the outcome unknown. Check state independently before requesting a retry. Exit status only is returned for flexible commands in legacy reviewed mode. The optional managed chat mode is described in [SSH administration](ssh-roadmap.md).

## Maintenance and recovery

Stop writes before taking an encrypted offline copy of `/data`. Store the encryption key separately. Keep `audit.jsonl` and `approvals.db` accessible only to the gateway user. Use a protected external archive if you need longer retention or evidence of tampering.

Restore into an isolated instance with networking disabled initially. Check UID 10001, the mount path and the original key before starting. Leave operators disabled until outstanding approvals expire and you have rotated the operator tokens. If the vault disappears, the session signs out unexpectedly or decryption fails, stop and check the mount, key reference and backup before making any authentication changes.

Before upgrading record the current image digest and config, test rollback on a copy, review upstream changes and regenerate requirements.lock using the uv command in its header. Run pip-audit and review Git dependencies separately. Verify both exported contracts with `python -m tests.contract` and `python -m tests.contract --operators` against the corresponding MCPHub test fixtures. Review any change in functionality, risk, hashes and version before deploying. Run container CI, hub policy tests and Compose validation. Deploy a compatible hub first. After gateway replacement verify the session by reading authorized inventory and repeat approved diagnostics via SMART. Roll back to the recorded image and compatible policy with the same volume and secrets if verification fails. Never run compose down with volume removal.

