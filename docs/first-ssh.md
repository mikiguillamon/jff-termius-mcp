# First SSH

Use a low-risk account with permission for the three diagnostics. Obtain the public host key through a trusted channel, such as a verified console or a previously validated known_hosts entry. Compare its SHA256 fingerprint independently. Never enroll a network observation by itself.

For a single ED25519 endpoint on port 22, set the runtime variable JFF_SSH_PROBE to the exact address, username and public key body separated by colons. Use only the base64 field of the verified public key. The gateway requires a unique Termius match and rejects changed keys. This authorization permits only uptime, disk and memory and can never receive arbitrary commands. Remove the variable and redeploy to revoke. Do not rely on an admin revoke alone while it exists.

For permanent access use the explicit ID and endpoint procedure in operations.md. Install the verified key in OpenSSH format in /data/known_hosts with [address]:port for nonstandard ports. Restrict access to the gateway user.

After deployment use SMART search, describe and call_read_tool for termius_hosts, then ssh_inspect with the returned host_id and each operation. Require exit_code zero and no timeout, truncation or uncertain status. Verify revocation with another inventory read after removal.
