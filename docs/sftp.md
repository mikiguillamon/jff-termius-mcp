# SFTP over Intelligence Layer (1.4.0)

The managed chat-command profile exposes three file tools on the same
verified Termius destinations:

- sftp_list(host_id, path="."): reads up to 100 directory entries.
- sftp_read(host_id, path, encoding="utf8"): downloads up to 32 KiB.
  Use base64 for binary data. The result includes the byte count and SHA-256.
- sftp_write(host_id, path, content, encoding="utf8", overwrite=false):
  uploads up to 32 KiB. Existing destinations require explicit overwrite
  authorization from chat. Uploads use an exclusively created sibling
  temporary file and an atomic rename; POSIX rename must be supported
  for overwrites. Ownership and ordinary mode are preserved where possible.
  ACLs, extended attributes and special mode bits are not preserved.

The operator profile is required for all three tools, including lists.
Readers cannot use SFTP. Download and upload require chat confirmation
through the destructive SMART executor. List uses the read executor.
Relative paths are resolved from the remote SFTP home. Absolute paths are
available under the SSH account's privileges. This is not a filesystem sandbox.
The gateway rejects traversal, symbolic links, pseudo-filesystems, and
common credential paths; these checks reduce accidental exposure but
cannot protect against all secrets or hostile concurrent changes on the
remote system. Never retrieve or upload secrets. No file contents or raw
paths are stored by the gateway audit. Verify Hub payload logging remains
disabled. A successful upload is not a backup; verify the destination before
retry after an error. Temporary files may remain if the connection drops.

Each transfer is bounded by the existing SSH timeout and the MCP HTTP body
limit. Larger files and arbitrary streaming are not yet supported; the
JSON encoding and client limits can reduce the usable 32 KiB maximum.

Rollout: deploy the compatible Hub first, then gateway 1.4.0, refresh the
Termius connection and verify the announced eight-tool contract. Test a
directory listing and, with explicit chat authorization, a disposable file
upload/download with matching SHA-256. Roll back to 1.3.0 if necessary.
