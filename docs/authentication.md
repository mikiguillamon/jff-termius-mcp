# Administrative authentication (staging)

Use a restricted test vault, not your complete production vault. Never paste passwords or SSO callbacks into chat, CI, environment variables or GitHub.

After the staging image is validated and the private config directory exists:

```sh
docker compose run --rm gateway termius login
```

For Google SSO use `termius login google`. Follow the upstream terminal prompts privately. Both the CLI and gateway use /data/.termius through HOME=/data and TERMIUS_DATA. Keep the persistent volume private; the upstream headless secret store can contain decryptable credentials.

Do not run the CLI concurrently with the gateway. Stop the gateway before administrative login or logout. Do not expose upstream MCP login tools.

For a new instance start with an empty allowlist. Follow first-ssh.md only after validating the account. Never repeat login as part of normal upgrades. The Coolify variant uses the private bearer entrypoint.
