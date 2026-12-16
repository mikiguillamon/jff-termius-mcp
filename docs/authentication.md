# Administrative authentication (staging)

Use a restricted test vault, not your complete production vault. Never paste passwords or SSO callbacks into chat, CI, environment variables or GitHub.

After the staging image is validated and the private config directory exists:

```sh
docker compose run --rm gateway termius login
```

For Google SSO use `termius login google`. Follow the upstream terminal prompts privately. Both the CLI and gateway use /data/.termius through HOME=/data and TERMIUS_DATA. Keep the persistent volume private; the upstream headless secret store can contain decryptable credentials.

Do not run the CLI concurrently with the gateway. Stop the gateway before administrative login or logout. Do not expose upstream MCP login tools.

Start with an empty allowlist. Add only a disposable SSH host with a verified host key and a restricted remote account. The gateway is loopback-only; no external endpoint is enabled yet.

Authentication and persistence still require real staging validation.
