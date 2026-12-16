# Local staging

Build with docker compose build. Use a private config directory with config.json based on config.example.json and a verified known_hosts file. Do not commit this directory. The default local container binds loopback and publishes no ports. Authentication for the Coolify variant is described in [operations](operations.md). Keep operator grants empty during initial diagnostics.
