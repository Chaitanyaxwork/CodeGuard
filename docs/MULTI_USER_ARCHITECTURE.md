> Browser-mode update (2026-12-05): `/scan/` now performs real, limited static checks on explicitly selected files entirely in each visitor’s browser, without installation or uploads. The downloaded Python app remains optional for deeper analysis. See [browser mode](BROWSER_MODE.md) and [installation README](../INSTALLATION-README.md). Earlier references to the static site as informational/demo-only no longer describe `/scan/`.

# Many independent users, no shared scanner

The public website distributes information and links to the application. Each developer installs a separate local backend, dashboard, model runtime, configuration and SQLite history. The browser opens that developer's own loopback address. Identical port numbers on different computers do not conflict.

```text
Public static website → documentation / source release
                         ↓ each developer installs
Developer A: browser → local API → local engine/model → local database
Developer B: browser → local API → local engine/model → local database
```

There is no central Ollama endpoint, shared credential, shared source store or shared scan history. An internet connection can be needed for installation and explicit model downloads, but source analysis remains local.

The default database is under the current OS user's home (`~/.codeguard`). On one machine, use separate OS accounts for different users. Two local instances under one account need distinct ports and explicit `--data-dir` paths if independent histories are desired; they are still mutually accessible to that account. Configure separate backup directories in each instance's config if isolation of backup locations is also required. Directory separation is not authentication or a tenant boundary.

Existing controls remain: loopback-only bind and inference, exact Host/Origin validation, memory-only short-lived tokens, JSON/body limits, authorized roots, safe filesystem traversal, private storage and backups, explicit patch approval and stale-file verification. Do not put this backend behind a public tunnel, reverse proxy, or public address. No multi-tenant service is implemented.

## Future hosted architecture — design note only

A genuinely shared hosted service would change the local-only privacy model. It would require explicit code-upload/repository consent and a separate threat model:

- User authentication, organization membership, tenant-scoped authorization and role-based access on every operation.
- Isolated ephemeral scanning workers, restricted filesystem/network access, no execution of uploaded source, and safe handling of hostile archives and repositories.
- Tenant-aware queues, bounded concurrency, resource quotas, timeouts, rate limits, and fair scheduling.
- Per-tenant storage namespaces and access checks, encryption in transit/at rest, key management, backups, deletion and retention policies.
- Audit logs for access, scans, exports, approvals, and administration, without logging secrets or raw source.
- Explicit permission for repository access and patch delivery; scoped, revocable credentials and reviewed changes rather than writing to arbitrary host paths.
- Tenant-isolated inference infrastructure, prompt/output retention controls, resource limits, and an explicit processor/privacy agreement.
- Abuse monitoring, incident response, recovery, security testing, and operational ownership.

None of these capabilities can be supplied by changing the bind address of the existing local API. This release deliberately implements distribution of independent local installations only.
