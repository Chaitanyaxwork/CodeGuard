> Browser-mode update (2026-12-05): `/scan/` now performs real, limited static checks on explicitly selected files entirely in each visitor’s browser, without installation or uploads. The downloaded Python app remains optional for deeper analysis. See [browser mode](BROWSER_MODE.md) and [installation README](../INSTALLATION-README.md). Earlier references to the static site as informational/demo-only no longer describe `/scan/`.

# Privacy & data handling

**Principle: your source code never leaves your machine.**

| Data | Accessed? | Where it goes |
|---|---|---|
| Source files you point CodeGuard at | read (size-capped, never executed) | memory of the local process; chunks are sent **only** to the configured loopback inference endpoint (default `http://127.0.0.1:11434`) or an in-process llama.cpp model |
| Sensitive files (`.env`, `*.pem`, `*.key`, `id_rsa`, credentials…) | **never read**; listed as skipped | nowhere |
| Secrets inside scanned code | redacted before inference (configurable) and always in logs/reports | — |
| Reports (JSON/Markdown/SARIF) | written where you choose; always finish with mode `0600`, even when overwriting an existing file; symlinked destinations are refused | local disk; contain *redacted* excerpts and root-relative paths |
| Backups of patched files | created only when you confirm a patch; hold the **unredacted** original | `~/.codeguard/backups` (configurable), `0600` files in `0700` directories, no symlinks in the path |
| Git | `git diff` (read-only, with `--no-ext-diff --no-textconv`) | local |

Enforced behaviours (each has a test in `tests/`):

* `ollama_host` must be a loopback address (`localhost`, `127.0.0.0/8`, `::1`). Anything else makes startup fail. **There is no
  override**: the earlier `allow_non_local_host` option has been removed (a config file that still contains it is rejected with an
  explicit message). Look-alike hosts (`127.0.0.1.example.com`, `http://127.0.0.1@example.com`, credentials in the URL) are rejected.
* HTTP proxy environment variables are ignored for inference traffic; HTTP redirects are refused (a local service cannot bounce your
  code to another host); `localhost` is pinned to `127.0.0.1` so DNS / hosts files cannot redirect it.
* The Ollama provider only calls `/api/version`, `/api/tags`, `/api/chat` — never `/api/pull`. Models are installed by you. There is no
  automatic fallback to a different provider: if the local model is unavailable the scan says so and runs static analysis only.
* The optional llama.cpp provider loads a local `.gguf` file in-process and opens no sockets (tested). Its inference timeout cannot be
  enforced safely; this is disclosed in every scan that uses it.
* A full scan with AI enabled opens only loopback sockets and performs no non-local DNS lookups.
* No cloud SDKs or telemetry hosts appear in the source; the dashboard config disables Streamlit usage statistics and binds to 127.0.0.1.
* **Dashboard exposure:** `codeguard dashboard` accepts only `127.0.0.1`, `localhost` and `::1` and rejects everything else (there is no
  override); Streamlit telemetry stays off and XSRF protection stays on; the app also refuses to render if Streamlit is configured to
  listen on a non-loopback address. The dashboard has no user authentication — loopback binding is its only access control, so any
  process or user on the same machine can reach it while it runs.
* **Symlinks:** never followed or scanned — as a target, as any parent component of a target, or inside a project; files are opened
  with per-component `O_NOFOLLOW` (POSIX), so a link swapped in after discovery is refused. Only root-owned aliases directly under `/`
  (e.g. macOS `/tmp`) are accepted as parents.
* **File permissions:** backups `0600`/`0700` and reports `0600` (see table); created exclusively and atomically, never via a wider
  temporary file.
* **No program execution from scanned content:** git is run with `core.fsmonitor=false`, `--no-ext-diff`, `--no-textconv` and hooks off.
* Scanned code never executes; AI output is never executed; the default mode never writes to scanned files.

What is *not* guaranteed:

* On **Windows** POSIX permission bits do not apply, so backup/report privacy depends on the folder's ACL, and the symlink-swap
  protection is check-then-open rather than race-free.
* `--verify-cmd` runs a command *you* supply after a patch; CodeGuard does not vet it.
* Any other process running as you (or as root) on the same machine can read your files, backups, reports and the running dashboard. the local model server (e.g. Ollama) is third-party software that you run and trust; CodeGuard can only
ensure it talks to a loopback endpoint. Streamlit/Typer/Rich are not audited by this project.


## Local database

The web API keeps scan history in one SQLite file, `~/.codeguard/codeguard.db` (`--data-dir` to move it), created `0600` inside a `0700`
directory (never through a symlink). **Stored:** scan metadata (id, status, mode, target path, model, counts, timestamps, warnings, errors),
and per finding its severity/category/rule, relative file path, line range, title, explanation text, a ≤12-line **secret-redacted** excerpt,
and a boolean "has suggested patch"; plus per-scan file lists with SHA-256 hashes, skipped-file reasons, and the API settings you changed.
**Never stored:** source files, patch/replacement code or its explanations (patches live in memory only, for recent scans), secrets, API
tokens, or model prompts/responses. Delete one scan (`DELETE /api/v1/scans/{id}`), clear all finished history (`DELETE /api/v1/scans`), or
delete the file. Schema changes use versioned migrations that back up the database first (`codeguard.db.premigrate-v<N>.bak`, `0600`) and
refuse to touch a database written by a newer version.

## Web API exposure

* Binds to loopback only (`127.0.0.1`, `::1`; `localhost` is mapped to `127.0.0.1`). No flag changes this.
* Rejects requests whose `Host` is not exactly our loopback name and port (DNS rebinding) and whose `Origin` is not the served origin or an
  explicitly configured, exact dev origin. CORS never uses `*` and never allows credentials.
* Mutating requests need a per-launch token (kept in memory, 30-minute lifetime), a JSON content type and a non-cross-site fetch context.
* Scans, file context and fixes only reach directories under the `--allow-root`s given at launch; paths with a symlink in any component are refused.
* Logs are JSON lines with a fixed whitelist of fields (ids, status, counts, timings); request bodies, query strings, source code and secrets are
  never logged. The Swagger/ReDoc pages are disabled because they would load scripts from a CDN.

**Not protected:** any process running as your user can use the API (as it could run the CLI), and the API has no user accounts or
per-user authorisation — the token protects against web pages, not against local malware. Windows: POSIX permission bits do not apply and the
symlink-swap protection is check-then-open rather than race-free.

## Ollama cloud routing

Current Ollama versions can route cloud models through a local API. Use a downloaded local model and disable Ollama cloud features: set `OLLAMA_NO_CLOUD=1` in the **Ollama service's environment**, then restart Ollama, or set `disable_ollama_cloud` to true in its server configuration. Setting this only in CodeGuard's environment does not reconfigure an already running Ollama service. See https://docs.ollama.com/faq#how-do-i-disable-ollamas-cloud-features .

CodeGuard rejects cloud-tagged model identifiers before sending prompts and omits models advertised with remote metadata. Known remote aliases are refused after discovery. This is defense in depth, not proof of what an arbitrary or modified local daemon does: renamed/hidden remote aliases and same-user model changes remain part of the trusted-runtime boundary. Use Ollama local-only mode for this product.
