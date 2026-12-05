# CodeGuard — Local AI Code Review & Security Linter

Find bugs, security issues, performance problems and code smells with **deterministic static rules plus a
locally running LLM (Ollama / llama.cpp)**. Your source code is processed on your machine and is never sent anywhere.

* No OpenAI / Anthropic / Gemini / cloud APIs, no telemetry, no analytics, no automatic model downloads.
* Works offline after installation. CPU-only is supported (an 8 GB machine should use a ~3B quantised model).
* Read-only by default. Patches are applied only when you explicitly ask, after a diff and confirmation, with a backup.

## Install

```bash
python3.11 -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dashboard,bandit]"      # editable checkout: CLI + dashboard + optional Bandit rules
# or from a built wheel:  python -m pip wheel --no-deps --no-build-isolation . && pip install "codeguard-0.1.0-py3-none-any.whl[dashboard]"
# minimal: pip install -e .               # CLI only (typer + rich); the engine itself is standard-library only
codeguard --version && codeguard --help   # sanity check
codeguard doctor                          # verifies Python, dependencies, Ollama, model, writable dirs
```

## Local model setup (you run these; CodeGuard never downloads models)

```bash
# 1. Install Ollama from https://ollama.com/download
ollama serve                              # 2. start the local service (if it is not already running)
ollama pull qwen2.5-coder:3b              # 3. default; good for ~8 GB RAM.  Bigger machines: qwen2.5-coder:7b
codeguard models status                   # confirm
```

Memory use depends on quantisation and context size, not just parameter count. If a model fails to load, lower
`num_ctx` first. CPU inference works but is slow — expect minutes for large projects; use `--diff` / `--staged`
to scan only what changed. `codeguard scan . --no-ai` skips the LLM entirely.

## Usage

```bash
codeguard scan ./project                           # whole project (static + local AI)
codeguard scan ./main.py                           # one file
codeguard scan --diff                              # unstaged git changes only (only changed lines are reported)
codeguard scan --staged                            # staged changes
codeguard scan --diff --base main                  # changes relative to a git ref
codeguard scan ./project --model qwen2.5-coder:7b
codeguard scan ./project --no-ai                   # static analysis only
codeguard scan ./project -f json -o report.json    # also: markdown | sarif
codeguard scan . --fail-on high                    # CI: exit 1 if any finding >= HIGH
codeguard scan . --require-ai                      # exit 3 if the local model could not be used

codeguard models list | status                     # inspect the local runtime
codeguard doctor                                   # environment diagnostics
codeguard dashboard [--port 8502]                  # local Streamlit UI on http://127.0.0.1:8501 (loopback only)

codeguard apply report.json CG-1A2B3C4D5E --root ./project   # apply ONE suggested patch (diff + confirm + backup)
```

Exit codes: `0` ok · `1` findings at/above `--fail-on` (or declined patch) · `2` error · `3` AI required but unavailable.

If the model/Ollama is unavailable, the scan **continues with static analysis and says so loudly** in the output and
report (it never silently switches to a cloud service).

### Configuration

`./.codeguard.toml` or `~/.config/codeguard/config.toml` (all keys optional):

```toml
[codeguard]
model = "qwen2.5-coder:3b"
ollama_host = "http://127.0.0.1:11434"   # loopback only (127.0.0.1 / ::1 / localhost) — enforced, no override
num_ctx = 4096
inference_timeout_s = 300
chunk_max_lines = 120
exclude_globs = ["*_pb2.py", "legacy/*"]
use_bandit = true                        # used only if bandit is installed
```

## Web API for the React frontend

```bash
pip install -e ".[api]"
codeguard serve --allow-root ~/projects --dev      # REST + SSE API on http://127.0.0.1:8765 (loopback only)
codeguard serve --frontend-dir ./dist               # production: serve the built UI and the API from one origin
```

`/api/v1` offers health, system status, models, scans (with live progress over SSE), findings (filtering + pagination), fix
preview/apply, reports (JSON/Markdown/SARIF) and settings, backed by a local SQLite history. The API reuses the exact same engine as
the CLI. It is loopback-only (no override), checks the Host and Origin headers, uses exact-origin CORS, requires a short-lived per-launch
token plus a JSON content type for every mutating request, and only scans directories you authorise with `--allow-root`.
See [`docs/API.md`](docs/API.md), [`docs/FRONTEND_INTEGRATION.md`](docs/FRONTEND_INTEGRATION.md) and [`docs/api-examples/`](docs/api-examples/).

## Safety policies (enforced and tested)

* **Local-only inference.** `ollama_host` must be `localhost` or a loopback IP. Anything else (including look-alikes such as
  `127.0.0.1.example.com`) fails at startup, and **there is no setting to disable this**. HTTP proxies are ignored, HTTP redirects are
  refused, and `localhost` is pinned to `127.0.0.1`. The Ollama provider only calls `/api/version`, `/api/tags` and `/api/chat`; it
  never pulls models and never silently falls back to another provider.
* **The dashboard can only be reached from this machine.** It has no authentication, so `codeguard dashboard` accepts exactly
  `127.0.0.1`, `localhost` (→ `127.0.0.1`) and `::1` — `0.0.0.0`, `::`, LAN/public IPs and host names are **rejected** (exit 2), not
  warned about; the port is configurable. The launcher always passes an explicit loopback address, keeps Streamlit telemetry off and
  XSRF protection on, and the app itself refuses to render if Streamlit is configured to listen elsewhere. If you start it yourself
  with `streamlit run`, set `server.address = "127.0.0.1"` (the checkout's `.streamlit/config.toml` does) — prefer `codeguard dashboard`.
* **Symlinks never widen the scan scope.** Every component of a path you give is inspected with `lstat` before anything is resolved:
  a symlink as the target, as **any parent directory**, or inside a project is skipped and reported (`project/linked/secret.py` with
  `linked -> /outside` scans nothing). The only exception is a root-owned alias directly under `/` (macOS `/tmp`, `/var`, `/etc`;
  `/home` on some immutable Linux distributions). Files are opened component-by-component with `O_NOFOLLOW`, so a file or directory
  swapped for a link *after* discovery is refused. If your home directory itself is a symlink, pass the real path.
* **Backups and reports are private.** Backups (which hold your *unredacted* original source) are created as `0600` files in `0700`
  directories, byte-exact, with no symlink allowed anywhere in the backup path; older CodeGuard backup folders are tightened on the next
  patch; a shared pre-existing folder is left alone but the backup sits in its own `0700` subdirectory. Reports always end up `0600`
  — including when they overwrite an existing `0644` file — and are written atomically; a symlink at the destination is refused.
* **Patching is explicit, guarded and descriptor-anchored:** on POSIX the project root and the file's directory are opened from `/` with
  `O_NOFOLLOW` at every component and all reads/creates/renames happen *through those directory descriptors*, so a symlink or directory swapped in
  between validation and write cannot redirect the write (tested by swapping at the worst moment); directory and file identities recorded at plan
  time must still match; no symlink in *any* component of the target path, root-contained paths only, the original
  file's SHA-256 must still match, atomic replace via an exclusively created temp file, original encoding / BOM / line endings
  preserved (mixed line endings are refused), syntax check, optional `--verify-cmd` (a command *you* choose runs), atomic rollback.
* **Scanned repositories cannot run programs.** `--diff/--staged` run git with `core.fsmonitor=false`, `--no-ext-diff`, `--no-textconv`
  and hooks disabled (a repository's own config could otherwise make `git diff` execute a program — verified on git 2.43).
* **Hostile input cannot abort or hang a scan:** unreadable directories are reported, named pipes/devices are skipped and reads are
  non-blocking, and a rule that fails (e.g. pathologically deep code) is recorded as a warning while the rest of the scan continues.
* **Timeouts.** With Ollama, `inference_timeout_s` is a real per-request limit. The optional **llama.cpp provider cannot be
  interrupted safely**, so for it the timeout is **not enforced**; every such scan carries a warning saying so.

### Known limits (read before relying on them)

* **Windows:** POSIX permission bits do not apply — backups/reports inherit the folder's ACL (use a private folder). Symlink/junction
  detection works, but the per-component `O_NOFOLLOW` read protection is POSIX-only; on Windows the check is made immediately before
  opening, which is not race-free.
* The local model server (e.g. Ollama), Streamlit, Typer and Rich are third-party software and not audited by this project.
* AI findings are unverified model opinions; static findings are pattern matches. Neither proves exploitability.
* Non-Python languages use regex rules (no parsing); Python taint tracking works within a single function.

## What it detects

| Layer | Coverage |
|---|---|
| **Python (AST)** | `eval`/`exec`, `os.system`, `shell=True`, pickle/marshal/dill, unsafe `yaml.load`, SQL via f-string/`%`/`+`/`.format` (incl. via a variable), hardcoded credentials, MD5/SHA-1, `mktemp`, TLS verify off, debug mode, Jinja autoescape off, `extractall`, chmod 777; intra-function taint from `request`/`argv`/`input`/route params to command, SQL, file-path, URL and template sinks; bare/swallowed `except`, mutable defaults, `is` with literals, unreachable code, complexity/length; nested loops, list-membership in loops, string `+=` in loops, I/O in loops (N+1 hint), blocking calls in `async def` |
| **JS / TS / Java / C / C++** | Regex rules on comment-stripped code: eval, innerHTML, `exec` with dynamic strings, SQL concatenation, weak hashes/ciphers, TLS off, Java deserialisation, `gets`, `strcpy`/`sprintf`/`scanf %s`, `system`, format strings, temp-file races |
| **All languages** | Secrets (AWS keys, private keys, GitHub/Slack/Google/Stripe tokens, hardcoded credentials), prompt-injection text in scanned files |
| **Other languages** (Go, Ruby, PHP, Rust, C#, Kotlin, Swift, shell, SQL, Scala) | **Best-effort only:** generic secret rules + AI. Reports label this clearly. |
| **Local AI** | Bugs, logic errors, security, performance, maintainability, edge cases — structured JSON, strictly validated |

Static findings are **pattern matches, not proof of exploitability**. AI findings are **unverified model assessments**
with an uncalibrated self-reported confidence. Reports label each finding accordingly.

## Add your own rules

```python
# any module imported at startup
import ast
from codeguard.analyzers.base import python_rule, RuleMeta
from codeguard.core.models import Category, Severity

META = RuleMeta("ACME-001", "Don't call legacy_api()", Category.MAINTAINABILITY, Severity.LOW, 0.9,
                "legacy_api is deprecated.", "Will break on upgrade.", "Use new_api().")

@python_rule("quality")                 # or "security" / "performance"
def no_legacy(ctx):
    for n in ast.walk(ctx.tree):
        if isinstance(n, ast.Call) and ctx.resolve(n.func) == "legacy_api":
            yield ctx.finding(META, n.lineno)
```
Regex rules for other languages: `register_pattern_rule(PatternRule(meta=..., regex=..., languages=frozenset({"java"})))`.

## Tests

```bash
python -m unittest discover -s tests -t .    # no extra packages needed
pytest                                       # same tests (they are unittest-style, pytest collects them)
CODEGUARD_INTEGRATION=1 pytest tests/test_cli.py -k real_model   # optional: needs a real local model
```
Ordinary tests use a **real fake Ollama HTTP server on 127.0.0.1** (not internal mocks) so the provider, timeouts, missing-model and
unavailable-service paths run over real sockets.

## Docs

* [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — modules and data flow
* [`docs/PRIVACY.md`](docs/PRIVACY.md) — exactly what data is touched and where it is processed
* [`docs/sample-report.md`](docs/sample-report.md) — example static-analysis report
