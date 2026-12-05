# CodeGuard — public-ready local distribution

![CodeGuard](frontend/brand/codeguard-logo-light.svg)

**Your code. Your machine. Your AI reviewer.**

CodeGuard combines the existing Python static/security/performance analysis engine with optional local AI inference, a functional React dashboard, and an independently deployable static marketing website. The engine/API retain version **0.1.0** and API **v1**; this integration does not pretend to upgrade their version to 1.0.

## Use the website without installation

Open the website’s **Scan files** page (`/scan/`), select source files or a folder, and click **Scan selected files**. No Python, Node, account, backend, or model is required for visitors. The browser reads only the files you select and runs 11 lightweight static pattern rules on your device. No source or results are uploaded. You can filter findings, cancel, clear results, and download JSON.

This is a separate, limited browser analyzer, not the Python engine compiled to the browser. It has no AI, Git access, automatic patches, or persistent history. Comments, strings, multiline constructs and data flow are not fully parsed; false positives and missed issues are possible. See [browser mode and limits](docs/BROWSER_MODE.md).

For the optional full app, see the dedicated [installation README](INSTALLATION-README.md).

## Open the downloaded app in your browser

After extracting the release, double-click **Start CodeGuard.command** on macOS. Install Python 3.11+ first. The launcher installs Python dependencies on first use, asks which project folder to authorize, starts the local backend, and opens your default browser. Keep its Terminal window open while using CodeGuard; Ctrl+C stops it. No Node.js or model download is required.

Windows includes an experimental **Start CodeGuard.bat**; Linux can run `python3 scripts/launch-browser.py`. Those platforms remain unverified. A downloaded archive may receive an OS security prompt: review the source and use your normal trusted-file process; no security controls are disabled by the launcher.

The browser-only scanner and downloaded dashboard have different capabilities. The dashboard is a web application served from your own machine; it does not need a shared hosted scanner.

## Manual start on macOS

Prerequisites: **Python 3.11+**, and Git for diff/staged scans. **Node.js 22+** and **pnpm 11.25.0** are needed for frontend development and the all-in-one setup script; the prebuilt dashboard can run with Python alone. Apple's system Python 3.9 is too old. Install a current Python and Node.js using their official installers or your existing package manager. Install pnpm with `npm install -g pnpm@11.25.0`.

From the extracted folder:

```bash
cd /path/to/CodeGuard-Public-Ready
python3 -m venv .venv
.venv/bin/python -m pip install -e './backend[api,bandit]'
bash scripts/run-local.sh /absolute/path/to/your/projects
```

Open **http://127.0.0.1:8765**. The production dashboard and public website builds are included. In **Scans**, enter an absolute project path within the authorized root. If no local model is installed, turn **Include local AI analysis** off and run a real static scan.

The scripts require an explicit authorized root; they never widen access to the whole filesystem. The browser does not upload projects or attempt to derive absolute paths from file inputs. Stop the backend with Ctrl+C.

## Optional local AI

Install Ollama from its official download page, then explicitly run:

```bash
ollama serve                      # only if the app/service is not already running
ollama pull qwen2.5-coder:3b        # a model download you choose to perform
.venv/bin/codeguard models status
```

CodeGuard never downloads models or falls back to a cloud service. The browser talks only to FastAPI, never directly to Ollama. The included `config/codeguard-mac.toml` starts at 2,048 context tokens and 120-line chunks for an 8 GB MacBook Air. Use one scan at a time and close memory-heavy apps. Model size, quantization, context, and project size affect speed and memory; no performance benchmark is promised.

Optional llama.cpp support remains in the engine (`pip install -e './backend[llama-cpp]'`); it requires a local GGUF and the backend configuration described in its README. Native inference timeout cannot be enforced safely for that provider.

## Daily workflow

1. Start a full project, working Git diff, or staged Git scan.
2. Follow server-reported progress and inspect warnings/errors. Cancellation is cooperative at a safe engine boundary.
3. Explore findings using server-side search, severity/category/source/language/file/confidence filters, sorting, and pagination.
4. Select a finding to see evidence, confidence type, live or stored context, impact, and recommendations. Static patterns and AI assessments are not proof of exploitability.
5. Where the model proposed a validated patch, choose **Preview Fix**, review both implementations and the diff, then **Apply Approved Fix** and **Confirm and apply**. Check verification and rollback results. Re-scan after changes.
6. Export JSON, Markdown, or SARIF from **Reports**. Finished failed/cancelled scans can have incomplete reports.

Static findings generally provide recommendations, not executable patches. Patch bodies are kept only in memory for recent scans; after a restart/eviction, run a fresh AI scan to preview patches. History retains redacted finding excerpts and metadata, not complete source files or replacement code.

## Development and builds

```bash
# Terminal 1: explicit local dev origins, API on 8765
bash scripts/run-backend.sh /absolute/path/to/projects
# Terminal 2: Vite on 127.0.0.1:5173, /api proxy changes Host correctly
bash scripts/run-dashboard-dev.sh

bash scripts/build-all.sh
# Outputs: frontend/dist/dashboard and frontend/dist/marketing

# Independent marketing development (127.0.0.1:3001)
cd frontend
pnpm dev:marketing
# Independent production preview (127.0.0.1:4174)
pnpm preview:marketing
```

Publish only `frontend/dist/marketing/` to a static host. It contains no dashboard client, source upload, scan data, analytics, or remote fonts. Do not publish the local dashboard/API. No public repository URL or project-wide license was supplied; none has been invented. Bundled third-party font license notices are included separately.

## Manual installation / CLI

```bash
python3.13 -m venv .venv               # or another Python >=3.11
source .venv/bin/activate
python -m pip install -e './backend[api,bandit]'
cd frontend && pnpm install --frozen-lockfile && cd ..
codeguard serve --allow-root /absolute/project/root --frontend-dir "$PWD/frontend/dist/dashboard"
codeguard scan /absolute/project --no-ai
codeguard scan /absolute/project --format sarif --output report.sarif --no-ai
```

The CLI and legacy optional Streamlit dashboard are preserved; both reuse the same Python engine. See `backend/README.md` for CLI configuration. The React dashboard is the primary UI in this integrated release.

## Tests

```bash
.venv/bin/python -m pip install -e './backend[dev,dashboard]' setuptools wheel
(cd backend && ../.venv/bin/python -m pytest -q -ra)
(cd frontend && pnpm typecheck && pnpm test && pnpm build)
.venv/bin/python scripts/generate-api-types.py
# Packaging; the dashboard is supplied separately by --frontend-dir
(cd backend && ../.venv/bin/python -m pip wheel --no-deps --no-build-isolation -w dist .)
```

Tests create disposable projects, test servers, private databases, and backups. Most model integration tests use an explicitly fake loopback Ollama responder; these verify transport, parsing, patch handling, and security, **not real model quality**. A real-model test is opt-in with `CODEGUARD_INTEGRATION=1` and requires an installed, running model. See `docs/VALIDATION.md` for this delivery's actual results and limitations.

`scripts/smoke-http.py` exercises a real running backend and dashboard build against a disposable authorized project containing Python findings. It creates a scan and exports responses in memory; it does not modify source files. Use a temporary `--data-dir` for QA.

## Privacy and support

Session tokens stay in memory and renew before expiry. Only theme preference is stored in browser storage. The API preserves loopback binding, strict Host/Origin checks, JSON/body limits, authorized roots, symlink protection, descriptor-relative patch operations, private backups, atomic writes, and local SQLite. Browser-downloaded report file permissions are controlled by your browser/OS; CLI-written reports use the engine's private-file protections.

See [installation](docs/INSTALLATION.md), [troubleshooting](docs/TROUBLESHOOTING.md), [architecture](docs/ARCHITECTURE.md), [API](docs/API.md), and [privacy](docs/PRIVACY.md). No accounts, secrets, or `.env` files are needed.

## Public website and distribution

The public website has Home, Features, How It Works, Downloads, Documentation and Privacy. Visitors can scan selected files in independent browser sessions. The optional full engine uses separate local installations; this is not multi-tenant SaaS. The source distribution is prepared, but no public deployment or published download is claimed.

See [Cloudflare Pages setup](docs/PUBLIC_DEPLOYMENT.md), [independent installations](docs/MULTI_USER_ARCHITECTURE.md), [brand guidelines](docs/BRAND_GUIDELINES.md), and [release checklist](docs/RELEASE_CHECKLIST.md). Configure real public URLs, SHA-256 and publication date in `frontend/release.config.json`; missing URLs emit no broken links. Only `frontend/dist/marketing` is public-deployment output.

Platform status: macOS Apple Silicon source installation validated; macOS Intel, Linux and Windows experimental and unverified. Detailed commands and Windows filesystem limitations are in [installation](docs/INSTALLATION.md). No native installer or project-wide license is provided. Owner licensing and real repository/release/domain configuration remain prerequisites to public distribution.

### Keep Ollama local-only

Set `OLLAMA_NO_CLOUD=1` for the Ollama process and restart it before using CodeGuard. For a foreground service, run `OLLAMA_NO_CLOUD=1 ollama serve`; stop any existing Ollama service first. For the macOS app, use `launchctl setenv OLLAMA_NO_CLOUD 1`, then quit and reopen Ollama. On Linux/Windows configure this variable in the service/user environment used to start Ollama. Use downloaded local model identifiers, never cloud variants. See the official [local-only guidance](https://docs.ollama.com/faq#how-do-i-disable-ollamas-cloud-features) and the privacy document for the trusted-runtime limitation.

## Try it without installing

The static website includes `/demo/`: a browser-only review of four real static findings recorded from an intentionally unsafe sample. It filters and displays bundled data, never scans or uploads files. For your own files use `/scan/` with no installation, or install the full local engine for deeper checks.
