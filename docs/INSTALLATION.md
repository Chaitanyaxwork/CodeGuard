# Installation

CodeGuard is installed independently by each developer. No account or shared server is needed. The built React dashboard ships in the source ZIP; Python 3.11+ is required. Node.js 22+ and pnpm 11.25.0 are only required to rebuild or develop the frontend. Git is required for diff/staged scans.

## macOS Apple Silicon — validated source installation

Download the actual release ZIP when published, verify its SHA-256 (`shasum -a 256 CodeGuard-Public-Ready.zip`), and extract it. In Terminal, change into the extracted folder, wherever you saved it:

```bash
cd /path/to/CodeGuard-Public-Ready
python3 -m venv .venv
.venv/bin/python -m pip install -e './backend[api,bandit]'
bash scripts/run-local.sh /absolute/path/to/projects
```

Use a Python executable at least 3.11 (for example `python3.13`) if the default Python is older. The virtual environment is a local dependency folder, not a system-wide installation. The project directory must already exist, be absolute and not contain symlinks. Authorize only the projects you intend to inspect.

Open `http://127.0.0.1:8765` in your browser; keep the terminal running. In Scans, enter a path inside the authorized root, select Full project and turn AI off if unavailable. Start Scan, inspect findings, and export a report. Stop the server with Ctrl+C. Files are never modified by scanning.

For frontend development, install Node.js 22+ and run `npm install -g pnpm@11.25.0`, then `bash scripts/setup-macos.sh`. That script installs both Python and locked JavaScript dependencies. It does not download models.

## macOS Intel / Linux — experimental, not verified

The macOS Python commands above are documented for evaluation on Intel. On Linux, ensure your distribution provides Python 3.11+ and the venv module, then use the same manual commands. Use `sha256sum CodeGuard-Public-Ready.zip` for the checksum. Neither platform was tested in this delivery; no production-support claim is made.

## Windows — experimental, not verified

In PowerShell, from the extracted project directory:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".\backend[api,bandit]"
.\.venv\Scripts\codeguard.exe serve --host 127.0.0.1 --port 8765 --allow-root "C:\Projects" --frontend-dir ".\frontend\dist\dashboard" --config ".\config\codeguard-mac.toml"
Get-FileHash .\CodeGuard-Public-Ready.zip -Algorithm SHA256
```

Replace `C:\Projects` with your existing project root. Do not run bash scripts in PowerShell. Windows ACLs determine file privacy and symlink-race protection is weaker than POSIX descriptor-based operations. This setup is unverified; use disposable projects for evaluation.

## Optional local AI

Install Ollama from https://ollama.com/download and start its local app/service. Explicitly download a model:

```bash
ollama pull qwen2.5-coder:3b
.venv/bin/codeguard models status
```

On Windows use `.\.venv\Scripts\codeguard.exe`. Model downloads can be large and require network access. The included resource-conscious config uses 2,048 context tokens and 120-line chunks; start with one scan at a time on 8 GB hardware. Real Ollama and native llama.cpp inference were not verified in this delivery. No cloud fallback is used.

## CLI and development

```bash
.venv/bin/codeguard scan /absolute/project --no-ai
# Terminal 1:
bash scripts/run-backend.sh /absolute/path/to/projects
# Terminal 2 (Node/pnpm required):
bash scripts/run-dashboard-dev.sh
# Build both frontends:
bash scripts/build-all.sh
```

Each OS user defaults to a database under their own home. Explicit `--data-dir` and distinct ports can separate local instances' histories; these are not tenant authorization. See MULTI_USER_ARCHITECTURE.md and PRIVACY.md.

### Keep Ollama local-only

Set `OLLAMA_NO_CLOUD=1` for the Ollama process and restart it before using CodeGuard. For a foreground service, run `OLLAMA_NO_CLOUD=1 ollama serve`; stop any existing Ollama service first. For the macOS app, use `launchctl setenv OLLAMA_NO_CLOUD 1`, then quit and reopen Ollama. On Linux/Windows configure this variable in the service/user environment used to start Ollama. Use downloaded local model identifiers, never cloud variants. See the official [local-only guidance](https://docs.ollama.com/faq#how-do-i-disable-ollamas-cloud-features) and the privacy document for the trusted-runtime limitation.

## Browser-first launcher

On macOS, double-click `Start CodeGuard.command` after extracting the release and installing Python 3.11+. It creates `.venv`, installs dependencies when missing, asks for a project folder, starts only on loopback, and opens the default browser after health is ready. Leave the Terminal window open; Ctrl+C stops its backend. The launcher chooses a free port starting at 8765. It never launches scans or applies patches automatically.

Linux: `python3 scripts/launch-browser.py` (experimental). Windows: `Start CodeGuard.bat` (experimental). For an existing folder without a prompt: `python3 scripts/launch-browser.py --root /absolute/project`. Headless validation can add `--no-browser`. No Node.js is needed for the bundled UI.
