# CodeGuard: choose how to run it

## Website — no installation for visitors

Open **Scan files** on the CodeGuard website, choose files or a project folder, then click **Scan selected files**. Results are computed in your browser. No source files are uploaded and no Python, Node, account, extension, or local backend is needed. Keep the tab open while scanning. Clear or reload to discard its in-memory results. Download JSON if you want to keep a report.

This release includes the deployable website but does not itself publish a public URL. The local preview for this delivery is http://127.0.0.1:4174/scan/ while its preview server is running. That address works only on this computer. Website owners publish `frontend/dist/marketing` using [the deployment guide](docs/PUBLIC_DEPLOYMENT.md); visitors then open that public URL directly.

Browser mode uses 11 lightweight pattern rules. It is not AI and does not match the full Python engine. See [coverage and limits](docs/BROWSER_MODE.md).

## Downloaded full app — macOS

1. Extract the complete release ZIP into a folder you can write to.
2. Install Python 3.11 or newer from https://www.python.org/downloads/ if needed. Verify with `python3 --version`.
3. Double-click **Start CodeGuard.command** inside the extracted folder, or run the command below from Terminal.
4. On first launch, the launcher creates `.venv` and installs Python dependencies. This step needs an internet connection.
5. Enter the absolute path to the project folder you authorize. The launcher starts the backend and opens your default browser. Use the address printed in Terminal; it selects an available loopback port.
6. Start a scan. Disable local AI analysis if no model is configured. Static analysis works without a model.
7. Keep Terminal open. Press Ctrl+C there to stop CodeGuard. Run the launcher again next time.

```bash
cd /path/to/CodeGuard-Public-Ready
python3 scripts/launch-browser.py
```

The prebuilt dashboard is included. Node.js is not required to use the downloaded app. Your browser displays the UI; Python reads files inside your authorized project root. Reports and scan history remain on your computer.

## Windows and Linux — experimental

Windows: install Python 3.11+ and double-click **Start CodeGuard.bat**. Linux: run `python3 scripts/launch-browser.py` from the extracted folder. These launchers/platforms have not been validated in this delivery; macOS Apple Silicon is the tested installation platform.

## Optional AI and troubleshooting

Local AI requires a separately installed local model runtime and model weights. Follow [installation](docs/INSTALLATION.md) and the local-only Ollama guidance in [README](README.md). Nothing downloads a model automatically.

- Python not found or too old: install Python 3.11+ and reopen Terminal.
- Dependency installation fails: check your internet connection and read the printed package error, then retry the launcher.
- Browser cannot connect: keep the launcher running and use its printed address; an old bookmarked port may differ.
- Project not allowed: restart with the intended project folder. Do not authorize your entire filesystem.
- No AI available: disable AI for static scans, or configure your local model.
- Folder picker unavailable on the website: use its multiple-file picker instead. Extract ZIP files before selection.

This is a source distribution with a launcher, not a signed native installer. See [troubleshooting](docs/TROUBLESHOOTING.md) for more detail.
