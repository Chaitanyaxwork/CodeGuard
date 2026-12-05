# Troubleshooting

- **Python too old:** macOS may resolve `python3` to 3.9. Install Python >=3.11 or specify `CODEGUARD_PYTHON`. Never change Apple's system Python.
- **Backend offline:** run `bash scripts/run-local.sh /absolute/project/root`, keep the terminal running, open 127.0.0.1:8765, then choose Reconnect. A standalone static dashboard preview has no API proxy; use FastAPI for production or the Vite dev command.
- **Port in use:** stop the other application or run `codeguard serve --port N --allow-root ... --frontend-dir ...` manually. Same-origin production API paths follow the chosen port. Vite's proxy uses 8765.
- **421 host_not_allowed:** use the exact local host and port. The dev proxy must use `changeOrigin: true`.
- **403 origin_not_allowed:** start the dev API with `--dev` and use 127.0.0.1:5173 or localhost:5173. Do not loosen CORS to `*`.
- **403 target_not_authorized:** relaunch with the intended `--allow-root`; this restriction cannot be changed in the UI. Git modes require the repository root to be authorized too.
- **Symlink rejected:** use the real directory. Files or paths through user-controlled symlinks are intentionally refused.
- **AI unavailable / model not installed:** start Ollama and explicitly install the selected model, or turn AI off. The model page displays the backend's setup instructions. Nothing is automatically downloaded.
- **Scan cancellation is delayed:** cancellation occurs between files/chunks; a running inference call may need to return or time out first.
- **No Preview Fix:** the finding has no executable patch. Static rules normally supply recommendations. A saved history flag does not guarantee the patch body is still in memory.
- **scan_not_in_memory / plan_not_found:** run a new scan or request a new preview. Plans expire and are single-use; never blindly retry an apply after a network interruption. Inspect the file and rescan.
- **stale_plan / stale context:** the source changed after scanning or preview. Re-scan; CodeGuard does not overwrite newer source.
- **Verification / rollback:** read the actual result. Python gets syntax validation; other languages may have only byte read-back. No backend API runs project test commands. Run your normal project tests after reviewing changes.
- **Settings exclusions:** one glob per line, up to 50. Security-sensitive settings are launch-only. Reducing history limit may prune old finished scans.
- **Downloads:** the browser controls download location and permissions. The downloaded report contains redacted excerpts; keep reports private when appropriate.
- **History:** default is `~/.codeguard/codeguard.db`. Clear finished history from Settings, or use a separate `--data-dir` for experiments. Current source files are not deleted by history management.
- **Offline installation:** dependencies are not bundled. Install dependencies while connected, then use offline; preserve the lockfile.
