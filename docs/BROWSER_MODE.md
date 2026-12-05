# Installation-free browser scanning

The `/scan/` page reads browser File objects after explicit selection. It never executes selected source, modifies files, calls an API, or sends file contents to a backend. Each visitor computes their own results; no shared service or database is needed. CSP retains `connect-src 'none'`. No analytics or third-party scripts are loaded. Source text is discarded after each file is analyzed; findings stay in page memory until cleared or reloaded. This is not a guarantee of forensic memory erasure. JSON exports include filenames and recommendations but no source snippets or matched credential values.

## Coverage

Eleven line-based heuristic rules: dynamic eval/exec, Python shell=True, JS HTML injection sinks, weak MD5/SHA1, disabled TLS verification, unsafe C buffer APIs, possible hardcoded credentials, Python pickle/YAML deserialization, dynamic SQL, private-key markers, and selected shell command APIs. Rule applicability varies by language. Recognized extensions: py, js, jsx, mjs, cjs, ts, tsx, c, h, cpp, hpp, java, php, rb, go, rs. Rust has only generic credential/key checks; Go adds weak-hash checks. This does not imply complete language support.

This is separate from the Python analyzer: no parser, data-flow analysis, dependency audit, cross-file analysis, Git scans, AI inference, persistent scan history, SARIF, or patch application. Full-line comments are skipped with a simple heuristic; block comments and strings are not fully parsed. Findings need human review. No findings does not establish safety.

## Resource limits

At most 1,000 selected files, 1 MiB per file, 20 MiB total reads, and 2,000 findings. Lines longer than 10,000 characters are skipped with a warning. Dependency/build directories, unsupported extensions, binary content and unreadable files are reported as skipped. ZIPs are not decompressed. Select a source subfolder if a project exceeds selection limits. Cancellation is cooperative between reads; partial results are labeled. UI shows the first 200 filtered findings; JSON contains all collected findings.

## Hosting and privacy

Deploy only `frontend/dist/marketing` and preserve `_headers` or equivalent host headers. Hosting requires a one-time owner build/deployment; visitors install nothing. The current delivery is locally previewed, not publicly deployed. Do not host the Python API publicly. The downloaded app remains an optional deeper analysis tool.

The browser may use the word “upload” in its native folder-selection confirmation; CodeGuard uses the selected File objects locally and has no upload request. Ordinary website asset requests expose normal connection metadata to the host. Nothing selected is included in those requests.

Browser file access reference: https://developer.mozilla.org/en-US/docs/Web/API/File_API
Folder selection reference: https://developer.mozilla.org/en-US/docs/Web/API/HTMLInputElement/webkitdirectory

## Verify

```bash
cd frontend
node --test scripts/test-browser-scanner.mjs
pnpm build:marketing
pnpm check:public
```

Open `/scan/`, select files, run, filter and export. Compare line locations to source. Test clear and cancellation; inspect skips and warnings. Folder selection depends on browser support; the multiple-file picker is always available. No cross-browser certification is claimed.
