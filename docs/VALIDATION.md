# Public-ready release validation

Validation performed on macOS arm64 with Python 3.13.6, Node 24.18.0 and pnpm 11.25.0. This preparation does not establish a publication date; `releaseDate` remains explicitly configurable and unset until the owner publishes.

## Backend checks

Final full suite: **371 passed, 3 skipped**, 56.89 seconds. Coverage includes CLI, optional legacy dashboard, API/session security, loopback restrictions, SSE, jobs, SQLite, reports, findings, patch approval/rollback, filesystem-race protections, and wheel build/installation. Two skips concern absent Typer/Rich (installed here); one is the opt-in real-model integration test. One upstream Starlette/httpx test-client deprecation warning remains.

A timing-sensitive existing test exposed 100% progress before finalization finished. The fix preserves actual file counts and returns a null percentage while final work is pending. The progress test now explicitly asserts that precise state, retains its prohibition on premature 100%, and a deterministic snapshot test covers all active finalization states. No failing assertion was simply removed or test skipped.

A new test confirms two Services instances with separate data directories do not share scan history. Cloud-model guards reject cloud-tagged identifiers before sending any prompt and hide/reject discovered remote-model aliases. Tests verify rejection without transport calls. These guards do not attest the behavior of an arbitrary local daemon; users must configure Ollama local-only mode as documented.

An intermediate sandboxed run could not create test sockets; it was rerun with loopback permissions. A new test's initial property-name typo was corrected. The final full suite above has no failures.

## Frontend and build checks

**35 existing frontend tests passed** (App, API client, compatibility diagnostics, routes, theme). TypeScript checking passed. The exact Pages command `pnpm install --frozen-lockfile && pnpm build:marketing` ran from `frontend`, and the dashboard production build succeeded. Three additional public-configuration tests verify missing-release behavior, configured canonical/download/checksum/sitemap output, and rejection of unsafe or incomplete configuration.

`pnpm check:public` validates five pages plus a 404, internal links/anchors/assets, metadata, restrictive headers, and absence of private paths, source uploads, cloud/local API calls, databases or model weights in the public output. Core pages contain no scripts. The read-only browser demo has one bundled local script and no scanning implementation; its four sample findings were recorded from a real Python static scan, not fabricated. It does not run AI or modify files.

## Browser and static-host checks

A loopback preview server applied the public CSP (without HTTPS upgrade/HSTS on local HTTP). Browser checks found no CSP/console errors. Local HTTP checks confirmed pages, favicon and sharing PNG load; `/api/v1/health` and `/dashboard/` return 404 on the public server. The real Cloudflare deployment and HTTPS headers remain unverified because no public deployment was authorized or performed.

Verified Home → Downloads, mobile menu → Documentation/Privacy, demo severity filtering and finding selection. All local links and anchors were checked programmatically; official Python, Node, Ollama installation links and Cloudflare documentation were opened successfully. No release/repository link is emitted until configured.

Desktop and 390 px layouts were inspected. A download-command grid overflow was fixed with shrinkable grid children. Downloads, Documentation, Privacy and the demo then measured 390 px content width at a 390 px viewport. Native mobile navigation stays clear of the logo. Keyboard Tab exposes a visible Skip to content link with a solid focus outline. Reduced-motion CSS disables smooth scrolling/animations; no ornamental animation is used.

Brand SVGs were parsed and viewBox dimensions checked. PNG sharing image is 1200 × 630. The same mark appears in public navigation and local dashboard sidebar/topbar. Dashboard light and dark appearances were visually inspected. Key text contrast ratios measured: emerald/white 6.35:1, muted body/light background 6.32:1, graphite/soft surface 17.02:1, dark-panel body 10.90:1, dark-panel links 10.35:1. This is targeted QA, not an accessibility certification.

## Downloaded browser app

`launch-browser.py --root <disposable/authorized-root> --no-browser` installed missing Python dependencies, selected an available loopback port, launched the real backend and reached ready health. Its URL was opened with browser tooling and showed Backend connected and the new branding. The default-browser open branch is implemented but was not exercised by the shell test; browser opening was performed through the browser tool. macOS launcher shell syntax and Python compilation are checked. Windows launcher is provided as experimental and was not executed.

No Node.js is required to run the bundled dashboard. Python 3.11+ and initial dependency installation are still required; this is a source distribution with a launcher, not a signed standalone native installer.

## Packaging and privacy

The release packager excludes environments, dependency directories, caches, QA fixtures/history, private projects, model weights, credentials and original archives. It refuses to overwrite an existing deliverable, checks required source/build/documentation assets, verifies ZIP CRC, extracts to a temporary directory and compares every file. SHA-256 and a file manifest are written alongside the release. The old project and original input archives are not modified.

Only `frontend/dist/marketing` is intended for public hosting; the source ZIP separately includes the complete local application. No public backend, upload service, central inference or multi-tenant SaaS was introduced. Sessions remain memory-only, roots explicit, inference loopback-only, and patch writes approval-gated.

## Limits and owner launch steps

Real Ollama and native llama.cpp inference were unavailable and remain unverified. The model tests use explicit fixtures, not claims of model quality. macOS Intel, Linux and Windows are experimental/unverified. The public repository, release URL, domain and publication date remain unset. Owner Cloudflare authorization and project licensing are needed before public publication. No public URL, installer, users, benchmarks or certifications have been invented.

## Installation-free browser scanner — 2026-12-05

10 new Node tests passed, covering all 11 rules, exact locations, exclusions, limits, cancellation, read failures, report privacy and session isolation. Marketing production build and static public-output checks passed. Backend and dashboard were unchanged; their earlier validation results are not new reruns. Browser UI validation is recorded separately at delivery.

A further DOM integration test passed for real File-object selection, scan completion, safe filename rendering, severity filtering, JSON export without source text, and clearing state (11 browser-mode tests total). Three public-release configuration tests also passed. In the live in-app browser, the built-in source example produced two findings and severity filtering worked. Native file-picker automation stalled and could not be completed; native picker, folder selection, and browser download UI remain manual verification items. No cross-browser support claim is made.
