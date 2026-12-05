# Public source release checklist

Current product/backend version: **0.1.0**. API: **v1**. Publication date is unset in `frontend/release.config.json`; set it explicitly when publishing. This work does not establish a 1.0 release.

- [ ] Owner establishes project-wide code/artwork license and confirms rights to distribute dependencies. Preserve existing font licenses.
- [ ] Create actual public repository and release destinations; configure URLs and publication date.
- [ ] Confirm product/backend/package versions agree. Record any API or compatibility changes in release notes.
- [ ] Run backend tests, frontend typecheck/tests/build, exact Pages build command, public privacy/link validation, and browser QA.
- [ ] Record actual OS, Python, Node and package-manager versions in VALIDATION.md. Dependencies: frontend pnpm lockfile; Python declared ranges and requirements-tested snapshot.
- [ ] Verify the built dashboard works locally and no scanner/API/dashboard code is deployed with marketing.
- [ ] Review platform status: macOS Apple Silicon source installation validated; Intel macOS, Linux and Windows experimental/unverified. Real Ollama/llama.cpp inference unverified here.
- [ ] Verify headers and CSP with a header-aware local preview, then again on actual Cloudflare HTTPS after deployment.
- [ ] Package clean source/builds/assets/tests/docs. Exclude environments, caches, histories, private projects, credentials, temporary artifacts and model weights.
- [ ] Extract the ZIP and compare file digests; verify essential files and no nested archive.
- [ ] Generate SHA-256 sidecar. Upload archive and checksum as actual release assets, then configure the exact URL and digest in the website build. The archive does not embed its own checksum (self-reference is impossible).
- [ ] Set the final public origin; verify sitemap, canonical links, social image, all CTAs, 404 behavior, mobile navigation, keyboard focus and contrast.
- [ ] Owner authorizes Cloudflare deployment. Publish marketing only, with no analytics injection. Verify actual public URL before announcing launch.

## Changes in this distribution preparation

New original vector identity, public static pages, honest platform onboarding, release configuration, CSP/headers and release tools. Engine/API versions and schemas unchanged. Finalization now returns an indeterminate percentage while preserving actual counts until terminal completion; cloud-tagged models are refused. Dashboard branding and generic path hint changed; existing scanning workflow is preserved. Browser-only sample demo and double-click local browser launchers added.

## Known limitations

No native installer, no accounts or hosted scans, no configured public release/domain, no established project-wide license. Static results and AI assessments require review. Syntax verification does not prove semantic correctness. See PRIVACY.md for same-user process and Windows filesystem limitations.
