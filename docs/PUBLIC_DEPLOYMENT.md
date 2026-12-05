> Browser-mode update (2026-12-05): `/scan/` now performs real, limited static checks on explicitly selected files entirely in each visitor’s browser, without installation or uploads. The downloaded Python app remains optional for deeper analysis. See [browser mode](BROWSER_MODE.md) and [installation README](../INSTALLATION-README.md). Earlier references to the static site as informational/demo-only no longer describe `/scan/`.

# Public deployment — Cloudflare Pages

Deploy **only the static marketing website**. There are no Pages Functions, public API, user accounts, uploads, model server, or shared dashboard. The FastAPI service must remain on each user's loopback interface. Never deploy the repository root or `frontend/dist/dashboard` as the public site.

## Exact Pages settings

| Setting | Value |
| --- | --- |
| Project root directory | `frontend` |
| Framework preset | None |
| Build command | `pnpm install --frozen-lockfile && pnpm build:marketing` |
| Build output directory | `dist/marketing` |
| Node.js | `NODE_VERSION=24.18.0` (also pinned in `.node-version`) |
| pnpm | `PNPM_VERSION=11.25.0` (also pinned in `package.json`) |
| Automatic dependency install | Set `SKIP_DEPENDENCY_INSTALL=true`; the build command installs explicitly |
| Production branch | Select the owner's actual production branch |

The exact command above is run from `frontend` during release validation. Cloudflare's remote build environment and deployment are not verified until the owner deploys.

## Configure real public destinations

Edit `frontend/release.config.json`, or set the non-secret build variables below. Leave URLs blank until they exist. No domain, GitHub repository, release URL, or publication date is invented.

| JSON field | Optional environment override | Meaning |
| --- | --- | --- |
| siteUrl | CODEGUARD_SITE_URL | Public HTTPS origin, no subpath; generates canonical URLs, absolute OG image and sitemap |
| repositoryUrl | CODEGUARD_REPOSITORY_URL | Actual public source repository |
| sourceArchiveUrl | CODEGUARD_RELEASE_URL | Actual HTTPS download URL for the source ZIP |
| sourceArchiveSha256 | CODEGUARD_RELEASE_SHA256 | Matching SHA-256; required when a download URL is set |
| releaseNotesUrl | CODEGUARD_RELEASE_NOTES_URL | Actual release-notes URL |
| releaseDate | CODEGUARD_RELEASE_DATE | Owner-selected publication date in YYYY-MM-DD |

Product/backend versions remain 0.1.0, API v1. Changing public metadata does not change engine versions. The build refuses invalid URL schemes and release links without checksums. With no release URL the Downloads page shows an honest availability notice and no dead download button. With no domain it emits no canonical URL or sitemap. Set the confirmed Pages/custom origin and rebuild for complete social metadata and sitemap.

Publish the verified ZIP and its checksum as a release asset on the owner's real repository or HTTPS file host. The marketing site links to that asset; it does not contain the local dashboard, backend source, models, or histories. No native installer exists. Resolve licensing before publishing source.

## Owner deployment steps

1. Review the source, licensing, public content, and `docs/RELEASE_CHECKLIST.md`. Create or use the owner's real public Git repository; push the sanitized source. Do not push environments, credentials, private projects, or local histories.
2. Sign in to the owner's Cloudflare account. In Workers & Pages, choose the Pages flow and import an existing Git repository. Authorize only the intended repository. No API token belongs in this source tree.
3. Select the actual production branch and enter the exact root, build command, output, and versions above. Keep Web Analytics, third-party script injection, and tracking integrations off to preserve the declared site behavior and CSP.
4. Create the Pages project and inspect build logs. Confirm the build output is `dist/marketing`, never the full `dist` directory.
5. Open the generated HTTPS Pages URL. Test `/`, `/downloads/`, `/docs/`, `/privacy/`, `/demo/`, mobile navigation, local anchors, favicon, logo and sharing image. Confirm `/api/v1/health` and dashboard assets are absent. Unknown paths must return 404.
6. Set `CODEGUARD_SITE_URL` to the confirmed public origin and rebuild; verify canonical tags, absolute `og:image`, robots, and `/sitemap.xml`. Configure the real release URL and matching checksum once published.
7. To attach a domain, open the project's Custom domains section, choose Set up a custom domain, and follow Cloudflare's DNS instructions. Associate the domain in Pages before editing DNS. An apex domain requires the Cloudflare zone/nameservers; a subdomain can use the instructed CNAME at its DNS provider.
8. Wait for DNS and certificate activation. Visit each page over HTTPS and inspect response headers with `curl -I`. Do not work around certificate errors. Set the final domain in site configuration and rebuild.
9. Future pushes to the configured production branch deploy updates. Review branch preview builds first. Test links and privacy checks after every release.

## Static security policy

`marketing/public/_headers` is copied to the build. Pages applies it to static responses: local scripts only, no network connections, local images/fonts/styles only, no frames, forms or objects; `nosniff`, `no-referrer`, restricted browser permissions, and HSTS for one year. HSTS deliberately omits includeSubDomains/preload. A local verification server applies the same CSP without HTTPS upgrade/HSTS for loopback testing. Vite preview alone does not apply `_headers`; passing a Vite preview is not proof that production headers work.

Core pages are script-free; the browser demo uses a bundled script and a recorded static-analysis fixture. It has no upload controls, scanning implementation, or API calls. No page has inline styles. Its mobile menu uses native HTML details/summary. Run `pnpm check:public` after building to validate local links/assets, privacy exclusions, and header presence. Actual Cloudflare HTTPS/header behavior still requires post-deployment verification.

Official references checked for this delivery: [build settings](https://developers.cloudflare.com/pages/configuration/build-configuration/), [build versions](https://developers.cloudflare.com/pages/configuration/build-image/), [Git integration](https://developers.cloudflare.com/pages/configuration/git-integration/), [headers](https://developers.cloudflare.com/pages/configuration/headers/), and [custom domains](https://developers.cloudflare.com/pages/configuration/custom-domains/).

No public deployment was performed. Owner account authorization, repository/release URLs, licensing, and the public domain are remaining launch steps.
