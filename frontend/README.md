# CodeGuard frontend

The integrated React/TypeScript dashboard talks to the actual local Python API; the separate public site is static HTML/CSS. Start with the root README.

```bash
pnpm install --frozen-lockfile
pnpm typecheck
pnpm test
pnpm build
pnpm dev                  # 127.0.0.1:5173; /api proxy → 127.0.0.1:8765
pnpm dev:marketing        # 127.0.0.1:3001
pnpm preview:marketing    # 127.0.0.1:4174
```

Production outputs: `dist/dashboard` and `dist/marketing`. Serve the dashboard via `codeguard serve --frontend-dir /absolute/path/to/dist/dashboard`; a standalone dashboard preview does not provide an API. Start the backend with `--dev` for Vite development. All default servers bind to loopback.

`dashboard/src/api/generated.ts` derives from actual Pydantic schemas. Run `../.venv/bin/python ../scripts/generate-api-types.py` to regenerate. `api/client.ts` handles sessions, SSE and polling, report downloads, cancellation signals, and structured errors. The retained `localBackend.ts` compatibility utility and tests are available for diagnostics but are not the app's operation client.

Only theme preference is stored in browser storage. Sessions/source/context are not persisted there. Fonts are bundled locally. Marketing contains no dashboard JavaScript, source-upload controls, analytics, or backend calls.

Tests use explicit API fixtures for component and client behavior; see `../docs/VALIDATION.md` for separate real HTTP/browser verification and limitations.

## Public site editing

Edit `marketing/templates/*.html`, `marketing/styles.css`, and canonical `brand/` assets. `scripts/prepare-site.mjs` generates five HTML entry points plus a 404 and synchronizes branding before builds. `release.config.json` contains non-secret public release settings; URLs and publication date default to unset. Run `pnpm check:public` after the marketing build. Deploy **only** `dist/marketing` to Cloudflare Pages; see `../docs/PUBLIC_DEPLOYMENT.md`. The browser demo uses one local script to explore a recorded sample. There is no analytics or local API bridge.
