# CodeGuard brand

Your code. Your machine. Your AI reviewer.

The original vector mark combines an angular shield, mirrored code brackets (a C-like opening and G-like return), and an offset verification stroke. It represents developer control, not a security certification. The emblem is deliberately more recognizable than literal initials at small sizes.

## Assets

All primary assets live in `frontend/brand/`.

| Asset | Use |
| --- | --- |
| codeguard-mark.svg | Canonical full-color icon, 64 × 64 |
| codeguard-logo-light.svg | Horizontal outlined wordmark for light backgrounds, 280 × 64 |
| codeguard-logo-dark.svg | Horizontal outlined wordmark for dark backgrounds, 280 × 64 |
| codeguard-monochrome.svg | Single-ink emblem, dark ink with white negative space |
| favicon.svg | Small browser-tab mark, same silhouette |
| codeguard-app-icon.svg | Application artwork, 128 × 128; not a native installer |
| codeguard-og-image.svg / .png | 1200 × 630 sharing card; PNG used in social metadata |
| legacy/ | Preserved original CG favicons, not used in the product |

The horizontal logo lettering is vector geometry, with no font dependency. The social-card editable SVG uses system sans-serif text; its PNG is provided for social platforms that do not accept SVG. Regenerate the PNG with `scripts/render-social.py --font /path/to/bold-font.ttf` and Pillow in a development environment. Production builds do not need Pillow.

## Palette and typography

Emerald `#226B56` anchors the mark and meaningful actions. Accent `#34D399` is for verification details on dark/emerald surfaces, not small text on white. Graphite `#0B1220` is the principal ink; `#F1F5F3` is the soft surface. UI uses bundled Inter and IBM Plex Mono. Use neutral surfaces and restrained borders; avoid glow, gradients, and decorative motion.

Maintain clear space of at least one quarter of the emblem width. Minimum icon size is 16 px; use 32–40 px in navigation. Do not stretch, rotate, crop, add effects, or use the legacy CG tile alongside the new mark. On dark backgrounds retain the original emerald shield and white bracket strokes; use the light wordmark lettering variant. The monochrome mark is for light surfaces/one-ink contexts.

`frontend/scripts/prepare-site.mjs` copies canonical assets into each frontend public directory before builds. Update canonical assets rather than generated copies. The dashboard sidebar, topbar, initial loading state, and favicon share the mark. The website header/footer and README use the same identity.

Brand artwork is original to this delivery. No project-wide distribution license has been granted or invented. The owner must establish code/artwork licensing before a public source release; keep third-party font notices intact.
