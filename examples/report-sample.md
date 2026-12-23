# Launch Report Sample: `example.com`

**Verdict**: READY TO LAUNCH (0 blockers, 0 warnings, 0 info failures)  
**Commit / Version**: `83d6352` (Rollback: `wrangler pages deployment list --project-name example-site` or `git revert 83d6352`)

## Before vs. After (`preflight.py`)

| Phase | Pass | Fail (Blockers / Warns / Info) | Unverified | Skip | Exit Code |
|---|---|---|---|---|---|
| Before (`--repo examples/broken-site --domain example.com`) | 1 | 23 (4 / 11 / 8) | 0 | 4 | `1` |
| After `--fix` (repo-only) | 17 | 7 (1 / 3 / 3) | 0 | 4 | `1` |
| After manual secret removal + live re-verify (`--url https://example.com`) | 28 | 0 (0 / 0 / 0) | 0 | 0 | `0` |

## Live Check Summary (Selected Items)

| Check ID | Category | Severity | Status | Evidence | Fix / Next Action |
|---|---|---|---|---|---|
| `dns-resolves` | A | blocker | pass | `example.com` resolves to Cloudflare edge | — |
| `https-ok` | A | blocker | pass | `GET https://example.com/` returned HTTP 200 with valid TLS | — |
| `http-redirect` | A | warn | pass | `GET http://example.com/` -> HTTP 301 `https://example.com/` | — |
| `www-canonical-host` | A | warn | pass | `www.example.com` -> 301 to `example.com` | — |
| `robots-exists` | B | blocker | pass | `/robots.txt` exists and allows crawling | Auto-fixed |
| `sitemap-exists` | B | blocker | pass | `sitemap.xml` is valid XML with 1 production URL | Auto-fixed |
| `noindex-accident` | B | blocker | pass | No accidental `noindex` meta or `X-Robots-Tag` | Auto-fixed |
| `secret-scan` | E | blocker | pass | No exposed `.env` files or secret key patterns | Removed & rotated by user |
| `security-headers` | E | warn | pass | `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options` present | Auto-fixed (`_headers`) |
| `compression` | F | info | pass | `Content-Encoding: br` | Cloudflare Edge |

## Auto-Fixed in Repo

- `robots.txt`: wrote `Allow: /` and `Sitemap: https://example.com/sitemap.xml`
- `sitemap.xml`: generated valid XML with production HTTPS URLs
- `_headers`: added `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`, `Strict-Transport-Security`, `Content-Security-Policy-Report-Only`
- `_redirects`: added `https://www.example.com/* https://example.com/:splat 301`
- `index.html`: removed `noindex`, added `lang="en"`, `viewport`, `canonical`, Open Graph, `twitter:card`, `favicon.svg`, `site.webmanifest`, and JSON-LD

## Human-Only Action Items

- [ ] Submit `https://example.com/sitemap.xml` in **Google Search Console** (free)
- [ ] Submit `https://example.com/sitemap.xml` in **Bing Webmaster Tools** (free)
