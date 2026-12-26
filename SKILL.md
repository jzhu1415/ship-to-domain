---
name: ship-to-domain
description: Deploy a website to the user's own domain on Cloudflare and verify it is launch-ready. Runs a deterministic preflight (DNS, HTTPS, redirects, canonical, robots, sitemap, Open Graph, JSON-LD, security headers, mobile basics), auto-fixes what it can in the repo, redeploys, and re-verifies until only human-only items remain. Use when the user wants to put a site online, bind a custom domain, check if a site is ready to launch, or fix why a deployed site looks broken in search/social previews. 部署网站到自有域名、上线检查、绑域名、Cloudflare Pages/Workers 部署时使用。
---

# ship-to-domain

Cloudflare-native launch workflow: **detect -> preflight -> auto-fix -> deploy -> re-verify**.

## When to Use / When Not to Use

**Use when:**
- Launching a static site, landing page, portfolio, docs site, or lightweight web tool onto a custom domain on Cloudflare (Pages or Workers Static Assets).
- Binding a custom domain (`example.com` / `www.example.com`) and verifying HTTPS, redirects, indexing, social previews, and security headers.
- Diagnosing why a deployed site is missing from search, blocked by `noindex`/`robots.txt`, or broken in social share previews.

**Do NOT use when:**
- The app requires backend databases, server-side sessions, or non-Cloudflare hosting (Vercel/Netlify/GitHub Pages).
- The user only wants copywriting, keyword research, legal compliance pages (Privacy/Terms/Cookie banners), paid analytics setup, directory submissions, or Product Hunt launch prep.

## Inputs

Collect only what is missing; auto-detect everything else from the repository:
1. **Repository path** (default: current working directory).
2. **Target production domain** (e.g., `example.com`).
3. **Site type** — ask **only this one question** if not obvious from the repo:
   `landing` | `portfolio` | `tool` | `docs` | `blog`

## Hard Rules (Non-Negotiable)

1. **Confirm before mutating live state or spending money**: Before running any deployment (`wrangler deploy` / `wrangler pages deploy`), changing DNS records, or taking any paid action, **display the exact commands and wait for explicit user confirmation**. Read-only checks (`preflight.py`, `dig`, `wrangler whoami`) need no confirmation.
2. **Secret scan first — stop on leak**: Run `secret-scan` before any deploy. If a real `.env` file or secret key/token/JWT is found in the repo or build output, **stop immediately and report**. Never deploy secrets to a public site.
3. **Zero fabricated results**: Every status, HTTP code, header, or finding in your report MUST come from actual `scripts/preflight.py` output or real HTTP/DNS responses. If a network check times out (10s), report it as `unverified` (`未能验证`), never `pass`.
4. **Evidence-based GEO — no `llms.txt` hype**: Never claim `llms.txt` or "GEO tricks" boost Google Search rankings or AI citations. Follow `references/geo-evidence.md` (focus on crawlability, clean HTML semantics, and structured data).
5. **Repo-only edits & rollback ready**: Keep code/config fixes inside the user's repo. Record the current `git rev-parse HEAD` (or build snapshot) before deploying, and always include rollback commands in the final report.

## Workflow (5 Steps)

### Step 1: Detect
- Inspect the repo to identify framework & build output directory (`dist/`, `build/`, `out/`, `_site/`, `public/`, or root `index.html`).
- Check existing `wrangler.toml` / `wrangler.jsonc`, `_headers`, `_redirects`, and git status (`git rev-parse --short HEAD`).
- Read `references/cloudflare-deploy.md` if choosing between Cloudflare Pages and Workers Static Assets.

### Step 2: Preflight (Local)
Run the deterministic checker against the local repo/build:
```bash
python3 scripts/preflight.py --repo <repo-path> --domain <example.com> --json
```
- Exit `0`: `verdict=ready`, `launch_ready: true`. Local-only skips are expected.
- Exit `1`: `launch_ready: false`. Any failed blocker means `verdict=blocked`. Otherwise an unverified blocker with `--url` means `verdict=incomplete`. Retry incomplete checks before declaring readiness.
- Exit `2`: script/argument error.

If `secret-scan` fails, **halt immediately** and ask the user to remove/rotate the leaked credential before continuing.

### Step 3: Auto-Fix & Re-Verify Locally
For repo-fixable `blocker` and `warn` items (missing `robots.txt`, `sitemap.xml`, `canonical`, `noindex` removal, `og:*` tags, `twitter:card`, `viewport`, `_headers`, `_redirects`):
- Run auto-fix (or apply minimal targeted edits guided by `references/seo-basics.md` and `references/security-headers.md`):
  ```bash
  python3 scripts/preflight.py --repo <repo-path> --domain <example.com> --fix --json
  ```
- Re-run `preflight.py` after fixing until all repo-fixable blockers/warnings pass or only human-only items remain (e.g., DNS records, custom domain binding, replacing an SVG `og:image` with a real 1200×630 PNG/JPG).

### Step 4: Deploy to Cloudflare (Confirmation Required)
1. Present the exact deployment plan and commands to the user:
   - Build command (if applicable)
   - `wrangler` deploy command (`wrangler pages deploy <dir> --project-name <name>` or `wrangler deploy`)
   - Custom domain binding & `www` -> apex (or apex -> `www`) redirect instructions
2. **Wait for user confirmation** before executing deploy or DNS commands.
3. Execute deployment and record the deployment URL / version ID for rollback.

### Step 5: Live Re-Verify & Launch Report
1. Re-run preflight against the live production URL:
   ```bash
   python3 scripts/preflight.py --repo <repo-path> --url https://<example.com> --json
   ```
   Use the canonical HTTPS URL (including www if selected). Invalid first-hop HTTP or www/apex redirects block launch (exit 1), including wrong HTTPS origins and self-loops. Missing consolidation and valid temporary redirects remain warnings. An unreachable optional www alias does not block a healthy apex.
2. Output the Launch Report using the template below.
3. Include free, manual post-launch indexing steps:
   - Submit `https://<example.com>/sitemap.xml` in **Google Search Console** (free).
   - Submit `https://<example.com>/sitemap.xml` in **Bing Webmaster Tools** (free).

## Launch Report Template

```markdown
## Launch Report: <domain>

**Verdict**: READY TO LAUNCH / INCOMPLETE / BLOCKED (X blockers remaining)
**Commit / Version**: `<git-sha>` (Rollback: `<rollback-command>`)

| Check ID | Category | Severity | Status | Evidence | Fix / Next Action |
|---|---|---|---|---|---|
| ... | A/B/C/D/E/F | blocker/warn/info | pass/fail/unverified | ... | ... |

### Auto-Fixed in Repo
- ...

### Human-Only Action Items
- [ ] ...
```

## Common Pitfalls

- **Canonical pointing to preview URL**: `https://<project>.pages.dev/` or `localhost` left in `<link rel="canonical">` or `sitemap.xml`.
- **Both `www` and apex serving 200**: Causes duplicate indexing; enforce a single canonical host with a `301` redirect.
- **SVG used for `og:image`**: X, Slack, Discord, and LinkedIn ignore SVG social cards; use a 1200×630 PNG or JPG.
- **`robots.txt` blocking all crawlers**: Staging `Disallow: /` accidentally shipped to production.
- **Accidental `noindex`**: `<meta name="robots" content="noindex">` or `X-Robots-Tag: noindex` left in production.
- **Overly strict CSP in `_headers`**: Breaking own scripts/styles; test with `Content-Security-Policy-Report-Only` first.
- **Pages vs Workers confusion**: Static sites with `_headers`/`_redirects` fit Cloudflare Pages or Workers Static Assets (`[assets]` in `wrangler.toml`); see `references/cloudflare-deploy.md`.

## Reference Guides

- [references/cloudflare-deploy.md](references/cloudflare-deploy.md) — Pages vs Workers, `wrangler` commands, DNS & `www` redirects
- [references/seo-basics.md](references/seo-basics.md) — `canonical`, `robots.txt`, `sitemap.xml`, Open Graph, JSON-LD
- [references/geo-evidence.md](references/geo-evidence.md) — Evidence-based GEO and why `llms.txt` is not a magic bullet
- [references/security-headers.md](references/security-headers.md) — Cloudflare `_headers` templates for HSTS, CSP, and frame protection
