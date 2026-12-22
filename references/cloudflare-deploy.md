# Cloudflare Deploy Reference

Cloudflare-native deployment guide for static sites, landing pages, portfolios, docs, and lightweight web tools on the **Free** plan.

## 1. Pages vs. Workers Static Assets

| Scenario | Recommended | Why |
|---|---|---|
| Pure static HTML/CSS/JS or static-exported framework (`dist/`, `out/`, `_site/`) | **Cloudflare Pages** or **Workers Static Assets** | Both support `_headers` and `_redirects` on the Free plan with unlimited bandwidth |
| Existing `wrangler.toml` / `wrangler.jsonc` with `[assets]` | **Workers Static Assets** | Cloudflare's unified path going forward |
| Simple static folder with no `wrangler.toml` yet | **Cloudflare Pages** (`wrangler pages deploy`) | Zero config needed; `_headers` and `_redirects` work out of the box |

## 2. Read-Only Pre-Deploy Checks (Safe, No Confirmation Needed)

```bash
wrangler whoami
git rev-parse --short HEAD
dig +short A example.com
dig +short CNAME www.example.com
```

## 3. Deploy Commands (Always Confirm With User First)

### Option A: Cloudflare Pages
```bash
# Create project (first time only)
wrangler pages project create <project-name> --production-branch main

# Deploy build directory
wrangler pages deploy <build-dir> --project-name <project-name>
```

### Option B: Workers Static Assets (`wrangler.toml`)
```toml
name = "<project-name>"
compatibility_date = "2026-01-01"

[assets]
directory = "./dist"
```
```bash
wrangler deploy
```

## 4. Custom Domain, DNS & `www` Canonical Redirect

1. **Custom Domain Binding**:
   - Pages: Dashboard -> Workers & Pages -> `<project>` -> **Custom domains** -> Set up `example.com` and `www.example.com`.
   - Workers: Add `routes = [{ pattern = "example.com/*", custom_domain = true }, { pattern = "www.example.com/*", custom_domain = true }]` in `wrangler.toml`.
2. **DNS Records** (if domain is on Cloudflare DNS):
   - Apex (`@`): `CNAME` -> `<project>.pages.dev` (Proxied / orange cloud).
   - `www`: `CNAME` -> `<project>.pages.dev` (Proxied / orange cloud).
3. **Single Canonical Host (`www` -> apex 301)**:
   - Place in `<build-dir>/_redirects`:
     ```text
     https://www.example.com/* https://example.com/:splat 301
     ```
   - Or configure a **Cloudflare Redirect Rule** in Dashboard -> Rules -> Redirect Rules.
4. **HTTPS Enforcement**:
   - Enable **Always Use HTTPS** under SSL/TLS -> Edge Certificates, with SSL/TLS mode set to **Full (strict)**.

## 5. Rollback

- **Cloudflare Pages**:
  ```bash
  wrangler pages deployment list --project-name <project-name>
  # Re-activate a previous deployment in Dashboard -> Deployments -> Rollback to this deployment
  ```
- **Workers**:
  ```bash
  wrangler rollback
  ```
- **Git**:
  ```bash
  git revert <bad-commit-sha>
  ```
