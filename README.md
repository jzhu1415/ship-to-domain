# ship-to-domain

**Cloudflare-native Agent Skill**: deploy a website to your own domain, run a deterministic 28-check launch preflight, auto-fix repo issues, and re-verify until launch-ready.  
**Cloudflare 原生 Agent Skill**：将网站部署到自有域名，运行 28 项确定性上线预检、自动修复仓库内问题并复验，直到只剩人工待办。

## Install / 安装

```bash
npx skills add jzhu1415/ship-to-domain
```

Or run the zero-dependency preflight script directly (Python 3.9+ stdlib only):

```bash
python3 scripts/preflight.py --repo ./dist --domain example.com --json
python3 scripts/preflight.py --repo ./dist --domain example.com --fix
python3 scripts/preflight.py --url https://example.com
```

With `--json`, `verdict` is `ready` (exit 0), `blocked` (any failed blocker, exit 1), or `incomplete` (with `--url`, an unverified blocker and no failed blockers, exit 1). Only `ready` sets `launch_ready: true`. Local-only skips are expected. Exit 2 indicates an argument or script error.

Live redirect checks validate the first hop against the HTTPS origin selected by `--domain` (default: the `--url` host), using the URL's explicit port or 443. Choose the canonical host, including `www` when applicable. A 301/302/303/307/308 with a missing or invalid Location, wrong origin or direct loop blocks launch (exit 1). A missing redirect, duplicate 200 responses or a valid but temporary redirect remains a warning. An unreachable optional www alias is allowed when the canonical apex serves 200 (timeouts remain unverified warnings).

## Preflight Detection Results / 检测结果对比

Measured on the included fixtures (`examples/broken-site` vs. `examples/good-site`):

| Fixture / 夹具 | Total | Pass | Fail | Blockers | Warns | Info | Skip | Exit Code |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `examples/broken-site` | 28 | 1 | 23 | 4 | 11 | 8 | 4 | `1` (Blocked) |
| `examples/broken-site` after `--fix` | 28 | 17 | 7 | 1 (`secret-scan`) | 3 | 3 | 4 | `1` (Human secret removal needed) |
| `examples/good-site` | 28 | 24 | 0 | 0 | 0 | 0 | 4 | `0` (Ready) |

*(In `--repo`-only mode, 4 live-edge checks — `dns-resolves`, `https-ok`, `http-redirect`, `compression` — are `skip` until `--url` is provided.)*

---

## Why `ship-to-domain`? / 四个核心差异点

1. **Cloudflare-native end-to-end / Cloudflare 原生端到端**：Deploys to Cloudflare Pages or Workers Static Assets with custom domain binding, DNS guidance, `_headers`, and `www` -> apex `301` redirects.
2. **Deterministic script + auto-fix + re-verify loop / 确定性脚本 + 自动修复 + 复验闭环**：`scripts/preflight.py` outputs structured `--json` (`0` ready / `1` blocked or incomplete / `2` error). `--fix` repairs repo-level issues and automatically re-verifies.
3. **Lightweight & Free-tier only / 轻量免费**：Uses Cloudflare Free plan, Google Search Console, and Bing Webmaster Tools. Zero third-party CLI or paid SaaS dependencies.
4. **Evidence-based GEO / 证据型 GEO（不卖 `llms.txt` 玄学）**：Never claims `llms.txt` improves rankings or AI citations. Focuses strictly on crawlability, canonicalization, semantic HTML, and valid JSON-LD (`references/geo-evidence.md`).

## 28 Preflight Checks / 28 项预检清单

- **A. Domain & Transport (5)**: `dns-resolves`, `https-ok`, `http-redirect`, `www-canonical-host`, `hsts`
- **B. Indexing & SEO Basics (7)**: `robots-exists`, `robots-sitemap-line`, `sitemap-exists`, `canonical`, `noindex-accident`, `title-desc`, `lang-attr`
- **C. Social Sharing (4)**: `og-tags`, `og-image` (PNG/JPG + 1200×630 dimension check), `twitter-card`, `favicon`
- **D. Structured Data & Content (4)**: `jsonld-valid`, `h1-single`, `img-alt`, `broken-links`
- **E. Security & Privacy (4)**: `secret-scan` (`.env`, AWS, Stripe, GitHub, Google API, OpenAI, Slack, JWT, private keys, generic secrets with `.env.example` exemption), `security-headers`, `csp-present`, `mixed-content`
- **F. Performance & Mobile (4)**: `viewport`, `page-weight`, `img-format`, `compression`

## Non-Goals / 明确不做

To stay focused and fast, `ship-to-domain` intentionally excludes: legal/compliance pages, paid analytics integration, directory submissions, Product Hunt launch checklists, keyword research, copywriting, backend/database hosting, and non-Cloudflare platforms.

## Read-Only MCP Server / 只读 MCP 服务

Zero-dependency stdio MCP server exposing three strictly read-only tools (no `--fix`, no writes, no deploy):

- `preflight_list_checks` — metadata for all 28 deterministic checks (offline)
- `preflight_check` — runs `scripts/preflight.py` in read-only mode (`repo` / `url` / `domain`)
- `preflight_render_report` — renders an XSS-safe HTML or Markdown report in memory

```json
{
  "mcpServers": {
    "ship-to-domain": {
      "command": "python3",
      "args": ["scripts/mcp_server.py"]
    }
  }
}
```

Optional hardening flags: `--allow-root <dir>` (restrict `repo` scans to a root directory), `--live-only` (disable `repo` scans), `--block-private` (reject localhost/private/link-local URLs).

## Public Inspection Report Page / 公开检查报告页

- **Live report & distribution page**: <https://jzhu1415.github.io/ship-to-domain/> (served from `docs/`)
- Displays real `preflight.py` fixture snapshots (`broken-site`, `broken-site` after `--fix`, `good-site`), copyable Skill/CLI/MCP install snippets, and a client-side JSON report loader (zero uploads).
- Rebuild locally:

```bash
python3 scripts/report.py --build-site docs
python3 scripts/report.py --input report.json --format html --output report.html
```

## Tests / 运行测试

```bash
python3 -m unittest discover -s tests -v
```

## License / 许可证

Source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE) (`Copyright (c) 2026 naiwa67`). Free for personal use, study, and modification; commercial use is not permitted.  
本项目为 **source-available**（非 OSI 开源），采用 [PolyForm Noncommercial License 1.0.0](LICENSE)（`Copyright (c) 2026 naiwa67`）：允许自用、学习与修改，禁止用于商业用途或售卖。
