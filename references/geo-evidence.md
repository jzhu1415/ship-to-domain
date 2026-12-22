# Evidence-Based GEO (Search & AI Discoverability)

## Our Position on `llms.txt`

**Do NOT sell `llms.txt` as a ranking or AI-citation hack.**

As of 2026:
- **Google Search** has explicitly stated it does not use `llms.txt` for ranking or AI Overviews, and treats it similarly to ignored meta keywords if abused.
- **Controlled evidence** showing `llms.txt` increases LLM citations or referral traffic does not exist.
- Adding `llms.txt` is harmless if a documentation site already wants a plain-text index for developer tools, **but it is never a launch requirement and must never be promised to improve visibility**.

## What Actually Works (Evidence-Based)

Search engines and AI answer engines rely on standard web crawlability and clear document structure:

1. **Crawlability & Indexing (`robots.txt`, `sitemap.xml`, HTTP 200)**:
   - Ensure `robots.txt` does not accidentally block crawlers (`Disallow: /`).
   - Ensure no accidental `noindex` meta tag or `X-Robots-Tag`.
   - Keep `sitemap.xml` accurate and submit it to **Google Search Console** and **Bing Webmaster Tools** (both free).
2. **Canonical & Single Host**:
   - Use `<link rel="canonical" href="https://example.com/...">` on every page.
   - Redirect `www` <-> apex with `301` so authority is not split.
3. **Semantic HTML & Structured Data**:
   - One clear `<h1>` per page, descriptive `<title>` and `<meta name="description">`.
   - Valid `application/ld+json` (`WebSite`, `SoftwareApplication`, `Article`, or `Person`) matching visible page content.
   - Meaningful `alt` attributes on images.
4. **Fast, Clean Delivery**:
   - Pre-rendered HTML (not empty `<div id="root"></div>` when static export is possible), gzip/brotli compression, and zero broken internal links.
