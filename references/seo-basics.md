# SEO & Social Basics Reference

Minimal, deterministic templates for indexability and social link previews.

## 1. `robots.txt`

Place at site root (`/robots.txt`):

```text
User-agent: *
Allow: /

Sitemap: https://example.com/sitemap.xml
```

- Never ship `Disallow: /` under `User-agent: *` to production.
- Always use the production `https://` domain in the `Sitemap:` line.

## 2. `sitemap.xml`

Place at site root (`/sitemap.xml`):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>https://example.com/</loc>
  </url>
</urlset>
```

- Every `<loc>` must be an absolute `https://` URL on the canonical production host.
- Never include `localhost`, `127.0.0.1`, `.pages.dev`, or `.workers.dev`.

## 3. HTML `<head>` Essentials

```html
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Product Name — Concise Value Proposition</title>
  <meta name="description" content="Clear 50-160 character summary of what this page offers and who it is for.">
  <link rel="canonical" href="https://example.com/">

  <!-- Open Graph -->
  <meta property="og:title" content="Product Name — Concise Value Proposition">
  <meta property="og:description" content="Clear summary for social cards.">
  <meta property="og:image" content="https://example.com/og.png">
  <meta property="og:url" content="https://example.com/">
  <meta property="og:type" content="website">

  <!-- Twitter / X -->
  <meta name="twitter:card" content="summary_large_image">

  <!-- Icons & Manifest -->
  <link rel="icon" href="/favicon.svg" type="image/svg+xml">
  <link rel="manifest" href="/site.webmanifest">
</head>
```

### Checklist Notes
- **`og:image`**: Must be a `1200×630` **PNG or JPG** (not SVG). X, Slack, Discord, and LinkedIn do not render SVG social cards.
- **`title` & `description`**: Unique per page; recommended `title` 10–70 chars, `description` 50–160 chars.
- **`noindex`**: Remove `<meta name="robots" content="noindex">` and `X-Robots-Tag: noindex` before launch.

## 4. JSON-LD Structured Data

```html
<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "WebSite",
  "name": "Product Name",
  "url": "https://example.com/"
}
</script>
```

- Must be valid JSON (no trailing commas or comments).
- Ensure `url` and `name` match the canonical production domain and page title.
