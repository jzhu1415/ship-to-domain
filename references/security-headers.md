# Security Headers Reference (Cloudflare `_headers`)

Place `_headers` in the root of your static build output directory (e.g. `dist/_headers` or `./_headers`).

## Recommended Starter Template

```text
/*
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
  X-Frame-Options: DENY
  Strict-Transport-Security: max-age=31536000; includeSubDomains
  Content-Security-Policy-Report-Only: default-src 'self'; img-src 'self' https: data:; style-src 'self' 'unsafe-inline'; script-src 'self'
```

## Notes & Pitfalls

1. **Start CSP in `Report-Only` mode**:
   - Enforcing `Content-Security-Policy` blindly can break inline scripts, analytics, or third-party fonts.
   - Ship `Content-Security-Policy-Report-Only` first, verify zero browser console violations, then switch to `Content-Security-Policy`.
2. **If your site embeds iframes or needs to be framed**:
   - Replace `X-Frame-Options: DENY` with `X-Frame-Options: SAMEORIGIN` or CSP `frame-ancestors 'self' https://trusted.example`.
3. **HSTS (`Strict-Transport-Security`)**:
   - Only enable after confirming HTTPS works cleanly across the apex and `www` domain.
4. **Mixed Content**:
   - Never reference `http://` assets (`<script src>`, `<img src>`, `<link rel="stylesheet">`) on an HTTPS site.
