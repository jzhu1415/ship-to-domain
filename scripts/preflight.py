#!/usr/bin/env python3
"""Deterministic launch preflight checker for ship-to-domain.

Zero-dependency Python 3.9+ script implementing Category A, B, C, and E checks
for local repositories/build outputs (--repo) and live URLs (--url).
"""

from __future__ import annotations

import argparse
import html.parser
import json
import os
import re
import socket
import ssl
import struct
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Optional

NETWORK_TIMEOUT_SECONDS = 10
PREVIEW_HOST_SUFFIXES = (".pages.dev", ".workers.dev", ".vercel.app", ".netlify.app")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}

ENV_EXAMPLE_NAMES = {".env.example", ".env.sample", ".env.template", ".env.dist"}
PLACEHOLDER_SECRET_RE = re.compile(
    r"(?i)(example|placeholder|changeme|replace[_-]?me|your[_-]|dummy|sample|test[_-]?only|fake[_-]?key|xxx+|^\*+$|<[^>]+>)"
)
GENERIC_SECRET_PATTERN = re.compile(
    r"""(?ix)
    (?:["'`])?\b(?:
        api[_-]?key | apikey |
        secret[_-]?key | access[_-]?token | auth[_-]?token |
        client[_-]?secret | private[_-]?key | aws_secret_access_key |
        password | secret | token
    )\b(?:["'`])?
    \s*[:=]\s*
    (?:
        (["'`])([^"'`\r\n]{8,})\1
        |
        ([A-Za-z0-9_./+=~-]{12,})
    )
    """
)
BEARER_TOKEN_PATTERN = re.compile(
    r"(?i)\bAuthorization\s*[:=]\s*Bearer\s+([A-Za-z0-9._~+/-]{16,}=*)"
)

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Stripe Secret Key", re.compile(r"\bsk_(?:live|test)_[0-9a-zA-Z]{16,}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9a-zA-Z]{36}\b")),
    ("GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[0-9a-zA-Z_]{22,}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("JWT Token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("OpenAI/API Secret Key", re.compile(r"\bsk-(?:proj-|ant-)?[a-zA-Z0-9_-]{24,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9a-zA-Z-]{10,}\b")),
    (
        "Private Key Block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    ),
]

BINARY_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".avif",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".pdf",
    ".zip",
    ".gz",
    ".mp4",
    ".webm",
    ".mp3",
}


@dataclass
class CheckResult:
    id: str
    category: str
    severity: str  # blocker | warn | info
    status: str  # pass | fail | unverified | skip
    auto_fixable: bool
    evidence: str
    fix_hint: str = ""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


class HTMLInspector(html.parser.HTMLParser):
    """Lightweight stdlib HTML parser extracting SEO, social, content, and perf signals."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.html_lang: Optional[str] = None
        self.title: Optional[str] = None
        self._in_title = False
        self._title_parts: list[str] = []
        self._in_jsonld = False
        self._jsonld_parts: list[str] = []
        self.jsonld_blocks: list[str] = []
        self.h1_count: int = 0
        self.meta_tags: list[dict[str, str]] = []
        self.links: list[dict[str, str]] = []
        self.images: list[dict[str, Optional[str]]] = []
        self.anchor_hrefs: list[str] = []
        self.asset_refs: list[str] = []
        self.mixed_content_urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        tag_lower = tag.lower()
        raw_attrs = {k.lower(): v for k, v in attrs}
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if tag_lower == "html":
            self.html_lang = attr_map.get("lang")
        elif tag_lower == "title":
            self._in_title = True
            self._title_parts = []
        elif tag_lower == "h1":
            self.h1_count += 1
        elif tag_lower == "meta":
            self.meta_tags.append(attr_map)
        elif tag_lower == "a":
            href = attr_map.get("href", "").strip()
            if href:
                self.anchor_hrefs.append(href)
        elif tag_lower == "link":
            self.links.append(attr_map)
            rel = attr_map.get("rel", "").lower()
            href = attr_map.get("href", "")
            if ("stylesheet" in rel or "modulepreload" in rel) and href:
                self.asset_refs.append(href)
            if href.startswith("http://") and any(
                r in rel for r in ("stylesheet", "icon", "preload", "manifest")
            ):
                self.mixed_content_urls.append(f"<link rel={rel!r} href={href!r}>")
        elif tag_lower == "script":
            if attr_map.get("type", "").lower().strip() == "application/ld+json":
                self._in_jsonld = True
                self._jsonld_parts = []
            src = attr_map.get("src", "")
            if src:
                self.asset_refs.append(src)
                if src.startswith("http://"):
                    self.mixed_content_urls.append(f"<script src={src!r}>")
        elif tag_lower == "img":
            src = attr_map.get("src", "")
            self.images.append(
                {
                    "src": src,
                    "alt": raw_attrs.get("alt"),
                    "width": raw_attrs.get("width"),
                    "height": raw_attrs.get("height"),
                }
            )
            if src:
                self.asset_refs.append(src)
                if src.startswith("http://"):
                    self.mixed_content_urls.append(f"<img src={src!r}>")
        elif tag_lower in {"iframe", "source", "video", "audio"}:
            src = attr_map.get("src", "")
            if src.startswith("http://"):
                self.mixed_content_urls.append(f"<{tag_lower} src={src!r}>")

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower == "title" and self._in_title:
            self._in_title = False
            self.title = "".join(self._title_parts).strip()
        elif tag_lower == "script" and self._in_jsonld:
            self._in_jsonld = False
            self.jsonld_blocks.append("".join(self._jsonld_parts).strip())

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)
        elif self._in_jsonld:
            self._jsonld_parts.append(data)

    def get_meta_by_name(self, name: str) -> list[str]:
        target = name.lower()
        return [
            m.get("content", "")
            for m in self.meta_tags
            if m.get("name", "").lower() == target
        ]

    def get_meta_by_property(self, prop: str) -> list[str]:
        target = prop.lower()
        return [
            m.get("content", "")
            for m in self.meta_tags
            if m.get("property", "").lower() == target
        ]

    def get_canonicals(self) -> list[str]:
        return [
            link.get("href", "")
            for link in self.links
            if "canonical" in link.get("rel", "").lower().split()
        ]


def parse_html(content: str) -> HTMLInspector:
    parser = HTMLInspector()
    parser.feed(content)
    parser.close()
    return parser


def resolve_site_dir(repo_path: Path) -> Path:
    """Locate the static site output directory within a repository."""
    if (repo_path / "index.html").is_file():
        return repo_path
    for candidate in ("dist", "build", "out", "_site", "public"):
        candidate_dir = repo_path / candidate
        if (candidate_dir / "index.html").is_file():
            return candidate_dir
    return repo_path


def normalize_domain(domain: Optional[str], url: Optional[str]) -> Optional[str]:
    if domain:
        cleaned = domain.strip().lower()
        if "://" in cleaned:
            cleaned = urllib.parse.urlparse(cleaned).netloc
        return cleaned.split(":")[0].rstrip("/")
    if url:
        parsed = urllib.parse.urlparse(url)
        if parsed.netloc:
            return parsed.netloc.split(":")[0].lower()
    return None


def is_preview_or_local_host(host: str) -> bool:
    host_l = host.lower().split(":")[0]
    if host_l in LOCAL_HOSTS:
        return True
    return any(host_l.endswith(suffix) for suffix in PREVIEW_HOST_SUFFIXES)


def hosts_match(found_host: str, expected_domain: str) -> bool:
    f = found_host.lower().split(":")[0]
    e = expected_domain.lower().split(":")[0]
    if f == e:
        return True
    if f.startswith("www.") and f[4:] == e:
        return True
    if e.startswith("www.") and e[4:] == f:
        return True
    return False


def parse_cloudflare_headers(headers_path: Path) -> dict[str, str]:
    """Parse Cloudflare Pages/Workers _headers file for global (/* or /) headers."""
    if not headers_path.is_file():
        return {}
    result: dict[str, str] = {}
    current_rule: Optional[str] = None
    for raw_line in headers_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            current_rule = line.strip()
        elif current_rule in {"/*", "/"} and ":" in line:
            key, val = line.strip().split(":", 1)
            result[key.strip().lower()] = val.strip()
    return result


def parse_cloudflare_redirects(redirects_path: Path) -> list[tuple[str, str, int]]:
    """Parse Cloudflare _redirects lines into (source, target, status_code)."""
    if not redirects_path.is_file():
        return []
    rules: list[tuple[str, str, int]] = []
    for raw_line in redirects_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            src, dst = parts[0], parts[1]
            status = 301
            if len(parts) >= 3 and parts[2].isdigit():
                status = int(parts[2])
            rules.append((src, dst, status))
    return rules


def get_image_dimensions(data: bytes) -> Optional[tuple[int, int, str]]:
    """Return (width, height, format) for PNG, JPEG, or WebP without external deps."""
    if data.startswith(b"\x89PNG\r\n\x1a\n") and len(data) >= 24:
        w, h = struct.unpack(">II", data[16:24])
        return w, h, "png"
    if data.startswith(b"\xff\xd8"):
        idx = 2
        while idx + 9 < len(data):
            if data[idx] != 0xFF:
                idx += 1
                continue
            marker = data[idx + 1]
            if marker in (0xC0, 0xC1, 0xC2):
                h, w = struct.unpack(">HH", data[idx + 5 : idx + 9])
                return w, h, "jpeg"
            if marker == 0xD9 or marker == 0xDA:
                break
            if idx + 4 > len(data):
                break
            seg_len = struct.unpack(">H", data[idx + 2 : idx + 4])[0]
            if seg_len < 2:
                break
            idx += 2 + seg_len
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP" and len(data) >= 30:
        chunk = data[12:16]
        if chunk == b"VP8X" and len(data) >= 30:
            w = 1 + int.from_bytes(data[24:27], "little")
            h = 1 + int.from_bytes(data[27:30], "little")
            return w, h, "webp"
    return None


def http_fetch(
    url: str,
    *,
    follow_redirects: bool = True,
    method: str = "GET",
    timeout: int = NETWORK_TIMEOUT_SECONDS,
) -> tuple[int, dict[str, str], bytes]:
    """Fetch URL with stdlib urllib. Raises urllib.error/ssl/socket errors on failure."""
    headers = {"User-Agent": "ship-to-domain-preflight/1.0"}
    if method == "HEAD":
        headers["Accept-Encoding"] = "gzip, deflate, br"
    req = urllib.request.Request(
        url,
        method=method,
        headers=headers,
    )
    if follow_redirects:
        opener = urllib.request.build_opener()
    else:
        opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = b"" if method == "HEAD" else resp.read(2 * 1024 * 1024)
            return resp.status, headers, body
    except urllib.error.HTTPError as err:
        headers = {k.lower(): v for k, v in (err.headers.items() if err.headers else [])}
        body = err.read(256 * 1024) if err.fp else b""
        return err.code, headers, body


def is_timeout_error(exc: BaseException) -> bool:
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return True
    if isinstance(exc, urllib.error.URLError) and isinstance(
        exc.reason, (TimeoutError, socket.timeout)
    ):
        return True
    return "timed out" in str(exc).lower()


class PreflightContext:
    def __init__(
        self,
        repo: Optional[Path],
        url: Optional[str],
        domain: Optional[str],
    ) -> None:
        self.repo = repo.resolve() if repo else None
        self.site_dir = resolve_site_dir(self.repo) if self.repo else None
        self.url = url.rstrip("/") if url else None
        self.domain = normalize_domain(domain, self.url)

        self._live_home_cache: Optional[tuple[int, dict[str, str], bytes]] = None
        self._live_home_error: Optional[BaseException] = None
        self._live_home_fetched = False

        self._local_html_cache: Optional[dict[Path, tuple[str, HTMLInspector]]] = None

    def get_local_html_pages(self) -> dict[Path, tuple[str, HTMLInspector]]:
        if self._local_html_cache is not None:
            return self._local_html_cache
        pages: dict[Path, tuple[str, HTMLInspector]] = {}
        if self.site_dir and self.site_dir.is_dir():
            for html_file in sorted(self.site_dir.rglob("*.html")):
                rel_parts = html_file.relative_to(self.site_dir).parts
                if any(p in {"node_modules", ".git"} for p in rel_parts):
                    continue
                text = html_file.read_text(encoding="utf-8", errors="replace")
                pages[html_file] = (text, parse_html(text))
        self._local_html_cache = pages
        return pages

    def get_live_home(self) -> tuple[Optional[tuple[int, dict[str, str], bytes]], Optional[BaseException]]:
        if not self.url:
            return None, None
        if not self._live_home_fetched:
            self._live_home_fetched = True
            try:
                self._live_home_cache = http_fetch(f"{self.url}/", follow_redirects=True)
            except BaseException as exc:  # noqa: BLE001
                self._live_home_error = exc
        return self._live_home_cache, self._live_home_error

    def get_robots_text(self) -> tuple[Optional[str], Optional[str]]:
        """Return (robots_text, error_note)."""
        if self.site_dir:
            robots_path = self.site_dir / "robots.txt"
            if robots_path.is_file():
                return robots_path.read_text(encoding="utf-8", errors="replace"), None
            if not self.url:
                return None, "robots.txt not found in site directory"
        if self.url:
            try:
                status, _, body = http_fetch(f"{self.url}/robots.txt")
                if status == 200:
                    return body.decode("utf-8", errors="replace"), None
                return None, f"GET /robots.txt returned HTTP {status}"
            except BaseException as exc:  # noqa: BLE001
                if is_timeout_error(exc):
                    return None, "TIMEOUT"
                return None, f"Failed to fetch /robots.txt: {exc}"
        return None, "No --repo or --url provided"

    def get_sitemap_text(self) -> tuple[Optional[str], Optional[str]]:
        if self.site_dir:
            sitemap_path = self.site_dir / "sitemap.xml"
            if sitemap_path.is_file():
                return sitemap_path.read_text(encoding="utf-8", errors="replace"), None
            if not self.url:
                return None, "sitemap.xml not found in site directory"
        if self.url:
            try:
                status, _, body = http_fetch(f"{self.url}/sitemap.xml")
                if status == 200:
                    return body.decode("utf-8", errors="replace"), None
                return None, f"GET /sitemap.xml returned HTTP {status}"
            except BaseException as exc:  # noqa: BLE001
                if is_timeout_error(exc):
                    return None, "TIMEOUT"
                return None, f"Failed to fetch /sitemap.xml: {exc}"
        return None, "No --repo or --url provided"

    def get_primary_html(self) -> tuple[Optional[HTMLInspector], Optional[str]]:
        if self.site_dir:
            pages = self.get_local_html_pages()
            index_path = self.site_dir / "index.html"
            if index_path in pages:
                return pages[index_path][1], None
            if pages:
                first = next(iter(pages.values()))
                return first[1], None
            if not self.url:
                return None, "No HTML files found in site directory"
        if self.url:
            resp, err = self.get_live_home()
            if err is not None:
                if is_timeout_error(err):
                    return None, "TIMEOUT"
                return None, f"Failed to fetch homepage: {err}"
            assert resp is not None
            status, _, body = resp
            if status >= 400:
                return None, f"Homepage returned HTTP {status}"
            return parse_html(body.decode("utf-8", errors="replace")), None
        return None, "No --repo or --url provided"


# ---------------------------------------------------------------------------
# Category A: Domain & Transport
# ---------------------------------------------------------------------------


def check_dns_resolves(ctx: PreflightContext) -> CheckResult:
    if not ctx.url:
        return CheckResult(
            id="dns-resolves",
            category="A",
            severity="blocker",
            status="skip",
            auto_fixable=False,
            evidence="Skipped in --repo-only mode (pass --url to verify live DNS)",
            fix_hint="Run preflight with --url https://yourdomain.com after DNS setup.",
        )
    host = normalize_domain(None, ctx.url)
    assert host is not None
    try:
        infos = socket.getaddrinfo(host, None)
        addrs = sorted({info[4][0] for info in infos})
        return CheckResult(
            id="dns-resolves",
            category="A",
            severity="blocker",
            status="pass",
            auto_fixable=False,
            evidence=f"{host} resolves to {', '.join(addrs[:4])}",
        )
    except BaseException as exc:  # noqa: BLE001
        status = "unverified" if is_timeout_error(exc) else "fail"
        return CheckResult(
            id="dns-resolves",
            category="A",
            severity="blocker",
            status=status,
            auto_fixable=False,
            evidence=f"DNS resolution failed for {host}: {exc}",
            fix_hint="Add A/AAAA or CNAME record in Cloudflare DNS pointing to your Pages/Workers target.",
        )


def check_https_ok(ctx: PreflightContext) -> CheckResult:
    if not ctx.url:
        return CheckResult(
            id="https-ok",
            category="A",
            severity="blocker",
            status="skip",
            auto_fixable=False,
            evidence="Skipped in --repo-only mode (pass --url to verify live HTTPS)",
            fix_hint="Run preflight with --url https://yourdomain.com after deployment.",
        )
    parsed = urllib.parse.urlparse(ctx.url)
    https_url = urllib.parse.urlunparse(("https", parsed.netloc, parsed.path or "/", "", "", ""))
    try:
        status, _, _ = http_fetch(https_url, follow_redirects=True)
        if status == 200:
            return CheckResult(
                id="https-ok",
                category="A",
                severity="blocker",
                status="pass",
                auto_fixable=False,
                evidence=f"GET {https_url} returned HTTP 200 with valid TLS",
            )
        return CheckResult(
            id="https-ok",
            category="A",
            severity="blocker",
            status="fail",
            auto_fixable=False,
            evidence=f"GET {https_url} returned HTTP {status}",
            fix_hint="Ensure Cloudflare Pages/Workers deployment is active and SSL/TLS mode is Full (strict).",
        )
    except BaseException as exc:  # noqa: BLE001
        status_val = "unverified" if is_timeout_error(exc) else "fail"
        return CheckResult(
            id="https-ok",
            category="A",
            severity="blocker",
            status=status_val,
            auto_fixable=False,
            evidence=f"HTTPS request to {https_url} failed: {exc}",
            fix_hint="Verify SSL/TLS certificate provisioning in Cloudflare dashboard.",
        )


def _canonical_redirect(source: str, location: str, host: str, port: int) -> bool:
    """Validate the first hop without following an untrusted Location."""
    if (not location or "\\" in location or location.startswith("///")
            or re.search(r"[\s\x00-\x1f\x7f]|%(?![0-9a-fA-F]{2})", location)):
        return False
    try:
        raw = urllib.parse.urlsplit(location)
        if (raw.scheme or location.startswith("//")) and not raw.netloc:
            return False
        target = urllib.parse.urlsplit(urllib.parse.urljoin(source, location))
        origin = urllib.parse.urlsplit(source)
        expected = host.lower().removesuffix(".")
        return (
            target.scheme == "https"
            and target.username is None
            and not target.netloc.endswith(":")
            and expected != ""
            and (target.hostname or "").removesuffix(".") == expected
            and (443 if target.port is None else target.port) == port
            and (origin.scheme == "http"
                 or (origin.hostname or "").removesuffix(".") != expected
                 or (target.path or "/", target.query) != (origin.path or "/", origin.query))
        )
    except ValueError:
        return False


def _wrong_redirect(ctx: PreflightContext, source: str, status: int,
                    headers: dict[str, str], port: int) -> bool:
    return status in {301, 302, 303, 307, 308} and not _canonical_redirect(
        source, headers.get("location", ""), ctx.domain or "", port
    )


def check_http_redirect(ctx: PreflightContext) -> CheckResult:
    if not ctx.url:
        return CheckResult(
            id="http-redirect",
            category="A",
            severity="warn",
            status="skip",
            auto_fixable=True,
            evidence="Skipped in --repo-only mode (Cloudflare Always Use HTTPS is verified against --url)",
            fix_hint="Enable Always Use HTTPS in Cloudflare SSL/TLS -> Edge Certificates.",
        )
    parsed = urllib.parse.urlparse(ctx.url)
    http_url = f"http://{parsed.netloc}/"
    try:
        status, headers, _ = http_fetch(http_url, follow_redirects=False)
        location = headers.get("location", "")
        wrong = _wrong_redirect(ctx, http_url, status, headers, parsed.port or 443)
        if status in {301, 308} and not wrong:
            return CheckResult(
                id="http-redirect",
                category="A",
                severity="warn",
                status="pass",
                auto_fixable=True,
                evidence=f"GET {http_url} -> HTTP {status} Location: {location}",
            )
        return CheckResult(
            id="http-redirect",
            category="A",
            severity="blocker" if wrong else "warn",
            status="fail",
            auto_fixable=True,
            evidence=f"GET {http_url} returned HTTP {status} (Location: {location or 'none'})",
            fix_hint="Enable 'Always Use HTTPS' in Cloudflare or add an http->https 301 redirect rule.",
        )
    except BaseException as exc:  # noqa: BLE001
        status_val = "unverified" if is_timeout_error(exc) else "fail"
        return CheckResult(
            id="http-redirect",
            category="A",
            severity="warn",
            status=status_val,
            auto_fixable=True,
            evidence=f"HTTP redirect check failed for {http_url}: {exc}",
            fix_hint="Ensure port 80 is proxied by Cloudflare with Always Use HTTPS enabled.",
        )


TWO_PART_PUBLIC_SUFFIXES = {
    "co.uk",
    "org.uk",
    "ac.uk",
    "com.au",
    "net.au",
    "co.jp",
    "ne.jp",
    "com.cn",
    "net.cn",
    "org.cn",
    "com.tw",
    "com.hk",
    "com.sg",
    "my.id",
    "co.id",
    "web.id",
    "com.br",
    "co.in",
}


def _is_subdomain(host: str) -> bool:
    base = host[4:] if host.startswith("www.") else host
    labels = [p for p in base.split(".") if p]
    if len(labels) >= 4:
        return True
    if len(labels) == 3:
        return ".".join(labels[-2:]) not in TWO_PART_PUBLIC_SUFFIXES
    return False


def check_www_canonical_host(ctx: PreflightContext) -> CheckResult:
    if ctx.url:
        parsed = urllib.parse.urlparse(ctx.url)
        host = (parsed.hostname or "").removesuffix(".")
        if host in LOCAL_HOSTS:
            return CheckResult(
                id="www-canonical-host",
                category="A",
                severity="warn",
                status="skip",
                auto_fixable=True,
                evidence=f"Skipped www check for local host {host}",
            )
        if _is_subdomain(host):
            return CheckResult(
                id="www-canonical-host",
                category="A",
                severity="warn",
                status="skip",
                auto_fixable=False,
                evidence=f"Skipped www canonical check for subdomain {host}",
            )
        apex = host[4:] if host.startswith("www.") else host
        www = f"www.{apex}"
        port_suffix = f":{parsed.port}" if parsed.port else ""
        try:
            apex_url = f"https://{apex}{port_suffix}/"
            s_apex, h_apex, _ = http_fetch(apex_url, follow_redirects=False)
            if _wrong_redirect(ctx, apex_url, s_apex, h_apex, parsed.port or 443):
                return CheckResult(
                    id="www-canonical-host", category="A", severity="blocker",
                    status="fail", auto_fixable=True,
                    evidence=f"Invalid canonical redirect from {apex_url} (HTTP {s_apex})",
                    fix_hint=f"Redirect to the canonical HTTPS host {ctx.domain} without a loop.",
                )
        except BaseException as exc:  # noqa: BLE001
            status_val = "unverified" if is_timeout_error(exc) else "fail"
            return CheckResult(
                id="www-canonical-host",
                category="A",
                severity="warn",
                status=status_val,
                auto_fixable=True,
                evidence=f"Failed to reach {apex}: {exc}",
                fix_hint="Ensure apex DNS record is configured.",
            )

        try:
            www_url = f"https://{www}{port_suffix}/"
            s_www, h_www, _ = http_fetch(www_url, follow_redirects=False)
            if _wrong_redirect(ctx, www_url, s_www, h_www, parsed.port or 443):
                return CheckResult(
                    id="www-canonical-host", category="A", severity="blocker",
                    status="fail", auto_fixable=True,
                    evidence=f"Invalid canonical redirect from {www_url} (HTTP {s_www})",
                    fix_hint=f"Redirect to the canonical HTTPS host {ctx.domain} without a loop.",
                )
        except BaseException as exc:  # noqa: BLE001
            if is_timeout_error(exc):
                return CheckResult(
                    id="www-canonical-host",
                    category="A",
                    severity="warn",
                    status="unverified",
                    auto_fixable=True,
                    evidence=f"Timed out checking {www}: {exc}",
                )
            if s_apex == 200 and (ctx.domain or "").removesuffix(".") == apex:
                return CheckResult(
                    id="www-canonical-host",
                    category="A",
                    severity="warn",
                    status="pass",
                    auto_fixable=True,
                    evidence=f"{apex} -> {s_apex}, {www} unreachable (no duplicate host)",
                )
            return CheckResult(
                id="www-canonical-host",
                category="A",
                severity="warn",
                status="fail",
                auto_fixable=True,
                evidence=f"{apex} -> {s_apex}, {www} failed: {exc}",
            )

        canonical = (ctx.domain or "").removesuffix(".")
        if ((canonical == apex and s_apex == 200 and s_www in {301, 308})
                or (canonical == www and s_www == 200 and s_apex in {301, 308})):
            return CheckResult(
                id="www-canonical-host",
                category="A",
                severity="warn",
                status="pass",
                auto_fixable=True,
                evidence=f"{apex} -> {s_apex}, {www} -> {s_www} (single canonical host)",
            )
        return CheckResult(
            id="www-canonical-host",
            category="A",
            severity="warn",
            status="fail",
            auto_fixable=True,
            evidence=f"Both hosts do not consolidate via 301/308: {apex}={s_apex}, {www}={s_www}",
            fix_hint="Add a Cloudflare Redirect Rule or _redirects rule: https://www.<domain>/* https://<domain>/:splat 301",
        )

    if ctx.site_dir and ctx.domain:
        if _is_subdomain(ctx.domain):
            return CheckResult(
                id="www-canonical-host",
                category="A",
                severity="warn",
                status="skip",
                auto_fixable=False,
                evidence=f"Skipped www canonical check for subdomain {ctx.domain}",
            )
        apex = ctx.domain[4:] if ctx.domain.startswith("www.") else ctx.domain
        rules = parse_cloudflare_redirects(ctx.site_dir / "_redirects")
        has_www_redirect = any(
            (f"www.{apex}" in src and apex in dst and status in {301, 308})
            or (apex in src and f"www.{apex}" in dst and status in {301, 308})
            for src, dst, status in rules
        )
        if has_www_redirect:
            return CheckResult(
                id="www-canonical-host",
                category="A",
                severity="warn",
                status="pass",
                auto_fixable=True,
                evidence="Found www/apex 301/308 canonical redirect rule in _redirects",
            )
        return CheckResult(
            id="www-canonical-host",
            category="A",
            severity="warn",
            status="fail",
            auto_fixable=True,
            evidence=f"No www <-> {apex} 301 redirect found in _redirects",
            fix_hint=f"Add `https://www.{apex}/* https://{apex}/:splat 301` to _redirects or configure a Cloudflare Redirect Rule.",
        )

    return CheckResult(
        id="www-canonical-host",
        category="A",
        severity="warn",
        status="skip",
        auto_fixable=True,
        evidence="Skipped (provide --domain with --repo, or --url)",
    )


def check_hsts(ctx: PreflightContext) -> CheckResult:
    if ctx.url:
        resp, err = ctx.get_live_home()
        if err is not None:
            return CheckResult(
                id="hsts",
                category="A",
                severity="info",
                status="unverified" if is_timeout_error(err) else "fail",
                auto_fixable=True,
                evidence=f"Could not inspect HSTS header: {err}",
                fix_hint="Add Strict-Transport-Security to _headers or enable HSTS in Cloudflare.",
            )
        assert resp is not None
        _, headers, _ = resp
        hsts = headers.get("strict-transport-security", "")
        if "max-age=" in hsts.lower():
            return CheckResult(
                id="hsts",
                category="A",
                severity="info",
                status="pass",
                auto_fixable=True,
                evidence=f"Strict-Transport-Security: {hsts}",
            )
        return CheckResult(
            id="hsts",
            category="A",
            severity="info",
            status="fail",
            auto_fixable=True,
            evidence="Strict-Transport-Security header missing on live response",
            fix_hint="Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` to _headers.",
        )

    if ctx.site_dir:
        headers = parse_cloudflare_headers(ctx.site_dir / "_headers")
        hsts = headers.get("strict-transport-security", "")
        if "max-age=" in hsts.lower():
            return CheckResult(
                id="hsts",
                category="A",
                severity="info",
                status="pass",
                auto_fixable=True,
                evidence=f"_headers defines Strict-Transport-Security: {hsts}",
            )
        return CheckResult(
            id="hsts",
            category="A",
            severity="info",
            status="fail",
            auto_fixable=True,
            evidence="Strict-Transport-Security not configured in _headers",
            fix_hint="Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` under /* in _headers.",
        )

    return CheckResult(
        id="hsts",
        category="A",
        severity="info",
        status="skip",
        auto_fixable=True,
        evidence="No --repo or --url provided",
    )


# ---------------------------------------------------------------------------
# Category B: Indexing & SEO Basics
# ---------------------------------------------------------------------------


def _robots_blocks_all(robots_text: str) -> bool:
    current_agents: list[str] = []
    disallow_all = False
    allow_root = False
    for raw_line in robots_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = [part.strip() for part in line.split(":", 1)]
        key_l = key.lower()
        if key_l == "user-agent":
            if current_agents and disallow_all and not allow_root:
                return True
            current_agents.append(val)
            disallow_all = False
            allow_root = False
        elif key_l == "disallow" and "*" in current_agents and val == "/":
            disallow_all = True
        elif key_l == "allow" and "*" in current_agents and val == "/":
            allow_root = True
    return bool(current_agents and "*" in current_agents and disallow_all and not allow_root)


def check_robots_exists(ctx: PreflightContext) -> CheckResult:
    text, err = ctx.get_robots_text()
    if err == "TIMEOUT":
        return CheckResult(
            id="robots-exists",
            category="B",
            severity="blocker",
            status="unverified",
            auto_fixable=True,
            evidence="Timed out fetching /robots.txt",
            fix_hint="Verify /robots.txt is reachable and does not block all crawlers.",
        )
    if text is None:
        return CheckResult(
            id="robots-exists",
            category="B",
            severity="blocker",
            status="fail",
            auto_fixable=True,
            evidence=err or "/robots.txt is missing",
            fix_hint="Create robots.txt with `User-agent: *` and `Allow: /`.",
        )
    if _robots_blocks_all(text):
        return CheckResult(
            id="robots-exists",
            category="B",
            severity="blocker",
            status="fail",
            auto_fixable=True,
            evidence="/robots.txt contains `User-agent: *` with `Disallow: /`, blocking all search indexing",
            fix_hint="Replace `Disallow: /` with `Allow: /` in robots.txt.",
        )
    return CheckResult(
        id="robots-exists",
        category="B",
        severity="blocker",
        status="pass",
        auto_fixable=True,
        evidence="/robots.txt exists and allows crawling",
    )


def check_robots_sitemap_line(ctx: PreflightContext) -> CheckResult:
    text, err = ctx.get_robots_text()
    if err == "TIMEOUT":
        return CheckResult(
            id="robots-sitemap-line",
            category="B",
            severity="warn",
            status="unverified",
            auto_fixable=True,
            evidence="Timed out fetching /robots.txt",
        )
    if text is None:
        return CheckResult(
            id="robots-sitemap-line",
            category="B",
            severity="warn",
            status="fail",
            auto_fixable=True,
            evidence="Cannot check Sitemap directive because /robots.txt is missing",
            fix_hint="Create robots.txt and include `Sitemap: https://<domain>/sitemap.xml`.",
        )
    sitemaps = [
        line.split(":", 1)[1].strip()
        for line in text.splitlines()
        if line.strip().lower().startswith("sitemap:")
    ]
    if not sitemaps:
        return CheckResult(
            id="robots-sitemap-line",
            category="B",
            severity="warn",
            status="fail",
            auto_fixable=True,
            evidence="robots.txt has no Sitemap: directive",
            fix_hint="Append `Sitemap: https://<domain>/sitemap.xml` to robots.txt.",
        )
    for sm in sitemaps:
        parsed = urllib.parse.urlparse(sm)
        if is_preview_or_local_host(parsed.netloc):
            return CheckResult(
                id="robots-sitemap-line",
                category="B",
                severity="warn",
                status="fail",
                auto_fixable=True,
                evidence=f"robots.txt Sitemap points to preview/local host: {sm}",
                fix_hint="Update Sitemap URL in robots.txt to your production HTTPS domain.",
            )
        if ctx.domain and parsed.netloc and not hosts_match(parsed.netloc, ctx.domain):
            return CheckResult(
                id="robots-sitemap-line",
                category="B",
                severity="warn",
                status="fail",
                auto_fixable=True,
                evidence=f"robots.txt Sitemap host ({parsed.netloc}) does not match {ctx.domain}",
                fix_hint=f"Update Sitemap URL in robots.txt to https://{ctx.domain}/sitemap.xml.",
            )
    return CheckResult(
        id="robots-sitemap-line",
        category="B",
        severity="warn",
        status="pass",
        auto_fixable=True,
        evidence=f"robots.txt declares Sitemap: {sitemaps[0]}",
    )


def check_sitemap_exists(ctx: PreflightContext) -> CheckResult:
    text, err = ctx.get_sitemap_text()
    if err == "TIMEOUT":
        return CheckResult(
            id="sitemap-exists",
            category="B",
            severity="blocker",
            status="unverified",
            auto_fixable=True,
            evidence="Timed out fetching /sitemap.xml",
        )
    if text is None:
        return CheckResult(
            id="sitemap-exists",
            category="B",
            severity="blocker",
            status="fail",
            auto_fixable=True,
            evidence=err or "/sitemap.xml is missing",
            fix_hint="Generate sitemap.xml containing all public HTTPS URLs on your production domain.",
        )
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        return CheckResult(
            id="sitemap-exists",
            category="B",
            severity="blocker",
            status="fail",
            auto_fixable=True,
            evidence=f"sitemap.xml is invalid XML: {exc}",
            fix_hint="Regenerate valid XML sitemap following sitemaps.org schema.",
        )

    locs = [el.text.strip() for el in root.iter() if el.tag.endswith("loc") and el.text]
    if not locs:
        return CheckResult(
            id="sitemap-exists",
            category="B",
            severity="blocker",
            status="fail",
            auto_fixable=True,
            evidence="sitemap.xml contains no <loc> URLs",
            fix_hint="Include at least the homepage URL in sitemap.xml.",
        )

    bad_urls: list[str] = []
    for loc in locs:
        parsed = urllib.parse.urlparse(loc)
        if parsed.scheme != "https" or is_preview_or_local_host(parsed.netloc):
            bad_urls.append(loc)
        elif ctx.domain and not hosts_match(parsed.netloc, ctx.domain):
            bad_urls.append(loc)

    if bad_urls:
        return CheckResult(
            id="sitemap-exists",
            category="B",
            severity="blocker",
            status="fail",
            auto_fixable=True,
            evidence=f"sitemap.xml contains non-production or non-HTTPS URLs: {', '.join(bad_urls[:3])}",
            fix_hint="Replace all <loc> URLs in sitemap.xml with https://<your-domain>/...",
        )

    return CheckResult(
        id="sitemap-exists",
        category="B",
        severity="blocker",
        status="pass",
        auto_fixable=True,
        evidence=f"sitemap.xml is valid XML with {len(locs)} production URL(s)",
    )


def check_canonical(ctx: PreflightContext) -> CheckResult:
    pages_to_check: list[tuple[str, HTMLInspector]] = []
    if ctx.site_dir:
        for path, (_, inspector) in ctx.get_local_html_pages().items():
            pages_to_check.append((str(path.relative_to(ctx.site_dir)), inspector))
    elif ctx.url:
        inspector, err = ctx.get_primary_html()
        if err == "TIMEOUT":
            return CheckResult(
                id="canonical",
                category="B",
                severity="warn",
                status="unverified",
                auto_fixable=True,
                evidence="Timed out fetching homepage for canonical check",
            )
        if inspector is None:
            return CheckResult(
                id="canonical",
                category="B",
                severity="warn",
                status="fail",
                auto_fixable=True,
                evidence=err or "Could not parse homepage HTML",
            )
        pages_to_check.append(("/", inspector))

    if not pages_to_check:
        return CheckResult(
            id="canonical",
            category="B",
            severity="warn",
            status="fail",
            auto_fixable=True,
            evidence="No HTML pages found to check canonical",
        )

    issues: list[str] = []
    for label, insp in pages_to_check:
        canonicals = insp.get_canonicals()
        if not canonicals:
            issues.append(f"{label}: missing <link rel='canonical'>")
            continue
        href = canonicals[0].strip()
        parsed = urllib.parse.urlparse(href)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            issues.append(f"{label}: canonical is not absolute ({href})")
        elif parsed.scheme != "https":
            issues.append(f"{label}: canonical is not HTTPS ({href})")
        elif is_preview_or_local_host(parsed.netloc):
            issues.append(f"{label}: canonical points to preview/local host ({href})")
        elif ctx.domain and not hosts_match(parsed.netloc, ctx.domain):
            issues.append(f"{label}: canonical host {parsed.netloc} != {ctx.domain}")

    if issues:
        return CheckResult(
            id="canonical",
            category="B",
            severity="warn",
            status="fail",
            auto_fixable=True,
            evidence="; ".join(issues[:3]),
            fix_hint="Set <link rel=\"canonical\" href=\"https://<domain>/...\"> on every page.",
        )

    return CheckResult(
        id="canonical",
        category="B",
        severity="warn",
        status="pass",
        auto_fixable=True,
        evidence=f"All {len(pages_to_check)} page(s) have valid HTTPS canonical URLs",
    )


def check_noindex_accident(ctx: PreflightContext) -> CheckResult:
    inspector, err = ctx.get_primary_html()
    if err == "TIMEOUT":
        return CheckResult(
            id="noindex-accident",
            category="B",
            severity="blocker",
            status="unverified",
            auto_fixable=True,
            evidence="Timed out fetching homepage",
        )
    if inspector is None:
        return CheckResult(
            id="noindex-accident",
            category="B",
            severity="blocker",
            status="fail",
            auto_fixable=True,
            evidence=err or "Could not inspect homepage HTML",
        )

    robots_metas = inspector.get_meta_by_name("robots") + inspector.get_meta_by_name("googlebot")
    for content in robots_metas:
        if "noindex" in content.lower():
            return CheckResult(
                id="noindex-accident",
                category="B",
                severity="blocker",
                status="fail",
                auto_fixable=True,
                evidence=f"Homepage has <meta name='robots' content='{content}'> blocking indexing",
                fix_hint="Remove `noindex` from the robots meta tag on production pages.",
            )

    if ctx.site_dir:
        headers = parse_cloudflare_headers(ctx.site_dir / "_headers")
        if "noindex" in headers.get("x-robots-tag", "").lower():
            return CheckResult(
                id="noindex-accident",
                category="B",
                severity="blocker",
                status="fail",
                auto_fixable=True,
                evidence=f"_headers sets X-Robots-Tag: {headers['x-robots-tag']}",
                fix_hint="Remove X-Robots-Tag: noindex from _headers.",
            )
    if ctx.url:
        resp, _ = ctx.get_live_home()
        if resp is not None:
            x_robots = resp[1].get("x-robots-tag", "")
            if "noindex" in x_robots.lower():
                return CheckResult(
                    id="noindex-accident",
                    category="B",
                    severity="blocker",
                    status="fail",
                    auto_fixable=True,
                    evidence=f"Live response header X-Robots-Tag: {x_robots}",
                    fix_hint="Remove X-Robots-Tag: noindex from _headers or server config.",
                )

    return CheckResult(
        id="noindex-accident",
        category="B",
        severity="blocker",
        status="pass",
        auto_fixable=True,
        evidence="No accidental noindex meta tag or X-Robots-Tag header on homepage",
    )


def check_title_desc(ctx: PreflightContext) -> CheckResult:
    pages_to_check: list[tuple[str, HTMLInspector]] = []
    if ctx.site_dir:
        for path, (_, insp) in ctx.get_local_html_pages().items():
            pages_to_check.append((str(path.relative_to(ctx.site_dir)), insp))
    elif ctx.url:
        insp, err = ctx.get_primary_html()
        if err == "TIMEOUT":
            return CheckResult(
                id="title-desc",
                category="B",
                severity="warn",
                status="unverified",
                auto_fixable=True,
                evidence="Timed out fetching homepage",
            )
        if insp is None:
            return CheckResult(
                id="title-desc",
                category="B",
                severity="warn",
                status="fail",
                auto_fixable=True,
                evidence=err or "Could not parse homepage HTML",
            )
        pages_to_check.append(("/", insp))

    if not pages_to_check:
        return CheckResult(
            id="title-desc",
            category="B",
            severity="warn",
            status="fail",
            auto_fixable=True,
            evidence="No HTML pages found",
        )

    issues: list[str] = []
    seen_titles: dict[str, str] = {}
    seen_descs: dict[str, str] = {}
    for label, insp in pages_to_check:
        title = (insp.title or "").strip()
        descs = insp.get_meta_by_name("description")
        desc = descs[0].strip() if descs else ""
        if not title:
            issues.append(f"{label}: missing <title>")
        else:
            if len(title) < 10 or len(title) > 70:
                issues.append(f"{label}: title length {len(title)} outside 10-70 chars")
            if title in seen_titles:
                issues.append(f"{label}: duplicate title with {seen_titles[title]}")
            seen_titles[title] = label

        if not desc:
            issues.append(f"{label}: missing meta description")
        else:
            if len(desc) < 50 or len(desc) > 160:
                issues.append(f"{label}: description length {len(desc)} outside 50-160 chars")
            if desc in seen_descs:
                issues.append(f"{label}: duplicate description with {seen_descs[desc]}")
            seen_descs[desc] = label

    if issues:
        return CheckResult(
            id="title-desc",
            category="B",
            severity="warn",
            status="fail",
            auto_fixable=True,
            evidence="; ".join(issues[:3]),
            fix_hint="Ensure each page has a unique <title> (10-70 chars) and <meta name='description'> (50-160 chars).",
        )

    return CheckResult(
        id="title-desc",
        category="B",
        severity="warn",
        status="pass",
        auto_fixable=True,
        evidence=f"All {len(pages_to_check)} page(s) have unique, well-sized title and description",
    )


def check_lang_attr(ctx: PreflightContext) -> CheckResult:
    insp, err = ctx.get_primary_html()
    if err == "TIMEOUT":
        return CheckResult(
            id="lang-attr",
            category="B",
            severity="info",
            status="unverified",
            auto_fixable=True,
            evidence="Timed out fetching homepage",
        )
    if insp is None:
        return CheckResult(
            id="lang-attr",
            category="B",
            severity="info",
            status="fail",
            auto_fixable=True,
            evidence=err or "Could not parse homepage HTML",
        )
    if insp.html_lang and insp.html_lang.strip():
        return CheckResult(
            id="lang-attr",
            category="B",
            severity="info",
            status="pass",
            auto_fixable=True,
            evidence=f"<html lang='{insp.html_lang.strip()}'>",
        )
    return CheckResult(
        id="lang-attr",
        category="B",
        severity="info",
        status="fail",
        auto_fixable=True,
        evidence="<html> element is missing a lang attribute",
        fix_hint="Add `lang=\"en\"` (or your content language) to the <html> tag.",
    )


# ---------------------------------------------------------------------------
# Category C: Social Sharing
# ---------------------------------------------------------------------------


def check_og_tags(ctx: PreflightContext) -> CheckResult:
    insp, err = ctx.get_primary_html()
    if err == "TIMEOUT":
        return CheckResult(
            id="og-tags",
            category="C",
            severity="warn",
            status="unverified",
            auto_fixable=True,
            evidence="Timed out fetching homepage",
        )
    if insp is None:
        return CheckResult(
            id="og-tags",
            category="C",
            severity="warn",
            status="fail",
            auto_fixable=True,
            evidence=err or "Could not parse homepage HTML",
        )

    required = ("og:title", "og:description", "og:image", "og:url")
    missing = [prop for prop in required if not any(v.strip() for v in insp.get_meta_by_property(prop))]
    if missing:
        return CheckResult(
            id="og-tags",
            category="C",
            severity="warn",
            status="fail",
            auto_fixable=True,
            evidence=f"Missing Open Graph meta tag(s): {', '.join(missing)}",
            fix_hint="Add og:title, og:description, og:image, and og:url <meta property='...'> tags to <head>.",
        )

    og_url = insp.get_meta_by_property("og:url")[0].strip()
    parsed = urllib.parse.urlparse(og_url)
    if is_preview_or_local_host(parsed.netloc):
        return CheckResult(
            id="og-tags",
            category="C",
            severity="warn",
            status="fail",
            auto_fixable=True,
            evidence=f"og:url points to preview/local host: {og_url}",
            fix_hint="Update og:url to your production HTTPS domain.",
        )

    return CheckResult(
        id="og-tags",
        category="C",
        severity="warn",
        status="pass",
        auto_fixable=True,
        evidence="All required Open Graph tags (og:title, og:description, og:image, og:url) present",
    )


def check_og_image(ctx: PreflightContext) -> CheckResult:
    insp, err = ctx.get_primary_html()
    if err == "TIMEOUT":
        return CheckResult(
            id="og-image",
            category="C",
            severity="warn",
            status="unverified",
            auto_fixable=True,
            evidence="Timed out fetching homepage",
        )
    if insp is None:
        return CheckResult(
            id="og-image",
            category="C",
            severity="warn",
            status="fail",
            auto_fixable=True,
            evidence=err or "Could not inspect homepage HTML",
        )

    og_images = [v.strip() for v in insp.get_meta_by_property("og:image") if v.strip()]
    if not og_images:
        return CheckResult(
            id="og-image",
            category="C",
            severity="warn",
            status="fail",
            auto_fixable=True,
            evidence="og:image meta tag is missing",
            fix_hint="Add a 1200x630 PNG or JPG og:image and reference it via absolute HTTPS URL.",
        )

    img_url = og_images[0]
    parsed = urllib.parse.urlparse(img_url)
    if parsed.path.lower().endswith(".svg"):
        return CheckResult(
            id="og-image",
            category="C",
            severity="warn",
            status="fail",
            auto_fixable=True,
            evidence=f"og:image uses SVG ({img_url}), which most social platforms do not render",
            fix_hint="Convert og:image to a 1200x630 PNG or JPG.",
        )

    img_bytes: Optional[bytes] = None
    if ctx.url and (parsed.scheme in {"http", "https"} or img_url.startswith("/")):
        target = img_url if parsed.scheme in {"http", "https"} else f"{ctx.url}{img_url}"
        try:
            status, headers, body = http_fetch(target)
            if status != 200:
                return CheckResult(
                    id="og-image",
                    category="C",
                    severity="warn",
                    status="fail",
                    auto_fixable=True,
                    evidence=f"og:image {target} returned HTTP {status}",
                    fix_hint="Ensure og:image file is deployed and publicly accessible at HTTP 200.",
                )
            ctype = headers.get("content-type", "").lower()
            if "svg" in ctype:
                return CheckResult(
                    id="og-image",
                    category="C",
                    severity="warn",
                    status="fail",
                    auto_fixable=True,
                    evidence=f"og:image {target} served with Content-Type {ctype}",
                    fix_hint="Use PNG or JPG for og:image instead of SVG.",
                )
            img_bytes = body
        except BaseException as exc:  # noqa: BLE001
            return CheckResult(
                id="og-image",
                category="C",
                severity="warn",
                status="unverified" if is_timeout_error(exc) else "fail",
                auto_fixable=True,
                evidence=f"Failed to fetch og:image {target}: {exc}",
            )
    elif ctx.site_dir:
        rel_path = parsed.path.lstrip("/")
        local_img = ctx.site_dir / rel_path
        if not local_img.is_file():
            return CheckResult(
                id="og-image",
                category="C",
                severity="warn",
                status="fail",
                auto_fixable=True,
                evidence=f"og:image target not found locally at {rel_path}",
                fix_hint="Place a 1200x630 PNG/JPG at that path or update og:image URL.",
            )
        img_bytes = local_img.read_bytes()

    if img_bytes is not None:
        dims = get_image_dimensions(img_bytes)
        if dims is not None:
            w, h, fmt = dims
            if w < 1200 or h < 630:
                return CheckResult(
                    id="og-image",
                    category="C",
                    severity="warn",
                    status="fail",
                    auto_fixable=True,
                    evidence=f"og:image ({fmt.upper()}) is {w}x{h}, smaller than recommended 1200x630",
                    fix_hint="Provide a 1200x630 PNG or JPG for crisp social cards.",
                )
            return CheckResult(
                id="og-image",
                category="C",
                severity="warn",
                status="pass",
                auto_fixable=True,
                evidence=f"og:image is {fmt.upper()} ({w}x{h})",
            )

    return CheckResult(
        id="og-image",
        category="C",
        severity="warn",
        status="pass",
        auto_fixable=True,
        evidence=f"og:image is set to non-SVG asset ({img_url})",
    )


def check_twitter_card(ctx: PreflightContext) -> CheckResult:
    insp, err = ctx.get_primary_html()
    if err == "TIMEOUT":
        return CheckResult(
            id="twitter-card",
            category="C",
            severity="info",
            status="unverified",
            auto_fixable=True,
            evidence="Timed out fetching homepage",
        )
    if insp is None:
        return CheckResult(
            id="twitter-card",
            category="C",
            severity="info",
            status="fail",
            auto_fixable=True,
            evidence=err or "Could not parse homepage HTML",
        )
    cards = [v.strip() for v in insp.get_meta_by_name("twitter:card") if v.strip()]
    if cards:
        return CheckResult(
            id="twitter-card",
            category="C",
            severity="info",
            status="pass",
            auto_fixable=True,
            evidence=f"twitter:card={cards[0]}",
        )
    return CheckResult(
        id="twitter-card",
        category="C",
        severity="info",
        status="fail",
        auto_fixable=True,
        evidence="Missing <meta name='twitter:card'>",
        fix_hint="Add `<meta name=\"twitter:card\" content=\"summary_large_image\">` to <head>.",
    )


def check_favicon(ctx: PreflightContext) -> CheckResult:
    insp, err = ctx.get_primary_html()
    if err == "TIMEOUT":
        return CheckResult(
            id="favicon",
            category="C",
            severity="info",
            status="unverified",
            auto_fixable=True,
            evidence="Timed out fetching homepage",
        )
    if insp is None:
        return CheckResult(
            id="favicon",
            category="C",
            severity="info",
            status="fail",
            auto_fixable=True,
            evidence=err or "Could not parse homepage HTML",
        )

    has_icon_link = any("icon" in link.get("rel", "").lower().split() for link in insp.links)
    has_manifest_link = any("manifest" in link.get("rel", "").lower().split() for link in insp.links)

    if ctx.site_dir:
        has_icon_file = any(
            (ctx.site_dir / name).is_file()
            for name in ("favicon.ico", "favicon.svg", "favicon.png")
        )
        has_manifest_file = any(
            (ctx.site_dir / name).is_file()
            for name in ("site.webmanifest", "manifest.json", "manifest.webmanifest")
        )
        icon_ok = has_icon_link or has_icon_file
        manifest_ok = has_manifest_link or has_manifest_file
    else:
        icon_ok = has_icon_link
        manifest_ok = has_manifest_link

    if icon_ok and manifest_ok:
        return CheckResult(
            id="favicon",
            category="C",
            severity="info",
            status="pass",
            auto_fixable=True,
            evidence="Favicon and web app manifest detected",
        )
    missing = []
    if not icon_ok:
        missing.append("favicon")
    if not manifest_ok:
        missing.append("web manifest")
    return CheckResult(
        id="favicon",
        category="C",
        severity="info",
        status="fail",
        auto_fixable=True,
        evidence=f"Missing {', '.join(missing)}",
        fix_hint="Add favicon.ico/svg and site.webmanifest linked in <head>.",
    )


# ---------------------------------------------------------------------------
# Category E: Security & Privacy
# ---------------------------------------------------------------------------


UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
LOWERCASE_SLUG_RE = re.compile(r"^[a-z0-9]+(?:[-_][a-z0-9]+)+$")
SECRET_CONTEXT_RE = re.compile(
    r"(?i)\b(?:api[_-]?key|apikey|secret|token|auth|password|passwd|credential|bearer|private[_-]?key|env)\b"
)
FALLBACK_SECRET_PATTERN = re.compile(
    r"(?:\|\||\?\?)\s*([\"'])([A-Za-z0-9_./+=~-]{16,})\1"
)
CONCAT_SECRET_PATTERN = re.compile(
    r"""(?ix)
    \b(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token|secret|token)\b
    \s*[:=]\s*["'][A-Za-z0-9_-]{2,8}["']\s*\+\s*["']([A-Za-z0-9_./+=~-]{12,})["']
    """
)
KNOWN_PREFIX_CONCAT_PATTERN = re.compile(
    r"""(?ix)
    (["'])(?:sk[-_]|gh[pousr]_|github_pat_|AKIA|AIza|xox[baprs]-|eyJ)[A-Za-z0-9_-]*\1
    \s*\+\s*
    (["'])([A-Za-z0-9_./+=~-]{12,})\2
    """
)


def _is_plausible_secret_literal(val: str, line_ctx: str) -> bool:
    if not val or PLACEHOLDER_SECRET_RE.search(val):
        return False
    if val.startswith(("pk_live_", "pk_test_", "http://", "https://")):
        return False
    if UUID_RE.match(val) or LOWERCASE_SLUG_RE.match(val):
        return False
    has_secret_ctx = bool(SECRET_CONTEXT_RE.search(line_ctx))
    has_mixed_entropy = bool(re.search(r"[0-9]", val) and re.search(r"[A-Za-z]", val))
    return has_secret_ctx and has_mixed_entropy


def _scan_text_for_secrets(
    content: str, location: str, *, high_confidence_only: bool = False
) -> list[str]:
    hits: list[str] = []
    for label, pattern in SECRET_PATTERNS:
        if pattern.search(content):
            hits.append(f"{label} in {location}")
            break
    if high_confidence_only:
        return hits
    for match in BEARER_TOKEN_PATTERN.finditer(content):
        val = match.group(1)
        if not PLACEHOLDER_SECRET_RE.search(val):
            hits.append(f"Bearer Token in {location}")
            break
    for match in FALLBACK_SECRET_PATTERN.finditer(content):
        val = match.group(2)
        line_start = content.rfind("\n", 0, match.start()) + 1
        line_end = content.find("\n", match.end())
        line_ctx = content[line_start : len(content) if line_end == -1 else line_end]
        if _is_plausible_secret_literal(val, line_ctx):
            hits.append(f"Fallback Secret Literal in {location}")
            break
    for match in CONCAT_SECRET_PATTERN.finditer(content):
        val = match.group(1)
        if not PLACEHOLDER_SECRET_RE.search(val):
            hits.append(f"Concatenated Secret Literal in {location}")
            break
    for match in KNOWN_PREFIX_CONCAT_PATTERN.finditer(content):
        val = match.group(3)
        if not PLACEHOLDER_SECRET_RE.search(val):
            hits.append(f"Concatenated Secret Literal in {location}")
            break
    for match in GENERIC_SECRET_PATTERN.finditer(content):
        val = match.group(2) or match.group(3) or ""
        if not val or PLACEHOLDER_SECRET_RE.search(val):
            continue
        if val.startswith(("pk_live_", "pk_test_", "http://", "https://")):
            continue
        if match.group(3) is not None:
            # Unquoted value: exclude function calls (e.g. getApiKeyFromVault()),
            # dotted identifier chains (e.g. process.env.API_KEY, config.secretValue),
            # and pure-alpha identifiers without digits/symbols.
            if content[match.end() : match.end() + 1] == "(":
                continue
            if re.fullmatch(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+", val):
                continue
            if re.fullmatch(r"[A-Za-z]+", val):
                continue
        hits.append(f"Generic Secret Assignment in {location}")
        break
    return hits


def _iter_file_chunks(fpath: Path, chunk_size: int = 512 * 1024, overlap: int = 512) -> list[str]:
    chunks: list[str] = []
    with fpath.open("r", encoding="utf-8", errors="replace") as fh:
        prev_tail = ""
        while True:
            data = fh.read(chunk_size)
            if not data:
                break
            chunks.append(prev_tail + data)
            prev_tail = data[-overlap:] if len(data) > overlap else data
    return chunks


def check_secret_scan(ctx: PreflightContext) -> CheckResult:
    findings: list[str] = []
    info_notes: list[str] = []

    if ctx.repo and ctx.repo.is_dir():
        for root, dirs, files in os.walk(ctx.repo):
            dirs[:] = [d for d in dirs if d not in {".git", "node_modules", "__pycache__", ".venv"}]
            root_path = Path(root)
            for fname in files:
                fpath = root_path / fname
                rel = str(fpath.relative_to(ctx.repo))
                is_template = fname in ENV_EXAMPLE_NAMES
                if is_template:
                    info_notes.append(rel)
                elif fname == ".env" or fname.startswith(".env."):
                    # .env inside deployed site_dir is always a critical leak
                    if ctx.site_dir and (
                        fpath == ctx.site_dir / fname or ctx.site_dir in fpath.parents
                    ):
                        findings.append(f"Exposed env file in site output: {rel}")
                        continue
                if fpath.suffix.lower() in BINARY_EXTENSIONS:
                    continue
                try:
                    for chunk in _iter_file_chunks(fpath):
                        chunk_hits = _scan_text_for_secrets(
                            chunk, rel, high_confidence_only=is_template
                        )
                        if chunk_hits:
                            findings.extend(chunk_hits)
                            break
                except OSError:
                    continue

    if ctx.url:
        try:
            status, _, body = http_fetch(f"{ctx.url}/.env")
            if status == 200 and b"=" in body and b"<html" not in body.lower():
                findings.append(f"Live {ctx.url}/.env is publicly accessible (HTTP 200)")
        except BaseException:  # noqa: BLE001
            pass
        resp, _ = ctx.get_live_home()
        if resp is not None:
            html_text = resp[2].decode("utf-8", errors="replace")
            findings.extend(_scan_text_for_secrets(html_text, "live homepage HTML"))

    if findings:
        return CheckResult(
            id="secret-scan",
            category="E",
            severity="blocker",
            status="fail",
            auto_fixable=False,
            evidence="; ".join(findings[:5]),
            fix_hint="STOP deployment. Remove secrets/env files from repo & build output, and rotate any exposed keys.",
        )

    evidence = "No exposed .env files or secret key patterns detected"
    if ctx.url and not ctx.repo:
        evidence += " (live homepage HTML only)"
    if info_notes:
        evidence += f" (info: exempted template env file(s): {', '.join(info_notes[:3])})"

    return CheckResult(
        id="secret-scan",
        category="E",
        severity="blocker",
        status="pass",
        auto_fixable=False,
        evidence=evidence,
    )


def check_security_headers(ctx: PreflightContext) -> CheckResult:
    headers: dict[str, str] = {}
    source = ""
    if ctx.url:
        resp, err = ctx.get_live_home()
        if err is not None:
            return CheckResult(
                id="security-headers",
                category="E",
                severity="warn",
                status="unverified" if is_timeout_error(err) else "fail",
                auto_fixable=True,
                evidence=f"Could not inspect live response headers: {err}",
            )
        assert resp is not None
        headers = resp[1]
        source = "live HTTP response"
    elif ctx.site_dir:
        headers = parse_cloudflare_headers(ctx.site_dir / "_headers")
        source = "_headers"
    else:
        return CheckResult(
            id="security-headers",
            category="E",
            severity="warn",
            status="skip",
            auto_fixable=True,
            evidence="No --repo or --url provided",
        )

    missing: list[str] = []
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        missing.append("X-Content-Type-Options: nosniff")
    if not headers.get("referrer-policy"):
        missing.append("Referrer-Policy")
    csp = headers.get("content-security-policy", "")
    has_frame_prot = bool(headers.get("x-frame-options")) or ("frame-ancestors" in csp.lower())
    if not has_frame_prot:
        missing.append("X-Frame-Options or CSP frame-ancestors")

    if missing:
        hint = (
            "Add X-Content-Type-Options, Referrer-Policy, and X-Frame-Options in your host response headers (Cloudflare _headers or vercel.json)."
            if ctx.url and not ctx.site_dir
            else "Add X-Content-Type-Options, Referrer-Policy, and X-Frame-Options to Cloudflare _headers."
        )
        return CheckResult(
            id="security-headers",
            category="E",
            severity="warn",
            status="fail",
            auto_fixable=True,
            evidence=f"Missing in {source}: {', '.join(missing)}",
            fix_hint=hint,
        )

    return CheckResult(
        id="security-headers",
        category="E",
        severity="warn",
        status="pass",
        auto_fixable=True,
        evidence=f"Core security headers present in {source}",
    )


def check_csp_present(ctx: PreflightContext) -> CheckResult:
    headers: dict[str, str] = {}
    if ctx.url:
        resp, err = ctx.get_live_home()
        if err is not None:
            return CheckResult(
                id="csp-present",
                category="E",
                severity="info",
                status="unverified" if is_timeout_error(err) else "fail",
                auto_fixable=True,
                evidence=f"Could not inspect CSP header: {err}",
            )
        assert resp is not None
        headers = resp[1]
    elif ctx.site_dir:
        headers = parse_cloudflare_headers(ctx.site_dir / "_headers")
    else:
        return CheckResult(
            id="csp-present",
            category="E",
            severity="info",
            status="skip",
            auto_fixable=True,
            evidence="No --repo or --url provided",
        )

    csp = headers.get("content-security-policy") or headers.get(
        "content-security-policy-report-only"
    )
    if csp:
        return CheckResult(
            id="csp-present",
            category="E",
            severity="info",
            status="pass",
            auto_fixable=True,
            evidence="Content-Security-Policy header configured",
        )
    csp_hint = (
        "Start with Content-Security-Policy-Report-Only in your host response headers (Cloudflare _headers or vercel.json) before enforcing."
        if ctx.url and not ctx.site_dir
        else "Start with Content-Security-Policy-Report-Only in _headers before enforcing."
    )
    return CheckResult(
        id="csp-present",
        category="E",
        severity="info",
        status="fail",
        auto_fixable=True,
        evidence="No Content-Security-Policy header configured",
        fix_hint=csp_hint,
    )


def check_mixed_content(ctx: PreflightContext) -> CheckResult:
    mixed: list[str] = []
    if ctx.site_dir:
        for path, (_, insp) in ctx.get_local_html_pages().items():
            rel = str(path.relative_to(ctx.site_dir))
            for item in insp.mixed_content_urls:
                mixed.append(f"{rel}: {item}")
    elif ctx.url:
        insp, err = ctx.get_primary_html()
        if err == "TIMEOUT":
            return CheckResult(
                id="mixed-content",
                category="E",
                severity="warn",
                status="unverified",
                auto_fixable=True,
                evidence="Timed out fetching homepage",
            )
        if insp is None:
            return CheckResult(
                id="mixed-content",
                category="E",
                severity="warn",
                status="fail",
                auto_fixable=True,
                evidence=err or "Could not parse homepage HTML",
            )
        mixed.extend(insp.mixed_content_urls)
    else:
        return CheckResult(
            id="mixed-content",
            category="E",
            severity="warn",
            status="skip",
            auto_fixable=True,
            evidence="No --repo or --url provided",
        )

    if mixed:
        return CheckResult(
            id="mixed-content",
            category="E",
            severity="warn",
            status="fail",
            auto_fixable=True,
            evidence=f"Found http:// resource reference(s): {'; '.join(mixed[:3])}",
            fix_hint="Upgrade all script/img/link/iframe/media URLs from http:// to https://.",
        )

    return CheckResult(
        id="mixed-content",
        category="E",
        severity="warn",
        status="pass",
        auto_fixable=True,
        evidence="No insecure http:// resource references found",
    )


# ---------------------------------------------------------------------------
# Category D: Structured Data & Content
# ---------------------------------------------------------------------------


def check_jsonld_valid(ctx: PreflightContext) -> CheckResult:
    insp, err = ctx.get_primary_html()
    if err == "TIMEOUT":
        return CheckResult(
            id="jsonld-valid",
            category="D",
            severity="warn",
            status="unverified",
            auto_fixable=True,
            evidence="Timed out fetching homepage",
        )
    if insp is None:
        return CheckResult(
            id="jsonld-valid",
            category="D",
            severity="warn",
            status="fail",
            auto_fixable=True,
            evidence=err or "Could not parse homepage HTML",
        )

    if not insp.jsonld_blocks:
        return CheckResult(
            id="jsonld-valid",
            category="D",
            severity="warn",
            status="fail",
            auto_fixable=True,
            evidence="No <script type='application/ld+json'> structured data found",
            fix_hint="Add a valid WebSite/SoftwareApplication JSON-LD block in <head>.",
        )

    for idx, block in enumerate(insp.jsonld_blocks, start=1):
        try:
            data = json.loads(block)
        except json.JSONDecodeError as exc:
            return CheckResult(
                id="jsonld-valid",
                category="D",
                severity="warn",
                status="fail",
                auto_fixable=True,
                evidence=f"JSON-LD block #{idx} is invalid JSON: {exc}",
                fix_hint="Fix JSON syntax in <script type='application/ld+json'>.",
            )
        items = data if isinstance(data, list) else [data]
        for item in items:
            if not isinstance(item, dict) or "@type" not in item:
                return CheckResult(
                    id="jsonld-valid",
                    category="D",
                    severity="warn",
                    status="fail",
                    auto_fixable=True,
                    evidence=f"JSON-LD block #{idx} missing @type",
                    fix_hint="Include @context and @type in JSON-LD.",
                )
            item_url = item.get("url")
            if isinstance(item_url, str) and item_url:
                parsed = urllib.parse.urlparse(item_url)
                if is_preview_or_local_host(parsed.netloc) or (
                    ctx.domain and parsed.netloc and not hosts_match(parsed.netloc, ctx.domain)
                ):
                    return CheckResult(
                        id="jsonld-valid",
                        category="D",
                        severity="warn",
                        status="fail",
                        auto_fixable=True,
                        evidence=f"JSON-LD url ({item_url}) does not match production domain",
                        fix_hint="Update JSON-LD url to https://<domain>/.",
                    )

    return CheckResult(
        id="jsonld-valid",
        category="D",
        severity="warn",
        status="pass",
        auto_fixable=True,
        evidence=f"{len(insp.jsonld_blocks)} valid JSON-LD block(s) found",
    )


def check_h1_single(ctx: PreflightContext) -> CheckResult:
    pages_to_check: list[tuple[str, HTMLInspector]] = []
    if ctx.site_dir:
        for path, (_, insp) in ctx.get_local_html_pages().items():
            pages_to_check.append((str(path.relative_to(ctx.site_dir)), insp))
    elif ctx.url:
        insp, err = ctx.get_primary_html()
        if err == "TIMEOUT":
            return CheckResult(
                id="h1-single",
                category="D",
                severity="info",
                status="unverified",
                auto_fixable=False,
                evidence="Timed out fetching homepage",
            )
        if insp is None:
            return CheckResult(
                id="h1-single",
                category="D",
                severity="info",
                status="fail",
                auto_fixable=False,
                evidence=err or "Could not parse homepage HTML",
            )
        pages_to_check.append(("/", insp))

    if not pages_to_check:
        return CheckResult(
            id="h1-single",
            category="D",
            severity="info",
            status="fail",
            auto_fixable=False,
            evidence="No HTML pages found",
        )

    issues = [
        f"{label}: found {insp.h1_count} <h1> tag(s)"
        for label, insp in pages_to_check
        if insp.h1_count != 1
    ]
    if issues:
        return CheckResult(
            id="h1-single",
            category="D",
            severity="info",
            status="fail",
            auto_fixable=False,
            evidence="; ".join(issues[:3]),
            fix_hint="Use exactly one <h1> per page for clear heading hierarchy.",
        )

    return CheckResult(
        id="h1-single",
        category="D",
        severity="info",
        status="pass",
        auto_fixable=False,
        evidence=f"All {len(pages_to_check)} page(s) have exactly one <h1>",
    )


def check_img_alt(ctx: PreflightContext) -> CheckResult:
    pages_to_check: list[tuple[str, HTMLInspector]] = []
    if ctx.site_dir:
        for path, (_, insp) in ctx.get_local_html_pages().items():
            pages_to_check.append((str(path.relative_to(ctx.site_dir)), insp))
    elif ctx.url:
        insp, err = ctx.get_primary_html()
        if err == "TIMEOUT":
            return CheckResult(
                id="img-alt",
                category="D",
                severity="info",
                status="unverified",
                auto_fixable=True,
                evidence="Timed out fetching homepage",
            )
        if insp is None:
            return CheckResult(
                id="img-alt",
                category="D",
                severity="info",
                status="fail",
                auto_fixable=True,
                evidence=err or "Could not parse homepage HTML",
            )
        pages_to_check.append(("/", insp))

    if not pages_to_check:
        return CheckResult(
            id="img-alt",
            category="D",
            severity="info",
            status="skip",
            auto_fixable=True,
            evidence="No HTML pages found",
        )

    issues: list[str] = []
    total_imgs = 0
    for label, insp in pages_to_check:
        for img in insp.images:
            total_imgs += 1
            src = img.get("src") or "<img?>"
            if img.get("alt") is None:
                issues.append(f"{label}: {src} missing alt")
            if img.get("width") is None or img.get("height") is None:
                issues.append(f"{label}: {src} missing width/height")

    if issues:
        return CheckResult(
            id="img-alt",
            category="D",
            severity="info",
            status="fail",
            auto_fixable=True,
            evidence="; ".join(issues[:3]),
            fix_hint="Add alt, width, and height attributes to every <img> tag.",
        )

    return CheckResult(
        id="img-alt",
        category="D",
        severity="info",
        status="pass",
        auto_fixable=True,
        evidence=f"All {total_imgs} <img> element(s) have alt, width, and height",
    )


def check_broken_links(ctx: PreflightContext) -> CheckResult:
    broken: list[str] = []
    checked = 0

    if ctx.site_dir:
        for path, (_, insp) in ctx.get_local_html_pages().items():
            rel_dir = path.parent
            for href in insp.anchor_hrefs:
                if href.startswith(("#", "mailto:", "tel:", "javascript:")):
                    continue
                parsed = urllib.parse.urlparse(href)
                if parsed.scheme in {"http", "https"}:
                    if not (ctx.domain and hosts_match(parsed.netloc, ctx.domain)):
                        continue
                    target_path = parsed.path or "/"
                else:
                    target_path = parsed.path
                if not target_path:
                    continue
                checked += 1
                clean_rel = target_path.lstrip("/")
                if target_path.startswith("/"):
                    candidate = ctx.site_dir / clean_rel
                else:
                    candidate = rel_dir / clean_rel
                exists = (
                    candidate.is_file()
                    or (candidate / "index.html").is_file()
                    or (candidate.with_suffix(".html")).is_file()
                )
                if not exists:
                    broken.append(f"{path.relative_to(ctx.site_dir)} -> {href}")
    elif ctx.url:
        insp, err = ctx.get_primary_html()
        if err == "TIMEOUT":
            return CheckResult(
                id="broken-links",
                category="D",
                severity="warn",
                status="unverified",
                auto_fixable=False,
                evidence="Timed out fetching homepage",
            )
        if insp is None:
            return CheckResult(
                id="broken-links",
                category="D",
                severity="warn",
                status="fail",
                auto_fixable=False,
                evidence=err or "Could not parse homepage HTML",
            )
        base_host = normalize_domain(None, ctx.url) or ""
        for href in insp.anchor_hrefs[:20]:
            if href.startswith(("#", "mailto:", "tel:", "javascript:")):
                continue
            full_url = urllib.parse.urljoin(f"{ctx.url}/", href)
            parsed = urllib.parse.urlparse(full_url)
            if parsed.scheme not in {"http", "https"} or not hosts_match(parsed.netloc, base_host):
                continue
            checked += 1
            try:
                status, _, _ = http_fetch(full_url, method="HEAD")
                if status >= 400:
                    broken.append(f"{href} -> HTTP {status}")
            except BaseException as exc:  # noqa: BLE001
                if is_timeout_error(exc):
                    return CheckResult(
                        id="broken-links",
                        category="D",
                        severity="warn",
                        status="unverified",
                        auto_fixable=False,
                        evidence=f"Timed out checking internal link {href}",
                    )
                broken.append(f"{href} -> {exc}")
    else:
        return CheckResult(
            id="broken-links",
            category="D",
            severity="warn",
            status="skip",
            auto_fixable=False,
            evidence="No --repo or --url provided",
        )

    if broken:
        return CheckResult(
            id="broken-links",
            category="D",
            severity="warn",
            status="fail",
            auto_fixable=False,
            evidence=f"Broken internal link(s): {'; '.join(broken[:3])}",
            fix_hint="Fix or remove broken internal <a> href targets.",
        )

    return CheckResult(
        id="broken-links",
        category="D",
        severity="warn",
        status="pass",
        auto_fixable=False,
        evidence=f"Checked {checked} internal link(s), 0 broken",
    )


# ---------------------------------------------------------------------------
# Category F: Performance & Mobile (Lightweight)
# ---------------------------------------------------------------------------


def check_viewport(ctx: PreflightContext) -> CheckResult:
    insp, err = ctx.get_primary_html()
    if err == "TIMEOUT":
        return CheckResult(
            id="viewport",
            category="F",
            severity="warn",
            status="unverified",
            auto_fixable=True,
            evidence="Timed out fetching homepage",
        )
    if insp is None:
        return CheckResult(
            id="viewport",
            category="F",
            severity="warn",
            status="fail",
            auto_fixable=True,
            evidence=err or "Could not parse homepage HTML",
        )
    viewports = [v.strip() for v in insp.get_meta_by_name("viewport") if v.strip()]
    if viewports and "width=device-width" in viewports[0].lower():
        return CheckResult(
            id="viewport",
            category="F",
            severity="warn",
            status="pass",
            auto_fixable=True,
            evidence=f"viewport={viewports[0]}",
        )
    return CheckResult(
        id="viewport",
        category="F",
        severity="warn",
        status="fail",
        auto_fixable=True,
        evidence="Missing <meta name='viewport' content='width=device-width, initial-scale=1'>",
        fix_hint="Add `<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">` to <head>.",
    )


def check_page_weight(ctx: PreflightContext) -> CheckResult:
    html_limit = 200 * 1024
    total_limit = 2 * 1024 * 1024

    measured_assets: Optional[int] = None
    unmeasured_assets = 0
    if ctx.site_dir:
        index_path = ctx.site_dir / "index.html"
        if not index_path.is_file():
            return CheckResult(
                id="page-weight",
                category="F",
                severity="info",
                status="skip",
                auto_fixable=False,
                evidence="No index.html found in site directory",
            )
        html_bytes = index_path.stat().st_size
        total_bytes = html_bytes
        pages = ctx.get_local_html_pages()
        insp = pages.get(index_path, (None, None))[1]
        if insp is not None:
            seen: set[Path] = set()
            for ref in insp.asset_refs:
                parsed = urllib.parse.urlparse(ref)
                if parsed.scheme in {"http", "https"}:
                    continue
                asset_path = (ctx.site_dir / parsed.path.lstrip("/")).resolve()
                if asset_path.is_file() and asset_path not in seen:
                    seen.add(asset_path)
                    total_bytes += asset_path.stat().st_size
    elif ctx.url:
        resp, err = ctx.get_live_home()
        if err is not None:
            return CheckResult(
                id="page-weight",
                category="F",
                severity="info",
                status="unverified" if is_timeout_error(err) else "fail",
                auto_fixable=False,
                evidence=f"Could not measure live page weight: {err}",
            )
        assert resp is not None
        html_bytes = len(resp[2])
        total_bytes = html_bytes
        insp = parse_html(resp[2].decode("utf-8", errors="replace"))
        base_host = normalize_domain(None, ctx.url) or ""
        measured_assets = 0
        seen_urls: set[str] = set()
        for ref in insp.asset_refs[:15]:
            full_url = urllib.parse.urljoin(f"{ctx.url}/", ref)
            parsed = urllib.parse.urlparse(full_url)
            if parsed.scheme not in {"http", "https"} or not hosts_match(parsed.netloc, base_host):
                continue
            if full_url in seen_urls:
                continue
            seen_urls.add(full_url)
            try:
                status, hdrs, _ = http_fetch(full_url, method="HEAD")
                cl = hdrs.get("content-length", "")
                if status < 400 and cl.isdigit():
                    total_bytes += int(cl)
                    measured_assets += 1
                    continue
                # Fallback to GET if HEAD lacks Content-Length (e.g. br/chunked) or returns 405
                if status == 405 or (status < 400 and not cl.isdigit()):
                    g_status, g_hdrs, g_body = http_fetch(full_url, method="GET")
                    g_cl = g_hdrs.get("content-length", "")
                    if g_status < 400:
                        if g_body:
                            total_bytes += len(g_body)
                            measured_assets += 1
                        elif g_cl.isdigit():
                            total_bytes += int(g_cl)
                            measured_assets += 1
                        else:
                            unmeasured_assets += 1
                    else:
                        unmeasured_assets += 1
                else:
                    unmeasured_assets += 1
            except BaseException:  # noqa: BLE001
                unmeasured_assets += 1
    else:
        return CheckResult(
            id="page-weight",
            category="F",
            severity="info",
            status="skip",
            auto_fixable=False,
            evidence="No --repo or --url provided",
        )

    asset_note = ""
    if measured_assets is not None:
        asset_note = f", {measured_assets} asset(s) measured, {unmeasured_assets} unmeasured"

    if html_bytes > html_limit or total_bytes > total_limit:
        return CheckResult(
            id="page-weight",
            category="F",
            severity="info",
            status="fail",
            auto_fixable=False,
            evidence=f"Homepage weight exceeds budget (HTML={html_bytes // 1024}KB, total={total_bytes // 1024}KB{asset_note})",
            fix_hint="Trim inline scripts/styles or compress large critical assets.",
        )

    if unmeasured_assets > 0:
        return CheckResult(
            id="page-weight",
            category="F",
            severity="info",
            status="unverified",
            auto_fixable=False,
            evidence=f"Homepage weight partial (HTML={html_bytes / 1024:.1f}KB, total={total_bytes / 1024:.1f}KB{asset_note})",
        )

    return CheckResult(
        id="page-weight",
        category="F",
        severity="info",
        status="pass",
        auto_fixable=False,
        evidence=f"Homepage weight within budget (HTML={html_bytes / 1024:.1f}KB, total={total_bytes / 1024:.1f}KB{asset_note})",
    )


def check_img_format(ctx: PreflightContext) -> CheckResult:
    large_unoptimized: list[str] = []
    threshold = 150 * 1024

    if ctx.site_dir and ctx.site_dir.is_dir():
        for root, dirs, files in os.walk(ctx.site_dir):
            dirs[:] = [d for d in dirs if d not in {".git", "node_modules"}]
            for fname in files:
                fpath = Path(root) / fname
                ext = fpath.suffix.lower()
                if ext in {".png", ".jpg", ".jpeg", ".bmp", ".tiff"}:
                    size = fpath.stat().st_size
                    if size > threshold:
                        rel = fpath.relative_to(ctx.site_dir)
                        large_unoptimized.append(f"{rel} ({size // 1024}KB)")
    elif ctx.url:
        return CheckResult(
            id="img-format",
            category="F",
            severity="info",
            status="skip",
            auto_fixable=False,
            evidence="Skipped in --url-only mode (pass --repo to inspect image file sizes)",
        )
    else:
        return CheckResult(
            id="img-format",
            category="F",
            severity="info",
            status="skip",
            auto_fixable=False,
            evidence="No --repo provided",
        )

    if large_unoptimized:
        return CheckResult(
            id="img-format",
            category="F",
            severity="info",
            status="fail",
            auto_fixable=False,
            evidence=f"Large PNG/JPG >150KB (prefer WebP/AVIF or compress): {', '.join(large_unoptimized[:3])}",
            fix_hint="Convert large raster images to WebP/AVIF or compress below 150KB.",
        )

    return CheckResult(
        id="img-format",
        category="F",
        severity="info",
        status="pass",
        auto_fixable=False,
        evidence="No oversized (>150KB) unoptimized raster images found",
    )


def check_compression(ctx: PreflightContext) -> CheckResult:
    if not ctx.url:
        return CheckResult(
            id="compression",
            category="F",
            severity="info",
            status="skip",
            auto_fixable=False,
            evidence="Skipped in --repo-only mode (Cloudflare edge applies gzip/brotli; verify with --url)",
        )
    try:
        _, headers, _ = http_fetch(f"{ctx.url}/", method="HEAD")
        enc = headers.get("content-encoding", "").lower()
    except BaseException as exc:  # noqa: BLE001
        return CheckResult(
            id="compression",
            category="F",
            severity="info",
            status="unverified" if is_timeout_error(exc) else "fail",
            auto_fixable=False,
            evidence=f"Failed to check Content-Encoding: {exc}",
        )

    if any(alg in enc for alg in ("br", "gzip", "zstd")):
        return CheckResult(
            id="compression",
            category="F",
            severity="info",
            status="pass",
            auto_fixable=False,
            evidence=f"Compression enabled (Content-Encoding: {enc})",
        )
    return CheckResult(
        id="compression",
        category="F",
        severity="info",
        status="fail",
        auto_fixable=False,
        evidence=f"No gzip/brotli Content-Encoding header returned (got: {enc or 'none'})",
        fix_hint="Ensure Cloudflare proxy (orange cloud) is enabled for Brotli/gzip compression.",
    )


ALL_CHECKS: list[Callable[[PreflightContext], CheckResult]] = [
    # Category A: Domain & Transport
    check_dns_resolves,
    check_https_ok,
    check_http_redirect,
    check_www_canonical_host,
    check_hsts,
    # Category B: Indexing & SEO Basics
    check_robots_exists,
    check_robots_sitemap_line,
    check_sitemap_exists,
    check_canonical,
    check_noindex_accident,
    check_title_desc,
    check_lang_attr,
    # Category C: Social Sharing
    check_og_tags,
    check_og_image,
    check_twitter_card,
    check_favicon,
    # Category D: Structured Data & Content
    check_jsonld_valid,
    check_h1_single,
    check_img_alt,
    check_broken_links,
    # Category E: Security & Privacy
    check_secret_scan,
    check_security_headers,
    check_csp_present,
    check_mixed_content,
    # Category F: Performance & Mobile
    check_viewport,
    check_page_weight,
    check_img_format,
    check_compression,
]


def run_preflight(
    repo: Optional[Path] = None,
    url: Optional[str] = None,
    domain: Optional[str] = None,
) -> dict[str, Any]:
    ctx = PreflightContext(repo=repo, url=url, domain=domain)
    results: list[CheckResult] = []
    for check_fn in ALL_CHECKS:
        try:
            results.append(check_fn(ctx))
        except BaseException as exc:  # noqa: BLE001
            check_id = check_fn.__name__.removeprefix("check_").replace("_", "-")
            # Preserve required checks even when they fail before returning a result.
            required = check_fn in (
                check_dns_resolves, check_https_ok, check_robots_exists,
                check_sitemap_exists, check_noindex_accident, check_secret_scan,
            )
            results.append(
                CheckResult(
                    id=check_id,
                    category="?",
                    severity="blocker" if required else "warn",
                    status="unverified",
                    auto_fixable=False,
                    evidence=f"Check raised unexpected error: {exc}",
                )
            )

    summary = {
        "total": len(results),
        "pass": sum(1 for r in results if r.status == "pass"),
        "fail": sum(1 for r in results if r.status == "fail"),
        "unverified": sum(1 for r in results if r.status == "unverified"),
        "skip": sum(1 for r in results if r.status == "skip"),
        "blockers_failed": sum(
            1 for r in results if r.severity == "blocker" and r.status == "fail"
        ),
        "warns_failed": sum(
            1 for r in results if r.severity == "warn" and r.status == "fail"
        ),
        "infos_failed": sum(
            1 for r in results if r.severity == "info" and r.status == "fail"
        ),
    }

    incomplete = bool(ctx.url) and any(
        r.severity == "blocker" and r.status == "unverified" for r in results
    )
    verdict = "blocked" if summary["blockers_failed"] else "incomplete" if incomplete else "ready"
    return {
        "domain": ctx.domain,
        "repo": str(ctx.repo) if ctx.repo else None,
        "site_dir": str(ctx.site_dir) if ctx.site_dir else None,
        "url": ctx.url,
        "launch_ready": verdict == "ready",
        "verdict": verdict,
        "summary": summary,
        "checks": [asdict(r) for r in results],
    }


def format_table(report: dict[str, Any]) -> str:
    lines: list[str] = []
    verdict = "READY (no blockers)" if report["launch_ready"] else "BLOCKED (fix blockers)"
    if report.get("verdict") == "incomplete":
        verdict = "INCOMPLETE (retry unverified blockers)"
    lines.append(f"ship-to-domain preflight — {verdict}")
    if report.get("domain"):
        lines.append(f"Domain: {report['domain']}")
    if report.get("site_dir"):
        lines.append(f"Site dir: {report['site_dir']}")
    if report.get("url"):
        lines.append(f"URL: {report['url']}")
    lines.append("")
    header = f"{'ID':<22} {'CAT':<4} {'SEV':<8} {'STATUS':<11} {'FIX':<5} EVIDENCE"
    lines.append(header)
    lines.append("-" * 90)
    for item in report["checks"]:
        fix_flag = "auto" if item["auto_fixable"] else "man"
        ev = item["evidence"]
        if len(ev) > 72:
            ev = ev[:69] + "..."
        lines.append(
            f"{item['id']:<22} {item['category']:<4} {item['severity']:<8} "
            f"{item['status']:<11} {fix_flag:<5} {ev}"
        )
    s = report["summary"]
    lines.append("-" * 90)
    lines.append(
        f"Summary: {s['pass']} pass, {s['fail']} fail "
        f"(blockers={s['blockers_failed']}, warns={s['warns_failed']}, info={s['infos_failed']}), "
        f"{s['unverified']} unverified, {s['skip']} skip"
    )
    if report.get("fixed_actions"):
        lines.append("")
        lines.append("Auto-fixed in repo:")
        for action in report["fixed_actions"]:
            lines.append(f"  - {action}")
    return "\n".join(lines)


def _page_url_for_file(site_dir: Path, html_file: Path, domain: str) -> str:
    rel = html_file.relative_to(site_dir).as_posix()
    if rel == "index.html":
        return f"https://{domain}/"
    if rel.endswith("/index.html"):
        return f"https://{domain}/{rel[:-10]}"
    return f"https://{domain}/{rel}"


def _is_safe_target(path: Path, site_dir: Path) -> bool:
    if path.is_symlink():
        return False
    try:
        resolved_site = site_dir.resolve()
        resolved_target = path.resolve()
    except OSError:
        return False
    return resolved_target == resolved_site or resolved_site in resolved_target.parents


def _infer_html_lang(html_text: str) -> str:
    # Strip tags to inspect visible text / title for Japanese Kana or CJK characters
    visible = re.sub(r"<[^>]+>", " ", html_text)
    if re.search(r"[\u3040-\u30ff]", visible):
        return "ja"
    if re.search(r"[\u4e00-\u9fff]", visible):
        return "zh-CN"
    return "en"


def auto_fix_repo(repo: Path, domain: str) -> list[str]:
    """Apply safe, deterministic repo-only fixes inside site_dir. Returns list of actions."""
    site_dir = resolve_site_dir(repo.resolve())
    norm_domain = normalize_domain(domain, None)
    if not norm_domain:
        return []
    apex = norm_domain[4:] if norm_domain.startswith("www.") else norm_domain
    actions: list[str] = []

    # 1. robots.txt (merge-safe: preserve existing Disallow rules unless blocks-all)
    robots_path = site_dir / "robots.txt"
    sitemap_line = f"Sitemap: https://{norm_domain}/sitemap.xml"
    if not _is_safe_target(robots_path, site_dir):
        actions.append("robots.txt: skipped (symlink or outside site_dir)")
    elif not robots_path.is_file():
        robots_path.write_text(
            f"User-agent: *\nAllow: /\n\n{sitemap_line}\n",
            encoding="utf-8",
        )
        actions.append("robots.txt: created with Allow: / and Sitemap directive")
    else:
        rtext = robots_path.read_text(encoding="utf-8", errors="replace")
        new_rtext = rtext
        if _robots_blocks_all(new_rtext):
            new_rtext = re.sub(
                r"(?im)^(\s*Disallow:\s*/\s*(?:#.*)?)$",
                "Allow: /",
                new_rtext,
            )
            actions.append("robots.txt: replaced site-wide Disallow: / with Allow: /")
        has_valid_sitemap = False
        updated_lines: list[str] = []
        for line in new_rtext.splitlines():
            if line.strip().lower().startswith("sitemap:"):
                sm_url = line.split(":", 1)[1].strip()
                sm_host = urllib.parse.urlparse(sm_url).netloc
                if is_preview_or_local_host(sm_host) or (
                    sm_host and not hosts_match(sm_host, norm_domain)
                ):
                    updated_lines.append(sitemap_line)
                    has_valid_sitemap = True
                    actions.append(f"robots.txt: updated Sitemap to {sitemap_line}")
                    continue
                has_valid_sitemap = True
            updated_lines.append(line)
        if not has_valid_sitemap:
            if updated_lines and updated_lines[-1].strip():
                updated_lines.append("")
            updated_lines.append(sitemap_line)
            actions.append("robots.txt: appended Sitemap directive while preserving existing rules")
        merged_rtext = "\n".join(updated_lines) + "\n"
        if merged_rtext != rtext:
            robots_path.write_text(merged_rtext, encoding="utf-8")

    # 2. sitemap.xml (skip symlinks with explicit note; exclude 404.html, admin*, and non-indexable pages)
    html_files: list[Path] = []
    for p in sorted(site_dir.rglob("*.html")):
        if any(part in {"node_modules", ".git"} for part in p.relative_to(site_dir).parts):
            continue
        if not _is_safe_target(p, site_dir):
            actions.append(f"{p.relative_to(site_dir).as_posix()}: skipped (symlink or outside site_dir)")
            continue
        html_files.append(p)
    sitemap_path = site_dir / "sitemap.xml"
    sitemap_ctx = PreflightContext(repo=repo, url=None, domain=norm_domain)
    if not _is_safe_target(sitemap_path, site_dir):
        actions.append("sitemap.xml: skipped (symlink or outside site_dir)")
    elif check_sitemap_exists(sitemap_ctx).status != "pass":
        sitemap_urls: list[str] = []
        for f in html_files:
            rel_posix = f.relative_to(site_dir).as_posix()
            rel_lower = rel_posix.lower()
            if rel_lower == "404.html" or rel_lower.endswith("/404.html"):
                continue
            if rel_lower.startswith("admin") or "/admin" in rel_lower:
                continue
            if rel_lower != "index.html":
                insp_sm = parse_html(f.read_text(encoding="utf-8", errors="replace"))
                if any(
                    "noindex" in c.lower()
                    for c in (
                        insp_sm.get_meta_by_name("robots")
                        + insp_sm.get_meta_by_name("googlebot")
                    )
                ):
                    continue
            sitemap_urls.append(_page_url_for_file(site_dir, f, norm_domain))
        urls = sitemap_urls or [f"https://{norm_domain}/"]
        url_entries = "\n".join(f"  <url>\n    <loc>{u}</loc>\n  </url>" for u in urls)
        sitemap_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            f"{url_entries}\n"
            "</urlset>\n"
        )
        sitemap_path.write_text(sitemap_xml, encoding="utf-8")
        actions.append(f"sitemap.xml: generated with {len(urls)} production URL(s)")

    # 3. _headers (merge-safe: preserve all path sections and existing headers)
    headers_path = site_dir / "_headers"
    required_headers = {
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "X-Frame-Options": "DENY",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy-Report-Only": "default-src 'self'",
    }
    sections: list[tuple[str, list[str]]] = []
    if headers_path.is_file():
        current_path: Optional[str] = None
        current_lines: list[str] = []
        for raw_line in headers_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not raw_line.strip() or raw_line.lstrip().startswith("#"):
                if current_path is not None:
                    current_lines.append(raw_line)
                continue
            if not raw_line[0].isspace():
                if current_path is not None:
                    sections.append((current_path, current_lines))
                current_path = raw_line.strip()
                current_lines = []
            elif current_path is not None:
                current_lines.append(raw_line)
        if current_path is not None:
            sections.append((current_path, current_lines))

    global_idx = next((i for i, (p, _) in enumerate(sections) if p in {"/*", "/"}), None)
    if global_idx is None:
        sections.insert(0, ("/*", []))
        global_idx = 0

    g_path, g_lines = sections[global_idx]
    existing_global_keys = {
        line.strip().split(":", 1)[0].strip().lower()
        for line in g_lines
        if ":" in line and not line.lstrip().startswith("#")
    }
    added_headers: list[str] = []
    for k, v in required_headers.items():
        if k.lower() not in existing_global_keys:
            g_lines.append(f"  {k}: {v}")
            added_headers.append(k)

    if added_headers or not headers_path.is_file():
        if not _is_safe_target(headers_path, site_dir):
            actions.append("_headers: skipped (symlink or outside site_dir)")
        else:
            out_lines: list[str] = []
            for idx_sec, (sec_path, sec_lines) in enumerate(sections):
                if idx_sec > 0 and out_lines and out_lines[-1].strip():
                    out_lines.append("")
                out_lines.append(sec_path)
                out_lines.extend(sec_lines)
            headers_path.write_text("\n".join(out_lines).rstrip() + "\n", encoding="utf-8")
            actions.append(
                f"_headers: added {', '.join(added_headers) or 'security headers'} to {g_path} (preserved existing sections)"
            )

    # 4. _redirects (www -> apex 301)
    redirects_path = site_dir / "_redirects"
    rules = parse_cloudflare_redirects(redirects_path)
    has_www_rule = any(
        (f"www.{apex}" in src and apex in dst and status in {301, 308})
        or (apex in src and f"www.{apex}" in dst and status in {301, 308})
        for src, dst, status in rules
    )
    if not has_www_rule:
        if not _is_safe_target(redirects_path, site_dir):
            actions.append("_redirects: skipped (symlink or outside site_dir)")
        else:
            prev = redirects_path.read_text(encoding="utf-8", errors="replace") if redirects_path.is_file() else ""
            rule_line = f"https://www.{apex}/* https://{apex}/:splat 301\n"
            if prev and not prev.endswith("\n"):
                prev += "\n"
            redirects_path.write_text(prev + rule_line, encoding="utf-8")
            actions.append(f"_redirects: added 301 redirect www.{apex} -> {apex}")

    # 5. favicon.svg & site.webmanifest
    favicon_svg = site_dir / "favicon.svg"
    if not any((site_dir / f).is_file() for f in ("favicon.ico", "favicon.svg", "favicon.png")):
        if _is_safe_target(favicon_svg, site_dir):
            favicon_svg.write_text(
                '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
                '<rect width="32" height="32" rx="6" fill="#0f172a"/>'
                '<path d="M16 7l7 16H9z" fill="#38bdf8"/></svg>\n',
                encoding="utf-8",
            )
            actions.append("favicon.svg: created default SVG favicon")

    manifest_path = site_dir / "site.webmanifest"
    if not any(
        (site_dir / f).is_file()
        for f in ("site.webmanifest", "manifest.json", "manifest.webmanifest")
    ):
        if _is_safe_target(manifest_path, site_dir):
            manifest_path.write_text(
                json.dumps({"name": norm_domain, "short_name": norm_domain, "start_url": "/", "display": "standalone"}, indent=2) + "\n",
                encoding="utf-8",
            )
            actions.append("site.webmanifest: created web app manifest")

    # 6. HTML page fixes
    for html_file in html_files:
        orig = html_file.read_text(encoding="utf-8", errors="replace")
        text = orig
        rel = html_file.relative_to(site_dir).as_posix()
        page_url = _page_url_for_file(site_dir, html_file, norm_domain)
        insp = parse_html(text)

        # Remove accidental noindex meta tag
        new_text = re.sub(
            r'<meta\b[^>]*name=["\'](?:robots|googlebot)["\'][^>]*content=["\'][^"\']*noindex[^"\']*["\'][^>]*>\s*',
            "",
            text,
            flags=re.IGNORECASE,
        )
        if new_text != text:
            text = new_text
            actions.append(f"{rel}: removed accidental noindex meta tag")

        # Add inferred lang (zh-CN / en) to <html> if missing
        if not insp.html_lang:
            inferred_lang = _infer_html_lang(text)
            new_text = re.sub(
                r"<html\b(?![^>]*\blang=)",
                lambda _m: f'<html lang="{inferred_lang}"',
                text,
                count=1,
                flags=re.IGNORECASE,
            )
            if new_text != text:
                text = new_text
                actions.append(f"{rel}: added inferred lang='{inferred_lang}' to <html>")

        # Upgrade http:// resource src/href to https:// (mixed-content)
        new_text = re.sub(
            r'(<(?:img|script|iframe|source|video|audio)\b[^>]*\bsrc=["\'])http://',
            r"\1https://",
            text,
            flags=re.IGNORECASE,
        )
        new_text = re.sub(
            r'(<link\b[^>]*\bhref=["\'])http://',
            r"\1https://",
            new_text,
            flags=re.IGNORECASE,
        )
        if new_text != text:
            text = new_text
            actions.append(f"{rel}: upgraded http:// resource URLs to https://")

        # Update or inject canonical
        canonicals = insp.get_canonicals()
        if canonicals:
            escaped_page_url = html.escape(page_url, quote=True)
            new_text = re.sub(
                r'(<link\b[^>]*\brel=["\']canonical["\'][^>]*\bhref=["\'])([^"\']*)(["\'])',
                lambda m: f"{m.group(1)}{escaped_page_url}{m.group(3)}",
                text,
                count=1,
                flags=re.IGNORECASE,
            )
            if new_text != text and (
                is_preview_or_local_host(urllib.parse.urlparse(canonicals[0]).netloc)
                or not hosts_match(urllib.parse.urlparse(canonicals[0]).netloc, norm_domain)
            ):
                text = new_text
                actions.append(f"{rel}: updated canonical to {page_url}")

        # Update og:url if pointing to preview/local
        og_urls = insp.get_meta_by_property("og:url")
        if og_urls and is_preview_or_local_host(urllib.parse.urlparse(og_urls[0]).netloc):
            escaped_page_url = html.escape(page_url, quote=True)
            text = re.sub(
                r'(<meta\b[^>]*\bproperty=["\']og:url["\'][^>]*\bcontent=["\'])([^"\']*)(["\'])',
                lambda m: f"{m.group(1)}{escaped_page_url}{m.group(3)}",
                text,
                count=1,
                flags=re.IGNORECASE,
            )
            actions.append(f"{rel}: updated og:url to {page_url}")

        # Inject missing <head> tags before </head>
        insp_after = parse_html(text)
        head_additions: list[str] = []
        escaped_page_url = html.escape(page_url, quote=True)
        escaped_domain = html.escape(norm_domain, quote=True)
        if not insp_after.get_meta_by_name("viewport"):
            head_additions.append('  <meta name="viewport" content="width=device-width, initial-scale=1">')
        if not insp_after.get_canonicals():
            head_additions.append(f'  <link rel="canonical" href="{escaped_page_url}">')
        page_title = insp_after.title or norm_domain
        escaped_title = html.escape(page_title, quote=True)
        if not insp_after.get_meta_by_property("og:title"):
            head_additions.append(f'  <meta property="og:title" content="{escaped_title}">')
        if not insp_after.get_meta_by_property("og:description"):
            descs = insp_after.get_meta_by_name("description")
            desc_val = descs[0] if descs else f"Official website for {norm_domain}."
            escaped_desc = html.escape(desc_val, quote=True)
            head_additions.append(f'  <meta property="og:description" content="{escaped_desc}">')
        if not insp_after.get_meta_by_property("og:image"):
            head_additions.append(f'  <meta property="og:image" content="https://{escaped_domain}/og.png">')
            if not (site_dir / "og.png").is_file():
                actions.append(
                    f"{rel}: injected og:image placeholder (manual action: add a 1200x630 PNG/JPG at /og.png)"
                )
        if not insp_after.get_meta_by_property("og:url"):
            head_additions.append(f'  <meta property="og:url" content="{escaped_page_url}">')
        if not insp_after.get_meta_by_name("twitter:card"):
            head_additions.append('  <meta name="twitter:card" content="summary_large_image">')
        if not any("icon" in link.get("rel", "").lower().split() for link in insp_after.links):
            head_additions.append('  <link rel="icon" href="/favicon.svg" type="image/svg+xml">')
        if not any("manifest" in link.get("rel", "").lower().split() for link in insp_after.links):
            head_additions.append('  <link rel="manifest" href="/site.webmanifest">')

        # Fix invalid or missing JSON-LD on homepage
        if rel == "index.html":
            jsonld_invalid = False
            if not insp_after.jsonld_blocks:
                jsonld_invalid = True
            else:
                try:
                    json.loads(insp_after.jsonld_blocks[0])
                except json.JSONDecodeError:
                    jsonld_invalid = True
                    text = re.sub(
                        r'<script\b[^>]*type=["\']application/ld\+json["\'][^>]*>.*?</script>\s*',
                        "",
                        text,
                        flags=re.IGNORECASE | re.DOTALL,
                    )
            if jsonld_invalid:
                ld_json = json.dumps(
                    {
                        "@context": "https://schema.org",
                        "@type": "WebSite",
                        "name": page_title,
                        "url": page_url,
                    },
                    indent=2,
                    ensure_ascii=False,
                ).replace("</", "<\\/")
                head_additions.append(
                    f'  <script type="application/ld+json">\n{ld_json}\n  </script>'
                )
                actions.append(f"{rel}: added valid JSON-LD WebSite block")

        if head_additions and "</head>" in text.lower():
            snippet = "\n".join(head_additions) + "\n</head>"
            text = re.sub(r"</head>", lambda _m: snippet, text, count=1, flags=re.IGNORECASE)
            actions.append(f"{rel}: injected {len(head_additions)} missing <head> tag(s)")

        if text != orig:
            html_file.write_text(text, encoding="utf-8")

    return actions


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic launch preflight checker for Cloudflare-hosted sites."
    )
    parser.add_argument("--repo", type=Path, help="Path to local repo or build output")
    parser.add_argument("--url", type=str, help="Live HTTPS URL to inspect")
    parser.add_argument("--domain", type=str, help="Target production domain (e.g. example.com)")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Auto-fix safe repo-level issues (requires --repo and --domain) and re-verify",
    )

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code != 0 else 0

    if not args.repo and not args.url:
        print("Error: at least one of --repo or --url must be provided.", file=sys.stderr)
        return 2

    if args.repo and not args.repo.exists():
        print(f"Error: --repo path does not exist: {args.repo}", file=sys.stderr)
        return 2

    if args.fix and (not args.repo or not args.domain):
        print("Error: --fix requires both --repo and --domain.", file=sys.stderr)
        return 2

    if args.url:
        parsed = urllib.parse.urlparse(args.url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            print(f"Error: invalid --url: {args.url}", file=sys.stderr)
            return 2

    try:
        fixed_actions: list[str] = []
        if args.fix:
            fixed_actions = auto_fix_repo(repo=args.repo, domain=args.domain)
        report = run_preflight(repo=args.repo, url=args.url, domain=args.domain)
        if args.fix:
            report["fixed_actions"] = fixed_actions
    except BaseException as exc:  # noqa: BLE001
        print(f"Internal preflight error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(format_table(report))

    return 0 if report["launch_ready"] else 1


if __name__ == "__main__":
    sys.exit(main())
