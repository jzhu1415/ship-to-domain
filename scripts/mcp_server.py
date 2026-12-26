#!/usr/bin/env python3
"""Zero-dependency read-only MCP stdio server for ship-to-domain.

Implements JSON-RPC 2.0 MCP protocol (`initialize`, `notifications/initialized`,
`ping`, `tools/list`, `tools/call`) over newline-delimited stdio using Python
3.9+ standard library only.

All exposed tools are strictly read-only:
- `preflight_list_checks`   (offline metadata for all 28 deterministic checks)
- `preflight_check`         (runs `preflight.run_preflight`; never calls --fix)
- `preflight_render_report` (renders HTML or Markdown report in memory; no writes)
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import socket
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Optional

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import preflight  # noqa: E402
import report as report_mod  # noqa: E402

SERVER_NAME = "ship-to-domain-mcp"
SERVER_VERSION = "0.1.0"
SUPPORTED_PROTOCOLS = {"2024-11-05", "2025-03-26", "2025-06-18"}
DEFAULT_PROTOCOL = "2024-11-05"

_CHECK_CATALOG: list[dict[str, Any]] = [
    ("dns-resolves", "A", "blocker", False, "Verify target domain resolves via DNS."),
    ("https-ok", "A", "blocker", False, "Verify HTTPS URL serves HTTP 200 with valid TLS."),
    ("http-redirect", "A", "warn", False, "Verify HTTP redirects cleanly to canonical HTTPS origin."),
    ("www-canonical-host", "A", "warn", False, "Verify www/apex host consolidation without bad redirects."),
    ("hsts", "A", "warn", True, "Check Strict-Transport-Security header or _headers rule."),
    ("robots-exists", "B", "blocker", True, "Ensure robots.txt exists and allows crawling."),
    ("robots-sitemap-line", "B", "warn", True, "Ensure robots.txt declares a valid production Sitemap URL."),
    ("sitemap-exists", "B", "blocker", True, "Ensure sitemap.xml exists, parses cleanly, and uses production URLs."),
    ("canonical", "B", "warn", True, "Verify canonical link points to production domain."),
    ("noindex-accident", "B", "blocker", True, "Catch accidental noindex meta tags or X-Robots-Tag headers."),
    ("title-desc", "B", "warn", False, "Verify <title> and <meta name=description> are present and sized."),
    ("lang-attr", "B", "info", True, "Verify <html lang=...> attribute is set."),
    ("og-tags", "C", "warn", True, "Verify og:title, og:description, og:image, and og:url."),
    ("og-image", "C", "warn", True, "Verify og:image is non-SVG PNG/JPG and at least 1200x630."),
    ("twitter-card", "C", "info", True, "Verify twitter:card meta tag is set."),
    ("favicon", "C", "info", True, "Verify favicon file and icon link exist."),
    ("jsonld-valid", "D", "info", True, "Verify application/ld+json blocks parse as valid JSON."),
    ("h1-single", "D", "info", False, "Verify homepage has a single H1 heading."),
    ("img-alt", "D", "info", False, "Verify <img> elements include alt attributes."),
    ("broken-links", "D", "warn", False, "Check internal links resolve locally or over HTTP."),
    ("secret-scan", "E", "blocker", False, "Scan repo/build output for leaked .env files, keys, and tokens."),
    ("security-headers", "E", "warn", True, "Check X-Content-Type-Options, Referrer-Policy, X-Frame-Options."),
    ("csp-present", "E", "info", True, "Check CSP or CSP-Report-Only header/rule."),
    ("mixed-content", "E", "warn", True, "Flag insecure http:// subresource URLs."),
    ("viewport", "F", "warn", True, "Verify responsive viewport meta tag is present."),
    ("page-weight", "F", "info", False, "Measure HTML and same-origin asset weight."),
    ("img-format", "F", "info", False, "Check for legacy/oversized image formats."),
    ("compression", "F", "info", False, "Verify gzip/brotli Content-Encoding on live response."),
]


def _build_check_catalog() -> list[dict[str, Any]]:
    meta = {cid: (cat, sev, fixable, desc) for cid, cat, sev, fixable, desc in _CHECK_CATALOG}
    items: list[dict[str, Any]] = []
    for fn in preflight.ALL_CHECKS:
        cid = fn.__name__.removeprefix("check_").replace("_", "-")
        cat, sev, fixable, desc = meta.get(cid, ("?", "info", False, ""))
        items.append(
            {
                "id": cid,
                "category": cat,
                "severity": sev,
                "auto_fixable": fixable,
                "description": desc,
            }
        )
    return items


class ServerConfig:
    def __init__(
        self,
        *,
        allow_root: Optional[Path] = None,
        live_only: bool = False,
        block_private: bool = False,
    ) -> None:
        self.allow_root = allow_root.resolve() if allow_root else None
        self.live_only = live_only
        self.block_private = block_private


def _tool_definitions(cfg: ServerConfig) -> list[dict[str, Any]]:
    check_props: dict[str, Any] = {
        "url": {
            "type": "string",
            "description": "Live HTTP(S) URL to inspect read-only (e.g. https://example.com).",
        },
        "domain": {
            "type": "string",
            "description": "Target production domain (e.g. example.com).",
        },
    }
    if not cfg.live_only:
        check_props["repo"] = {
            "type": "string",
            "description": "Path to a local repo or static build directory (read-only; never modified).",
        }

    return [
        {
            "name": "preflight_list_checks",
            "description": (
                "List ship-to-domain's 28 deterministic launch preflight checks "
                "with category, severity, and auto-fixability metadata. Offline and read-only."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "category": {
                        "type": "string",
                        "enum": ["A", "B", "C", "D", "E", "F"],
                        "description": "Optional category filter.",
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["blocker", "warn", "info"],
                        "description": "Optional severity filter.",
                    },
                },
                "additionalProperties": False,
            },
            "annotations": {
                "title": "List Preflight Checks",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "preflight_check",
            "description": (
                "Run ship-to-domain launch preflight checks in strict read-only mode "
                "(no file modifications, no --fix, no deploy). Returns verdict, summary, and all 28 check results."
            ),
            "inputSchema": {
                "type": "object",
                "properties": check_props,
                "additionalProperties": False,
            },
            "annotations": {
                "title": "Run Read-Only Preflight",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": True,
            },
        },
        {
            "name": "preflight_render_report",
            "description": (
                "Render a self-contained HTML or Markdown inspection report in memory "
                "from either a supplied preflight report object or a fresh read-only preflight_check run. Never writes files."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    **check_props,
                    "report": {
                        "type": "object",
                        "description": "Optional pre-computed report JSON from preflight_check.",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["html", "markdown"],
                        "description": "Output format (default: html).",
                    },
                    "title": {
                        "type": "string",
                        "description": "Optional heading title for the rendered report.",
                    },
                },
                "additionalProperties": False,
            },
            "annotations": {
                "title": "Render Inspection Report",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": True,
            },
        },
    ]


class ToolValidationError(ValueError):
    """Raised when tool arguments fail schema or security policy validation."""


def _is_blocked_ip(ip_str: str) -> bool:
    addr = ipaddress.ip_address(ip_str)
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _validate_url(url: str, *, block_private: bool) -> str:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ToolValidationError(f"Invalid URL (only http/https with host allowed): {url}")
    if block_private:
        host = parsed.hostname.lower().strip("[]")
        if host in {"localhost"} or host.endswith(".local") or host.endswith(".internal"):
            raise ToolValidationError(f"Blocked private/local URL host: {host}")
        try:
            if _is_blocked_ip(host):
                raise ToolValidationError(f"Blocked non-public IP address: {host}")
        except ValueError:
            try:
                infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
            except OSError as exc:
                raise ToolValidationError(f"Could not resolve URL host '{host}': {exc}") from exc
            for info in infos:
                ip_str = info[4][0]
                if _is_blocked_ip(ip_str):
                    raise ToolValidationError(f"URL host '{host}' resolves to blocked non-public IP {ip_str}")
    return url.strip()


def _validate_repo(repo: str, cfg: ServerConfig) -> Path:
    if cfg.live_only:
        raise ToolValidationError("The 'repo' argument is disabled when server runs in --live-only mode.")
    raw = Path(repo).expanduser()
    resolved = raw.resolve()
    if cfg.allow_root is not None:
        try:
            resolved.relative_to(cfg.allow_root)
        except ValueError as exc:
            raise ToolValidationError(
                f"Repository path '{repo}' is outside allowed root '{cfg.allow_root}'."
            ) from exc
    if not resolved.exists():
        raise ToolValidationError(f"Repository path does not exist: {repo}")
    return resolved


def _validate_allowed_keys(args: dict[str, Any], allowed: set[str]) -> None:
    extra = sorted(set(args.keys()) - allowed)
    if extra:
        raise ToolValidationError(
            f"Unsupported argument(s): {', '.join(extra)}. Note: mutating options like 'fix' are not supported."
        )


def _run_tool(name: str, arguments: Any, cfg: ServerConfig) -> dict[str, Any]:
    if arguments is None:
        args: dict[str, Any] = {}
    elif isinstance(arguments, dict):
        args = arguments
    else:
        raise ToolValidationError("Tool arguments must be a JSON object.")

    if name == "preflight_list_checks":
        _validate_allowed_keys(args, {"category", "severity"})
        catalog = _build_check_catalog()
        cat = args.get("category")
        sev = args.get("severity")
        if cat is not None:
            if cat not in {"A", "B", "C", "D", "E", "F"}:
                raise ToolValidationError(f"Invalid category: {cat}")
            catalog = [c for c in catalog if c["category"] == cat]
        if sev is not None:
            if sev not in {"blocker", "warn", "info"}:
                raise ToolValidationError(f"Invalid severity: {sev}")
            catalog = [c for c in catalog if c["severity"] == sev]
        payload = {"total": len(catalog), "checks": catalog}
        return {
            "content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}],
            "structuredContent": payload,
            "isError": False,
        }

    allowed_check_keys = {"url", "domain"} if cfg.live_only else {"repo", "url", "domain"}

    if name == "preflight_check":
        _validate_allowed_keys(args, allowed_check_keys)
        repo_arg = args.get("repo")
        url_arg = args.get("url")
        domain_arg = args.get("domain")
        if not repo_arg and not url_arg:
            raise ToolValidationError("At least one of 'repo' or 'url' must be provided.")
        repo_path = _validate_repo(str(repo_arg), cfg) if repo_arg else None
        url_val = _validate_url(str(url_arg), block_private=cfg.block_private) if url_arg else None
        domain_val = str(domain_arg).strip() if domain_arg else None

        result = preflight.run_preflight(repo=repo_path, url=url_val, domain=domain_val)
        summary_text = preflight.format_table(result)
        return {
            "content": [
                {"type": "text", "text": summary_text},
                {"type": "text", "text": json.dumps(result, indent=2, ensure_ascii=False)},
            ],
            "structuredContent": result,
            "isError": False,
        }

    if name == "preflight_render_report":
        _validate_allowed_keys(args, allowed_check_keys | {"report", "format", "title"})
        fmt = str(args.get("format") or "html")
        if fmt not in {"html", "markdown"}:
            raise ToolValidationError(f"Invalid format '{fmt}': expected 'html' or 'markdown'.")
        title_val = str(args["title"]) if args.get("title") is not None else None
        supplied = args.get("report")
        if supplied is not None:
            if not isinstance(supplied, dict) or not isinstance(supplied.get("checks"), list):
                raise ToolValidationError("'report' must be an object containing a 'checks' list.")
            target_report = supplied
        else:
            repo_arg = args.get("repo")
            url_arg = args.get("url")
            domain_arg = args.get("domain")
            if not repo_arg and not url_arg:
                raise ToolValidationError("Provide either 'report' or at least one of 'repo'/'url'.")
            repo_path = _validate_repo(str(repo_arg), cfg) if repo_arg else None
            url_val = _validate_url(str(url_arg), block_private=cfg.block_private) if url_arg else None
            domain_val = str(domain_arg).strip() if domain_arg else None
            target_report = preflight.run_preflight(repo=repo_path, url=url_val, domain=domain_val)

        rendered = (
            report_mod.render_html_report(target_report, title=title_val)
            if fmt == "html"
            else report_mod.render_markdown_report(target_report, title=title_val)
        )
        return {
            "content": [{"type": "text", "text": rendered}],
            "structuredContent": {
                "format": fmt,
                "verdict": target_report.get("verdict"),
                "launch_ready": target_report.get("launch_ready"),
                "content": rendered,
            },
            "isError": False,
        }

    raise KeyError(name)


def handle_request(msg: dict[str, Any], cfg: ServerConfig) -> Optional[dict[str, Any]]:
    """Handle one parsed JSON-RPC 2.0 request/notification. Returns response dict or None."""
    msg_id = msg.get("id")
    is_notification = "id" not in msg
    method = msg.get("method")
    params = msg.get("params")

    if msg.get("jsonrpc") != "2.0" or not isinstance(method, str):
        if is_notification:
            return None
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32600, "message": "Invalid Request"},
        }

    if method == "initialize":
        req_proto = params.get("protocolVersion") if isinstance(params, dict) else None
        proto = req_proto if req_proto in SUPPORTED_PROTOCOLS else DEFAULT_PROTOCOL
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                "instructions": (
                    "Read-only ship-to-domain MCP server. Runs deterministic launch preflight checks "
                    "and renders HTML/Markdown reports without modifying repositories or deploying."
                ),
            },
        }

    if method.startswith("notifications/"):
        return None

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"tools": _tool_definitions(cfg)},
        }

    if method == "tools/call":
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Invalid params: 'name' string is required."},
            }
        tool_name = params["name"]
        tool_args = params.get("arguments")
        try:
            res = _run_tool(tool_name, tool_args, cfg)
            return {"jsonrpc": "2.0", "id": msg_id, "result": res}
        except KeyError:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": f"Unknown tool: {tool_name}"},
            }
        except ToolValidationError as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }
        except BaseException as exc:  # noqa: BLE001
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"Internal tool error: {exc}"}],
                    "isError": True,
                },
            }

    if is_notification:
        return None
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(cfg: ServerConfig) -> int:
    in_stream = sys.stdin.buffer
    out_stream = sys.stdout.buffer
    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            out_stream.write((json.dumps(err) + "\n").encode("utf-8"))
            out_stream.flush()
            continue

        if not isinstance(msg, dict):
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
            }
            out_stream.write((json.dumps(err) + "\n").encode("utf-8"))
            out_stream.flush()
            continue

        resp = handle_request(msg, cfg)
        if resp is not None:
            out_stream.write((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
            out_stream.flush()
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only MCP stdio server for ship-to-domain.")
    parser.add_argument(
        "--allow-root",
        type=Path,
        default=Path(os.environ["SHIP_TO_DOMAIN_MCP_ALLOW_ROOT"]) if os.environ.get("SHIP_TO_DOMAIN_MCP_ALLOW_ROOT") else None,
        help="Restrict 'repo' scans to subdirectories inside this path.",
    )
    parser.add_argument(
        "--live-only",
        action="store_true",
        default=os.environ.get("SHIP_TO_DOMAIN_MCP_LIVE_ONLY") == "1",
        help="Disable local 'repo' scanning; allow live 'url' checks only.",
    )
    parser.add_argument(
        "--block-private",
        action="store_true",
        default=os.environ.get("SHIP_TO_DOMAIN_MCP_BLOCK_PRIVATE") == "1",
        help="Reject localhost/private/link-local/reserved URL targets (SSRF guard).",
    )
    args = parser.parse_args(argv)
    cfg = ServerConfig(
        allow_root=args.allow_root,
        live_only=args.live_only,
        block_private=args.block_private,
    )
    return serve_stdio(cfg)


if __name__ == "__main__":
    sys.exit(main())
