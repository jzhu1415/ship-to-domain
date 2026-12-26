#!/usr/bin/env python3
"""Zero-dependency HTML/Markdown report renderer and public report site builder.

Consumes real `scripts/preflight.py` outputs (never modifies `preflight.py`) and
renders XSS-safe inspection reports plus a static public report page suitable
for GitHub Pages or Cloudflare Pages distribution.
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.parse
import zlib
from pathlib import Path
from typing import Any, Optional

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import preflight  # noqa: E402

DEFAULT_BASE_URL = "https://jzhu1415.github.io/ship-to-domain"
REPO_URL = "https://github.com/jzhu1415/ship-to-domain"
INSTALL_CMD = "npx skills add jzhu1415/ship-to-domain"

CATEGORY_LABELS: dict[str, str] = {
    "A": "Domain & Transport",
    "B": "Indexing & SEO",
    "C": "Social Sharing",
    "D": "Structured Data & Content",
    "E": "Security & Privacy",
    "F": "Performance & Mobile",
}

# Compact 5x7 bitmap font for generating a crisp zero-dependency 1200x630 OG PNG.
_FONT_5X7: dict[str, list[str]] = {
    "A": ["01110", "10001", "10001", "11111", "10001", "10001", "10001"],
    "B": ["11110", "10001", "10001", "11110", "10001", "10001", "11110"],
    "C": ["01110", "10001", "10000", "10000", "10000", "10001", "01110"],
    "D": ["11100", "10010", "10001", "10001", "10001", "10010", "11100"],
    "E": ["11111", "10000", "10000", "11110", "10000", "10000", "11111"],
    "F": ["11111", "10000", "10000", "11110", "10000", "10000", "10000"],
    "G": ["01110", "10001", "10000", "10111", "10001", "10001", "01110"],
    "H": ["10001", "10001", "10001", "11111", "10001", "10001", "10001"],
    "I": ["01110", "00100", "00100", "00100", "00100", "00100", "01110"],
    "J": ["00111", "00010", "00010", "00010", "10010", "10010", "01100"],
    "K": ["10001", "10010", "10100", "11000", "10100", "10010", "10001"],
    "L": ["10000", "10000", "10000", "10000", "10000", "10000", "11111"],
    "M": ["10001", "11011", "10101", "10101", "10001", "10001", "10001"],
    "N": ["10001", "11001", "10101", "10011", "10001", "10001", "10001"],
    "O": ["01110", "10001", "10001", "10001", "10001", "10001", "01110"],
    "P": ["11110", "10001", "10001", "11110", "10000", "10000", "10000"],
    "Q": ["01110", "10001", "10001", "10001", "10101", "10010", "01101"],
    "R": ["11110", "10001", "10001", "11110", "10100", "10010", "10001"],
    "S": ["01111", "10000", "10000", "01110", "00001", "00001", "11110"],
    "T": ["11111", "00100", "00100", "00100", "00100", "00100", "00100"],
    "U": ["10001", "10001", "10001", "10001", "10001", "10001", "01110"],
    "V": ["10001", "10001", "10001", "10001", "10001", "01010", "00100"],
    "W": ["10001", "10001", "10001", "10101", "10101", "11011", "10001"],
    "X": ["10001", "10001", "01010", "00100", "01010", "10001", "10001"],
    "Y": ["10001", "10001", "01010", "00100", "00100", "00100", "00100"],
    "Z": ["11111", "00001", "00010", "00100", "01000", "10000", "11111"],
    "0": ["01110", "10001", "10011", "10101", "11001", "10001", "01110"],
    "1": ["00100", "01100", "00100", "00100", "00100", "00100", "01110"],
    "2": ["01110", "10001", "00001", "00110", "01000", "10000", "11111"],
    "3": ["11110", "00001", "00001", "01110", "00001", "00001", "11110"],
    "4": ["00010", "00110", "01010", "10010", "11111", "00010", "00010"],
    "5": ["11111", "10000", "10000", "11110", "00001", "00001", "11110"],
    "6": ["01110", "10000", "10000", "11110", "10001", "10001", "01110"],
    "7": ["11111", "00001", "00010", "00100", "01000", "01000", "01000"],
    "8": ["01110", "10001", "10001", "01110", "10001", "10001", "01110"],
    "9": ["01110", "10001", "10001", "01111", "00001", "00001", "01110"],
    "-": ["00000", "00000", "00000", "11111", "00000", "00000", "00000"],
    ".": ["00000", "00000", "00000", "00000", "00000", "01100", "01100"],
    "/": ["00001", "00010", "00010", "00100", "01000", "01000", "10000"],
    ":": ["00000", "01100", "01100", "00000", "01100", "01100", "00000"],
    "+": ["00000", "00100", "00100", "11111", "00100", "00100", "00000"],
    " ": ["00000", "00000", "00000", "00000", "00000", "00000", "00000"],
}


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def generate_og_png(width: int = 1200, height: int = 630) -> bytes:
    """Generate a valid 1200x630 RGB PNG social card using Python stdlib only."""
    # Dark slate canvas: bytearray of width*height*3
    bg_r, bg_g, bg_b = 11, 18, 32
    buf = bytearray(width * height * 3)
    for y in range(height):
        # Subtle vertical gradient
        t = y / max(height - 1, 1)
        r = int(bg_r + (17 - bg_r) * t)
        g = int(bg_g + (26 - bg_g) * t)
        b = int(bg_b + (46 - bg_b) * t)
        row_start = y * width * 3
        row = bytes((r, g, b)) * width
        buf[row_start : row_start + width * 3] = row

    def set_px(x: int, y: int, color: tuple[int, int, int]) -> None:
        if 0 <= x < width and 0 <= y < height:
            i = (y * width + x) * 3
            buf[i], buf[i + 1], buf[i + 2] = color

    def fill_rect(x0: int, y0: int, w: int, h: int, color: tuple[int, int, int]) -> None:
        x1 = min(width, max(0, x0 + w))
        y1 = min(height, max(0, y0 + h))
        xs = max(0, x0)
        ys = max(0, y0)
        if xs >= x1 or ys >= y1:
            return
        strip = bytes(color) * (x1 - xs)
        for y in range(ys, y1):
            i = (y * width + xs) * 3
            buf[i : i + len(strip)] = strip

    def draw_text(text: str, x: int, y: int, scale: int, color: tuple[int, int, int], tracking: int = 1) -> None:
        cx = x
        for ch in text.upper():
            glyph = _FONT_5X7.get(ch, _FONT_5X7[" "])
            for gy, line in enumerate(glyph):
                for gx, bit in enumerate(line):
                    if bit == "1":
                        fill_rect(cx + gx * scale, y + gy * scale, scale, scale, color)
            cx += (5 + tracking) * scale

    # Subtle dot grid
    grid_color = (26, 39, 64)
    for y in range(40, height - 40, 48):
        for x in range(40, width - 40, 48):
            fill_rect(x, y, 2, 2, grid_color)

    # Top accent bar (sky -> emerald)
    for x in range(width):
        t = x / max(width - 1, 1)
        color = (
            int(56 + (16 - 56) * t),
            int(189 + (185 - 189) * t),
            int(248 + (129 - 248) * t),
        )
        for y in range(0, 8):
            set_px(x, y, color)

    # Card frame
    fill_rect(64, 64, width - 128, height - 128, (15, 25, 44))
    border = (38, 56, 86)
    fill_rect(64, 64, width - 128, 2, border)
    fill_rect(64, height - 66, width - 128, 2, border)
    fill_rect(64, 64, 2, height - 128, border)
    fill_rect(width - 66, 64, 2, height - 128, border)

    # Status badge pill
    pill_text = "28 CHECKS READY"
    pill_w = len(pill_text) * (5 + 1) * 3 - 3 + 40
    fill_rect(112, 128, pill_w, 44, (12, 54, 48))
    fill_rect(112, 128, pill_w, 2, (16, 185, 129))
    fill_rect(112, 170, pill_w, 2, (16, 185, 129))
    fill_rect(112, 128, 2, 44, (16, 185, 129))
    fill_rect(112 + pill_w - 2, 128, 2, 44, (16, 185, 129))
    draw_text(pill_text, 132, 140, 3, (110, 231, 183))

    # Main title
    draw_text("SHIP-TO-DOMAIN", 112, 224, 11, (248, 250, 252))

    # Subtitle
    draw_text("CLOUDFLARE LAUNCH PREFLIGHT", 112, 336, 4, (56, 189, 248))
    draw_text("READ-ONLY MCP + PUBLIC REPORT", 112, 388, 4, (148, 163, 184))

    # Bottom metrics row
    draw_text("0 DEPS", 112, 476, 3, (226, 232, 240))
    fill_rect(236, 472, 2, 28, border)
    draw_text("PYTHON 3.9+", 260, 476, 3, (226, 232, 240))
    fill_rect(476, 472, 2, 28, border)
    draw_text("EXIT 0/1/2", 500, 476, 3, (226, 232, 240))
    fill_rect(702, 472, 2, 28, border)
    draw_text("GITHUB.COM/JZHU1415", 726, 476, 3, (148, 163, 184))

    # Decorative check bars on right side
    bar_x = 960
    fill_rect(bar_x, 130, 120, 12, (16, 185, 129))
    fill_rect(bar_x, 158, 92, 12, (56, 189, 248))
    fill_rect(bar_x, 186, 108, 12, (16, 185, 129))

    # Encode PNG scanlines (filter byte 0 per row)
    raw = bytearray()
    stride = width * 3
    for y in range(height):
        raw.append(0)
        raw.extend(buf[y * stride : (y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _verdict_label(report: dict[str, Any]) -> tuple[str, str]:
    verdict = str(report.get("verdict") or ("ready" if report.get("launch_ready") else "blocked")).lower()
    if verdict == "ready":
        return "READY TO LAUNCH", "ready"
    if verdict == "incomplete":
        return "INCOMPLETE", "incomplete"
    return "BLOCKED", "blocked"


def _sanitize_report(report: dict[str, Any], repo_label: Optional[str] = None) -> dict[str, Any]:
    """Copy a report dict without exposing local absolute filesystem paths."""
    cleaned = json.loads(json.dumps(report))
    if repo_label is not None:
        cleaned["repo"] = repo_label
        cleaned["site_dir"] = repo_label
    else:
        for key in ("repo", "site_dir"):
            val = cleaned.get(key)
            if isinstance(val, str) and val.startswith("/"):
                cleaned[key] = Path(val).name
    return cleaned


def _git_short_sha(repo_root: Path) -> str:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(repo_root), "rev-parse", "--short", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        return out.strip()
    except Exception:  # noqa: BLE001
        return "unknown"


def render_markdown_report(report: dict[str, Any], title: Optional[str] = None) -> str:
    """Render a preflight JSON report as GitHub-flavored Markdown."""
    verdict_text, _ = _verdict_label(report)
    summary = report.get("summary") or {}
    target = report.get("domain") or report.get("url") or report.get("repo") or "site"
    heading = title or f"Launch Report: {target}"
    lines = [
        f"## {heading}",
        "",
        (
            f"**Verdict**: {verdict_text} "
            f"(blockers={summary.get('blockers_failed', 0)}, "
            f"warns={summary.get('warns_failed', 0)}, "
            f"info={summary.get('infos_failed', 0)}, "
            f"unverified={summary.get('unverified', 0)}, "
            f"skip={summary.get('skip', 0)})"
        ),
        "",
        "| Check ID | Category | Severity | Status | Fix | Evidence | Next Action |",
        "|---|---|---|---|---|---|---|",
    ]
    for item in report.get("checks") or []:
        ev = str(item.get("evidence") or "").replace("|", "\\|").replace("\n", " ")
        hint = str(item.get("fix_hint") or "—").replace("|", "\\|").replace("\n", " ")
        fix_flag = "auto" if item.get("auto_fixable") else "manual"
        lines.append(
            f"| `{item.get('id', '')}` | {item.get('category', '')} | {item.get('severity', '')} "
            f"| {item.get('status', '')} | {fix_flag} | {ev} | {hint} |"
        )
    if report.get("fixed_actions"):
        lines.extend(["", "### Auto-Fixed in Repo"])
        for action in report["fixed_actions"]:
            lines.append(f"- {action}")
    return "\n".join(lines) + "\n"


_BASE_CSS = """
:root {
  --bg: #0b1220;
  --surface: #111a2e;
  --surface-2: #16223a;
  --border: #243554;
  --text: #e5ecf7;
  --muted: #93a4c3;
  --accent: #38bdf8;
  --pass: #10b981;
  --pass-bg: rgba(16, 185, 129, 0.14);
  --fail: #ef4444;
  --fail-bg: rgba(239, 68, 68, 0.14);
  --warn: #f59e0b;
  --warn-bg: rgba(245, 158, 11, 0.14);
  --skip: #64748b;
  --skip-bg: rgba(100, 116, 139, 0.16);
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; background: var(--bg); color: var(--text); font-family: var(--sans); line-height: 1.55; }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.wrap { max-width: 1120px; margin: 0 auto; padding: 28px 20px 64px; }
header.hero { background: linear-gradient(135deg, #101b33 0%, #0d1629 100%); border: 1px solid var(--border); border-radius: 16px; padding: 28px 30px; margin-bottom: 24px; }
.eyebrow { display: inline-flex; align-items: center; gap: 8px; font-size: 12px; font-weight: 700; letter-spacing: 0.06em; text-transform: uppercase; color: var(--accent); margin-bottom: 10px; }
h1 { margin: 0 0 10px; font-size: clamp(28px, 4vw, 40px); line-height: 1.15; letter-spacing: -0.02em; }
h2 { margin: 32px 0 14px; font-size: 20px; letter-spacing: -0.01em; }
.subtitle { color: var(--muted); max-width: 760px; margin: 0 0 18px; font-size: 15px; }
.actions { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 16px; }
.btn { display: inline-flex; align-items: center; gap: 6px; padding: 9px 15px; border-radius: 9px; font-size: 13px; font-weight: 600; border: 1px solid var(--border); background: var(--surface-2); color: var(--text); cursor: pointer; }
.btn:hover { border-color: var(--accent); text-decoration: none; }
.btn.primary { background: #0284c7; border-color: #0ea5e9; color: #fff; }
.btn.primary:hover { background: #0369a1; }
.badge { display: inline-flex; align-items: center; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.04em; text-transform: uppercase; white-space: nowrap; }
.badge.ready, .badge.pass { background: var(--pass-bg); color: #6ee7b7; border: 1px solid rgba(16,185,129,.35); }
.badge.blocked, .badge.fail { background: var(--fail-bg); color: #fca5a5; border: 1px solid rgba(239,68,68,.35); }
.badge.incomplete, .badge.unverified, .badge.warn { background: var(--warn-bg); color: #fcd34d; border: 1px solid rgba(245,158,11,.35); }
.badge.skip, .badge.info { background: var(--skip-bg); color: #cbd5e1; border: 1px solid rgba(100,116,139,.35); }
.badge.blocker { background: var(--fail-bg); color: #fca5a5; border: 1px solid rgba(239,68,68,.35); }
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(135px, 1fr)); gap: 12px; margin: 18px 0 8px; }
.stat { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; }
.stat .label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
.stat .val { font-size: 24px; font-weight: 700; margin-top: 2px; font-variant-numeric: tabular-nums; }
.grid-3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(290px, 1fr)); gap: 14px; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 18px; }
.card h3 { margin: 0 0 6px; font-size: 15px; }
.card p { margin: 0 0 12px; font-size: 13px; color: var(--muted); }
pre.code { margin: 0; padding: 12px; border-radius: 8px; background: #070d18; border: 1px solid var(--border); font-family: var(--mono); font-size: 12px; overflow-x: auto; color: #dbeafe; line-height: 1.5; }
.code-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; font-size: 11px; color: var(--muted); }
.copy-btn { background: transparent; border: 1px solid var(--border); color: var(--text); border-radius: 6px; padding: 2px 8px; font-size: 11px; cursor: pointer; }
.copy-btn:hover { border-color: var(--accent); }
.tabs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
.tab { padding: 8px 13px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface); color: var(--muted); font-size: 13px; font-weight: 600; cursor: pointer; }
.tab.active { background: var(--surface-2); color: var(--text); border-color: var(--accent); }
.controls { display: flex; flex-wrap: wrap; gap: 10px; margin: 12px 0 14px; }
.controls select, .controls input[type="search"] { background: var(--surface); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 7px 11px; font-size: 13px; }
.controls input[type="search"] { flex: 1; min-width: 200px; }
.table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: 12px; background: var(--surface); }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #1c2b46; vertical-align: top; }
th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); background: #0e172a; }
tr:last-child td { border-bottom: none; }
td code { font-family: var(--mono); font-size: 12px; color: #bae6fd; }
.dropzone { border: 1px dashed #3b527a; border-radius: 12px; padding: 18px; background: rgba(17, 26, 46, 0.7); }
.dropzone textarea { width: 100%; min-height: 92px; margin-top: 10px; background: #070d18; color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 10px; font-family: var(--mono); font-size: 12px; }
.muted { color: var(--muted); }
.error-msg { color: #fca5a5; font-size: 13px; margin-top: 8px; }
footer { margin-top: 40px; padding-top: 18px; border-top: 1px solid var(--border); font-size: 12px; color: var(--muted); display: flex; flex-wrap: wrap; justify-content: space-between; gap: 10px; }
@media (max-width: 640px) {
  .wrap { padding: 16px 12px 48px; }
  header.hero { padding: 20px; }
}
"""


def render_html_report(
    report: dict[str, Any],
    *,
    title: Optional[str] = None,
    standalone: bool = True,
) -> str:
    """Render a single preflight report dict as an XSS-safe self-contained HTML page."""
    verdict_text, verdict_cls = _verdict_label(report)
    summary = report.get("summary") or {}
    target = report.get("domain") or report.get("url") or report.get("repo") or "site"
    heading = title or f"ship-to-domain Report: {target}"
    checks = report.get("checks") or []

    rows_html: list[str] = []
    for item in checks:
        cid = _esc(item.get("id", ""))
        cat = _esc(item.get("category", ""))
        sev = str(item.get("severity") or "info").lower()
        sev_cls = sev if sev in {"blocker", "warn", "info"} else "info"
        status = str(item.get("status") or "skip").lower()
        st_cls = status if status in {"pass", "fail", "unverified", "skip"} else "skip"
        fix = "auto" if item.get("auto_fixable") else "manual"
        ev = _esc(item.get("evidence", ""))
        hint = _esc(item.get("fix_hint", "") or "—")
        rows_html.append(
            f"<tr>"
            f"<td><code>{cid}</code></td>"
            f"<td>{cat}</td>"
            f"<td><span class=\"badge {sev_cls}\">{_esc(sev)}</span></td>"
            f"<td><span class=\"badge {st_cls}\">{_esc(status)}</span></td>"
            f"<td>{fix}</td>"
            f"<td>{ev}</td>"
            f"<td class=\"muted\">{hint}</td>"
            f"</tr>"
        )

    fixed_html = ""
    if report.get("fixed_actions"):
        items = "".join(f"<li>{_esc(a)}</li>" for a in report["fixed_actions"])
        fixed_html = f"<h2>Auto-Fixed in Repo</h2><div class=\"card\"><ul>{items}</ul></div>"

    body = f"""<div class="wrap">
  <header class="hero">
    <div class="eyebrow">ship-to-domain &middot; Deterministic Launch Preflight</div>
    <h1>{_esc(heading)}</h1>
    <p class="subtitle">
      <span class="badge {verdict_cls}">{_esc(verdict_text)}</span>
      &nbsp; Target: <code>{_esc(target)}</code>
    </p>
    <div class="stats">
      <div class="stat"><div class="label">Total Checks</div><div class="val">{_esc(summary.get("total", len(checks)))}</div></div>
      <div class="stat"><div class="label">Pass</div><div class="val">{_esc(summary.get("pass", 0))}</div></div>
      <div class="stat"><div class="label">Fail</div><div class="val">{_esc(summary.get("fail", 0))}</div></div>
      <div class="stat"><div class="label">Blockers</div><div class="val">{_esc(summary.get("blockers_failed", 0))}</div></div>
      <div class="stat"><div class="label">Unverified</div><div class="val">{_esc(summary.get("unverified", 0))}</div></div>
      <div class="stat"><div class="label">Skip</div><div class="val">{_esc(summary.get("skip", 0))}</div></div>
    </div>
  </header>
  <div class="table-wrap">
    <table>
      <thead><tr><th>Check ID</th><th>Cat</th><th>Severity</th><th>Status</th><th>Fix</th><th>Evidence</th><th>Next Action</th></tr></thead>
      <tbody>{"".join(rows_html)}</tbody>
    </table>
  </div>
  {fixed_html}
  <footer>
    <span>Generated by <a href="{_esc(REPO_URL)}">ship-to-domain</a> (read-only preflight)</span>
    <span>Install: <code>{_esc(INSTALL_CMD)}</code></span>
  </footer>
</div>"""

    if not standalone:
        return body

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{_esc(heading)}</title>
  <meta name="description" content="Deterministic launch preflight inspection report generated by ship-to-domain.">
  <style>{_BASE_CSS}</style>
</head>
<body>
{body}
</body>
</html>
"""


def _render_public_index_html(
    *,
    base_url: str,
    commit_sha: str,
    generated_at: str,
    reports: dict[str, dict[str, Any]],
) -> str:
    norm_base = base_url.rstrip("/")
    page_url = f"{norm_base}/"
    og_image_url = f"{norm_base}/og.png"

    good_sum = reports["good-site"]["summary"]
    broken_sum = reports["broken-site"]["summary"]
    fixed_sum = reports["broken-site-after-fix"]["summary"]

    # Embed sanitized fixture JSON safely (escape </ to prevent script breakout).
    embedded_json = json.dumps(reports, ensure_ascii=False).replace("</", "<\\/")

    # SSR initial rows for good-site so crawlers and non-JS users see real output.
    initial_rows: list[str] = []
    for item in reports["good-site"]["checks"]:
        cid = _esc(item["id"])
        cat = _esc(item["category"])
        sev = _esc(item["severity"])
        st = _esc(item["status"])
        fix = "auto" if item["auto_fixable"] else "manual"
        ev = _esc(item["evidence"])
        hint = _esc(item.get("fix_hint") or "—")
        initial_rows.append(
            f"<tr>"
            f"<td><code>{cid}</code></td>"
            f"<td>{cat}</td>"
            f"<td><span class=\"badge {sev}\">{sev}</span></td>"
            f"<td><span class=\"badge {st}\">{st}</span></td>"
            f"<td>{fix}</td>"
            f"<td>{ev}</td>"
            f"<td class=\"muted\">{hint}</td>"
            f"</tr>"
        )

    mcp_snippet = json.dumps(
        {
            "mcpServers": {
                "ship-to-domain": {
                    "command": "python3",
                    "args": ["scripts/mcp_server.py"],
                }
            }
        },
        indent=2,
    )
    cli_snippet = (
        "python3 scripts/preflight.py --repo ./dist --domain example.com --json\n"
        "python3 scripts/preflight.py --url https://example.com --json\n"
        "python3 scripts/report.py --build-site docs/"
    )

    json_ld = json.dumps(
        {
            "@context": "https://schema.org",
            "@type": "SoftwareApplication",
            "name": "ship-to-domain",
            "applicationCategory": "DeveloperApplication",
            "operatingSystem": "Cross-platform (Python 3.9+)",
            "description": (
                "Cloudflare-native agent skill with deterministic 28-check launch preflight, "
                "read-only MCP server, and shareable HTML inspection report viewer."
            ),
            "url": page_url,
            "codeRepository": REPO_URL,
            "license": "https://polyformproject.org/licenses/noncommercial/1.0.0/",
        },
        indent=2,
    ).replace("</", "<\\/")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>ship-to-domain — Public Launch Preflight Report &amp; MCP Server</title>
  <meta name="description" content="Deterministic 28-check launch preflight for Cloudflare sites. Inspect fixture reports, load JSON locally, or use the read-only MCP server.">
  <link rel="canonical" href="{_esc(page_url)}">
  <meta property="og:title" content="ship-to-domain — Public Launch Preflight Report &amp; MCP Server">
  <meta property="og:description" content="Inspect real 28-check preflight results, load your own JSON report locally, and install the read-only MCP server or Agent Skill.">
  <meta property="og:image" content="{_esc(og_image_url)}">
  <meta property="og:url" content="{_esc(page_url)}">
  <meta property="og:type" content="website">
  <meta name="twitter:card" content="summary_large_image">
  <link rel="icon" href="./favicon.svg" type="image/svg+xml">
  <link rel="manifest" href="./site.webmanifest">
  <script type="application/ld+json">
{json_ld}
  </script>
  <style>{_BASE_CSS}</style>
</head>
<body>
<div class="wrap">
  <header class="hero">
    <div class="eyebrow">ship-to-domain &middot; Cloudflare-Native Launch Preflight &middot; 上线预检公开报告页</div>
    <h1>Deterministic Launch Preflight Reports</h1>
    <p class="subtitle">
      Verify DNS, HTTPS, canonical redirects, SEO, Open Graph, JSON-LD, secret leaks, security headers, and mobile performance in <strong>28 deterministic checks</strong>.
      Zero third-party dependencies. Includes a <strong>read-only MCP server</strong> and this static report viewer (runs 100% in your browser — no uploads).
    </p>
    <div class="actions">
      <a class="btn primary" href="#install">Install Skill / CLI / MCP</a>
      <a class="btn" href="#viewer">Inspect Fixture Reports</a>
      <a class="btn" href="#load-json">Load Your Own JSON</a>
      <a class="btn" href="{_esc(REPO_URL)}">GitHub Repository</a>
      <a class="btn" href="{_esc(REPO_URL)}/blob/main/SKILL.md">SKILL.md</a>
    </div>
    <div class="stats">
      <div class="stat"><div class="label">Total Checks</div><div class="val">28</div></div>
      <div class="stat"><div class="label">broken-site Pass</div><div class="val">{broken_sum['pass']} / 28</div></div>
      <div class="stat"><div class="label">After --fix Pass</div><div class="val">{fixed_sum['pass']} / 28</div></div>
      <div class="stat"><div class="label">good-site Pass</div><div class="val">{good_sum['pass']} / 28</div></div>
      <div class="stat"><div class="label">Dependencies</div><div class="val">0</div></div>
      <div class="stat"><div class="label">Commit</div><div class="val" style="font-family:var(--mono);font-size:18px;">{_esc(commit_sha)}</div></div>
    </div>
  </header>

  <section id="install">
    <h2>Install &amp; Distribute / 安装与接入</h2>
    <div class="grid-3">
      <div class="card">
        <h3>1. Agent Skill</h3>
        <p>Works with Antigravity, Claude Code, Codex, and SKILL.md-compatible agents.</p>
        <div class="code-head"><span>Terminal</span><button type="button" class="copy-btn" data-copy="{_esc(INSTALL_CMD)}">Copy</button></div>
        <pre class="code">{_esc(INSTALL_CMD)}</pre>
      </div>
      <div class="card">
        <h3>2. CLI (Python 3.9+ stdlib)</h3>
        <p>Run deterministic checks locally or against any live HTTPS URL. Exit <code>0</code> ready / <code>1</code> blocked or incomplete / <code>2</code> error.</p>
        <div class="code-head"><span>Shell</span><button type="button" class="copy-btn" data-copy="{_esc(cli_snippet)}">Copy</button></div>
        <pre class="code">{_esc(cli_snippet)}</pre>
      </div>
      <div class="card">
        <h3>3. Read-Only MCP Server</h3>
        <p>Exposes <code>preflight_check</code>, <code>preflight_list_checks</code>, and <code>preflight_render_report</code> over stdio. Never edits repo files.</p>
        <div class="code-head"><span>mcp.json</span><button type="button" class="copy-btn" data-copy="{_esc(mcp_snippet)}">Copy</button></div>
        <pre class="code">{_esc(mcp_snippet)}</pre>
      </div>
    </div>
  </section>

  <section id="viewer">
    <h2>Measured Fixture Comparison / 实测夹具对比</h2>
    <p class="muted" style="margin-top:-6px;font-size:13px;">
      Every number below is generated directly by <code>scripts/preflight.py</code> at build time (no fabricated scores).
      Raw JSON snapshots:
      <a href="./reports/good-site.json">good-site.json</a> &middot;
      <a href="./reports/broken-site.json">broken-site.json</a> &middot;
      <a href="./reports/broken-site-after-fix.json">broken-site-after-fix.json</a>
    </p>
    <div class="table-wrap" style="margin-bottom:16px;">
      <table>
        <thead><tr><th>Fixture</th><th>Verdict</th><th>Pass</th><th>Fail</th><th>Blockers</th><th>Warns</th><th>Info</th><th>Skip</th></tr></thead>
        <tbody>
          <tr><td><code>examples/broken-site</code></td><td><span class="badge blocked">blocked</span></td><td>{broken_sum['pass']}</td><td>{broken_sum['fail']}</td><td>{broken_sum['blockers_failed']}</td><td>{broken_sum['warns_failed']}</td><td>{broken_sum['infos_failed']}</td><td>{broken_sum['skip']}</td></tr>
          <tr><td><code>examples/broken-site</code> (after <code>--fix</code>)</td><td><span class="badge blocked">blocked</span></td><td>{fixed_sum['pass']}</td><td>{fixed_sum['fail']}</td><td>{fixed_sum['blockers_failed']}</td><td>{fixed_sum['warns_failed']}</td><td>{fixed_sum['infos_failed']}</td><td>{fixed_sum['skip']}</td></tr>
          <tr><td><code>examples/good-site</code></td><td><span class="badge ready">ready</span></td><td>{good_sum['pass']}</td><td>{good_sum['fail']}</td><td>{good_sum['blockers_failed']}</td><td>{good_sum['warns_failed']}</td><td>{good_sum['infos_failed']}</td><td>{good_sum['skip']}</td></tr>
        </tbody>
      </table>
    </div>

    <div class="tabs" id="report-tabs">
      <button type="button" class="tab active" data-report="good-site">good-site (ready)</button>
      <button type="button" class="tab" data-report="broken-site">broken-site (blocked)</button>
      <button type="button" class="tab" data-report="broken-site-after-fix">broken-site after --fix</button>
    </div>

    <div id="active-summary" class="muted" style="font-size:13px;margin-bottom:6px;">
      Viewing <code>examples/good-site</code> — verdict: <span class="badge ready">ready</span> ({good_sum['pass']} pass, {good_sum['fail']} fail, {good_sum['skip']} repo-only skip).
    </div>

    <div class="controls">
      <select id="filter-cat" aria-label="Filter by category">
        <option value="all">All Categories (A–F)</option>
        <option value="A">A · Domain &amp; Transport</option>
        <option value="B">B · Indexing &amp; SEO</option>
        <option value="C">C · Social Sharing</option>
        <option value="D">D · Structured Data &amp; Content</option>
        <option value="E">E · Security &amp; Privacy</option>
        <option value="F">F · Performance &amp; Mobile</option>
      </select>
      <select id="filter-status" aria-label="Filter by status">
        <option value="all">All Statuses</option>
        <option value="pass">pass</option>
        <option value="fail">fail</option>
        <option value="unverified">unverified</option>
        <option value="skip">skip</option>
      </select>
      <select id="filter-sev" aria-label="Filter by severity">
        <option value="all">All Severities</option>
        <option value="blocker">blocker</option>
        <option value="warn">warn</option>
        <option value="info">info</option>
      </select>
      <input type="search" id="filter-search" placeholder="Search check ID or evidence...">
    </div>

    <div class="table-wrap">
      <table>
        <thead><tr><th>Check ID</th><th>Cat</th><th>Severity</th><th>Status</th><th>Fix</th><th>Evidence</th><th>Next Action</th></tr></thead>
        <tbody id="checks-tbody">{"".join(initial_rows)}</tbody>
      </table>
    </div>
  </section>

  <section id="load-json">
    <h2>Load Your Own Preflight Report (100% Local)</h2>
    <div class="dropzone">
      <p class="muted" style="margin:0;font-size:13px;">
        Paste or load any JSON produced by <code>python3 scripts/preflight.py --json</code> or MCP <code>preflight_check</code>.
        Rendered client-side only — nothing leaves your browser.
      </p>
      <textarea id="json-input" placeholder='{{"verdict":"ready","summary":{{"pass":24,"fail":0,"skip":4}},"checks":[...]}}'></textarea>
      <div class="actions" style="margin-top:10px;">
        <button type="button" class="btn primary" id="load-json-btn">Render Report</button>
        <input type="file" id="json-file" accept=".json,application/json" aria-label="Upload JSON report file" style="color:var(--muted);font-size:12px;">
      </div>
      <div id="json-error" class="error-msg" role="alert"></div>
    </div>
  </section>

  <footer>
    <span>ship-to-domain &middot; Commit <code>{_esc(commit_sha)}</code> &middot; Built {_esc(generated_at)}</span>
    <span>Source-available (<a href="{_esc(REPO_URL)}/blob/main/LICENSE">PolyForm Noncommercial 1.0.0</a>) &middot; <a href="{_esc(REPO_URL)}">GitHub</a></span>
  </footer>
</div>

<script id="embedded-reports" type="application/json">{embedded_json}</script>
<script>
(function () {{
  const dataEl = document.getElementById("embedded-reports");
  const reports = JSON.parse(dataEl.textContent || "{{}}");
  let activeKey = "good-site";

  const tbody = document.getElementById("checks-tbody");
  const activeSummary = document.getElementById("active-summary");
  const tabsEl = document.getElementById("report-tabs");
  const catSel = document.getElementById("filter-cat");
  const stSel = document.getElementById("filter-status");
  const sevSel = document.getElementById("filter-sev");
  const searchEl = document.getElementById("filter-search");
  const jsonInput = document.getElementById("json-input");
  const jsonError = document.getElementById("json-error");
  const loadBtn = document.getElementById("load-json-btn");
  const fileInput = document.getElementById("json-file");

  function el(tag, cls, text) {{
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }}

  function renderActive() {{
    const report = reports[activeKey];
    if (!report || !Array.isArray(report.checks)) return;

    const s = report.summary || {{}};
    const verdict = String(report.verdict || (report.launch_ready ? "ready" : "blocked"));
    const label = report.domain || report.url || report.repo || activeKey;
    activeSummary.textContent = "";
    activeSummary.append("Viewing ");
    activeSummary.append(el("code", "", label));
    activeSummary.append(" — verdict: ");
    activeSummary.append(el("span", "badge " + (["ready","blocked","incomplete"].includes(verdict) ? verdict : "skip"), verdict));
    activeSummary.append(` (${{s.pass ?? 0}} pass, ${{s.fail ?? 0}} fail, blockers=${{s.blockers_failed ?? 0}}, unverified=${{s.unverified ?? 0}}, skip=${{s.skip ?? 0}}).`);

    const cat = catSel.value;
    const st = stSel.value;
    const sev = sevSel.value;
    const q = searchEl.value.trim().toLowerCase();

    tbody.textContent = "";
    let shown = 0;
    for (const item of report.checks) {{
      if (cat !== "all" && item.category !== cat) continue;
      if (st !== "all" && item.status !== st) continue;
      if (sev !== "all" && item.severity !== sev) continue;
      const hay = `${{item.id || ""}} ${{item.evidence || ""}} ${{item.fix_hint || ""}}`.toLowerCase();
      if (q && !hay.includes(q)) continue;

      const tr = el("tr");
      const tdId = el("td");
      tdId.append(el("code", "", item.id || ""));
      tr.append(tdId);
      tr.append(el("td", "", item.category || ""));
      const tdSev = el("td");
      const sevVal = ["blocker","warn","info"].includes(item.severity) ? item.severity : "info";
      tdSev.append(el("span", "badge " + sevVal, sevVal));
      tr.append(tdSev);
      const tdSt = el("td");
      const stVal = ["pass","fail","unverified","skip"].includes(item.status) ? item.status : "skip";
      tdSt.append(el("span", "badge " + stVal, stVal));
      tr.append(tdSt);
      tr.append(el("td", "", item.auto_fixable ? "auto" : "manual"));
      tr.append(el("td", "", item.evidence || ""));
      tr.append(el("td", "muted", item.fix_hint || "—"));
      tbody.append(tr);
      shown++;
    }}
    if (!shown) {{
      const tr = el("tr");
      const td = el("td", "muted", "No checks match current filters.");
      td.colSpan = 7;
      tr.append(td);
      tbody.append(tr);
    }}
  }}

  tabsEl.addEventListener("click", (e) => {{
    const btn = e.target.closest("button.tab");
    if (!btn) return;
    activeKey = btn.dataset.report;
    tabsEl.querySelectorAll("button.tab").forEach((b) => b.classList.toggle("active", b === btn));
    renderActive();
  }});

  [catSel, stSel, sevSel].forEach((s) => s.addEventListener("change", renderActive));
  searchEl.addEventListener("input", renderActive);

  function ingestJsonText(raw, name) {{
    jsonError.textContent = "";
    let parsed;
    try {{
      parsed = JSON.parse(raw);
    }} catch (err) {{
      jsonError.textContent = "Invalid JSON: " + err.message;
      return;
    }}
    if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.checks)) {{
      jsonError.textContent = "Report JSON must be an object containing a `checks` array.";
      return;
    }}
    reports["custom"] = parsed;
    let customTab = tabsEl.querySelector('button[data-report="custom"]');
    if (!customTab) {{
      customTab = el("button", "tab", name || "Custom report");
      customTab.type = "button";
      customTab.dataset.report = "custom";
      tabsEl.append(customTab);
    }} else if (name) {{
      customTab.textContent = name;
    }}
    activeKey = "custom";
    tabsEl.querySelectorAll("button.tab").forEach((b) => b.classList.toggle("active", b === customTab));
    renderActive();
    document.getElementById("viewer").scrollIntoView({{ behavior: "smooth" }});
  }}

  loadBtn.addEventListener("click", () => ingestJsonText(jsonInput.value, "Custom JSON"));
  fileInput.addEventListener("change", () => {{
    const f = fileInput.files && fileInput.files[0];
    if (!f) return;
    const reader = new FileReader();
    reader.onload = () => ingestJsonText(String(reader.result || ""), f.name);
    reader.readAsText(f);
  }});

  document.querySelectorAll("button.copy-btn").forEach((btn) => {{
    btn.addEventListener("click", async () => {{
      const txt = btn.dataset.copy || "";
      try {{
        await navigator.clipboard.writeText(txt);
        const old = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(() => {{ btn.textContent = old; }}, 1200);
      }} catch (_err) {{
        btn.textContent = "Select manually";
      }}
    }});
  }});

  renderActive();
}})();
</script>
</body>
</html>
"""


def build_public_report_site(
    output_dir: Path,
    *,
    base_url: str = DEFAULT_BASE_URL,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Generate the complete static public inspection report site from real fixtures."""
    norm_base = base_url.rstrip("/")
    parsed_base = urllib.parse.urlparse(norm_base)
    host = parsed_base.netloc or "example.com"

    examples_dir = repo_root / "examples"
    good_dir = examples_dir / "good-site"
    broken_dir = examples_dir / "broken-site"
    if not good_dir.is_dir() or not broken_dir.is_dir():
        raise FileNotFoundError(f"Expected fixture dirs under {examples_dir}")

    # Run real preflight checks (never mutate repo fixtures!).
    good_report = _sanitize_report(
        preflight.run_preflight(repo=good_dir, domain="example.com"),
        repo_label="examples/good-site",
    )
    broken_report = _sanitize_report(
        preflight.run_preflight(repo=broken_dir, domain="example.com"),
        repo_label="examples/broken-site",
    )
    with tempfile.TemporaryDirectory(prefix="ship-to-domain-fix-") as tmp:
        tmp_broken = Path(tmp) / "broken-site"
        shutil.copytree(broken_dir, tmp_broken)
        fixed_actions = preflight.auto_fix_repo(repo=tmp_broken, domain="example.com")
        fixed_raw = preflight.run_preflight(repo=tmp_broken, domain="example.com")
        fixed_raw["fixed_actions"] = fixed_actions
        fixed_report = _sanitize_report(
            fixed_raw,
            repo_label="examples/broken-site (temp copy after --fix)",
        )

    reports = {
        "good-site": good_report,
        "broken-site": broken_report,
        "broken-site-after-fix": fixed_report,
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    reports_dir = output_dir / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    for key, data in reports.items():
        (reports_dir / f"{key}.json").write_text(
            json.dumps(data, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    commit_sha = _git_short_sha(repo_root)
    generated_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    (output_dir / "index.html").write_text(
        _render_public_index_html(
            base_url=norm_base,
            commit_sha=commit_sha,
            generated_at=generated_at,
            reports=reports,
        ),
        encoding="utf-8",
    )
    (output_dir / "og.png").write_bytes(generate_og_png(1200, 630))
    (output_dir / "favicon.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
        '<rect width="32" height="32" rx="7" fill="#0f172a"/>'
        '<path d="M9 17l4.5 4.5L23 11" fill="none" stroke="#10b981" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/>'
        "</svg>\n",
        encoding="utf-8",
    )
    (output_dir / "site.webmanifest").write_text(
        json.dumps(
            {
                "name": "ship-to-domain Launch Preflight",
                "short_name": "ship-to-domain",
                "start_url": parsed_base.path.rstrip("/") + "/" if parsed_base.path else "/",
                "display": "standalone",
                "background_color": "#0b1220",
                "theme_color": "#0b1220",
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (output_dir / "robots.txt").write_text(
        f"User-agent: *\nAllow: /\n\nSitemap: {norm_base}/sitemap.xml\n",
        encoding="utf-8",
    )
    (output_dir / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        "  <url>\n"
        f"    <loc>{html.escape(norm_base)}/</loc>\n"
        "  </url>\n"
        "</urlset>\n",
        encoding="utf-8",
    )
    (output_dir / "_headers").write_text(
        "/*\n"
        "  X-Content-Type-Options: nosniff\n"
        "  Referrer-Policy: strict-origin-when-cross-origin\n"
        "  X-Frame-Options: DENY\n"
        "  Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
        "  Content-Security-Policy-Report-Only: default-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'\n",
        encoding="utf-8",
    )
    (output_dir / ".nojekyll").write_text("", encoding="utf-8")

    return {
        "output_dir": str(output_dir),
        "base_url": norm_base,
        "host": host,
        "commit": commit_sha,
        "summaries": {k: v["summary"] for k, v in reports.items()},
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Render ship-to-domain reports or build the public report site.")
    parser.add_argument("--build-site", type=Path, help="Output directory for the public static report site (e.g. docs)")
    parser.add_argument("--base-url", type=str, default=DEFAULT_BASE_URL, help="Public base URL for canonical/sitemap/OG tags")
    parser.add_argument("--input", type=Path, help="Path to a preflight --json report file to render")
    parser.add_argument("--format", choices=("html", "markdown"), default="html", help="Output format for --input")
    parser.add_argument("--output", type=Path, help="Optional output file path for --input")
    parser.add_argument("--title", type=str, help="Optional report title override")
    args = parser.parse_args(argv)

    if args.build_site:
        info = build_public_report_site(args.build_site, base_url=args.base_url)
        print(json.dumps(info, indent=2))
        return 0

    if args.input:
        data = json.loads(args.input.read_text(encoding="utf-8"))
        rendered = (
            render_html_report(data, title=args.title)
            if args.format == "html"
            else render_markdown_report(data, title=args.title)
        )
        if args.output:
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 0

    parser.print_help(sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
