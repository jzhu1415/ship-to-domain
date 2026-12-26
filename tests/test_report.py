"""Tests for report rendering and the generated public report site."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import preflight  # noqa: E402
import report as report_mod  # noqa: E402


class TestReportRenderer(unittest.TestCase):
    def test_generate_og_png_dimensions(self) -> None:
        png = report_mod.generate_og_png(1200, 630)
        dims = preflight.get_image_dimensions(png)
        self.assertEqual(dims, (1200, 630, "png"))

    def test_render_html_report_escapes_untrusted_text(self) -> None:
        payload = "<img src=x onerror=alert(1)>"
        rep = {
            "domain": payload,
            "verdict": "ready",
            "launch_ready": True,
            "summary": {"total": 1, "pass": 1, "fail": 0, "blockers_failed": 0, "unverified": 0, "skip": 0},
            "checks": [
                {
                    "id": "robots-exists",
                    "category": "B",
                    "severity": "blocker",
                    "status": "pass",
                    "auto_fixable": True,
                    "evidence": payload,
                    "fix_hint": payload,
                }
            ],
        }
        out = report_mod.render_html_report(rep, title=payload)
        self.assertNotIn(payload, out)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", out)

    def test_build_site_for_root_domain_passes_preflight_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_dir = Path(tmp) / "site"
            info = report_mod.build_public_report_site(site_dir, base_url="https://report.example.com")
            self.assertEqual(info["host"], "report.example.com")
            res = preflight.run_preflight(repo=site_dir, domain="report.example.com")
            self.assertTrue(res["launch_ready"], res["checks"])
            self.assertEqual(res["summary"]["blockers_failed"], 0)
            self.assertEqual(res["summary"]["warns_failed"], 0)
            self.assertEqual(res["summary"]["infos_failed"], 0)
            self.assertEqual(res["summary"]["pass"], 23)
            self.assertEqual(res["summary"]["skip"], 5)

    def test_committed_docs_site_is_complete_and_sanitized(self) -> None:
        docs_dir = REPO_ROOT / "docs"
        for rel in (
            "index.html",
            "og.png",
            "favicon.svg",
            "site.webmanifest",
            "robots.txt",
            "sitemap.xml",
            "_headers",
            ".nojekyll",
            "reports/good-site.json",
            "reports/broken-site.json",
            "reports/broken-site-after-fix.json",
        ):
            self.assertTrue((docs_dir / rel).is_file(), f"Missing docs/{rel}")

        index_html = (docs_dir / "index.html").read_text(encoding="utf-8")
        self.assertIn("npx skills add jzhu1415/ship-to-domain", index_html)
        self.assertIn("scripts/mcp_server.py", index_html)
        self.assertIn("https://github.com/jzhu1415/ship-to-domain", index_html)
        self.assertNotIn("/Users/", index_html)

        good_json = json.loads((docs_dir / "reports" / "good-site.json").read_text(encoding="utf-8"))
        self.assertEqual(good_json["summary"]["pass"], 24)
        self.assertEqual(good_json["repo"], "examples/good-site")

        for name in ("good-site.json", "broken-site.json", "broken-site-after-fix.json"):
            text = (docs_dir / "reports" / name).read_text(encoding="utf-8")
            self.assertNotIn("/Users/", text)
            self.assertNotIn("/home/", text)

        dims = preflight.get_image_dimensions((docs_dir / "og.png").read_bytes())
        self.assertEqual(dims, (1200, 630, "png"))


if __name__ == "__main__":
    unittest.main()
