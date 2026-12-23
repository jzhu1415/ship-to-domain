"""Tests for scripts/preflight.py (zero-dependency unittest suite)."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import preflight  # noqa: E402

BROKEN_SITE = ROOT / "examples" / "broken-site"
GOOD_SITE = ROOT / "examples" / "good-site"
PREFLIGHT_SCRIPT = SCRIPTS_DIR / "preflight.py"


def by_id(report: dict) -> dict[str, dict]:
    return {item["id"]: item for item in report["checks"]}


class TestPreflightFixtures(unittest.TestCase):
    def test_broken_site_catches_all_planted_pitfalls(self) -> None:
        report = preflight.run_preflight(repo=BROKEN_SITE, domain="example.com")
        checks = by_id(report)

        self.assertEqual(report["summary"]["total"], 28)
        self.assertFalse(report["launch_ready"])
        self.assertGreaterEqual(report["summary"]["blockers_failed"], 4)

        expected_fails = [
            "robots-exists",
            "robots-sitemap-line",
            "sitemap-exists",
            "canonical",
            "noindex-accident",
            "title-desc",
            "lang-attr",
            "og-tags",
            "og-image",
            "twitter-card",
            "favicon",
            "jsonld-valid",
            "h1-single",
            "img-alt",
            "broken-links",
            "secret-scan",
            "security-headers",
            "csp-present",
            "mixed-content",
            "www-canonical-host",
            "hsts",
            "viewport",
            "img-format",
        ]
        for check_id in expected_fails:
            with self.subTest(check_id=check_id):
                self.assertEqual(
                    checks[check_id]["status"],
                    "fail",
                    f"Expected {check_id} to fail on broken-site, got {checks[check_id]}",
                )

    def test_good_site_zero_blockers_and_zero_false_positives(self) -> None:
        report = preflight.run_preflight(repo=GOOD_SITE, domain="example.com")
        checks = by_id(report)

        self.assertTrue(report["launch_ready"])
        self.assertEqual(report["summary"]["blockers_failed"], 0)
        self.assertEqual(report["summary"]["warns_failed"], 0)
        self.assertEqual(report["summary"]["infos_failed"], 0)

        for check_id, item in checks.items():
            if item["status"] != "skip":
                with self.subTest(check_id=check_id):
                    self.assertEqual(
                        item["status"],
                        "pass",
                        f"Expected {check_id} to pass on good-site, got {item}",
                    )


class TestPreflightCLI(unittest.TestCase):
    def test_cli_json_and_exit_codes(self) -> None:
        proc_broken = subprocess.run(
            [
                sys.executable,
                str(PREFLIGHT_SCRIPT),
                "--repo",
                str(BROKEN_SITE),
                "--domain",
                "example.com",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_broken.returncode, 1)
        data = json.loads(proc_broken.stdout)
        self.assertFalse(data["launch_ready"])
        self.assertIn("checks", data)
        for check in data["checks"]:
            for field in (
                "id",
                "category",
                "severity",
                "status",
                "auto_fixable",
                "evidence",
                "fix_hint",
            ):
                self.assertIn(field, check)

        proc_good = subprocess.run(
            [
                sys.executable,
                str(PREFLIGHT_SCRIPT),
                "--repo",
                str(GOOD_SITE),
                "--domain",
                "example.com",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_good.returncode, 0)
        good_data = json.loads(proc_good.stdout)
        self.assertTrue(good_data["launch_ready"])

    def test_cli_invalid_args_exit_2(self) -> None:
        proc_missing = subprocess.run(
            [sys.executable, str(PREFLIGHT_SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_missing.returncode, 2)

        proc_bad_repo = subprocess.run(
            [sys.executable, str(PREFLIGHT_SCRIPT), "--repo", "/nonexistent/path/xyz"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_bad_repo.returncode, 2)


class TestNetworkAndIsolation(unittest.TestCase):
    def test_live_url_checks_pass_with_mocked_network(self) -> None:
        good_html = (GOOD_SITE / "index.html").read_bytes()
        good_robots = (GOOD_SITE / "robots.txt").read_bytes()
        good_sitemap = (GOOD_SITE / "sitemap.xml").read_bytes()
        good_png = (GOOD_SITE / "og.png").read_bytes()
        sec_headers = {
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
            "x-frame-options": "DENY",
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "content-security-policy": "default-src 'self'",
            "content-encoding": "br",
        }

        def fake_http_fetch(url: str, *, follow_redirects: bool = True, method: str = "GET", timeout: int = 10):
            if url == "http://example.com/" and not follow_redirects:
                return 301, {"location": "https://example.com/"}, b""
            if url == "https://www.example.com/" and not follow_redirects:
                return 301, {"location": "https://example.com/"}, b""
            if url == "https://example.com/":
                return 200, sec_headers, good_html
            if url == "https://example.com/robots.txt":
                return 200, {}, good_robots
            if url == "https://example.com/sitemap.xml":
                return 200, {}, good_sitemap
            if url == "https://example.com/og.png":
                return 200, {"content-type": "image/png"}, good_png
            if url == "https://example.com/.env":
                return 404, {}, b"Not Found"
            return 404, {}, b""

        with patch.object(
            preflight.socket,
            "getaddrinfo",
            return_value=[(2, 1, 6, "", ("93.184.216.34", 0))],
        ), patch.object(preflight, "http_fetch", side_effect=fake_http_fetch):
            report = preflight.run_preflight(url="https://example.com")

        checks = by_id(report)
        self.assertTrue(report["launch_ready"])
        for cid in (
            "dns-resolves",
            "https-ok",
            "http-redirect",
            "www-canonical-host",
            "hsts",
            "compression",
        ):
            self.assertEqual(checks[cid]["status"], "pass", f"{cid}: {checks[cid]}")

    def test_timeout_marks_unverified_not_pass(self) -> None:
        with patch.object(
            preflight.socket, "getaddrinfo", side_effect=TimeoutError("timed out")
        ), patch.object(
            preflight, "http_fetch", side_effect=TimeoutError("timed out")
        ):
            report = preflight.run_preflight(url="https://example.com")

        checks = by_id(report)
        self.assertEqual(checks["dns-resolves"]["status"], "unverified")
        self.assertEqual(checks["https-ok"]["status"], "unverified")
        self.assertEqual(checks["http-redirect"]["status"], "unverified")

    def test_single_check_exception_does_not_abort_suite(self) -> None:
        def boom(_ctx):
            raise RuntimeError("boom")

        with patch.object(
            preflight,
            "ALL_CHECKS",
            [boom, preflight.check_robots_exists],
        ):
            report = preflight.run_preflight(repo=GOOD_SITE, domain="example.com")

        self.assertEqual(len(report["checks"]), 2)
        self.assertEqual(report["checks"][0]["status"], "unverified")
        self.assertEqual(report["checks"][1]["status"], "pass")


class TestSecretScanRegression(unittest.TestCase):
    def _scan_temp_dir(self, files: dict[str, str]) -> dict:
        import shutil
        import tempfile

        tmp = Path(tempfile.mkdtemp(prefix="preflight_secret_"))
        try:
            for name, content in files.items():
                target = tmp / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
            report = preflight.run_preflight(repo=tmp, domain="example.com")
            return by_id(report)["secret-scan"]
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_env_example_and_sample_exempted(self) -> None:
        res = self._scan_temp_dir(
            {
                "index.html": "<html><body>ok</body></html>",
                ".env.example": "API_KEY=your_api_key_here\n",
                ".env.sample": "DB_PASS=replace_me_placeholder\n",
            }
        )
        self.assertEqual(res["status"], "pass")
        self.assertIn("info:", res["evidence"])

    def test_google_api_key_detected(self) -> None:
        fake_google_key = "AIza" + "SyB1234567890abcdefghijklmnopqrstuv"
        res = self._scan_temp_dir(
            {
                "index.html": "<html><body>ok</body></html>",
                "app.js": f'const key = "{fake_google_key}";\n',
            }
        )
        self.assertEqual(res["status"], "fail")
        self.assertIn("Google API Key", res["evidence"])

    def test_generic_secret_assignment_and_placeholder_exclusion(self) -> None:
        res_placeholder = self._scan_temp_dir(
            {
                "index.html": "<html><body>ok</body></html>",
                "config.js": 'const api_key = "your_example_api_key_placeholder";\n',
            }
        )
        self.assertEqual(res_placeholder["status"], "pass")

        res_real = self._scan_temp_dir(
            {
                "index.html": "<html><body>ok</body></html>",
                "config.js": 'const secret_key = "9f8e7d6c5b4a3210fedcba987654";\n',
            }
        )
        self.assertEqual(res_real["status"], "fail")
        self.assertIn("Generic Secret Assignment", res_real["evidence"])

    def test_jwt_detected(self) -> None:
        fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        res = self._scan_temp_dir(
            {
                "index.html": "<html><body>ok</body></html>",
                "auth.js": f'const token = "{fake_jwt}";\n',
            }
        )
        self.assertEqual(res["status"], "fail")
        self.assertIn("JWT Token", res["evidence"])


class TestAutoFix(unittest.TestCase):
    def test_fix_repairs_repo_issues_and_re_verifies(self) -> None:
        import shutil
        import tempfile

        tmp = Path(tempfile.mkdtemp(prefix="preflight_fix_"))
        try:
            shutil.copytree(BROKEN_SITE, tmp / "site")
            site = tmp / "site"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(PREFLIGHT_SCRIPT),
                    "--repo",
                    str(site),
                    "--domain",
                    "example.com",
                    "--fix",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            # secret-scan is still a blocker (human must rotate/remove)
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertTrue(len(data.get("fixed_actions", [])) >= 5)

            checks = by_id(data)
            for fixed_id in (
                "robots-exists",
                "robots-sitemap-line",
                "sitemap-exists",
                "canonical",
                "noindex-accident",
                "lang-attr",
                "og-tags",
                "twitter-card",
                "favicon",
                "jsonld-valid",
                "security-headers",
                "hsts",
                "csp-present",
                "mixed-content",
                "www-canonical-host",
                "viewport",
            ):
                with self.subTest(fixed_id=fixed_id):
                    self.assertEqual(
                        checks[fixed_id]["status"],
                        "pass",
                        f"Expected {fixed_id} to pass after --fix, got {checks[fixed_id]}",
                    )

            # Non-auto-fixable secret-scan must still fail
            self.assertEqual(checks["secret-scan"]["status"], "fail")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_fix_requires_repo_and_domain_exit_2(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PREFLIGHT_SCRIPT), "--repo", str(GOOD_SITE), "--fix"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)


class TestPhase2Regressions(unittest.TestCase):
    def _make_site(self, files: dict[str, str]) -> Path:
        import tempfile

        tmp = Path(tempfile.mkdtemp(prefix="preflight_p2_"))
        for name, content in files.items():
            target = tmp / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        return tmp

    def test_p0_chinese_quoted_and_backslash_titles_with_fix(self) -> None:
        import shutil

        cases = [
            ("中文网站标题", "zh-CN"),
            ('Tom "Cat" Official', "en"),
            (r"C:\Users\Dev\Site", "en"),
        ]
        for title_val, expected_lang in cases:
            with self.subTest(title_val=title_val):
                site = self._make_site(
                    {
                        "index.html": (
                            f"<!DOCTYPE html><html><head><title>{title_val}</title></head>"
                            f"<body><h1>{title_val}</h1></body></html>"
                        )
                    }
                )
                try:
                    proc = subprocess.run(
                        [
                            sys.executable,
                            str(PREFLIGHT_SCRIPT),
                            "--repo",
                            str(site),
                            "--domain",
                            "example.com",
                            "--fix",
                            "--json",
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 2, proc.stderr)
                    data = json.loads(proc.stdout)
                    checks = by_id(data)
                    self.assertEqual(checks["og-tags"]["status"], "pass")
                    self.assertEqual(checks["jsonld-valid"]["status"], "pass")
                    insp = preflight.parse_html((site / "index.html").read_text(encoding="utf-8"))
                    self.assertEqual(insp.html_lang, expected_lang)
                    self.assertEqual(insp.get_meta_by_property("og:title")[0], title_val)
                finally:
                    shutil.rmtree(site, ignore_errors=True)

    def test_p1_robots_and_headers_merge_preserves_existing_rules(self) -> None:
        import shutil

        site = self._make_site(
            {
                "index.html": (
                    '<!DOCTYPE html><html lang="en"><head><title>Merge Test Site</title>'
                    "</head><body><h1>Hi</h1></body></html>"
                ),
                "robots.txt": "User-agent: *\nDisallow: /admin/\nDisallow: /private/\n",
                "_headers": (
                    "/api/*\n"
                    "  X-Robots-Tag: noindex\n"
                    "  Cache-Control: no-store\n\n"
                    "/assets/*\n"
                    "  Cache-Control: public, max-age=31536000, immutable\n"
                ),
            }
        )
        try:
            actions = preflight.auto_fix_repo(site, "example.com")
            self.assertTrue(len(actions) >= 2)

            robots_out = (site / "robots.txt").read_text(encoding="utf-8")
            self.assertIn("Disallow: /admin/", robots_out)
            self.assertIn("Disallow: /private/", robots_out)
            self.assertIn("Sitemap: https://example.com/sitemap.xml", robots_out)

            headers_out = (site / "_headers").read_text(encoding="utf-8")
            self.assertIn("/api/*", headers_out)
            self.assertIn("X-Robots-Tag: noindex", headers_out)
            self.assertIn("Cache-Control: no-store", headers_out)
            self.assertIn("/assets/*", headers_out)
            self.assertIn("Cache-Control: public, max-age=31536000, immutable", headers_out)
            self.assertIn("X-Content-Type-Options: nosniff", headers_out)
        finally:
            shutil.rmtree(site, ignore_errors=True)

    def test_p1_secret_scan_new_shapes_large_file_and_templates(self) -> None:
        import shutil

        secret_cases = [
            ("unquoted", "config.txt", "api_key=9f8e7d6c5b4a3210fedcba987654\n"),
            ("hyphenated", "config.json", '{"api-key": "9f8e7d6c5b4a3210fedcba987654"}\n'),
            ("json_camel", "config.json", '{"apiKey": "9f8e7d6c5b4a3210fedcba987654"}\n'),
            ("backtick", "app.js", "const api_key=`9f8e7d6c5b4a3210fedcba987654`;\n"),
            ("bare_secret", "app.js", 'const secret = "9f8e7d6c5b4a3210fedcba987654";\n'),
            ("bare_token", "app.js", 'const token = "9f8e7d6c5b4a3210fedcba987654";\n'),
            (
                "aws_secret",
                "creds.env",
                "aws_secret_access_key = k9LmNpQrStUvWxYz0123456789+/aBcDeFgHiJkL\n",
            ),
            (
                "bearer",
                "req.txt",
                "Authorization: Bearer 9f8e7d6c5b4a3210fedcba987654\n",
            ),
        ]
        for label, fname, content in secret_cases:
            with self.subTest(label=label):
                site = self._make_site(
                    {"index.html": "<html><body>ok</body></html>", fname: content}
                )
                try:
                    res = by_id(preflight.run_preflight(repo=site, domain="example.com"))[
                        "secret-scan"
                    ]
                    self.assertEqual(res["status"], "fail", f"{label} missed: {res}")
                finally:
                    shutil.rmtree(site, ignore_errors=True)

        # >1MB bundle containing a secret must not be skipped
        site_large = self._make_site(
            {
                "index.html": "<html><body>ok</body></html>",
                "bundle.js": ("// padding\n" * 110000)
                + 'const api_key = "9f8e7d6c5b4a3210fedcba987654";\n',
            }
        )
        try:
            res_large = by_id(preflight.run_preflight(repo=site_large, domain="example.com"))[
                "secret-scan"
            ]
            self.assertEqual(res_large["status"], "fail")
        finally:
            shutil.rmtree(site_large, ignore_errors=True)

        # Stripe publishable key must not false-positive
        site_pk = self._make_site(
            {
                "index.html": "<html><body>ok</body></html>",
                "app.js": 'const key = "pk_live_51AbCdEfGhIjKlMnOpQrStUvWxYz1234";\n',
            }
        )
        try:
            res_pk = by_id(preflight.run_preflight(repo=site_pk, domain="example.com"))[
                "secret-scan"
            ]
            self.assertEqual(res_pk["status"], "pass")
        finally:
            shutil.rmtree(site_pk, ignore_errors=True)

        # .env.template & .env.dist with placeholders exempted, but real Google key inside .env.example caught
        site_tpl = self._make_site(
            {
                "index.html": "<html><body>ok</body></html>",
                ".env.template": "API_KEY=your_api_key_placeholder\n",
                ".env.dist": "SECRET=changeme_local_only\n",
            }
        )
        try:
            res_tpl = by_id(preflight.run_preflight(repo=site_tpl, domain="example.com"))[
                "secret-scan"
            ]
            self.assertEqual(res_tpl["status"], "pass")
        finally:
            shutil.rmtree(site_tpl, ignore_errors=True)

        fake_google = "AIza" + "SyB1234567890abcdefghijklmnopqrstuv"
        site_tpl_leak = self._make_site(
            {
                "index.html": "<html><body>ok</body></html>",
                ".env.example": f"GOOGLE_API_KEY={fake_google}\n",
            }
        )
        try:
            res_tpl_leak = by_id(
                preflight.run_preflight(repo=site_tpl_leak, domain="example.com")
            )["secret-scan"]
            self.assertEqual(res_tpl_leak["status"], "fail")
            self.assertIn("Google API Key", res_tpl_leak["evidence"])
        finally:
            shutil.rmtree(site_tpl_leak, ignore_errors=True)

    def test_p2_symlink_guard_sitemap_exclusions_and_og_image_hint(self) -> None:
        import shutil
        import tempfile

        outside_dir = Path(tempfile.mkdtemp(prefix="preflight_outside_"))
        outside_file = outside_dir / "external.html"
        outside_file.write_text("<html><head></head><body>outside</body></html>", encoding="utf-8")

        site = self._make_site(
            {
                "404.html": "<html><head><title>404</title></head><body>Not found</body></html>",
                "admin.html": "<html><head><title>Admin</title></head><body>Admin</body></html>",
                "draft.html": '<html><head><meta name="robots" content="noindex"></head><body>Draft</body></html>',
                "about.html": "<html><head><title>About Us Page</title></head><body><h1>About</h1></body></html>",
            }
        )
        try:
            (site / "index.html").symlink_to(outside_file)
            actions = preflight.auto_fix_repo(site, "example.com")
            # Outside symlink target must remain untouched
            self.assertEqual(
                outside_file.read_text(encoding="utf-8"),
                "<html><head></head><body>outside</body></html>",
            )
            sitemap_text = (site / "sitemap.xml").read_text(encoding="utf-8")
            self.assertIn("https://example.com/about.html", sitemap_text)
            self.assertNotIn("404.html", sitemap_text)
            self.assertNotIn("admin.html", sitemap_text)
            self.assertNotIn("draft.html", sitemap_text)
            self.assertTrue(
                any("og:image placeholder" in a for a in actions),
                f"Expected og:image placeholder note in {actions}",
            )
            self.assertTrue(
                any("index.html: skipped (symlink" in a for a in actions),
                f"Expected index.html symlink skip note in {actions}",
            )
        finally:
            shutil.rmtree(site, ignore_errors=True)
            shutil.rmtree(outside_dir, ignore_errors=True)


class TestPhase3Regressions(unittest.TestCase):
    def _make_site(self, files: dict[str, str]) -> Path:
        import tempfile

        tmp = Path(tempfile.mkdtemp(prefix="preflight_p3_"))
        for name, content in files.items():
            target = tmp / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        return tmp

    def test_p1_code_references_not_flagged_while_unquoted_secret_caught(self) -> None:
        import shutil

        safe_refs = [
            "const api_key = process.env.API_KEY;\n",
            "const api_key = import.meta.env.VITE_API_KEY;\n",
            "const api_key = config.secretValue;\n",
            "const api_key = window.__ENV__.TOKEN;\n",
            "const api_key = getApiKeyFromVault();\n",
        ]
        for snippet in safe_refs:
            with self.subTest(snippet=snippet.strip()):
                site = self._make_site(
                    {"index.html": "<html><body>ok</body></html>", "app.js": snippet}
                )
                try:
                    res = by_id(preflight.run_preflight(repo=site, domain="example.com"))[
                        "secret-scan"
                    ]
                    self.assertEqual(res["status"], "pass", f"False positive on {snippet}: {res}")
                finally:
                    shutil.rmtree(site, ignore_errors=True)

        # Unquoted real secret must still fail
        site_real = self._make_site(
            {
                "index.html": "<html><body>ok</body></html>",
                "config.txt": "api_key=9f8e7d6c5b4a3210fedcba987654\n",
            }
        )
        try:
            res_real = by_id(preflight.run_preflight(repo=site_real, domain="example.com"))[
                "secret-scan"
            ]
            self.assertEqual(res_real["status"], "fail")
        finally:
            shutil.rmtree(site_real, ignore_errors=True)

    def test_p2_wrong_domain_sitemap_ja_lang_and_headers_blank_line(self) -> None:
        import shutil

        site = self._make_site(
            {
                "index.html": "<html><head><title>東京の天気</title></head><body><h1>こんにちは</h1></body></html>",
                "robots.txt": "User-agent: *\nAllow: /\nSitemap: https://old.example.org/sitemap.xml\n",
                "_headers": "/api/*\n  Cache-Control: no-store\n",
            }
        )
        try:
            pre = by_id(preflight.run_preflight(repo=site, domain="example.com"))
            self.assertEqual(pre["robots-sitemap-line"]["status"], "fail")

            actions = preflight.auto_fix_repo(site, "example.com")
            self.assertTrue(any("updated Sitemap" in a for a in actions))
            self.assertIn(
                "Sitemap: https://example.com/sitemap.xml",
                (site / "robots.txt").read_text(encoding="utf-8"),
            )

            insp = preflight.parse_html((site / "index.html").read_text(encoding="utf-8"))
            self.assertEqual(insp.html_lang, "ja")

            headers_out = (site / "_headers").read_text(encoding="utf-8")
            self.assertIn("\n\n/api/*", headers_out)
        finally:
            shutil.rmtree(site, ignore_errors=True)


class TestPhase4Regressions(unittest.TestCase):
    def test_p1_subdomain_skips_www_and_unreachable_www_passes(self) -> None:
        import urllib.error

        # Subdomain (game.naiwa.my.id) should skip www-canonical-host
        ctx_sub = preflight.PreflightContext(repo=None, url="https://game.naiwa.my.id", domain=None)
        res_sub = preflight.check_www_canonical_host(ctx_sub)
        self.assertEqual(res_sub.status, "skip")

        # Apex where www.<apex> is unreachable (connection error) and apex=200 should pass
        def fake_fetch(url: str, *, follow_redirects: bool = True, method: str = "GET", timeout: int = 10):
            if url == "https://naiwa.my.id/":
                return 200, {}, b"ok"
            raise urllib.error.URLError("Name or service not known")

        ctx_apex = preflight.PreflightContext(repo=None, url="https://naiwa.my.id", domain=None)
        with patch.object(preflight, "http_fetch", side_effect=fake_fetch):
            res_apex = preflight.check_www_canonical_host(ctx_apex)
        self.assertEqual(res_apex.status, "pass")

    def test_p2_live_page_weight_includes_same_origin_assets(self) -> None:
        html_doc = (
            b'<html><head><link rel="stylesheet" href="/app.css"></head>'
            b'<body><script src="/bundle.js"></script></body></html>'
        )

        def fake_fetch(url: str, *, follow_redirects: bool = True, method: str = "GET", timeout: int = 10):
            if url == "https://example.com/":
                return 200, {}, html_doc
            if url == "https://example.com/app.css" and method == "HEAD":
                return 200, {"content-length": "200000"}, b""
            if url == "https://example.com/bundle.js" and method == "HEAD":
                return 200, {"content-length": "2000000"}, b""
            return 404, {}, b""

        ctx = preflight.PreflightContext(repo=None, url="https://example.com", domain=None)
        with patch.object(preflight, "http_fetch", side_effect=fake_fetch):
            res = preflight.check_page_weight(ctx)
        self.assertEqual(res.status, "fail")
        self.assertIn("exceeds budget", res.evidence)

    def test_p2_secret_scan_fallback_and_concatenation(self) -> None:
        import shutil
        import tempfile

        cases = [
            ("or_fallback", 'const k = process.env.API_KEY || "9f8e7d6c5b4a3210fedcba987654";\n'),
            ("nullish_fallback", 'const k = env.TOKEN ?? "9f8e7d6c5b4a3210fedcba987654";\n'),
            ("concat", 'const api_key = "sk-" + "9f8e7d6c5b4a3210fedcba987654";\n'),
        ]
        for label, snippet in cases:
            with self.subTest(label=label):
                tmp = Path(tempfile.mkdtemp(prefix="preflight_p4_"))
                try:
                    (tmp / "index.html").write_text("<html><body>ok</body></html>", encoding="utf-8")
                    (tmp / "app.js").write_text(snippet, encoding="utf-8")
                    res = by_id(preflight.run_preflight(repo=tmp, domain="example.com"))[
                        "secret-scan"
                    ]
                    self.assertEqual(res["status"], "fail", f"{label} missed: {res}")
                finally:
                    shutil.rmtree(tmp, ignore_errors=True)


class TestPhase5Regressions(unittest.TestCase):
    def test_page_weight_head_br_405_chunked_and_modulepreload(self) -> None:
        html_doc = (
            b'<html><head><link rel="modulepreload" href="/mod.js">'
            b'<link rel="stylesheet" href="/app.css"></head>'
            b'<body><script src="/main.js"></script></body></html>'
        )

        # Case 1: br without CL on HEAD + 405 on HEAD -> GET fallback measures all 3 assets
        def fake_fetch_fallback(url: str, *, follow_redirects: bool = True, method: str = "GET", timeout: int = 10):
            if url == "https://example.com/":
                return 200, {}, html_doc
            if url.endswith("/mod.js") and method == "HEAD":
                return 200, {"content-encoding": "br"}, b""
            if url.endswith("/mod.js") and method == "GET":
                return 200, {}, b"x" * 2048
            if url.endswith("/app.css") and method == "HEAD":
                return 405, {}, b""
            if url.endswith("/app.css") and method == "GET":
                return 200, {}, b"y" * 4096
            if url.endswith("/main.js") and method == "HEAD":
                return 200, {"content-length": "10240"}, b""
            return 404, {}, b""

        ctx = preflight.PreflightContext(repo=None, url="https://example.com", domain=None)
        with patch.object(preflight, "http_fetch", side_effect=fake_fetch_fallback):
            res = preflight.check_page_weight(ctx)
        self.assertEqual(res.status, "pass")
        self.assertIn("3 asset(s) measured, 0 unmeasured", res.evidence)

        # Case 2: unmeasurable asset (e.g. GET returns 500) -> status unverified, not silent pass
        def fake_fetch_unmeasured(url: str, *, follow_redirects: bool = True, method: str = "GET", timeout: int = 10):
            if url == "https://example.com/":
                return 200, {}, html_doc
            if method == "HEAD":
                return 500, {}, b""
            return 500, {}, b""

        with patch.object(preflight, "http_fetch", side_effect=fake_fetch_unmeasured):
            res_u = preflight.check_page_weight(ctx)
        self.assertEqual(res_u.status, "unverified")
        self.assertIn("3 unmeasured", res_u.evidence)

    def test_slug_uuid_fallback_exempted_and_keyless_prefix_concat_caught(self) -> None:
        import shutil
        import tempfile

        safe_cases = [
            ("slug", 'const s = params.slug || "my-long-article-slug-2026";\n'),
            ("uuid", 'const id = req.id ?? "550e8400-e29b-41d4-a716-446655440000";\n'),
        ]
        for label, snippet in safe_cases:
            with self.subTest(label=label):
                tmp = Path(tempfile.mkdtemp(prefix="preflight_p5_safe_"))
                try:
                    (tmp / "index.html").write_text("<html><body>ok</body></html>", encoding="utf-8")
                    (tmp / "app.js").write_text(snippet, encoding="utf-8")
                    res = by_id(preflight.run_preflight(repo=tmp, domain="example.com"))[
                        "secret-scan"
                    ]
                    self.assertEqual(res["status"], "pass", f"False positive on {label}: {res}")
                finally:
                    shutil.rmtree(tmp, ignore_errors=True)

        bad_cases = [
            ("keyless_sk", 'const k = "sk-" + "9f8e7d6c5b4a3210fedcba987654";\n'),
            ("keyless_ghp", "const g = 'ghp_' + 'AbCdEf1234567890XyZ12345';\n"),
        ]
        for label, snippet in bad_cases:
            with self.subTest(label=label):
                tmp = Path(tempfile.mkdtemp(prefix="preflight_p5_bad_"))
                try:
                    (tmp / "index.html").write_text("<html><body>ok</body></html>", encoding="utf-8")
                    (tmp / "app.js").write_text(snippet, encoding="utf-8")
                    res = by_id(preflight.run_preflight(repo=tmp, domain="example.com"))[
                        "secret-scan"
                    ]
                    self.assertEqual(res["status"], "fail", f"Missed {label}: {res}")
                finally:
                    shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
