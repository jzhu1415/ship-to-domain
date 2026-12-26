import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import preflight as pf


class LiveChecks(unittest.TestCase):
    def test_timeout_and_failure_precedence(self):
        with patch.object(pf, "ALL_CHECKS", [pf.check_dns_resolves, pf.check_https_ok]), \
                patch.object(pf.socket, "getaddrinfo", side_effect=TimeoutError()), \
                patch.object(pf, "http_fetch") as fetch:
            fetch.return_value = (200, {}, b"")
            report = pf.run_preflight(url="https://launch.test")
            self.assertFalse(report["launch_ready"])
            self.assertEqual(report["verdict"], "incomplete")
            self.assertIn("INCOMPLETE", pf.format_table(report))
            fetch.return_value = (503, {}, b"")
            self.assertEqual(pf.run_preflight(url="https://launch.test")["verdict"], "blocked")

    def test_redirect_destinations(self):
        ctx = pf.PreflightContext(None, "https://launch.test", None)
        for location, http, www in [
            ("HTTPS://LAUNCH.TEST.:443/path?q=1#top", "pass", "pass"),
            ("//launch.test/path", "fail", "pass"),
            ("/relative", "fail", "fail"),
            ("https://www.launch.test/", "fail", "fail"),
            ("https://launch.test.other.test/", "fail", "fail"),
            ("https://other.test/?q=launch.test", "fail", "fail"),
            ("https://user@launch.test/", "fail", "fail"),
            ("https://launch.test:8443/", "fail", "fail"),
            ("https://launch.test:bad/", "fail", "fail"),
            ("https://launch.test:65536/", "fail", "fail"),
            ("https://[bad/", "fail", "fail"),
            ("https:///launch.test/", "fail", "fail"),
            ("https://launch.test/%zz", "fail", "fail"),
            ("http://launch.test/", "fail", "fail"),
            ("", "fail", "fail"),
        ]:
            redirect = (301, {"location": location}, b"")
            with self.subTest(location=location), patch.object(
                pf, "http_fetch", side_effect=[redirect, (200, {}, b""), redirect]
            ):
                self.assertEqual(pf.check_http_redirect(ctx).status, http)
                self.assertEqual(pf.check_www_canonical_host(ctx).status, www)

    def test_www_canonical_and_custom_port(self):
        ctx = pf.PreflightContext(None, "https://launch.test:8443", "www.launch.test")
        redirect = (308, {"location": "https://www.launch.test:8443/"}, b"")
        with patch.object(pf, "http_fetch", side_effect=[redirect, redirect, (200, {}, b"")]):
            self.assertEqual(pf.check_http_redirect(ctx).status, "pass")
            self.assertEqual(pf.check_www_canonical_host(ctx).status, "pass")

    def test_two_host_loop(self):
        ctx = pf.PreflightContext(None, "https://launch.test", None)
        with patch.object(pf, "http_fetch", side_effect=[
            (301, {"location": "https://www.launch.test/"}, b""),
            (301, {"location": "https://launch.test/"}, b""),
        ]):
            self.assertEqual(pf.check_www_canonical_host(ctx).status, "fail")

    def test_wrong_hop_alone_blocks(self):
        ok = (200, {}, b"")
        for location in ("https://launch.test.other.test/", "http://launch.test/",
                         "https://launch.test:99/", "https://www.launch.test/", ""):
            bad = (301, {"location": location}, b"")
            for check, replies in [
                (pf.check_http_redirect, [bad]),
                (pf.check_www_canonical_host, [ok, bad]),
                (pf.check_www_canonical_host, [bad, ok]),
            ]:
                with self.subTest(location=location, check=check.__name__), \
                        patch.object(pf, "ALL_CHECKS", [check]), \
                        patch.object(pf, "http_fetch", side_effect=replies):
                    result = pf.run_preflight(url="https://launch.test")
                    self.assertEqual(result["verdict"], "blocked")
                    self.assertFalse(result["launch_ready"])

    def test_optional_redirects(self):
        ok = (200, {}, b"")
        for alias in (ok, OSError(), (302, {"location": "https://launch.test/"}, b"")):
            with patch.object(pf, "ALL_CHECKS", [pf.check_http_redirect, pf.check_www_canonical_host]), \
                    patch.object(pf, "http_fetch", side_effect=[ok, ok, alias]):
                report = pf.run_preflight(url="https://launch.test")
                self.assertTrue(report["launch_ready"])
                self.assertEqual(report["summary"]["blockers_failed"], 0)
