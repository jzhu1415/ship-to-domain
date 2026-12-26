"""Tests for the zero-dependency read-only MCP stdio server."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import mcp_server  # noqa: E402
import preflight  # noqa: E402


def _tree_digest(root: Path) -> dict[str, str]:
    return {
        p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


class TestMCPStdioIntegration(unittest.TestCase):
    def test_stdio_handshake_list_and_read_only_calls(self) -> None:
        good_dir = REPO_ROOT / "examples" / "good-site"
        broken_dir = REPO_ROOT / "examples" / "broken-site"
        before_broken = _tree_digest(broken_dir)

        requests = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1.0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "preflight_list_checks", "arguments": {}},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "preflight_check",
                    "arguments": {"repo": str(good_dir), "domain": "example.com"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "preflight_check",
                    "arguments": {"repo": str(broken_dir), "domain": "example.com"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "preflight_check",
                    "arguments": {"repo": str(broken_dir), "domain": "example.com", "fix": True},
                },
            },
        ]
        stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n{bad json\n"
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "mcp_server.py")],
            input=stdin_payload,
            text=True,
            capture_output=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")

        lines = [json.loads(line) for line in proc.stdout.strip().splitlines()]
        by_id = {m["id"]: m for m in lines if m.get("id") is not None}

        # initialize
        self.assertEqual(by_id[1]["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(by_id[1]["result"]["serverInfo"]["name"], "ship-to-domain-mcp")

        # ping
        self.assertEqual(by_id[2]["result"], {})

        # tools/list read-only annotations
        tools = by_id[3]["result"]["tools"]
        names = {t["name"] for t in tools}
        self.assertEqual(names, {"preflight_list_checks", "preflight_check", "preflight_render_report"})
        for tool in tools:
            ann = tool["annotations"]
            self.assertTrue(ann["readOnlyHint"])
            self.assertFalse(ann["destructiveHint"])
            self.assertTrue(ann["idempotentHint"])
            self.assertNotIn("fix", tool["inputSchema"]["properties"])

        # list checks
        cat = by_id[4]["result"]["structuredContent"]
        self.assertEqual(cat["total"], 28)

        # good-site ready
        good = by_id[5]["result"]["structuredContent"]
        self.assertTrue(good["launch_ready"])
        self.assertEqual(good["verdict"], "ready")
        self.assertEqual(good["summary"]["pass"], 24)
        self.assertEqual(good["summary"]["fail"], 0)

        # broken-site blocked & untouched
        broken = by_id[6]["result"]["structuredContent"]
        self.assertFalse(broken["launch_ready"])
        self.assertEqual(broken["verdict"], "blocked")
        self.assertEqual(before_broken, _tree_digest(broken_dir))

        # mutating fix arg rejected
        self.assertTrue(by_id[7]["result"]["isError"])
        self.assertIn("fix", by_id[7]["result"]["content"][0]["text"])

        # parse error returned for malformed JSON
        parse_errs = [m for m in lines if m.get("id") is None]
        self.assertEqual(len(parse_errs), 1)
        self.assertEqual(parse_errs[0]["error"]["code"], -32700)


class TestMCPPolicyAndTools(unittest.TestCase):
    def test_list_checks_filters(self) -> None:
        cfg = mcp_server.ServerConfig()
        resp = mcp_server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "preflight_list_checks",
                    "arguments": {"category": "E", "severity": "blocker"},
                },
            },
            cfg,
        )
        assert resp is not None
        items = resp["result"]["structuredContent"]["checks"]
        self.assertEqual([i["id"] for i in items], ["secret-scan"])

    def test_allow_root_blocks_escape_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "allowed"
            outside = Path(tmp) / "outside"
            root.mkdir()
            outside.mkdir()
            link = root / "escape"
            link.symlink_to(outside)

            cfg = mcp_server.ServerConfig(allow_root=root)
            for bad_path in (str(outside), str(root / ".." / "outside"), str(link)):
                resp = mcp_server.handle_request(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "preflight_check", "arguments": {"repo": bad_path}},
                    },
                    cfg,
                )
                assert resp is not None
                self.assertTrue(resp["result"]["isError"], bad_path)
                self.assertIn("outside allowed root", resp["result"]["content"][0]["text"])

    def test_live_only_mode_disables_repo(self) -> None:
        cfg = mcp_server.ServerConfig(live_only=True)
        list_resp = mcp_server.handle_request(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, cfg
        )
        assert list_resp is not None
        check_tool = next(t for t in list_resp["result"]["tools"] if t["name"] == "preflight_check")
        self.assertNotIn("repo", check_tool["inputSchema"]["properties"])

        call_resp = mcp_server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "preflight_check", "arguments": {"repo": str(REPO_ROOT)}},
            },
            cfg,
        )
        assert call_resp is not None
        self.assertTrue(call_resp["result"]["isError"])

    def test_block_private_and_non_http_schemes(self) -> None:
        cfg = mcp_server.ServerConfig(block_private=True)
        for bad_url in (
            "file:///etc/passwd",
            "http://127.0.0.1:8080/",
            "http://localhost/",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
        ):
            resp = mcp_server.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "preflight_check", "arguments": {"url": bad_url}},
                },
                cfg,
            )
            assert resp is not None
            self.assertTrue(resp["result"]["isError"], bad_url)

    def test_render_report_html_escapes_xss_and_markdown(self) -> None:
        cfg = mcp_server.ServerConfig()
        xss = '<script>alert("xss")</script>'
        sample_report = {
            "domain": xss,
            "verdict": "blocked",
            "launch_ready": False,
            "summary": {"total": 1, "pass": 0, "fail": 1, "blockers_failed": 1, "unverified": 0, "skip": 0},
            "checks": [
                {
                    "id": "secret-scan",
                    "category": "E",
                    "severity": "blocker",
                    "status": "fail",
                    "auto_fixable": False,
                    "evidence": f"Found {xss}",
                    "fix_hint": f"Remove {xss}",
                }
            ],
        }
        html_resp = mcp_server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "preflight_render_report",
                    "arguments": {"report": sample_report, "format": "html", "title": xss},
                },
            },
            cfg,
        )
        assert html_resp is not None
        self.assertFalse(html_resp["result"]["isError"])
        rendered = html_resp["result"]["structuredContent"]["content"]
        self.assertNotIn("<script>alert(", rendered)
        self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", rendered)

        md_resp = mcp_server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "preflight_render_report",
                    "arguments": {"report": sample_report, "format": "markdown"},
                },
            },
            cfg,
        )
        assert md_resp is not None
        self.assertIn("**Verdict**: BLOCKED", md_resp["result"]["structuredContent"]["content"])

    def test_unknown_method_and_tool_errors(self) -> None:
        cfg = mcp_server.ServerConfig()
        m_resp = mcp_server.handle_request(
            {"jsonrpc": "2.0", "id": 1, "method": "no/such"}, cfg
        )
        assert m_resp is not None
        self.assertEqual(m_resp["error"]["code"], -32601)

        t_resp = mcp_server.handle_request(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "auto_fix"}}, cfg
        )
        assert t_resp is not None
        self.assertEqual(t_resp["error"]["code"], -32602)

    def test_live_url_delegates_to_untouched_preflight(self) -> None:
        cfg = mcp_server.ServerConfig()
        fake = {
            "domain": "example.com",
            "repo": None,
            "site_dir": None,
            "url": "https://example.com",
            "launch_ready": False,
            "verdict": "incomplete",
            "summary": {"total": 28, "pass": 20, "fail": 0, "unverified": 1, "skip": 7, "blockers_failed": 0, "warns_failed": 0, "infos_failed": 0},
            "checks": [],
        }
        with mock.patch.object(preflight, "run_preflight", return_value=fake) as spy:
            resp = mcp_server.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "preflight_check", "arguments": {"url": "https://example.com"}},
                },
                cfg,
            )
        assert resp is not None
        spy.assert_called_once_with(repo=None, url="https://example.com", domain=None)
        self.assertEqual(resp["result"]["structuredContent"]["verdict"], "incomplete")


if __name__ == "__main__":
    unittest.main()
