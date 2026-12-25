"""dashboard.py 本地控制台测试（不触网、不读取真实凭据）。"""

import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import dashboard  # noqa: E402


class DashboardUnitTests(unittest.TestCase):
    def test_redact_hides_secrets(self):
        raw = 'sendkey=SCT1234567890ABCDEF https://sctapi.ftqq.com/SCT9999999.send'
        cleaned = dashboard.redact(raw)
        self.assertNotIn("SCT1234567890ABCDEF", cleaned)
        self.assertNotIn("SCT9999999", cleaned)
        self.assertIn("<redacted>", cleaned)

    def test_parse_json_line_takes_last_object(self):
        text = "阶段一\n{\"result\": \"ALREADY\", \"credit\": 100}\n"
        self.assertEqual(dashboard.parse_json_line(text)["result"], "ALREADY")
        self.assertIsNone(dashboard.parse_json_line("没有 JSON"))

    def test_read_logs_parses_timestamped_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "signin.log"
            path.write_text(
                '[2026-12-25 00:05:01] {"result": "ALREADY", "credits_gained": 0}\n'
                '[2026-12-25 10:05:02] {"result": "CLAIMED", "credits_gained": 100}\n'
                "not a log line\n",
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"WORKBUDDY_SIGNIN_LOG": str(path)}):
                entries = dashboard.read_logs("workbuddy", 10)
            self.assertEqual(len(entries), 2)
            self.assertEqual(entries[0]["data"]["result"], "CLAIMED")
            self.assertEqual(entries[0]["time"], "2026-12-25 10:05:02")

    def test_env_write_is_masked_and_whitelisted(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            with mock.patch.object(dashboard, "ENV_FILE", env_path):
                dashboard.write_env({"WORKBUDDY_SERVERCHAN_SENDKEY": "SCT1234567890ABCDEF"})
                state = dashboard.read_env()
                self.assertTrue(state["WORKBUDDY_SERVERCHAN_SENDKEY"]["set"])
                self.assertNotIn("SCT1234567890ABCDEF", state["WORKBUDDY_SERVERCHAN_SENDKEY"]["masked"])
                self.assertEqual(env_path.stat().st_mode & 0o777, 0o600)
                with self.assertRaises(ValueError):
                    dashboard.write_env({"WORKBUDDY_AUTH_FILE": "/etc/passwd"})
                dashboard.write_env({"WORKBUDDY_SERVERCHAN_SENDKEY": ""})
                self.assertFalse(dashboard.read_env()["WORKBUDDY_SERVERCHAN_SENDKEY"]["set"])

    def test_run_cli_rejects_invalid_commands(self):
        with self.assertRaises(ValueError):
            dashboard.run_cli("workbuddy", "rm -rf /")
        with self.assertRaises(ValueError):
            dashboard.run_cli("qoder", "auto --international")
        with self.assertRaises(ValueError):
            dashboard.run_cli("workbuddy", "use", account="../etc")
        with self.assertRaises(ValueError):
            dashboard.run_cli("workbuddy", "bind", account="current")
        with self.assertRaises(ValueError):
            dashboard.run_cli("workbuddy", "bind", account=".hidden")
        # 中文账号名与上游 signin.py 一致，应当放行（mock 避免触碰真实账号清单）
        fake = mock.Mock(returncode=0, stdout='{"result": "ACTIVE"}', stderr="")
        with mock.patch.object(dashboard.subprocess, "run", return_value=fake) as patched:
            out = dashboard.run_cli("workbuddy", "use", account="工作号")
            self.assertEqual(out["exit_code"], 0)
            self.assertIn("工作号", patched.call_args.args[0])

    def test_run_cli_doctor_is_offline(self):
        out = dashboard.run_cli("workbuddy", "doctor", timeout=30)
        self.assertIn("exit_code", out)
        self.assertIsInstance(out.get("result"), dict)

    def test_switch_prepare_moves_credential_to_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            cred = Path(tmp) / "workbuddy-desktop.info"
            cred.write_text("encrypted-placeholder", encoding="utf-8")
            with mock.patch.object(dashboard, "_client_running", return_value=False), \
                 mock.patch.object(dashboard, "_open_client", return_value=True), \
                 mock.patch("signin.find_auth_file", return_value=(str(cred), [str(cred)])):
                out = dashboard.switch_prepare(reopen=True)
            self.assertTrue(out["ok"])
            self.assertFalse(cred.exists(), "原凭据应已移走")
            backup = Path(out["backup"])
            self.assertTrue(backup.exists(), "备份文件应保留")
            self.assertEqual(backup.read_text(encoding="utf-8"), "encrypted-placeholder")
            self.assertIn("绑定当前登录", out["report"])

    def test_switch_prepare_refuses_when_client_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            cred = Path(tmp) / "workbuddy-desktop.info"
            cred.write_text("encrypted-placeholder", encoding="utf-8")
            with mock.patch.object(dashboard, "_client_running", return_value=True), \
                 mock.patch.object(dashboard, "_quit_client", return_value=False), \
                 mock.patch("signin.find_auth_file", return_value=(str(cred), [str(cred)])):
                with self.assertRaises(RuntimeError):
                    dashboard.switch_prepare()
            self.assertTrue(cred.exists(), "客户端未退出时不得移动凭据")


class DashboardHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = dashboard.ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        hdrs = dict(headers or {})
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        conn.close()
        return resp.status, raw

    def test_static_page(self):
        status, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("WorkBuddy 签到控制台", body)
        status, body = self.request("GET", "/app.js")
        self.assertEqual(status, 200)
        self.assertIn("api/overview", body)

    def test_overview_and_logs(self):
        status, body = self.request("GET", "/api/overview")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertIn("accounts", data)
        self.assertIn("schedule", data)
        status, body = self.request("GET", "/api/logs?limit=10")
        self.assertEqual(status, 200)
        self.assertIn("entries", json.loads(body))

    def test_csrf_and_whitelist(self):
        status, _ = self.request("POST", "/api/run", {"target": "workbuddy", "action": "doctor"})
        self.assertEqual(status, 403)
        status, body = self.request(
            "POST", "/api/run", {"target": "workbuddy", "action": "evil"},
            {"X-Dashboard-Request": "1"},
        )
        self.assertEqual(status, 400)
        status, body = self.request(
            "POST", "/api/config", {"updates": {"WORKBUDDY_AUTH_FILE": "/tmp/x"}},
            {"X-Dashboard-Request": "1"},
        )
        self.assertEqual(status, 400)
        status, body = self.request(
            "POST", "/api/run", {"target": "workbuddy", "action": "doctor"},
            {"X-Dashboard-Request": "1", "Origin": "https://evil.example"},
        )
        self.assertEqual(status, 403)

    def test_unknown_api_returns_404(self):
        status, _ = self.request("GET", "/api/nope")
        self.assertEqual(status, 404)

    def test_remote_mode_requires_token(self):
        token = "test-token-at-least-16-chars"
        with mock.patch.object(dashboard, "AUTH_TOKEN", token):
            status, _ = self.request("GET", "/api/overview")
            self.assertEqual(status, 401)
            status, _ = self.request("GET", "/api/overview", headers={"X-Dashboard-Token": "wrong"})
            self.assertEqual(status, 401)
            status, body = self.request("GET", "/api/overview", headers={"X-Dashboard-Token": token})
            self.assertEqual(status, 200)
            self.assertIn("accounts", json.loads(body))
            origin = "http://127.0.0.1:%d" % self.port
            status, _ = self.request(
                "POST", "/api/run", {"target": "workbuddy", "action": "doctor"},
                {"X-Dashboard-Request": "1", "X-Dashboard-Token": token, "Origin": origin},
            )
            self.assertEqual(status, 202)
            status, _ = self.request(
                "POST", "/api/run", {"target": "workbuddy", "action": "doctor"},
                {"X-Dashboard-Request": "1", "X-Dashboard-Token": token,
                 "Origin": "https://evil.example"},
            )
            self.assertEqual(status, 403)
        # 静态页面在未认证时仍可加载（前端负责展示登录框）
        status, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("auth-overlay", body)


if __name__ == "__main__":
    unittest.main()
