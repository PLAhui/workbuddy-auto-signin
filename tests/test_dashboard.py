"""dashboard.py 本地控制台测试（不触网、不读取真实凭据）。"""

import http.client
import json
import os
import plistlib
from datetime import datetime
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

    def test_resolve_auth_token_defaults_and_no_token(self):
        import argparse
        parser = argparse.ArgumentParser()
        self.assertEqual(dashboard._resolve_auth_token("127.0.0.1", None, False, parser), (None, False))
        token, generated = dashboard._resolve_auth_token("0.0.0.0", None, False, parser)
        self.assertTrue(generated)
        self.assertGreaterEqual(len(token), 16)
        self.assertEqual(dashboard._resolve_auth_token("0.0.0.0", None, True, parser), (None, False))
        self.assertEqual(dashboard._resolve_auth_token("0.0.0.0", "custom-token-123456", False, parser),
                         ("custom-token-123456", False))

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

    def test_step_actions_are_whitelisted(self):
        expected = {"step-checkin", "step-travel-depart", "step-travel-gift",
                    "step-tasks", "step-makeup-redeem", "step-lottery"}
        self.assertTrue(expected.issubset(set(dashboard.WORKBUDDY_ACTIONS)))
        fake = mock.Mock(returncode=0, stdout='{"result": "GROWTH", "step": "tasks"}', stderr="")
        with mock.patch.object(dashboard.subprocess, "run", return_value=fake) as patched:
            out = dashboard.run_cli("workbuddy", "step-tasks", account="Horizon")
            self.assertEqual(out["exit_code"], 0)
            self.assertIn("--account", patched.call_args.args[0])
            self.assertIn("Horizon", patched.call_args.args[0])

    def test_run_cli_doctor_is_offline(self):
        out = dashboard.run_cli("workbuddy", "doctor", timeout=30)
        self.assertIn("exit_code", out)
        self.assertIsInstance(out.get("result"), dict)

    def test_bind_upload_validates_payload_and_cleans_temp_file(self):
        good = json.dumps({
            "auth": {"accessToken": {"$wbEncrypted": 1, "envelope": "SECRET-ENVELOPE"}},
            "account": {"uid": "722fe19f-4a2d-4f12-9fb6-de8af562af94"},
        }, ensure_ascii=False)
        with tempfile.TemporaryDirectory() as tmp:
            seen = {}

            def fake_run_cli(target, action, account=None, force=False, timeout=600, env=None, source=None):
                seen.update(target=target, action=action, account=account, force=force, timeout=timeout)
                seen["source"] = source
                if source:
                    seen["exists"] = os.path.isfile(source)
                    seen["mode"] = os.stat(source).st_mode & 0o777
                    seen["content"] = Path(source).read_text(encoding="utf-8")
                return {"exit_code": 0, "stdout": "", "stderr": "",
                        "result": {"result": "BOUND", "account": account,
                                   "report": "已绑定账号「工作号」（uid 722fe19f），当前共 2 个账号"}}

            with mock.patch.object(dashboard, "ROOT", Path(tmp)), \
                 mock.patch.object(dashboard, "run_cli", side_effect=fake_run_cli):
                res = dashboard.bind_upload("工作号", good, force=True)
                self.assertTrue(res["ok"])
                self.assertEqual(res["account"], "工作号")
                self.assertIn("已绑定账号", res["report"])
                self.assertEqual(seen["target"], "workbuddy")
                self.assertEqual(seen["action"], "bind")
                self.assertEqual(seen["account"], "工作号")
                self.assertTrue(seen["force"])
                self.assertTrue(seen["exists"])
                self.assertEqual(seen["mode"], 0o600)
                self.assertEqual(seen["content"], good)
                self.assertFalse(os.path.exists(seen["source"]))
                # 上传后临时文件不得残留在 accounts 目录
                leftovers = [p.name for p in (Path(tmp) / "accounts").iterdir()]
                self.assertEqual(leftovers, [])
                self.assertNotIn("SECRET-ENVELOPE", json.dumps(res, ensure_ascii=False))

            with mock.patch.object(dashboard, "ROOT", Path(tmp)):
                for bad_name in ("current", "client", "../etc", "a" * 33, ".hidden"):
                    with self.assertRaises(ValueError):
                        dashboard.bind_upload(bad_name, good)
                for bad_content in (None, "", "   ", "not json", "[]",
                                    json.dumps({"auth": {}, "account": {"uid": "u"}}),
                                    json.dumps({"auth": {"accessToken": "t"}, "account": {}}),
                                    json.dumps({"auth": {"accessToken": "t"}, "account": {"uid": "u"}, "pad": "x" * (100 * 1024)})):
                    with self.assertRaises(ValueError):
                        dashboard.bind_upload("工作号", bad_content)
                with self.assertRaises(ValueError) as ctx:
                    dashboard.bind_upload("工作号", "SECRET-ENVELOPE not json")
                self.assertNotIn("SECRET-ENVELOPE", str(ctx.exception))

    def test_bind_upload_without_name_lets_cli_identify_account(self):
        good = json.dumps({"auth": {"accessToken": "SECRET-TOKEN-XYZ"},
                           "account": {"uid": "u1", "nickname": "毛豆"}}, ensure_ascii=False)
        seen = {}

        def fake_run_cli(target, action, account=None, force=False, timeout=600, env=None, source=None):
            seen.update(action=action, account=account, force=force)
            seen["source"] = source
            return {"exit_code": 0, "stdout": "", "stderr": "",
                    "result": {"result": "BOUND", "account": "毛豆", "updated": True,
                               "report": "已更新账号「毛豆」的凭据（uid u1），当前共 1 个账号"}}

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(dashboard, "ROOT", Path(tmp)), \
                 mock.patch.object(dashboard, "run_cli", side_effect=fake_run_cli):
                for empty in (None, ""):
                    res = dashboard.bind_upload(empty, good)
                    self.assertTrue(res["ok"])
                    self.assertEqual(res["account"], "毛豆")
                    self.assertIn("已更新账号「毛豆」", res["report"])
                    self.assertIsNone(seen["account"])
                    self.assertEqual(seen["action"], "bind")
                    self.assertFalse(seen["force"])
                    self.assertFalse(os.path.exists(seen["source"]))
                    self.assertNotIn("SECRET-TOKEN-XYZ", json.dumps(res, ensure_ascii=False))
                leftovers = [p.name for p in (Path(tmp) / "accounts").iterdir()]
                self.assertEqual(leftovers, [])

    def test_bind_upload_reports_cli_failure_without_leaking_content(self):
        good = json.dumps({"auth": {"accessToken": "SECRET-TOKEN-XYZ"}, "account": {"uid": "u1"}})
        failure = {"exit_code": 1, "stdout": "", "stderr": "",
                   "result": {"result": "ERROR", "report": "该登录账号已绑定为「Horizon」；如需重复绑定请加 --force"}}
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(dashboard, "ROOT", Path(tmp)), \
                 mock.patch.object(dashboard, "run_cli", return_value=failure):
                res = dashboard.bind_upload("Horizon", good)
        self.assertFalse(res["ok"])
        self.assertIn("已绑定为「Horizon」", res["report"])
        self.assertNotIn("SECRET-TOKEN-XYZ", json.dumps(res, ensure_ascii=False))

    def test_run_cli_source_only_for_bind(self):
        with self.assertRaises(ValueError):
            dashboard.run_cli("workbuddy", "use", account="工作号", source="/tmp/x.info")
        with self.assertRaises(ValueError):
            dashboard.run_cli("workbuddy", "bind", account="工作号", source="/nonexistent/x.info")
        fake = mock.Mock(returncode=0, stdout='{"result": "BOUND"}', stderr="")
        with tempfile.TemporaryDirectory() as tmp:
            cred = Path(tmp) / "workbuddy-desktop.info"
            cred.write_text("{}", encoding="utf-8")
            with mock.patch.object(dashboard.subprocess, "run", return_value=fake) as patched:
                out = dashboard.run_cli("workbuddy", "bind", account="工作号", source=str(cred))
                argv = patched.call_args.args[0]
            with mock.patch.object(dashboard.subprocess, "run", return_value=fake) as patched:
                dashboard.run_cli("workbuddy", "bind", source=str(cred))
                auto_argv = patched.call_args.args[0]
        self.assertEqual(out["exit_code"], 0)
        self.assertIn("--from", argv)
        self.assertEqual(argv[argv.index("--from") + 1], str(cred))
        self.assertIn("工作号", argv)
        with self.assertRaises(ValueError):
            dashboard.run_cli("workbuddy", "bind")
        self.assertIn("--from", auto_argv)
        self.assertNotIn("工作号", auto_argv)
        self.assertEqual(auto_argv[2:4], ["bind", "--from"])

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

    def test_schedule_time_validation(self):
        for body in ({"action": "set-time", "hour": 24},
                     {"action": "set-time", "minute": -1},
                     {"action": "set-time", "interval_hours": 0},
                     {"action": "bad"}):
            with self.assertRaises(ValueError):
                dashboard.schedule_manage(body)
        with mock.patch.object(dashboard.sys, "platform", "linux"):
            with self.assertRaises(ValueError):
                dashboard.schedule_manage({"action": "disable"})

    def test_schedule_manage_macos_enable_and_disable(self):
        with tempfile.TemporaryDirectory() as tmp:
            plist = Path(tmp) / "workbuddy-auto-signin.plist"
            cfg = {"Label": "workbuddy-auto-signin",
                   "ProgramArguments": ["/usr/bin/python3", "/old/signin.py", "auto"],
                   "WorkingDirectory": "/old",
                   "StartCalendarInterval": [{"Hour": 0, "Minute": 5}],
                   "StartInterval": 14400}
            with mock.patch.object(dashboard.sys, "platform", "darwin"), \
                 mock.patch.object(dashboard, "_mac_schedule_plist", return_value=plist), \
                 mock.patch.object(dashboard, "_template_schedule", return_value=cfg), \
                 mock.patch.object(dashboard, "_mac_bootout") as bootout, \
                 mock.patch.object(dashboard, "_mac_bootstrap") as bootstrap, \
                 mock.patch.object(dashboard, "schedule_status", return_value={"tasks": [], "config": {}}):
                out = dashboard.schedule_manage({"action": "set-time", "hour": 7, "minute": 30,
                                                 "interval_hours": 6})
                self.assertTrue(out["ok"])
                with plist.open("rb") as fh:
                    written = plistlib.load(fh)
                self.assertEqual(written["StartCalendarInterval"][0]["Hour"], 7)
                self.assertEqual(written["StartCalendarInterval"][0]["Minute"], 30)
                self.assertEqual(written["StartInterval"], 21600)
                self.assertTrue(bootstrap.called)
                dashboard.schedule_manage({"action": "disable"})
                self.assertFalse(plist.exists())
                self.assertGreaterEqual(bootout.call_count, 2)

    def test_today_view_includes_profile(self):
        with mock.patch.object(dashboard, "run_cli", return_value={"result": {
            "active": "Horizon", "accounts": [{
                "name": "Horizon", "nickname": "真实昵称",
                "avatar_url": "https://cdn.example.test/a.png"}]}}), \
             mock.patch.object(dashboard, "read_logs", return_value=[]), \
             mock.patch.object(dashboard, "read_history", return_value=[]), \
             mock.patch.object(dashboard, "schedule_status", return_value={
                 "tasks": [], "config": {}, "next_run": None, "next_run_label": None}):
            view = dashboard.today_view()
        row = view["accounts"][0]
        self.assertEqual(row["nickname"], "真实昵称")
        self.assertEqual(row["avatar_url"], "https://cdn.example.test/a.png")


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

    def test_build_steps_structured_and_legacy(self):
        structured = dashboard._build_steps({
            "result": "CLAIMED", "credit": 100,
            "growth_steps": [
                {"key": "travel_depart", "title": "派 Buddy 出行", "status": "done", "detail": "去咖啡馆", "credits": 0},
                {"key": "travel_gift", "title": "成长中心 · 旅行礼物", "status": "done", "detail": "+8 积分", "credits": 8},
                {"key": "tasks", "title": "多端任务", "status": "done", "detail": "已同步", "credits": 0},
                {"key": "makeup_redeem", "title": "断登补签", "status": "idle", "detail": "连签无断点", "credits": 0},
                {"key": "lottery", "title": "开盲盒", "status": "done", "detail": "已查余额", "credits": 0},
            ],
        })
        self.assertEqual(len(structured), 6)
        self.assertEqual((structured[0]["status"], structured[0]["credits"]), ("done", 100))
        self.assertEqual(structured[2]["credits"], 8)
        legacy = dashboard._build_steps({
            "result": "ALREADY", "growth": "领旅行礼物 +8 积分；派 Buddy 去咖啡馆（2 小时后回）",
        })
        self.assertEqual(len(legacy), 6)
        self.assertEqual(legacy[0]["detail"], "今日已签，未重复领取")
        self.assertEqual(legacy[2]["credits"], 8)

    def test_today_api(self):
        status, body = self.request("GET", "/api/today")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertIn("accounts", data)
        self.assertIn("next_run_label", data)
        for row in data["accounts"]:
            self.assertEqual(len(row["steps"]), 6)
            self.assertEqual(row["total"], 6)

    def test_today_view_attributes_each_account_from_all_report(self):
        today = datetime.now().strftime("%Y-%m-%d")
        rich = ("共 2 个账号 → [work] 今日已签过（今日 +100，连续 48 天）；"
                "领旅行礼物 +5 积分；[home] 今日已签过（今日 +100，连续 31 天）")
        idle = ("共 2 个账号 → [work] 今日已签过（今日 +100，连续 48 天）；"
                "[home] 今日已签过（今日 +100，连续 31 天）")
        logs = [
            {"time": f"{today} 23:25:07", "source": "workbuddy",
             "data": {"result": "ALL", "report": rich}},
            {"time": f"{today} 23:25:55", "source": "workbuddy",
             "data": {"result": "ALL", "report": idle}},
        ]
        with mock.patch.object(dashboard, "run_cli", return_value={"result": {
            "accounts": [{"name": "home"}, {"name": "work"}], "active": "home"}}), \
             mock.patch.object(dashboard, "read_logs", return_value=logs), \
             mock.patch.object(dashboard, "read_history", return_value=[]), \
             mock.patch.object(dashboard, "schedule_status", return_value={
                 "tasks": [], "next_run": None, "next_run_label": "未检测到定时任务"}):
            view = dashboard.today_view()
        by_name = {a["name"]: a for a in view["accounts"]}
        self.assertEqual(by_name["work"]["result"], "ALREADY")
        self.assertEqual(by_name["home"]["result"], "ALREADY")
        self.assertEqual(by_name["work"]["steps"][0]["detail"], "今日已签过（今日 +100，连续 48 天）")
        self.assertEqual(by_name["work"]["steps"][2]["credits"], 5)
        self.assertEqual(by_name["home"]["steps"][2]["status"], "idle")
        self.assertGreaterEqual(by_name["work"]["done"], 2)
        self.assertEqual(by_name["home"]["done"], 1)

    def test_today_view_parses_growth_from_history_report(self):
        today = datetime.now().strftime("%Y-%m-%d")
        history = [{
            "time": f"{today} 19:23:47", "target": "workbuddy", "action": "auto",
            "account": None, "result": "ALREADY",
            "report": ("今日已签过（今日 +100，连续 38 天）；领旅行礼物 +5 积分；"
                       "今日旅行名额已用完；补登 2026-12-12（剩 0 张卡）；"
                       "连登兑换「进阶」（+50 积分）；开盲盒获得：10 积分"),
        }]
        with mock.patch.object(dashboard, "run_cli", return_value={"result": {
            "accounts": [{"name": "Horizon"}], "active": "Horizon"}}), \
             mock.patch.object(dashboard, "read_logs", return_value=[]), \
             mock.patch.object(dashboard, "read_history", return_value=history), \
             mock.patch.object(dashboard, "schedule_status", return_value={
                 "tasks": [], "next_run": None, "next_run_label": "未检测到定时任务"}):
            view = dashboard.today_view()
        row = view["accounts"][0]
        status = {s["key"]: s["status"] for s in row["steps"]}
        self.assertEqual(status["checkin"], "done")
        self.assertEqual(status["travel_depart"], "done")
        self.assertEqual(status["travel_gift"], "done")
        self.assertEqual(status["makeup_redeem"], "done")
        self.assertEqual(status["lottery"], "done")
        self.assertEqual(row["steps"][2]["credits"], 5)

    def test_today_view_merges_step_runs_into_today_steps(self):
        today = datetime.now().strftime("%Y-%m-%d")
        logs = [{
            "time": f"{today} 00:31:20", "source": "workbuddy",
            "data": {"result": "ALL", "report": (
                "共 2 个账号 → [Horizon] 今日已签过（今日 +100，连续 39 天）；"
                "[Horizon01] 今日已签过（今日 +100，连续 49 天）；领旅行礼物 +10 积分")},
        }]
        history = [
            {"time": f"{today} 00:31:58", "target": "workbuddy",
             "action": "step-travel-depart", "account": "Horizon",
             "result": "GROWTH", "report": "Buddy 旅行中（演播厅，约 3 小时后回）"},
            {"time": f"{today} 00:32:06", "target": "workbuddy",
             "action": "step-travel-depart", "account": "Horizon01",
             "result": "ERROR", "report": "派 Buddy 出行失败：名额不足"},
        ]
        with mock.patch.object(dashboard, "run_cli", return_value={"result": {
            "accounts": [{"name": "Horizon"}, {"name": "Horizon01"}], "active": "Horizon"}}), \
             mock.patch.object(dashboard, "read_logs", return_value=logs), \
             mock.patch.object(dashboard, "read_history", return_value=history), \
             mock.patch.object(dashboard, "schedule_status", return_value={
                 "tasks": [], "next_run": None, "next_run_label": "未检测到定时任务"}):
            view = dashboard.today_view()
        by_name = {a["name"]: a for a in view["accounts"]}
        h_steps = {s["key"]: s for s in by_name["Horizon"]["steps"]}
        self.assertEqual(h_steps["checkin"]["status"], "done")
        self.assertEqual(h_steps["travel_depart"]["status"], "done")
        self.assertIn("Buddy 旅行中", h_steps["travel_depart"]["detail"])
        self.assertEqual(by_name["Horizon"]["done"], 2)
        h1_steps = {s["key"]: s for s in by_name["Horizon01"]["steps"]}
        self.assertEqual(h1_steps["checkin"]["status"], "done")
        self.assertEqual(h1_steps["travel_depart"]["status"], "failed")
        self.assertEqual(h1_steps["travel_gift"]["status"], "done")

    def test_today_view_uses_structured_growth_steps_for_step_run(self):
        today = datetime.now().strftime("%Y-%m-%d")
        growth_steps = [
            {"key": "travel_depart", "title": "派 Buddy 出行", "status": "idle",
             "detail": "等待派出", "credits": 0},
            {"key": "travel_gift", "title": "成长中心 · 旅行礼物", "status": "done",
             "detail": "领旅行礼物 +10 积分", "credits": 10},
            {"key": "tasks", "title": "多端任务 · 接单与领奖", "status": "idle",
             "detail": "桌面 + 小程序去重", "credits": 0},
            {"key": "makeup_redeem", "title": "断登补签 & 连登兑换", "status": "idle",
             "detail": "连签无断点", "credits": 0},
            {"key": "lottery", "title": "开盲盒 & 余额汇总", "status": "idle",
             "detail": "已查剩余积分", "credits": 0},
        ]
        history = [{
            "time": f"{today} 00:40:00", "target": "workbuddy",
            "action": "step-travel-gift", "account": "Horizon",
            "result": "GROWTH", "report": "领旅行礼物 +10 积分",
            "growth_steps": growth_steps,
        }]
        with mock.patch.object(dashboard, "run_cli", return_value={"result": {
            "accounts": [{"name": "Horizon"}], "active": "Horizon"}}), \
             mock.patch.object(dashboard, "read_logs", return_value=[]), \
             mock.patch.object(dashboard, "read_history", return_value=history), \
             mock.patch.object(dashboard, "schedule_status", return_value={
                 "tasks": [], "next_run": None, "next_run_label": "未检测到定时任务"}):
            view = dashboard.today_view()
        row = view["accounts"][0]
        steps = {s["key"]: s for s in row["steps"]}
        self.assertEqual(steps["checkin"]["status"], "idle")
        self.assertEqual(steps["checkin"]["detail"], "等待运行")
        self.assertEqual(steps["travel_gift"]["status"], "done")
        self.assertEqual(steps["travel_gift"]["credits"], 10)
        self.assertEqual(row["done"], 1)

    def test_step_growth_failure_does_not_mark_checkin_failed(self):
        steps = dashboard._build_steps({
            "result": "ERROR", "step_action": "travel_gift",
            "report": "领旅行礼物失败：网络异常",
        })
        self.assertEqual(steps[0]["status"], "idle")
        self.assertEqual(steps[0]["detail"], "等待运行")
        by_key = {s["key"]: s for s in steps}
        self.assertEqual(by_key["travel_gift"]["status"], "failed")

    def test_expand_all_report_prefers_structured_accounts(self):
        growth_steps = [{"key": "travel_gift", "title": "成长中心 · 旅行礼物",
                         "status": "done", "detail": "领旅行礼物 +10 积分", "credits": 10}]
        entry = {"time": "2026-12-26 00:31:20", "source": "workbuddy", "data": {
            "result": "ALL", "report": "共 1 个账号 → [Horizon] 今日已签过",
            "accounts": [{"account": "Horizon", "result": "ALREADY",
                          "report": "今日已签过（今日 +100）", "growth_steps": growth_steps}],
        }}
        expanded = dashboard._expand_all_report(entry)
        self.assertEqual(len(expanded), 1)
        self.assertEqual(expanded[0]["data"]["account"], "Horizon")
        self.assertEqual(expanded[0]["data"]["growth_steps"], growth_steps)

    def test_merge_steps_keeps_done_and_counts_credits_once(self):
        run1 = [
            {"key": "travel_gift", "title": "旅行礼物", "status": "done", "detail": "领旅行礼物 +10 积分", "credits": 10},
            {"key": "lottery", "title": "开盲盒", "status": "done", "detail": "开盲盒 +5 积分", "credits": 5},
        ]
        run2 = [
            {"key": "travel_gift", "title": "旅行礼物", "status": "done", "detail": "领旅行礼物 +10 积分", "credits": 10},
            {"key": "lottery", "title": "开盲盒", "status": "failed", "detail": "开盲盒失败", "credits": 0},
        ]
        merged = dashboard._merge_steps([run1, run2])
        self.assertEqual(merged[0]["credits"], 10)
        self.assertEqual(merged[1]["status"], "done")
        self.assertEqual(merged[1]["credits"], 5)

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

    def test_upload_endpoint_csrf_validation_and_success(self):
        payload = {
            "name": "工作号",
            "content": json.dumps({"auth": {"accessToken": "SECRET-TOKEN-XYZ"}, "account": {"uid": "u1"}}),
            "force": False,
        }
        status, _ = self.request("POST", "/api/accounts/upload", payload)
        self.assertEqual(status, 403)
        status, body = self.request(
            "POST", "/api/accounts/upload", {"name": "工作号", "content": "not json"},
            {"X-Dashboard-Request": "1"},
        )
        self.assertEqual(status, 400)
        self.assertIn("error", json.loads(body))
        status, body = self.request(
            "POST", "/api/accounts/upload", {"name": "../evil", "content": payload["content"]},
            {"X-Dashboard-Request": "1"},
        )
        self.assertEqual(status, 400)
        with tempfile.TemporaryDirectory() as tmp:
            ok = {"exit_code": 0, "stdout": "", "stderr": "",
                  "result": {"result": "BOUND", "account": "工作号",
                             "report": "已绑定账号「工作号」（uid u1），当前共 4 个账号"}}
            with mock.patch.object(dashboard, "ROOT", Path(tmp)), \
                 mock.patch.object(dashboard, "run_cli", return_value=ok) as cli:
                status, body = self.request("POST", "/api/accounts/upload", payload,
                                            {"X-Dashboard-Request": "1"})
                self.assertEqual(status, 200)
                data = json.loads(body)
                self.assertTrue(data["ok"])
                self.assertIn("已绑定账号", data["report"])
                self.assertNotIn("SECRET-TOKEN-XYZ", body)
                self.assertTrue(cli.call_args.kwargs.get("source"))
                self.assertFalse(os.path.exists(cli.call_args.kwargs["source"]))
            bad = {"exit_code": 1, "stdout": "", "stderr": "",
                   "result": {"result": "ERROR", "report": "该登录账号已绑定为「Horizon」"}}
            with mock.patch.object(dashboard, "ROOT", Path(tmp)), \
                 mock.patch.object(dashboard, "run_cli", return_value=bad):
                status, body = self.request("POST", "/api/accounts/upload", payload,
                                            {"X-Dashboard-Request": "1"})
        self.assertEqual(status, 400)
        err = json.loads(body)
        self.assertFalse(err["ok"])
        self.assertIn("已绑定为「Horizon」", err["error"])
        self.assertNotIn("SECRET-TOKEN-XYZ", body)

    def test_schedule_api_requires_csrf_and_validates_time(self):
        status, _ = self.request("POST", "/api/schedule", {"action": "disable"})
        self.assertEqual(status, 403)
        status, _ = self.request("POST", "/api/schedule", {"action": "set-time", "hour": 99},
                                 {"X-Dashboard-Request": "1"})
        self.assertEqual(status, 400)

    def test_api_logs_includes_history_and_schedule(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "schedule.out"
            out.write_text(
                '{"time": "2026-12-26 00:05:01", "result": "ALL", "report": "定时任务"}\n',
                encoding="utf-8",
            )
            history = [{"time": "2026-12-25 23:59:00", "action": "step-tasks",
                        "result": "GROWTH", "report": "单项执行", "state": "done", "exit_code": 0}]
            with mock.patch.object(dashboard, "read_logs", return_value=[]), \
                 mock.patch.object(dashboard, "read_history", return_value=history), \
                 mock.patch.object(dashboard, "SCHEDULE_OUT", out):
                status, body = self.request("GET", "/api/logs?limit=20")
        self.assertEqual(status, 200)
        entries = json.loads(body)["entries"]
        self.assertEqual(len(entries), 2)
        self.assertEqual({e["source"] for e in entries}, {"dashboard", "schedule"})

    def test_credits_view_aggregates_countdown(self):
        def fake_cli(target, action, *args, **kwargs):
            if action == "accounts":
                return {"result": {"active": "Horizon", "accounts": [{"name": "Horizon"}]}}
            return {"result": {"result": "CREDITS", "total": 3227.05,
                               "groups": [{"name": "平台奖励积分", "remain": 2727.05}],
                               "expiring": [{"expire_at": "2027-01-01 00:00:00", "remain": 57,
                                             "name": "赠送包", "reason": "签到"}]}}
        with mock.patch.object(dashboard, "run_cli", side_effect=fake_cli):
            view = dashboard.credits_view()
        row = view["accounts"][0]
        self.assertEqual(row["total"], 3227.05)
        self.assertEqual(row["next_expire_remain"], 57)
        self.assertTrue(row["countdown_label"])
        self.assertGreater(row["countdown_seconds"], 0)

    def test_usage_view_and_api(self):
        def fake_cli(target, action, *args, **kwargs):
            if action == "accounts":
                return {"result": {"active": "Horizon", "accounts": [
                    {"name": "Horizon"}, {"name": "Horizon01"}]}}
            return {"result": {"result": "USAGE", "days": 7, "spent": 12.63, "count": 2,
                               "total_requests": 40, "truncated": False,
                               "rows": [{"time": "2026-12-25 10:00:00", "credit": 10.18,
                                         "model": "hy4-flash", "client": "WorkBuddy",
                                         "request": "写报告"}]}}
        with mock.patch.object(dashboard, "run_cli", side_effect=fake_cli) as cli:
            status, body = self.request("GET", "/api/usage?days=7")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["days"], 7)
        self.assertEqual([a["name"] for a in data["accounts"]], ["Horizon", "Horizon01"])
        self.assertEqual(data["accounts"][0]["spent"], 12.63)
        self.assertEqual(data["accounts"][0]["rows"][0]["credit"], 10.18)
        self.assertIn({"WORKBUDDY_USAGE_DAYS": "7"},
                      [c.kwargs.get("env") for c in cli.call_args_list])
        status, _ = self.request("GET", "/api/usage?days=999")
        self.assertEqual(status, 400)
        status, _ = self.request("GET", "/api/usage?days=abc")
        self.assertEqual(status, 400)

    def test_models_scope(self):
        result = {"result": {"result": "USAGE", "rows": [{"model": "m-free", "credit": 0, "request": "private"}] * 305}}
        with mock.patch.object(dashboard, "run_cli", return_value=result) as cli:
            status, body = self.request("GET", "/api/usage?scope=models&days=1&account=Horizon")
            self.assertEqual(status, 200)
            self.assertEqual(cli.call_args.kwargs["env"]["WORKBUDDY_USAGE_ALL"], "1")
            self.assertEqual(len(json.loads(body)["accounts"][0]["rows"]), 305)
            self.assertNotIn("private", body)
            self.assertEqual(self.request("GET", "/api/usage?scope=bad")[0], 400)

    def test_run_cli_usage_env_whitelist(self):
        with self.assertRaises(ValueError):
            dashboard.run_cli("workbuddy", "usage", env={"PATH": "/tmp"})
        with self.assertRaises(ValueError):
            dashboard.run_cli("workbuddy", "usage", env={"WORKBUDDY_USAGE_DAYS": "999"})
        with self.assertRaises(ValueError):
            dashboard.run_cli("workbuddy", "usage", env={"WORKBUDDY_USAGE_ALL": "yes"})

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
