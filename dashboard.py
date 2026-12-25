#!/usr/bin/env python3
"""WorkBuddy Auto Signin · 本地 Web 控制台。

给上游两个 CLI 脚本（signin.py / qoder_signin.py）包一层可视化界面。
仅使用 Python 标准库，不改动上游脚本与登录凭据。

启动：
    python3 dashboard.py                              # 默认只监听 127.0.0.1:8765
    python3 dashboard.py --host 0.0.0.0 --port 8765   # 允许 Tailscale / 局域网访问（自动启用令牌）
    python3 dashboard.py --host 0.0.0.0 --token 自定义至少16位令牌

安全边界：
    - 命令白名单 + 参数正则校验，绝不使用 shell=True
    - POST 需要同源 Origin 与 X-Dashboard-Request 头（防跨站 CSRF）
    - 非回环监听强制启用访问令牌（X-Dashboard-Token / Bearer），令牌存 .dashboard_token（0600）
    - 所有输出经脱敏处理，不回显令牌、SendKey、Webhook 明文
    - 只允许修改 .env 中三个通知相关键，文件权限 0600
"""

import argparse
import hmac
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent
WEB_DIR = ROOT / "web"
SIGNIN_SCRIPT = ROOT / "signin.py"
QODER_SCRIPT = ROOT / "qoder_signin.py"
ENV_FILE = ROOT / ".env"
HISTORY_FILE = ROOT / "dashboard_runs.jsonl"
TOKEN_FILE = ROOT / ".dashboard_token"

# 远程访问密码（仅非回环监听或显式 --token 时启用；None 表示本机免认证）
AUTH_TOKEN = None

MAX_BODY = 64 * 1024
REQUEST_HEADER = "X-Dashboard-Request"
# 与上游 signin.py 的 ACCOUNT_NAME_RE 保持一致：1-32 字符，中英文/数字开头
NAME_RE = re.compile(r"^[0-9A-Za-z\u4e00-\u9fff][0-9A-Za-z\u4e00-\u9fff._-]{0,31}$")
RESERVED_ACCOUNT_NAMES = {"current", "client"}
ACTION_RE = re.compile(r"^[a-z-]{1,32}$")

WORKBUDDY_ACTIONS = {
    "auto": "签到 + 成长中心",
    "growth": "仅成长中心",
    "silent-poll": "补签轮询（空跑不写日志）",
    "status": "查签到状态（只读）",
    "claim": "仅领取签到",
    "all": "查状态 + 领取",
    "doctor": "离线自检（不联网）",
    "accounts": "账号清单（只读）",
}
QODER_ACTIONS = {
    "auto": "领取今日 Credits",
    "status": "查活动列表（只读）",
    "doctor": "离线自检（不联网）",
}
ACCOUNT_ACTIONS = {"bind", "use", "unbind"}
ALLOWED_ENV_KEYS = {
    "WORKBUDDY_SERVERCHAN_SENDKEY",
    "WORKBUDDY_FEISHU_WEBHOOK",
    "WORKBUDDY_FEISHU_SECRET",
}
ENV_VALUE_RE = re.compile(r"^[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{0,512}$")

SECRET_PATTERNS = [
    re.compile(r"(?i)(sendkey|secret|token|authorization|webhook)\s*[:=]\s*['\"]?([A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{8,})"),
    re.compile(r"(?i)https://[a-z0-9.-]+\.push\.ft07\.com/send/[A-Za-z0-9]+\.send"),
    re.compile(r"(?i)https://sctapi\.ftqq\.com/[A-Za-z0-9]+\.send"),
    re.compile(r"(?i)https://open\.feishu\.cn/open-apis/bot/v2/hook/[A-Za-z0-9-]+"),
]


def redact(text):
    """粗粒度脱敏：避免令牌或推送密钥意外出现在界面或任务历史里。"""
    if not isinstance(text, str):
        return text
    out = text
    for pattern in SECRET_PATTERNS[1:]:
        out = pattern.sub("<redacted-webhook>", out)
    out = SECRET_PATTERNS[0].sub(lambda m: m.group(0).replace(m.group(2), "<redacted>"), out)
    return out


def mask(value):
    if not value:
        return ""
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * min(12, len(value) - 8) + value[-4:]


def parse_json_line(text):
    """从 stdout 中取最后一行合法 JSON（上游脚本通常以一行 JSON 汇报）。"""
    if not text:
        return None
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    for line in reversed(lines):
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                return obj
        except (ValueError, TypeError):
            continue
    return None


def log_path(target):
    if target == "qoder":
        return Path(os.environ.get("QODER_SIGNIN_LOG") or (ROOT / "qoder_signin.log"))
    return Path(os.environ.get("WORKBUDDY_SIGNIN_LOG") or (ROOT / "signin.log"))


def read_logs(target, limit=60):
    """解析 `[YYYY-MM-DD HH:MM:SS] {json}` 格式的日志行，返回最新 N 条。"""
    path = log_path(target)
    if not path.is_file():
        return []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()[-max(limit * 3, 200):]
    except OSError:
        return []
    entries = []
    for line in lines:
        match = re.match(r"^\[([^\]]+)\]\s+(\{.*\})\s*$", line.strip())
        if not match:
            continue
        try:
            payload = json.loads(match.group(2))
        except ValueError:
            continue
        if isinstance(payload, dict):
            entries.append({"time": match.group(1), "source": target, "data": payload})
    return list(reversed(entries[-limit:]))


def read_env():
    """读取 .env，返回允许的键的布尔状态与掩码，绝不返回明文。"""
    state = {key: {"set": False, "masked": ""} for key in sorted(ALLOWED_ENV_KEYS)}
    if ENV_FILE.is_file():
        try:
            for line in ENV_FILE.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                if key in state:
                    state[key] = {"set": bool(value.strip()), "masked": mask(value.strip())}
        except OSError:
            pass
    # 环境变量优先级高于 .env，用于展示来源提示
    for key in state:
        if os.environ.get(key):
            state[key]["set"] = True
            state[key]["from_process_env"] = True
    return state


def write_env(updates):
    """仅更新白名单键；值为空字符串表示删除该键。"""
    for key, value in updates.items():
        if key not in ALLOWED_ENV_KEYS:
            raise ValueError("不允许修改配置键：%s" % key)
        if not isinstance(value, str) or not ENV_VALUE_RE.match(value):
            raise ValueError("配置值格式无效：%s" % key)
    lines = []
    if ENV_FILE.is_file():
        lines = ENV_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
    current = {}
    order = []
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key = stripped.split("=", 1)[0].strip()
            if key in ALLOWED_ENV_KEYS:
                current[key] = stripped.split("=", 1)[1].strip()
                continue
        order.append(line)
    for key, value in updates.items():
        current[key] = value
    for key in sorted(ALLOWED_ENV_KEYS):
        if key in current and current[key]:
            order.append("%s=%s" % (key, current[key]))
    tmp = ENV_FILE.with_suffix(".env.tmp")
    tmp.write_text("\n".join(order).rstrip() + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(ENV_FILE)
    return read_env()


def read_history(limit=30):
    if not HISTORY_FILE.is_file():
        return []
    try:
        lines = HISTORY_FILE.read_text(encoding="utf-8", errors="replace").splitlines()[-limit:]
        return [json.loads(line) for line in lines if line.strip()]
    except (OSError, ValueError):
        return []


def append_history(record):
    try:
        with HISTORY_FILE.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(redact_json(record), ensure_ascii=False) + "\n")
    except OSError:
        pass


def redact_json(obj):
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, dict):
        return {k: redact_json(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_json(v) for v in obj]
    return obj


def run_cli(target, action, account=None, force=False, timeout=600):
    """白名单方式调用上游脚本，返回结构化结果。"""
    if target == "workbuddy":
        if action not in WORKBUDDY_ACTIONS and action not in ACCOUNT_ACTIONS:
            raise ValueError("不支持的 WorkBuddy 命令：%s" % action)
        script = SIGNIN_SCRIPT
    elif target == "qoder":
        if action not in QODER_ACTIONS:
            raise ValueError("不支持的 Qoder 命令：%s" % action)
        script = QODER_SCRIPT
    else:
        raise ValueError("未知目标：%s" % target)

    if account is not None:
        if not isinstance(account, str) or not NAME_RE.fullmatch(account):
            raise ValueError("账号名格式无效：1-32 字符，中英文或数字开头，可含点/下划线/短横线")
        if account.lower() in RESERVED_ACCOUNT_NAMES:
            raise ValueError("「%s」是保留名，请换一个账号名" % account)

    argv = [sys.executable, str(script), action]
    if target == "workbuddy":
        if action == "bind":
            if not account:
                raise ValueError("bind 需要账号名")
            argv.append(account)
            if force:
                argv.append("--force")
        elif action in ("use", "unbind"):
            if not account:
                raise ValueError("%s 需要账号名" % action)
            argv.append(account)
        elif account:
            argv.extend(["--account", account])
    elif target == "qoder" and action == "auto":
        # 保持默认行为，不自动加 --international（由用户在 CLI 自行决定）
        pass

    started = time.monotonic()
    try:
        proc = subprocess.run(
            argv, cwd=str(ROOT), capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout, check=False,
        )
        code, stdout, stderr = proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        code, stdout, stderr = 124, "", "执行超时（%ss）" % timeout
    duration = int((time.monotonic() - started) * 1000)
    return {
        "exit_code": code,
        "stdout": redact(stdout.strip()),
        "stderr": redact(stderr.strip()),
        "result": parse_json_line(stdout),
        "duration_ms": duration,
        "command": " ".join([Path(sys.executable).name, script.name] + argv[2:]),
    }


class JobStore:
    def __init__(self):
        self._lock = threading.Lock()
        self._jobs = {}

    def submit(self, target, action, account=None, force=False):
        with self._lock:
            for job in self._jobs.values():
                if job["state"] == "running" and job["target"] == target:
                    raise ValueError("同一目标已有任务正在运行，请等待完成")
            job_id = uuid.uuid4().hex[:12]
            job = {
                "id": job_id, "target": target, "action": action,
                "account": account, "state": "running",
                "started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "finished_at": None, "output": None,
            }
            self._jobs[job_id] = job
            if len(self._jobs) > 50:
                oldest = sorted(self._jobs, key=lambda k: self._jobs[k]["started_at"])[:-50]
                for key in oldest:
                    self._jobs.pop(key, None)

        def worker():
            try:
                out = run_cli(target, action, account, force)
                ok = out["exit_code"] == 0
                state = "done" if ok else "failed"
            except Exception as exc:  # noqa: BLE001 - 边界兜底，向界面汇报
                out = {"exit_code": 2, "stdout": "", "stderr": redact(str(exc)), "result": None}
                state = "failed"
            with self._lock:
                job["state"] = state
                job["finished_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                job["output"] = out
            append_history({
                "id": job_id, "time": job["finished_at"], "target": target,
                "action": action, "account": account, "state": state,
                "exit_code": out["exit_code"], "duration_ms": out.get("duration_ms"),
                "result": (out.get("result") or {}).get("result"),
                "report": (out.get("result") or {}).get("report") or out.get("stderr"),
            })

        threading.Thread(target=worker, daemon=True, name="job-" + job_id).start()
        return job

    def get(self, job_id):
        with self._lock:
            return dict(self._jobs.get(job_id) or {})

    def list(self, limit=20):
        with self._lock:
            items = sorted(self._jobs.values(), key=lambda j: j["started_at"], reverse=True)
            return list(reversed(items[-limit:]))


JOBS = JobStore()


def _client_running():
    if sys.platform == "darwin":
        proc = subprocess.run(
            ["pgrep", "-f", "/Applications/WorkBuddy.app/Contents/MacOS/Electron"],
            capture_output=True, text=True, timeout=5,
        )
        return proc.returncode == 0
    if sys.platform == "win32":
        proc = subprocess.run(["tasklist", "/FI", "IMAGENAME eq WorkBuddy.exe"],
                              capture_output=True, text=True, timeout=5)
        return "WorkBuddy.exe" in proc.stdout
    return False


def _quit_client():
    if sys.platform == "darwin":
        subprocess.run(["osascript", "-e", 'tell application "WorkBuddy" to quit'],
                       capture_output=True, text=True, timeout=15)
    elif sys.platform == "win32":
        subprocess.run(["taskkill", "/IM", "WorkBuddy.exe"],
                       capture_output=True, text=True, timeout=15)
    for _ in range(10):
        time.sleep(0.5)
        if not _client_running():
            return True
    return False


def _open_client():
    if sys.platform == "darwin":
        subprocess.run(["open", "-a", "WorkBuddy"], capture_output=True, text=True, timeout=10)
        return True
    return False


def switch_prepare(reopen=False):
    """安全切号准备：优雅退出客户端并把登录凭据移走备份（不触发注销、不删除）。"""
    import signin

    path, _ = signin.find_auth_file()
    if not path or not os.path.isfile(path):
        raise ValueError("未找到当前登录凭据，请先在 WorkBuddy 客户端登录")
    path = Path(path)
    if _client_running() and not _quit_client():
        raise RuntimeError("WorkBuddy 客户端仍在运行，请手动完全退出（macOS 按 Cmd+Q）后再试；不要点「退出登录」")
    backup = path.with_name("%s.switch-%s.bak" % (
        path.name, datetime.now().strftime("%Y%m%d-%H%M%S")))
    os.replace(path, backup)
    opened = _open_client() if reopen else False
    return {
        "ok": True,
        "backup": str(backup),
        "credential": str(path),
        "reopened": opened,
        "report": (
            "已安全退出客户端并把旧凭据移走备份（未删除、未触发注销）。"
            + ("客户端已重新打开，" if opened else "请重新打开 WorkBuddy 客户端，")
            + "登录下一个账号后，回到本页在「账号管理」点「绑定当前登录」。"
        ),
    }


def schedule_status():
    """只读探测系统定时任务，不修改任何系统配置。"""
    system = sys.platform
    labels = ["workbuddy-auto-signin", "qoder-daily-credits", "QoderDailyCredits"]
    result = {"platform": system, "tasks": [], "hint": ""}
    if system == "darwin":
        try:
            proc = subprocess.run(["launchctl", "list"], capture_output=True, text=True, timeout=10)
            lines = proc.stdout.splitlines()
            for label in labels[:2]:
                found = any(label in line for line in lines)
                result["tasks"].append({"label": label, "installed": found, "manager": "launchd"})
        except (OSError, subprocess.SubprocessError) as exc:
            result["hint"] = "launchctl 探测失败：%s" % exc
        result["hint"] = result["hint"] or (
            "安装命令见 README 与 workbuddy-auto-signin.plist.example / install-qoder-macos.sh"
        )
    elif system == "win32":
        for label in ["WorkBuddyAutoSignin", "WorkBuddyGrowthPoll", "QoderDailyCredits"]:
            try:
                proc = subprocess.run(
                    ["schtasks", "/query", "/tn", label, "/fo", "csv", "/nh"],
                    capture_output=True, text=True, timeout=10,
                )
                found = proc.returncode == 0 and bool(proc.stdout.strip())
            except (OSError, subprocess.SubprocessError):
                found = False
            result["tasks"].append({"label": label, "installed": found, "manager": "Task Scheduler"})
        result["hint"] = "安装命令见 install-windows.ps1 / install-qoder-windows.ps1"
    else:
        try:
            proc = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=10)
            cron = proc.stdout if proc.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            cron = ""
        result["tasks"].append({
            "label": "cron", "installed": bool(cron.strip()), "manager": "cron",
            "detail": "检测到 crontab 条目" if cron.strip() else "未检测到 crontab 条目",
        })
        result["hint"] = "Linux 可手动运行或使用 cron；参考 README"
    return result


def overview():
    accounts = run_cli("workbuddy", "accounts", timeout=20).get("result") or {}
    logs = read_logs("workbuddy", 80) + read_logs("qoder", 80)
    today = datetime.now().strftime("%Y-%m-%d")
    today_logs = [entry for entry in logs if entry["time"].startswith(today)]
    credits = 0
    for entry in today_logs:
        data = entry["data"]
        if isinstance(data.get("credits_gained"), (int, float)):
            credits += int(data["credits_gained"])
    return {
        "server_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "root": str(ROOT),
        "scripts": {"workbuddy": SIGNIN_SCRIPT.is_file(), "qoder": QODER_SCRIPT.is_file()},
        "accounts": accounts,
        "today": {
            "date": today, "runs": len(today_logs), "credits_gained": credits,
            "last_workbuddy": next((e for e in today_logs if e["source"] == "workbuddy"), None),
            "last_qoder": next((e for e in today_logs if e["source"] == "qoder"), None),
        },
        "schedule": schedule_status(),
        "config": read_env(),
        "history": read_history(10),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "WorkBuddyDashboard/1.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("[dashboard] " + (fmt % args) + "\n")

    def _send(self, code, payload, content_type="application/json; charset=utf-8"):
        body = payload if isinstance(payload, bytes) else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self):
        if AUTH_TOKEN is None:
            return True
        supplied = self.headers.get("X-Dashboard-Token") or ""
        if not supplied:
            auth = self.headers.get("Authorization") or ""
            if auth.lower().startswith("bearer "):
                supplied = auth[7:].strip()
        return hmac.compare_digest(supplied, AUTH_TOKEN)

    def _check_csrf(self):
        if self.headers.get(REQUEST_HEADER) != "1":
            return False
        origin = self.headers.get("Origin")
        if origin:
            parsed = urlparse(origin)
            host = (self.headers.get("Host") or "").strip()
            self_host = host.rsplit(":", 1)[0].strip("[]") if host else ""
            allowed = {"127.0.0.1", "localhost", "::1"}
            if self_host:
                allowed.add(self_host)
            if parsed.hostname not in allowed:
                return False
        return True

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY:
            raise ValueError("请求体为空或超过 64 KiB")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ValueError("请求体不是合法 JSON") from exc
        if not isinstance(data, dict):
            raise ValueError("请求体必须是 JSON 对象")
        return data

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        try:
            if path in ("/", "/index.html"):
                return self._static("index.html")
            if path.startswith("/api/"):
                return self._api_get(path, query)
            if path in ("/app.js", "/style.css", "/favicon.svg"):
                return self._static(path.lstrip("/"))
            return self._send(404, {"error": "not found"})
        except Exception as exc:  # noqa: BLE001
            return self._send(500, {"error": redact(str(exc))})

    def _static(self, name):
        target = (WEB_DIR / name).resolve()
        if WEB_DIR.resolve() not in target.parents and target != WEB_DIR.resolve():
            return self._send(403, {"error": "forbidden"})
        if not target.is_file():
            return self._send(404, {"error": "not found"})
        mime = {
            ".html": "text/html; charset=utf-8",
            ".js": "application/javascript; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".svg": "image/svg+xml",
        }.get(target.suffix, "application/octet-stream")
        return self._send(200, target.read_bytes(), mime)

    def _api_get(self, path, query):
        if not self._authorized():
            return self._send(401, {"error": "需要访问令牌", "auth_required": True})
        if path == "/api/overview":
            return self._send(200, overview())
        if path == "/api/logs":
            target = query.get("source", ["all"])[0]
            limit = min(max(int(query.get("limit", ["60"])[0]), 1), 300)
            sources = ["workbuddy", "qoder"] if target == "all" else [target]
            if any(s not in ("workbuddy", "qoder") for s in sources):
                return self._send(400, {"error": "source 无效"})
            entries = []
            for src in sources:
                entries.extend(read_logs(src, limit))
            entries.sort(key=lambda e: e["time"], reverse=True)
            return self._send(200, {"entries": entries[:limit]})
        if path == "/api/jobs":
            return self._send(200, {"jobs": JOBS.list()})
        if path.startswith("/api/jobs/"):
            job = JOBS.get(path.split("/")[-1])
            return self._send(200, job or {"error": "job not found"})
        if path == "/api/config":
            return self._send(200, {"env": read_env(), "env_file": str(ENV_FILE)})
        if path == "/api/schedule":
            return self._send(200, schedule_status())
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        if not self._authorized():
            return self._send(401, {"error": "需要访问令牌", "auth_required": True})
        if not self._check_csrf():
            return self._send(403, {"error": "CSRF 校验失败，请刷新页面重试"})
        try:
            body = self._body()
            if parsed.path == "/api/run":
                target = body.get("target")
                action = body.get("action")
                account = body.get("account") or None
                force = bool(body.get("force"))
                if not isinstance(action, str) or not ACTION_RE.match(action):
                    return self._send(400, {"error": "action 格式无效"})
                allowed = (
                    (set(WORKBUDDY_ACTIONS) | ACCOUNT_ACTIONS) if target == "workbuddy"
                    else set(QODER_ACTIONS) if target == "qoder" else set()
                )
                if action not in allowed:
                    return self._send(400, {"error": "不支持的命令：%s" % action})
                job = JOBS.submit(target, action, account, force)
                return self._send(202, {"job": job})
            if parsed.path == "/api/switch-prep":
                try:
                    return self._send(200, switch_prepare(bool(body.get("reopen"))))
                except RuntimeError as exc:
                    return self._send(409, {"error": str(exc)})
            if parsed.path == "/api/config":
                updates = body.get("updates")
                if not isinstance(updates, dict) or not updates:
                    return self._send(400, {"error": "updates 不能为空"})
                return self._send(200, {"env": write_env(updates)})
            return self._send(404, {"error": "not found"})
        except ValueError as exc:
            return self._send(400, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001
            return self._send(500, {"error": redact(str(exc))})


def local_addresses():
    """列出本机所有 IPv4 地址（含 Tailscale / VPN 网卡），方便远程访问。"""
    ips = []

    def add(ip):
        if ip and ip not in ips and not ip.startswith("127."):
            ips.append(ip)

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            add(info[4][0])
    except OSError:
        pass
    # gethostname() 不含 VPN 虚拟网卡（如 utun / Tailscale），补查系统网络接口
    cmd = ["ipconfig"] if sys.platform == "win32" else ["ifconfig", "-a"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        pattern = (r"(?:\bIPv4 Address[^\n]*:\s*|\binet\s+(?:addr:)?)((?:\d{1,3}\.){3}\d{1,3})"
                   if sys.platform == "win32"
                   else r"\binet\s+(?:addr:)?((?:\d{1,3}\.){3}\d{1,3})")
        for match in re.finditer(pattern, proc.stdout):
            add(match.group(1))
    except (OSError, subprocess.SubprocessError):
        pass
    return ips


def main(argv=None):
    global AUTH_TOKEN
    parser = argparse.ArgumentParser(description="WorkBuddy Auto Signin 本地 Web 控制台")
    parser.add_argument("--host", default="127.0.0.1",
                        help="监听地址：默认 127.0.0.1；远程访问可用 0.0.0.0（将强制启用令牌认证）")
    parser.add_argument("--port", type=int, default=8765, help="监听端口，默认 8765")
    parser.add_argument("--token", default=None,
                        help="自定义访问令牌（至少 16 字符）；非回环监听时若省略则自动生成")
    args = parser.parse_args(argv)
    if not SIGNIN_SCRIPT.is_file() or not QODER_SCRIPT.is_file():
        parser.error("请在仓库根目录运行 dashboard.py（找不到 signin.py / qoder_signin.py）")

    remote = args.host not in ("127.0.0.1", "localhost", "::1")
    if remote or args.token:
        generated = not args.token
        token = args.token or secrets.token_urlsafe(24)
        if len(token) < 16:
            parser.error("访问令牌至少需要 16 个字符")
        AUTH_TOKEN = token
        if generated:
            TOKEN_FILE.write_text(token + "\n", encoding="utf-8")
            os.chmod(TOKEN_FILE, 0o600)
        print("=" * 64)
        print("远程访问已启用，访问令牌：%s" % token)
        if generated:
            print("令牌已保存到 %s（权限 0600），刷新页面只需输入一次" % TOKEN_FILE)
        print("安全提醒：仅在 Tailscale / VPN / 可信局域网使用，勿直接暴露公网；建议配合 HTTPS 反向代理")
        print("=" * 64)

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print("WorkBuddy Auto Signin 控制台已启动：http://127.0.0.1:%d" % args.port)
    if remote:
        for ip in local_addresses():
            print("                          http://%s:%d" % (ip, args.port))
    print("按 Ctrl+C 停止")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
