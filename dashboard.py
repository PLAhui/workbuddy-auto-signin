#!/usr/bin/env python3
"""WorkBuddy Auto Signin · 本地 Web 控制台。

给上游两个 CLI 脚本（signin.py / qoder_signin.py）包一层可视化界面。
仅使用 Python 标准库，不改动上游脚本与登录凭据。

启动：
    python3 dashboard.py                              # 默认只监听 127.0.0.1:8765
    python3 dashboard.py --host 0.0.0.0 --port 8765   # 允许 Tailscale / 局域网访问（自动启用令牌）
    python3 dashboard.py --host 0.0.0.0 --token 自定义至少16位令牌
    python3 dashboard.py --host 0.0.0.0 --no-token     # 受信任网络内免令牌（有安全风险）

安全边界：
    - 命令白名单 + 参数正则校验，绝不使用 shell=True
    - POST 需要同源 Origin 与 X-Dashboard-Request 头（防跨站 CSRF）
    - 非回环监听默认启用访问令牌（X-Dashboard-Token / Bearer），令牌存 .dashboard_token（0600）；
      显式传 --no-token 可关闭认证（仅限隔离内网，勿暴露公网）
    - 所有输出经脱敏处理，不回显令牌、SendKey、Webhook 明文
    - Web 上传的凭据只以 0600 临时文件短暂落盘，绑定后立即删除；响应不含凭据内容
    - 只允许修改 .env 中三个通知相关键，文件权限 0600
"""

import argparse
import hmac
import json
import os
import plistlib
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timedelta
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
MAX_UPLOAD_BODY = 160 * 1024      # 上传凭据的请求体上限（凭据 JSON 转义后仍在 160 KiB 内）
MAX_CREDENTIAL_BYTES = 96 * 1024  # 单个凭据文件大小上限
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
    "step-checkin": "执行 · 每日签到",
    "step-travel-depart": "执行 · 派 Buddy 出行",
    "step-travel-gift": "执行 · 领旅行礼物",
    "step-tasks": "执行 · 多端任务接单领奖",
    "step-makeup-redeem": "执行 · 断登补签与连登兑换",
    "step-lottery": "执行 · 开盲盒与余额汇总",
    "credits": "查积分余额与过期明细（只读）",
    "usage": "查积分消耗明细（只读）",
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


def read_history_entries(limit=60):
    """把控制台运行历史（含单项执行）转换成日志条目。"""
    entries = []
    for row in read_history(limit):
        ts = str(row.get("time") or "")
        if not ts:
            continue
        data = {
            "result": row.get("result"), "report": row.get("report"),
            "growth": row.get("report"), "action": row.get("action"),
            "account": row.get("account"), "duration_ms": row.get("duration_ms"),
            "exit_code": row.get("exit_code"), "state": row.get("state"),
        }
        entries.append({"time": ts, "source": "dashboard", "data": data})
    return entries


SCHEDULE_OUT = Path("/tmp/workbuddy-auto-signin.out")


def read_schedule_log(limit=60):
    """读取 macOS launchd 重定向的定时任务输出（每行一条带 time 的 JSON）。"""
    path = SCHEDULE_OUT
    if not path.is_file():
        return []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[-max(limit * 3, 200):]
        mtime = datetime.fromtimestamp(path.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")
    except OSError:
        return []
    entries = []
    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            payload = json.loads(line)
        except ValueError:
            continue
        if isinstance(payload, dict):
            entries.append({"time": str(payload.get("time") or mtime),
                            "source": "schedule", "data": payload})
    return list(reversed(entries[-limit:]))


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


USAGE_ENV_KEYS = {"WORKBUDDY_USAGE_DAYS", "WORKBUDDY_USAGE_ALL"}


def run_cli(target, action, account=None, force=False, timeout=600, env=None, source=None):
    """白名单方式调用上游脚本，返回结构化结果。"""
    if source is not None and not (target == "workbuddy" and action == "bind"):
        raise ValueError("--from 只用于绑定账号")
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
            if account:
                argv.append(account)
            elif source is None:
                raise ValueError("bind 需要账号名或凭据文件")
            if source is not None:
                if not isinstance(source, str) or not source or "\x00" in source:
                    raise ValueError("--from 的凭据文件路径无效")
                if not os.path.isfile(source):
                    raise ValueError("待绑定的凭据文件不存在")
                argv.extend(["--from", source])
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

    child_env = None
    if env:
        if not isinstance(env, dict) or not set(env).issubset(USAGE_ENV_KEYS):
            raise ValueError("不支持的环境变量")
        days = env.get("WORKBUDDY_USAGE_DAYS")
        if days is not None:
            if not isinstance(days, (int, str)) or not str(days).isdigit() or not 1 <= int(days) <= 180:
                raise ValueError("查询天数须为 1~180")
        show_all = env.get("WORKBUDDY_USAGE_ALL")
        if show_all is not None and str(show_all) not in ("0", "1"):
            raise ValueError("WORKBUDDY_USAGE_ALL 只能为 0 或 1")
        child_env = dict(os.environ)
        child_env.update({k: str(v) for k, v in env.items()})

    started = time.monotonic()
    try:
        proc = subprocess.run(
            argv, cwd=str(ROOT), capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout, check=False,
            env=child_env,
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


def _validate_credential_text(content):
    """校验 Web 上传的凭据文本，返回待写入临时文件的原始字节。

    只做结构检查（JSON 对象、auth/account/accessToken/uid 存在），不校验令牌是否有效；
    错误信息绝不包含文件内容，避免令牌出现在界面或日志里。
    """
    if not isinstance(content, str):
        raise ValueError("缺少凭据文件内容")
    text = content.strip()
    if not text:
        raise ValueError("凭据文件内容为空")
    raw = text.encode("utf-8")
    if len(raw) > MAX_CREDENTIAL_BYTES:
        raise ValueError("凭据文件过大（上限 %d KB）" % (MAX_CREDENTIAL_BYTES // 1024))
    try:
        session = json.loads(text)
    except ValueError:
        raise ValueError("文件不是合法 JSON，无法作为 WorkBuddy 凭据") from None
    if not isinstance(session, dict):
        raise ValueError("文件内容不是 WorkBuddy 凭据（顶层应为 JSON 对象）")
    auth = session.get("auth")
    account = session.get("account")
    if not isinstance(auth, dict) or not isinstance(account, dict):
        raise ValueError("文件内容不是 WorkBuddy 凭据（缺少 auth 或 account 字段）")
    token = auth.get("accessToken")
    if not token:
        raise ValueError("凭据缺少 auth.accessToken")
    uid = account.get("uid")
    if not isinstance(uid, str) or not uid.strip():
        raise ValueError("凭据缺少 account.uid")
    return raw


def bind_upload(name, content, force=False):
    """把 Web 上传的凭据文本绑定为账号快照；name 留空时由凭据自动识别账号。

    凭据只以 0600 临时文件的形式短暂落盘，传给 `signin.py bind [<name>] --from <tmp>` 后
    立即删除；接口返回值只含账号名、uid 摘要与汇报文本，不回显凭据内容。
    """
    if name in (None, ""):
        name = None
    else:
        if not isinstance(name, str) or not NAME_RE.fullmatch(name):
            raise ValueError("账号名格式无效：1-32 字符，中英文或数字开头，可含点/下划线/短横线")
        if name.lower() in RESERVED_ACCOUNT_NAMES:
            raise ValueError("「%s」是保留名，请换一个账号名" % name)
    raw = _validate_credential_text(content)
    tmp_dir = ROOT / "accounts"
    try:
        tmp_dir.mkdir(mode=0o700, exist_ok=True)
    except OSError:
        tmp_dir = Path(tempfile.gettempdir())
    fd, tmp_path = tempfile.mkstemp(prefix=".upload-", suffix=".info", dir=str(tmp_dir))
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
        out = run_cli("workbuddy", "bind", name, force=force, timeout=60, source=tmp_path)
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    res = out.get("result") or {}
    ok = out.get("exit_code") == 0
    return {
        "ok": ok,
        "exit_code": out.get("exit_code"),
        "result": res.get("result"),
        "account": res.get("account") or name or "",
        "report": res.get("report") or out.get("stderr") or "绑定失败",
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
            res = out.get("result") or {}
            record = {
                "id": job_id, "time": job["finished_at"], "target": target,
                "action": action, "account": account, "state": state,
                "exit_code": out["exit_code"], "duration_ms": out.get("duration_ms"),
                "result": res.get("result"),
                "report": res.get("report") or out.get("stderr"),
            }
            for key in ("growth_steps", "accounts", "credits_gained"):
                if isinstance(res.get(key), (list, int, float)):
                    record[key] = res[key]
            append_history(record)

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


MAC_SCHEDULE_LABEL = "workbuddy-auto-signin"
WIN_SCHEDULE_LABELS = ("WorkBuddyAutoSignin", "WorkBuddyGrowthPoll")


def _mac_schedule_plist():
    return Path.home() / "Library" / "LaunchAgents" / (MAC_SCHEDULE_LABEL + ".plist")


def _template_schedule():
    """按仓库模板生成 launchd 配置，路径与 Python 解释器替换为当前实际值。"""
    tmpl = ROOT / (MAC_SCHEDULE_LABEL + ".plist.example")
    if not tmpl.is_file():
        raise ValueError("缺少 launchd 模板：%s" % tmpl.name)
    with tmpl.open("rb") as fh:
        cfg = plistlib.load(fh)
    args = cfg.get("ProgramArguments") or []
    if len(args) >= 2:
        args[0] = sys.executable or "/usr/bin/python3"
        args[1] = str(SIGNIN_SCRIPT)
    cfg["ProgramArguments"] = args
    cfg["WorkingDirectory"] = str(ROOT)
    return cfg


def _read_schedule_config():
    """读取当前 Web 可管理的签到定时任务配置。"""
    cfg = {"platform": sys.platform, "editable": sys.platform in ("darwin", "win32"),
           "hour": 0, "minute": 5, "interval_hours": 4, "enabled": False}
    if sys.platform == "darwin":
        path = _mac_schedule_plist()
        if path.is_file():
            try:
                with path.open("rb") as fh:
                    data = plistlib.load(fh)
                cal = data.get("StartCalendarInterval") or []
                if isinstance(cal, dict):
                    cal = [cal]
                if cal and isinstance(cal[0], dict):
                    cfg["hour"] = int(cal[0].get("Hour", 0))
                    cfg["minute"] = int(cal[0].get("Minute", 5))
                interval = data.get("StartInterval")
                if isinstance(interval, (int, float)) and interval >= 3600:
                    cfg["interval_hours"] = max(1, min(24, round(interval / 3600)))
            except (OSError, ValueError, plistlib.InvalidFileException):
                pass
        try:
            proc = subprocess.run(["launchctl", "list"], capture_output=True, text=True, timeout=10)
            cfg["enabled"] = any(
                MAC_SCHEDULE_LABEL in line for line in proc.stdout.splitlines()
            )
        except (OSError, subprocess.SubprocessError):
            pass
    elif sys.platform == "win32":
        try:
            proc = subprocess.run(
                ["schtasks", "/query", "/tn", WIN_SCHEDULE_LABELS[0], "/fo", "csv", "/nh"],
                capture_output=True, text=True, timeout=10,
            )
            cfg["enabled"] = proc.returncode == 0 and bool(proc.stdout.strip())
        except (OSError, subprocess.SubprocessError):
            pass
    return cfg


def _validate_schedule_time(body):
    hour = body.get("hour", 0)
    minute = body.get("minute", 5)
    interval = body.get("interval_hours", 4)
    for name, value, lo, hi in (("hour", hour, 0, 23), ("minute", minute, 0, 59),
                                ("interval_hours", interval, 1, 24)):
        if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
            raise ValueError("%s 必须是 %d~%d 的整数" % (name, lo, hi))
    return hour, minute, interval


def _mac_bootout():
    subprocess.run(["launchctl", "bootout", "gui/%s/%s" % (os.getuid(), MAC_SCHEDULE_LABEL)],
                   capture_output=True, text=True, timeout=15)


def _mac_bootstrap(path):
    proc = subprocess.run(["launchctl", "bootstrap", "gui/%s" % os.getuid(), str(path)],
                          capture_output=True, text=True, timeout=15)
    if proc.returncode != 0:
        raise RuntimeError("加载定时任务失败：%s" % redact(
            (proc.stderr or proc.stdout or "").strip()))


def _schtasks(args):
    proc = subprocess.run(["schtasks"] + args, capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError("任务计划程序操作失败：%s" % redact(
            (proc.stderr or proc.stdout or "").strip()))


def _disable_schedule():
    if sys.platform == "darwin":
        _mac_bootout()
        _mac_schedule_plist().unlink(missing_ok=True)
    else:
        for label in WIN_SCHEDULE_LABELS:
            subprocess.run(["schtasks", "/Delete", "/TN", label, "/F"],
                           capture_output=True, text=True, timeout=30)
    return {"ok": True, "report": "已停用签到定时任务", **schedule_status()}


def _enable_schedule(hour, minute, interval):
    at = "%02d:%02d" % (hour, minute)
    if sys.platform == "darwin":
        cfg = _template_schedule()
        cal = cfg.get("StartCalendarInterval")
        if isinstance(cal, dict):
            cal = [cal]
        if cal and isinstance(cal[0], dict):
            cal[0]["Hour"] = hour
            cal[0]["Minute"] = minute
        cfg["StartInterval"] = interval * 3600
        path = _mac_schedule_plist()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("wb") as fh:
            plistlib.dump(cfg, fh)
        _mac_bootout()
        _mac_bootstrap(path)
    else:
        py = Path(sys.executable).with_name("pythonw.exe")
        python = str(py) if py.is_file() else sys.executable
        _schtasks(["/Create", "/TN", WIN_SCHEDULE_LABELS[0], "/TR",
                   '"%s" "%s" silent' % (python, SIGNIN_SCRIPT),
                   "/SC", "DAILY", "/ST", at, "/F"])
        _schtasks(["/Create", "/TN", WIN_SCHEDULE_LABELS[1], "/TR",
                   '"%s" "%s" silent-poll' % (python, SIGNIN_SCRIPT),
                   "/SC", "HOURLY", "/MO", str(interval), "/ST", at, "/F"])
    return {"ok": True,
            "report": "已启用签到定时任务：每天 %s 签到，每 %d 小时轮询" % (at, interval),
            **schedule_status()}


def schedule_manage(body):
    """在 Web 上启停签到定时任务 / 修改执行时间；只操作固定标签，不执行任意命令。"""
    if not isinstance(body, dict):
        raise ValueError("请求体格式无效")
    action = body.get("action")
    if action not in ("enable", "disable", "set-time"):
        raise ValueError("不支持的定时任务操作")
    if sys.platform not in ("darwin", "win32"):
        raise ValueError("当前系统暂不支持 Web 管理定时任务，请手动配置 cron")
    if action == "disable":
        return _disable_schedule()
    hour, minute, interval = _validate_schedule_time(body)
    return _enable_schedule(hour, minute, interval)


def schedule_status():
    """探测系统定时任务状态与当前可编辑配置。"""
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
    # 按已安装任务与当前配置推算下一次运行时间（不额外修改系统调度配置）。
    cfg = _read_schedule_config()
    result["config"] = cfg
    installed = {t["label"]: t["installed"] for t in result["tasks"]}
    points = []
    if system in ("darwin", "win32"):
        main_installed = (installed.get(MAC_SCHEDULE_LABEL) if system == "darwin"
                          else installed.get(WIN_SCHEDULE_LABELS[0])
                          or installed.get(WIN_SCHEDULE_LABELS[1]))
        if main_installed:
            hour, minute, interval = cfg["hour"], cfg["minute"], cfg["interval_hours"]
            points += [((hour + k * interval) % 24, minute)
                       for k in range(max(1, 24 // interval))]
        if installed.get("qoder-daily-credits") or installed.get("QoderDailyCredits"):
            points += [(10, 5), (11, 5), (15, 5), (19, 5), (23, 5)]
    nxt = _next_occurrence(points)
    result["next_run"] = nxt.strftime("%Y-%m-%d %H:%M") if nxt else None
    result["next_run_label"] = _relative_day(nxt) if nxt else None
    return result


def _next_occurrence(points, now=None):
    """从当天/次日候选时刻中取最近的一个未来时刻。"""
    if not points:
        return None
    now = now or datetime.now()
    for offset in (0, 1):
        day = now + timedelta(days=offset)
        for hour, minute in sorted(points):
            candidate = day.replace(hour=hour, minute=minute, second=0, microsecond=0)
            if candidate > now:
                return candidate
    return None


def _relative_day(value, now=None):
    if value is None:
        return ""
    now = now or datetime.now()
    delta = (value.date() - now.date()).days
    prefix = {0: "今天", 1: "明天", -1: "昨天"}.get(delta, value.strftime("%m-%d"))
    return "%s %02d:%02d" % (prefix, value.hour, value.minute)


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


GROWTH_STEP_SPECS = (
    ("travel_depart", "派 Buddy 出行",
     ("派 Buddy", "Buddy 旅行", "旅行名额已用完"), "等待派出"),
    ("travel_gift", "成长中心 · 旅行礼物",
     ("领旅行礼物", "旅行礼物"), "今日无可领礼物"),
    ("tasks", "多端任务 · 接单与领奖",
     ("领取任务", "领任务奖", "领等级任务", "领活动", "领新手礼包", "领补偿积分"),
     "桌面 + 小程序去重"),
    ("makeup_redeem", "断登补签 & 连登兑换",
     ("补登", "连登兑换"), "连签无断点"),
    ("lottery", "开盲盒 & 余额汇总",
     ("开盲盒", "开 Buddy 盲盒"), "已查剩余积分"),
)
OK_RESULTS = {"CLAIMED", "SUCCESS", "OK", "ALREADY", "ALL", "DONE"}
STEP_ACTION_KEYS = {
    "step-checkin": "checkin",
    "step-travel-depart": "travel_depart",
    "step-travel-gift": "travel_gift",
    "step-tasks": "tasks",
    "step-makeup-redeem": "makeup_redeem",
    "step-lottery": "lottery",
}
FAIL_RESULTS = {"ERROR", "UNKNOWN", "NETWORK", "TIMEOUT", "NO_AUTH", "NO_SESSION",
                "AUTH_REJECTED", "FORBIDDEN", "FAILED"}


def _parse_duration(entry_time, account, history):
    """从控制台运行历史里匹配同一次执行的耗时（定时运行没有记录时返回 None）。"""
    try:
        when = datetime.strptime(entry_time, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    for row in history:
        if row.get("account") and row.get("account") != account:
            continue
        if not isinstance(row.get("duration_ms"), (int, float)):
            continue
        try:
            hwhen = datetime.strptime(row["time"], "%Y-%m-%d %H:%M:%S")
        except (ValueError, TypeError):
            continue
        if abs((hwhen - when).total_seconds()) <= 120:
            return int(row["duration_ms"])
    return None


def _build_steps(data):
    """把单次运行汇报整理成「今日领取」的 6 步清单。"""
    result = str(data.get("result") or "")
    step_action = str(data.get("step_action") or "")
    if step_action and step_action != "checkin":
        # 单项执行成长中心步骤时，本轮并不包含签到，不能拿该步骤的结果去改写签到状态。
        checkin_status, checkin_detail, credit = "idle", "等待运行", 0
    else:
        if result in OK_RESULTS:
            checkin_status = "done"
        elif result in FAIL_RESULTS:
            checkin_status = "failed"
        else:
            checkin_status = "idle"
        credit = int(data.get("credit") or 0) if result == "CLAIMED" else 0
        if result == "ALREADY":
            m = re.search(r"今日已签过[^；;]*", str(data.get("report") or ""))
            checkin_detail = (m.group(0) if m else "今日已签，未重复领取")[:80]
        elif checkin_status == "failed":
            checkin_detail = redact(str(data.get("report") or "领取失败"))[:80]
        elif checkin_status == "done":
            checkin_detail = "先查状态，未签才领"
        else:
            checkin_detail = "等待运行"
    steps = [{"key": "checkin", "title": "每日签到", "status": checkin_status,
              "detail": checkin_detail, "credits": credit}]

    structured = data.get("growth_steps")
    if isinstance(structured, list) and len(structured) == len(GROWTH_STEP_SPECS):
        for item in structured:
            if not isinstance(item, dict):
                continue
            steps.append({
                "key": str(item.get("key") or ""),
                "title": str(item.get("title") or ""),
                "status": str(item.get("status") or "idle"),
                "detail": redact(str(item.get("detail") or ""))[:80],
                "credits": int(item.get("credits") or 0),
            })
        return steps

    # 兼容旧日志：只有 growth 文本时按关键词归纳，不伪造成功。
    text = str(data.get("growth") if data.get("growth") is not None else data.get("report") or "")
    parts = [p.strip() for p in re.split(r"[；;]", text) if p.strip()]
    for key, title, keywords, idle_detail in GROWTH_STEP_SPECS:
        hits = [p for p in parts if any(kw in p for kw in keywords)]
        credits = sum(int(m.group(1)) for p in hits
                      for m in [re.search(r"\+(\d+)\s*积分", p)] if m)
        if any(("失败" in p or "异常" in p) for p in hits):
            status = "failed"
        elif any(("跳过" in p or "预算耗尽" in p) for p in hits) and not credits:
            status = "skipped"
        elif hits:
            status = "done"
        else:
            status = "idle"
        steps.append({"key": key, "title": title, "status": status,
                      "detail": redact(max(hits, key=len)[:80] if hits else idle_detail),
                      "credits": credits})
    return steps


ALL_SEGMENT_SPLIT = re.compile(r"；(?=\[)")
ALL_SEGMENT_RE = re.compile(r"^\[([^\]]+)\]\s*(.*)$")


def _expand_all_report(entry):
    """把多账号 ALL 汇总报告拆成按账号归属的条目，避免只算到 active 一个账号。"""
    data = entry.get("data") or {}
    report = str(data.get("report") or "")
    structured = data.get("accounts")
    if str(data.get("result") or "") == "ALL" and isinstance(structured, list) and structured:
        expanded = []
        for row in structured:
            if not isinstance(row, dict):
                continue
            name = str(row.get("account") or "").strip()
            if not name:
                continue
            item = {
                "time": entry["time"],
                "source": entry.get("source", "workbuddy"),
                "data": {"account": name, "result": row.get("result"),
                         "report": row.get("report") or "",
                         "growth": row.get("report") or ""},
            }
            if isinstance(row.get("growth_steps"), list):
                item["data"]["growth_steps"] = row["growth_steps"]
            expanded.append(item)
        if expanded:
            return expanded
    if str(data.get("result") or "") != "ALL" or "→" not in report:
        return [entry]
    tail = report.split("→", 1)[1].strip()
    expanded = []
    for part in ALL_SEGMENT_SPLIT.split(tail):
        m = ALL_SEGMENT_RE.match(part.strip())
        if not m:
            continue
        name, body = m.group(1).strip(), m.group(2).strip()
        if "今日已签过" in body or "已签到" in body:
            seg_result = "ALREADY"
        elif "领取成功" in body or "已领取" in body:
            seg_result = "CLAIMED"
        elif "失败" in body or "异常" in body:
            seg_result = "ERROR"
        else:
            seg_result = "ALL"
        expanded.append({
            "time": entry["time"],
            "source": entry.get("source", "workbuddy"),
            "data": {"account": name, "result": seg_result, "report": body, "growth": body},
        })
    return expanded or [entry]


STEP_STATUS_PRIORITY = {"idle": 1, "skipped": 2, "failed": 3, "done": 4}


def _merge_steps(step_lists):
    """同一账号当天多轮运行：合并步骤，让真实结果覆盖占位文案，积分按单次最高计。"""
    merged = []
    for group in zip(*step_lists):
        if not group:
            continue
        best = group[0]
        credits = 0
        for step in group:
            if STEP_STATUS_PRIORITY.get(step["status"], 0) >= STEP_STATUS_PRIORITY.get(best["status"], 0):
                best = step
            credits = max(credits, int(step.get("credits") or 0))
        merged.append({
            "key": best["key"], "title": best["title"],
            "status": best["status"], "detail": best["detail"],
            "credits": credits or int(best.get("credits") or 0),
        })
    return merged


def today_view():
    """「今日领取」视图：按账号聚合今天的运行结果与 6 步清单。"""
    today = datetime.now().strftime("%Y-%m-%d")
    accounts_info = run_cli("workbuddy", "accounts", timeout=20).get("result") or {}
    profiles = {a["name"]: a for a in (accounts_info.get("accounts") or [])
                if isinstance(a, dict) and a.get("name")}
    names = list(profiles)
    active = accounts_info.get("active") or (names[0] if names else "当前登录")
    if not names:
        names = ["当前登录"]
    logs = [e for e in read_logs("workbuddy", 300) if e["time"].startswith(today)]
    history = read_history(100)
    # 控制台手动触发的 auto/claim/step-* 等命令走 stdout，不写 signin.log；补入运行历史。
    run_actions = {"auto", "silent", "silent-poll", "silent-growth", "growth", "claim", "all"}
    run_actions |= set(STEP_ACTION_KEYS)
    for row in history:
        action = str(row.get("action") or "")
        if row.get("target") != "workbuddy" or action not in run_actions:
            continue
        if not str(row.get("time") or "").startswith(today):
            continue
        data = {"result": row.get("result"), "report": row.get("report"),
                "growth": row.get("report")}
        if row.get("account"):
            data["account"] = row["account"]
        if action in STEP_ACTION_KEYS:
            data["step_action"] = STEP_ACTION_KEYS[action]
        if isinstance(row.get("growth_steps"), list):
            data["growth_steps"] = row["growth_steps"]
        if isinstance(row.get("accounts"), list):
            data["accounts"] = row["accounts"]
        logs.append({"time": row["time"], "source": "workbuddy", "data": data})
    logs.sort(key=lambda e: e["time"], reverse=True)
    expanded = []
    for entry in logs:
        expanded.extend(_expand_all_report(entry))
    rows = []
    for name in names:
        matched = [e for e in expanded if (e["data"].get("account") or active) == name]
        matched.sort(key=lambda e: e["time"])
        parsed = [(_build_steps(e["data"]), e) for e in matched]
        steps = _merge_steps([s for s, _ in parsed]) if parsed else _build_steps({})
        # 摘要取最近一次有实质结果（非空跑）的记录，避免被最后一轮空跑盖掉。
        summary = next((e for s, e in reversed(parsed)
                        if any(x["status"] != "idle" for x in s)), None)
        latest = matched[-1] if matched else None
        data = (summary or latest)["data"] if (summary or latest) else {}
        result = str(data.get("result") or "")
        rows.append({
            "name": name,
            "active": name == active,
            "nickname": str(profiles.get(name, {}).get("nickname") or ""),
            "avatar_url": str(profiles.get(name, {}).get("avatar_url") or ""),
            "time": latest["time"] if latest else None,
            "time_short": latest["time"][11:16] if latest else None,
            "result": result or "PENDING",
            "report": redact(str(data.get("report") or "")),
            "credits_gained": sum(int(s.get("credits") or 0) for s in steps),
            "duration_ms": _parse_duration(latest["time"], name, history) if latest else None,
            "steps": steps,
            "done": sum(1 for s in steps if s["status"] == "done"),
            "total": len(steps),
        })
    sched = schedule_status()
    auto_labels = {"workbuddy-auto-signin", "WorkBuddyAutoSignin",
                   "WorkBuddyGrowthPoll", "cron"}
    auto = any(t["installed"] for t in sched["tasks"] if t["label"] in auto_labels)
    return {
        "date": today,
        "auto": auto,
        "accounts": rows,
        "active": active,
        "next_run": sched["next_run"],
        "next_run_label": sched["next_run_label"],
        "schedule": sched,
    }


def credits_view():
    """按账号只读查询积分余额与最近过期积分倒计时。"""
    accounts_info = run_cli("workbuddy", "accounts", timeout=25).get("result") or {}
    names = [a["name"] for a in (accounts_info.get("accounts") or [])
             if isinstance(a, dict) and a.get("name")]
    if not names:
        names = ["当前登录"]
    now = datetime.now()
    rows = []
    for name in names:
        out = run_cli("workbuddy", "credits",
                      account=None if name == "当前登录" else name, timeout=40)
        data = out.get("result") or {}
        expiring = data.get("expiring") if isinstance(data.get("expiring"), list) else []
        first = expiring[0] if expiring else None
        seconds, label = None, ""
        if first:
            try:
                expires = datetime.strptime(str(first.get("expire_at") or ""), "%Y-%m-%d %H:%M:%S")
                seconds = max(0, int((expires - now).total_seconds()))
                days, rem = divmod(seconds, 86400)
                hours, rem = divmod(rem, 3600)
                label = ("%d 天 %d 小时" % (days, hours)) if days else (
                    "%d 小时 %d 分" % (hours, rem // 60))
            except (ValueError, TypeError):
                pass
        rows.append({
            "name": name,
            "total": data.get("total"),
            "groups": data.get("groups") or [],
            "expiring": expiring[:12],
            "next_expire_at": first.get("expire_at") if first else None,
            "next_expire_remain": first.get("remain") if first else None,
            "countdown_seconds": seconds,
            "countdown_label": label,
            "error": None if data.get("result") == "CREDITS" else redact(
                str(data.get("report") or out.get("stderr") or "查询失败")),
        })
    return {"server_time": now.strftime("%Y-%m-%d %H:%M:%S"), "accounts": rows}


def usage_view(days=30, account=None, include_all=False):
    """按账号只读查询积分消耗明细。"""
    days = max(1, min(180, int(days)))
    if account:
        names = [account]
    else:
        accounts_info = run_cli("workbuddy", "accounts", timeout=25).get("result") or {}
        names = [a["name"] for a in (accounts_info.get("accounts") or [])
                 if isinstance(a, dict) and a.get("name")]
        if not names:
            names = ["当前登录"]
    now = datetime.now()
    rows = []
    for name in names:
        env = {"WORKBUDDY_USAGE_DAYS": str(days)}
        if include_all:
            env["WORKBUDDY_USAGE_ALL"] = "1"
        out = run_cli("workbuddy", "usage",
                      account=None if name == "当前登录" else name,
                      timeout=90, env=env)
        data = out.get("result") or {}
        ok = data.get("result") == "USAGE"
        records = (data.get("rows") or []) if ok else []
        if include_all:
            fields = ("time", "model", "credit", "client", "free_model")
            records = [{k: item.get(k) for k in fields} for item in records]
        rows.append({
            "name": name,
            "days": days,
            "spent": data.get("spent", 0) if ok else None,
            "count": data.get("count", 0) if ok else 0,
            "total_requests": data.get("total_requests", 0) if ok else 0,
            "truncated": bool(data.get("truncated")) or (not include_all and len(records) > 200),
            "rows": records if include_all else records[:200],
            "error": None if ok else redact(
                str(data.get("report") or out.get("stderr") or "查询失败")),
        })
    return {"server_time": now.strftime("%Y-%m-%d %H:%M:%S"),
            "days": days, "accounts": rows}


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

    def _body(self, limit=MAX_BODY):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > limit:
            raise ValueError("请求体为空或超过 %d KiB" % (limit // 1024))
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
        if path == "/api/today":
            return self._send(200, today_view())
        if path == "/api/logs":
            target = query.get("source", ["all"])[0]
            limit = min(max(int(query.get("limit", ["60"])[0]), 1), 300)
            sources = ["workbuddy", "qoder"] if target == "all" else [target]
            if any(s not in ("workbuddy", "qoder") for s in sources):
                return self._send(400, {"error": "source 无效"})
            entries = []
            for src in sources:
                entries.extend(read_logs(src, limit))
            if "workbuddy" in sources:
                entries.extend(read_history_entries(limit))
                entries.extend(read_schedule_log(limit))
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
        if path == "/api/credits":
            return self._send(200, credits_view())
        if path == "/api/usage":
            try:
                days = int(query.get("days", ["30"])[0])
            except ValueError:
                return self._send(400, {"error": "days 格式无效"})
            if not 1 <= days <= 180:
                return self._send(400, {"error": "days 须在 1~180 之间"})
            account = query.get("account", [None])[0]
            if account is not None and not NAME_RE.fullmatch(account):
                return self._send(400, {"error": "账号名格式无效"})
            scope = query.get("scope", ["charged"])[0]
            if scope not in ("charged", "models") or (account and account.lower() in RESERVED_ACCOUNT_NAMES):
                return self._send(400, {"error": "查询参数无效"})
            return self._send(200, usage_view(days=days, account=account, include_all=scope == "models"))
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        if not self._authorized():
            return self._send(401, {"error": "需要访问令牌", "auth_required": True})
        if not self._check_csrf():
            return self._send(403, {"error": "CSRF 校验失败，请刷新页面重试"})
        try:
            if parsed.path == "/api/accounts/upload":
                body = self._body(limit=MAX_UPLOAD_BODY)
                res = bind_upload(body.get("name"), body.get("content"), bool(body.get("force")))
                if not res["ok"]:
                    res["error"] = res.get("report") or "绑定失败"
                    return self._send(400, res)
                return self._send(200, res)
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
            if parsed.path == "/api/schedule":
                try:
                    return self._send(200, schedule_manage(body))
                except RuntimeError as exc:
                    return self._send(409, {"error": str(exc)})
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


def _resolve_auth_token(host, custom_token, no_token, parser):
    """按监听地址与显式开关决定访问令牌；no_token 时返回 (None, False)。"""
    if no_token:
        if custom_token:
            parser.error("--no-token 与 --token 不能同时使用")
        return None, False
    remote = host not in ("127.0.0.1", "localhost", "::1")
    if not (remote or custom_token):
        return None, False
    token = custom_token or secrets.token_urlsafe(24)
    if len(token) < 16:
        parser.error("访问令牌至少需要 16 个字符")
    return token, not custom_token


def main(argv=None):
    global AUTH_TOKEN
    parser = argparse.ArgumentParser(description="WorkBuddy Auto Signin 本地 Web 控制台")
    parser.add_argument("--host", default="127.0.0.1",
                        help="监听地址：默认 127.0.0.1；远程访问可用 0.0.0.0（默认启用令牌认证）")
    parser.add_argument("--port", type=int, default=8765, help="监听端口，默认 8765")
    parser.add_argument("--token", default=None,
                        help="自定义访问令牌（至少 16 字符）；非回环监听时若省略则自动生成")
    parser.add_argument("--no-token", action="store_true",
                        help="关闭访问令牌认证（仅限受信任的隔离网络，勿暴露公网）")
    args = parser.parse_args(argv)
    if not SIGNIN_SCRIPT.is_file() or not QODER_SCRIPT.is_file():
        parser.error("请在仓库根目录运行 dashboard.py（找不到 signin.py / qoder_signin.py）")

    remote = args.host not in ("127.0.0.1", "localhost", "::1")
    token, generated = _resolve_auth_token(args.host, args.token, args.no_token, parser)
    AUTH_TOKEN = token
    if args.no_token:
        if TOKEN_FILE.is_file():
            TOKEN_FILE.unlink()
        print("!" * 64)
        print("已关闭访问令牌认证：任何能访问该端口的人都可操作签到与账号")
        print("请仅在 Tailscale / VPN 等隔离网络内使用，勿暴露公网")
        print("!" * 64)
    elif token:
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
