(() => {
  const $ = (id) => document.getElementById(id);
  const TOKEN_KEY = "workbuddy-dashboard-token";
  const esc = (v) => String(v == null ? "" : v).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));

  function showAuth() {
    if ($("auth-overlay").hidden) $("auth-token").focus();
    $("auth-overlay").hidden = false;
  }

  async function api(path, options = {}) {
    const token = sessionStorage.getItem(TOKEN_KEY) || "";
    const init = Object.assign({ headers: { "X-Dashboard-Request": "1", "X-Dashboard-Token": token } }, options);
    if (init.body && typeof init.body === "object" && !(init.body instanceof FormData)) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(init.body);
    }
    const resp = await fetch(path, init);
    const data = await resp.json().catch(() => ({}));
    if (resp.status === 401) {
      sessionStorage.removeItem(TOKEN_KEY);
      showAuth();
      const err = new Error(data.error || "需要访问令牌");
      err.authRequired = true;
      throw err;
    }
    if (!resp.ok) throw new Error(data.error || ("HTTP " + resp.status));
    return data;
  }

  function badgeFor(result) {
    const r = String(result || "").toUpperCase();
    if (["SUCCESS", "CLAIMED", "OK", "ALREADY", "ALL", "DONE", "BOUND", "ACTIVE", "UNBOUND", "ACCOUNTS", "HELP", "NO_CAMPAIGN"].includes(r)) {
      return ["badge-green", r];
    }
    if (["DEFERRED", "SKIPPED", "NO_AUTH", "NO_SESSION", "NO_ACCOUNTS", "PENDING"].includes(r)) {
      return ["badge-amber", r || "待处理"];
    }
    if (["ERROR", "FAILED", "AUTH_REJECTED", "NETWORK", "TIMEOUT", "FORBIDDEN"].includes(r)) {
      return ["badge-red", r || "失败"];
    }
    return ["badge-gray", r || "已完成"];
  }

  function renderOverview(o) {
    $("env-chip").textContent = `${o.platform} · Python ${o.python}`;
    const lastWb = o.today.last_workbuddy;
    const wbResult = lastWb && (lastWb.data.result || lastWb.data.growth_result || lastWb.data.accounts ? lastWb.data.result : "");
    const checkinOk = o.today.runs > 0 && lastWb && !/ERROR|NO_AUTH|NO_SESSION|FAILED/.test(String(lastWb.data.result || ""));
    $("kpi-checkin").textContent = checkinOk ? "已运行" : (o.today.runs ? "需关注" : "未运行");
    $("kpi-checkin").className = "kpi-value" + (checkinOk ? " accent" : "");
    $("kpi-checkin-sub").textContent = lastWb ? `${lastWb.time} · ${lastWb.data.result || "见日志"}` : "今日尚无 WorkBuddy 记录";
    $("kpi-credits").textContent = o.today.credits_gained || 0;
    $("kpi-runs").textContent = `今日 ${o.today.runs} 条运行日志`;
    const count = o.accounts.count || 0;
    $("kpi-accounts").textContent = count;
    $("kpi-accounts-sub").textContent = count ? `当前账号：${o.accounts.active || "默认"}` : "未绑定，使用客户端当前登录";
    const tasks = o.schedule.tasks || [];
    const installed = tasks.filter((t) => t.installed).length;
    $("kpi-schedule").textContent = `${installed} / ${tasks.length} 已启用`;
    $("kpi-schedule-sub").textContent = o.schedule.platform + " · " + (installed ? "系统定时运行中" : "未检测到定时任务");

    renderAccounts(o.accounts);
    renderSchedule(o.schedule);
  }

  function renderAccounts(a) {
    const box = $("accounts-box");
    if (!a.accounts || !a.accounts.length) {
      box.innerHTML = `<div class="empty">${esc(a.report || "还没有绑定账号")}</div>`;
      return;
    }
    const rows = a.accounts.map((row) => {
      const [cls, label] = badgeFor(row.last_result);
      return `<tr>
        <td><strong>${esc(row.name)}</strong>${row.active ? ' <span class="badge badge-blue">当前</span>' : ""}</td>
        <td><code>${esc(row.uid || "—")}</code></td>
        <td>${esc(row.endpoint || "—")}</td>
        <td>${row.credential_exists ? '<span class="badge badge-green">已缓存</span>' : '<span class="badge badge-amber">缺失</span>'}</td>
        <td><span class="${cls}">${esc(label)}</span>${row.last_run_at ? `<span class="report">${esc(row.last_run_at)}</span>` : ""}</td>
        <td>
          <button class="btn btn-sm" data-account-run="${esc(row.name)}" type="button">运行</button>
          ${row.active ? "" : `<button class="btn btn-sm" data-account-action="use" data-account="${esc(row.name)}" type="button">设为当前</button>`}
          <button class="btn btn-sm btn-danger" data-account-action="unbind" data-account="${esc(row.name)}" type="button">解绑</button>
        </td>
      </tr>`;
    }).join("");
    box.innerHTML = `<table><thead><tr><th>账号</th><th>UID</th><th>端点</th><th>凭据</th><th>最近结果</th><th>操作</th></tr></thead><tbody>${rows}</tbody></table>`;
  }

  function renderSchedule(s) {
    const rows = (s.tasks || []).map((t) => `
      <div class="schedule-row">
        <div><code>${esc(t.label)}</code> <span class="muted">· ${esc(t.manager)}</span></div>
        ${t.installed ? '<span class="badge badge-green">已启用</span>' : '<span class="badge badge-gray">未启用</span>'}
      </div>`).join("");
    $("schedule-box").innerHTML = rows + `<p class="muted">${esc(s.hint || "")}</p>`;
  }

  function renderLogs(entries) {
    const box = $("logs-box");
    if (!entries.length) {
      box.innerHTML = '<div class="empty">暂无运行日志。点击上方按钮触发一次即可生成记录。</div>';
      return;
    }
    box.innerHTML = entries.map((e) => {
      const d = e.data || {};
      const result = d.result || d.growth_result || d.accounts || "";
      const [cls, label] = badgeFor(result);
      const report = d.report || d.notification_warning || "";
      const src = e.source === "qoder" ? "Qoder" : "WorkBuddy";
      return `<div class="log-item">
        <div class="log-top">
          <span class="log-time">${esc(e.time)}</span>
          <span class="badge ${e.source === "qoder" ? "badge-purple" : "badge-blue"}">${src}</span>
          <span class="${cls}">${esc(label)}</span>
          ${d.credits_gained ? `<span class="badge badge-green">+${esc(d.credits_gained)} 积分</span>` : ""}
        </div>
        ${report ? `<div class="log-report">${esc(report)}</div>` : ""}
        <details class="log-raw"><summary>查看原始 JSON</summary><pre>${esc(JSON.stringify(d, null, 2))}</pre></details>
      </div>`;
    }).join("");
  }

  function renderConfig(cfg) {
    const map = [
      ["WORKBUDDY_SERVERCHAN_SENDKEY", "cfg-sendkey", "hint-sendkey"],
      ["WORKBUDDY_FEISHU_WEBHOOK", "cfg-webhook", "hint-webhook"],
      ["WORKBUDDY_FEISHU_SECRET", "cfg-secret", "hint-secret"],
    ];
    for (const [key, inputId, hintId] of map) {
      const state = cfg.env[key] || {};
      $(hintId).textContent = state.set ? `已配置：${state.masked}${state.from_process_env ? "（进程环境变量）" : ""}` : "未配置";
      $(inputId).value = "";
    }
  }

  function showResult(job) {
    const panel = $("result-panel");
    panel.hidden = false;
    const out = job.output || {};
    const r = out.result || {};
    const [cls, label] = badgeFor(job.state === "running" ? "PENDING" : (r.result || (job.state === "failed" ? "FAILED" : "OK")));
    const report = r.report || out.stderr || (job.state === "running" ? "正在执行，请稍候…" : "（无报告）");
    $("result-body").innerHTML = `
      <div class="result-meta">
        <span class="${cls}">${esc(label)}</span>
        <span>${esc(job.target)} · ${esc(job.action)}</span>
        ${job.account ? `<span>账号：${esc(job.account)}</span>` : ""}
        <span>${esc(job.started_at)}</span>
        ${out.duration_ms != null ? `<span>耗时 ${(out.duration_ms / 1000).toFixed(1)}s</span>` : ""}
        <span>退出码 ${esc(out.exit_code == null ? "—" : out.exit_code)}</span>
      </div>
      <div class="result-report">${esc(report)}</div>
      ${out.stdout || out.stderr ? `<details class="log-raw"><summary>查看完整输出</summary><pre>${esc((out.stdout || "") + (out.stderr ? "\n[stderr]\n" + out.stderr : ""))}</pre></details>` : ""}`;
    panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  async function runAction(target, action, account, force) {
    try {
      const { job } = await api("/api/run", {
        method: "POST",
        body: { target, action, account: account || null, force: !!force },
      });
      showResult(job);
      pollJob(job.id);
    } catch (err) {
      alert("执行失败：" + err.message);
    }
  }

  async function pollJob(id) {
    for (let i = 0; i < 120; i++) {
      await new Promise((r) => setTimeout(r, 1000));
      const job = await api("/api/jobs/" + id).catch(() => null);
      if (!job) return;
      showResult(job);
      if (job.state !== "running") {
        refreshAll();
        return;
      }
    }
  }

  async function refreshAll() {
    try {
      const [overview, logs, cfg] = await Promise.all([
        api("/api/overview"),
        api("/api/logs?source=" + encodeURIComponent($("log-source").value) + "&limit=60"),
        api("/api/config"),
      ]);
      renderOverview(overview);
      renderLogs(logs.entries || []);
      renderConfig(cfg);
      $("auth-overlay").hidden = true;
    } catch (err) {
      if (!err.authRequired) $("env-chip").textContent = "连接失败：" + err.message;
    }
  }

  function showNotice(title, report) {
    const panel = $("result-panel");
    panel.hidden = false;
    $("result-body").innerHTML = `
      <div class="result-meta"><span class="badge badge-blue">${esc(title)}</span></div>
      <div class="result-report">${esc(report)}</div>`;
    panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  document.addEventListener("click", async (ev) => {
    const runBtn = ev.target.closest("button[data-account-run]");
    if (runBtn) {
      await runAction("workbuddy", "auto", runBtn.dataset.accountRun);
      return;
    }
    const actionBtn = ev.target.closest("button[data-action]");
    if (actionBtn) {
      actionBtn.disabled = true;
      await runAction(actionBtn.dataset.target, actionBtn.dataset.action);
      setTimeout(() => { actionBtn.disabled = false; }, 1200);
      return;
    }
    const accountBtn = ev.target.closest("button[data-account-action]");
    if (accountBtn) {
      const op = accountBtn.dataset.accountAction;
      const name = accountBtn.dataset.account;
      if (op === "unbind" && !confirm(`确定解绑账号「${name}」并删除其凭据副本吗？`)) return;
      await runAction("workbuddy", op, name, op === "bind");
    }
  });

  $("bind-btn").addEventListener("click", async () => {
    const name = $("bind-name").value.trim();
    if (!name) return alert("请输入账号名");
    await runAction("workbuddy", "bind", name, $("bind-force").checked);
    $("bind-name").value = "";
  });
  $("switch-prep-btn").addEventListener("click", async () => {
    if (!confirm("将优雅关闭 WorkBuddy 客户端，并把当前登录凭据移走备份（不会删除、不会点退出登录）。\n\n完成后请在新打开的客户端登录下一个账号，再回来点「绑定当前登录」。\n\n继续吗？")) return;
    const btn = $("switch-prep-btn");
    btn.disabled = true;
    try {
      const data = await api("/api/switch-prep", { method: "POST", body: { reopen: true } });
      showNotice("切换账号准备完成", data.report + "\n备份文件：" + data.backup);
    } catch (err) { alert("切换准备失败：" + err.message); }
    finally { btn.disabled = false; }
  });
  $("refresh-btn").addEventListener("click", refreshAll);
  $("refresh-schedule").addEventListener("click", refreshAll);
  $("log-source").addEventListener("change", () => api("/api/logs?source=" + encodeURIComponent($("log-source").value) + "&limit=60").then((d) => renderLogs(d.entries || [])));
  $("close-result").addEventListener("click", () => { $("result-panel").hidden = true; });

  $("save-config").addEventListener("click", async () => {
    const updates = {};
    const sendkey = $("cfg-sendkey").value.trim();
    const webhook = $("cfg-webhook").value.trim();
    const secret = $("cfg-secret").value.trim();
    if (sendkey) updates.WORKBUDDY_SERVERCHAN_SENDKEY = sendkey;
    if (webhook) updates.WORKBUDDY_FEISHU_WEBHOOK = webhook;
    if (secret) updates.WORKBUDDY_FEISHU_SECRET = secret;
    if (!Object.keys(updates).length) return alert("请至少填写一项，或点「清空全部通知」");
    try {
      const data = await api("/api/config", { method: "POST", body: { updates } });
      renderConfig(data);
      alert("配置已保存（.env 权限 0600）");
    } catch (err) { alert("保存失败：" + err.message); }
  });

  $("clear-config").addEventListener("click", async () => {
    if (!confirm("确定清空 .env 中的 Server酱与飞书通知配置吗？")) return;
    try {
      const data = await api("/api/config", {
        method: "POST",
        body: { updates: {
          WORKBUDDY_SERVERCHAN_SENDKEY: "",
          WORKBUDDY_FEISHU_WEBHOOK: "",
          WORKBUDDY_FEISHU_SECRET: "",
        } },
      });
      renderConfig(data);
      alert("已清空通知配置");
    } catch (err) { alert("清空失败：" + err.message); }
  });

  async function unlock() {
    const token = $("auth-token").value.trim();
    if (!token) return;
    $("auth-error").textContent = "";
    sessionStorage.setItem(TOKEN_KEY, token);
    try {
      await api("/api/overview");
      $("auth-overlay").hidden = true;
      $("auth-token").value = "";
      refreshAll();
    } catch (err) {
      $("auth-error").textContent = err.authRequired ? "令牌不正确，请重试" : err.message;
    }
  }
  $("auth-submit").addEventListener("click", unlock);
  $("auth-token").addEventListener("keydown", (ev) => { if (ev.key === "Enter") unlock(); });

  refreshAll();
  setInterval(refreshAll, 15000);
})();
