(() => {
  const $ = (id) => document.getElementById(id);
  const TOKEN_KEY = "workbuddy-dashboard-token";
  const esc = (v) => String(v == null ? "" : v).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));

  const SVG = {
    check: '<svg viewBox="0 0 24 24"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>',
    minus: '<svg viewBox="0 0 24 24"><path d="M6 12h12"/></svg>',
    warn: '<svg viewBox="0 0 24 24"><path d="M12 8v5M12 16.5h.01"/><circle cx="12" cy="12" r="9"/></svg>',
    checkin: '<svg viewBox="0 0 24 24"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>',
    travel_depart: '<svg viewBox="0 0 24 24"><path d="M4 17l15-10-4 12-3.5-5L4 17z"/><path d="M11.5 14L19 7"/></svg>',
    travel_gift: '<svg viewBox="0 0 24 24"><rect x="4" y="9" width="16" height="11" rx="2"/><path d="M4 13h16M12 9v11"/><path d="M12 9c-3 0-4.5-1-4.5-2.5S9.5 4 11 5.5 12 9 12 9zm0 0c3 0 4.5-1 4.5-2.5S14.5 4 13 5.5 12 9 12 9z"/></svg>',
    tasks: '<svg viewBox="0 0 24 24"><rect x="5" y="4" width="14" height="16" rx="2"/><path d="M9 9h6M9 13h6M9 17h3"/></svg>',
    makeup_redeem: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="8"/><path d="M12 7.5V12l3 2"/></svg>',
    lottery: '<svg viewBox="0 0 24 24"><path d="M12 4l2.2 4.8 5.3.6-3.9 3.6 1.1 5.2L12 15.7l-4.7 2.5 1.1-5.2L4.5 9.4l5.3-.6L12 4z"/></svg>',
  };
  const STEP_COLORS = {
    checkin: "", travel_depart: "green", travel_gift: "green",
    tasks: "purple", makeup_redeem: "blue", lottery: "amber",
  };
  const STEP_OK_LABEL = {
    checkin: "成功", travel_depart: "已派", travel_gift: "成功",
    tasks: "已同步", makeup_redeem: "正常", lottery: "完成",
  };

  const DEMO = {
    auto: true,
    next_run_label: "明天 00:05",
    accounts: [
      {
        name: "work", active: true, time_short: "00:05", duration_ms: 3000,
        steps: [
          { key: "checkin", title: "每日签到", status: "done", credits: 100, detail: "先查状态，未签才领" },
          { key: "travel_depart", title: "派 Buddy 出行", status: "done", credits: 0, detail: "去咖啡馆 · 2h 后回" },
          { key: "travel_gift", title: "成长中心 · 旅行礼物", status: "done", credits: 8, detail: "" },
          { key: "tasks", title: "多端任务 · 接单与领奖", status: "done", credits: 0, detail: "桌面 + 小程序去重" },
          { key: "makeup_redeem", title: "断登补签 & 连登兑换", status: "done", credits: 0, detail: "连签无断点" },
          { key: "lottery", title: "开盲盒 & 余额汇总", status: "done", credits: 0, detail: "已查剩余积分" },
        ],
      },
      {
        name: "home", active: false, time_short: "00:05", duration_ms: 2400,
        steps: [
          { key: "checkin", title: "每日签到", status: "done", credits: 100, detail: "先查状态，未签才领" },
          { key: "travel_depart", title: "派 Buddy 出行", status: "idle", credits: 0, detail: "今日名额已用完" },
          { key: "travel_gift", title: "成长中心 · 旅行礼物", status: "done", credits: 0, detail: "今日无可领礼物" },
          { key: "tasks", title: "多端任务 · 接单与领奖", status: "done", credits: 0, detail: "桌面 + 小程序去重" },
          { key: "makeup_redeem", title: "断登补签 & 连登兑换", status: "idle", credits: 0, detail: "连签无断点" },
          { key: "lottery", title: "开盲盒 & 余额汇总", status: "done", credits: 0, detail: "已查剩余积分" },
        ],
      },
      {
        name: "client", active: false, time_short: "00:05", duration_ms: 2800,
        steps: [
          { key: "checkin", title: "每日签到", status: "done", credits: 100, detail: "先查状态，未签才领" },
          { key: "travel_depart", title: "派 Buddy 出行", status: "done", credits: 0, detail: "去图书馆 · 2h 后回" },
          { key: "travel_gift", title: "成长中心 · 旅行礼物", status: "done", credits: 8, detail: "" },
          { key: "tasks", title: "多端任务 · 接单与领奖", status: "done", credits: 0, detail: "桌面 + 小程序去重" },
          { key: "makeup_redeem", title: "断登补签 & 连登兑换", status: "done", credits: 0, detail: "连签无断点" },
          { key: "lottery", title: "开盲盒 & 余额汇总", status: "done", credits: 0, detail: "已查剩余积分" },
        ],
      },
    ],
  };

  let demoMode = false;
  let selectedAccount = null;
  let revealCount = 99;
  let replayTimer = null;
  let realToday = null;
  let creditsData = null;
  let creditsPending = false;
  let usageData = null;
  let usageLoading = false;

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

  function statusMarkup(step) {
    const status = step.status || "idle";
    const label = status === "done"
      ? (STEP_OK_LABEL[step.key] || "成功")
      : status === "failed" ? "失败" : status === "skipped" ? "跳过" : "无需处理";
    const icon = status === "done" ? SVG.check : status === "failed" ? SVG.warn : SVG.minus;
    return `<span class="step-status ${esc(status)}">${icon}${esc(label)}</span>`;
  }

  function avatarMarkup(row) {
    const label = esc((row.nickname || row.name || "?").slice(0, 1));
    const fallback = `<span class="avatar avatar-fallback">${label}</span>`;
    if (row.avatar_url && /^https:\/\//.test(row.avatar_url)) {
      return `<span class="avatar-wrap">${fallback}<img class="avatar" src="${esc(row.avatar_url)}" alt="" referrerpolicy="no-referrer" onerror="this.style.display='none'"></span>`;
    }
    return fallback;
  }

  function stepPending(step) {
    return step.status === "idle" && (step.detail === "等待运行" || step.detail === "等待派出");
  }

  function summarizeSteps(steps) {
    const total = steps.length || 6;
    const done = steps.filter((s) => s.status === "done").length;
    const failed = steps.some((s) => s.status === "failed");
    const settled = steps.filter((s) => s.status === "done" || (s.status === "idle" && !stepPending(s))).length;
    const complete = !failed && total > 0 && settled === total;
    return { total, done, failed, settled, complete };
  }

  function renderToday() {
    const data = demoMode ? DEMO : (realToday || { accounts: [], next_run_label: null });
    const rows = data.accounts || [];
    if (!rows.some((r) => r.name === selectedAccount)) {
      const active = rows.find((r) => r.active) || rows[0];
      selectedAccount = active ? active.name : null;
    }
    const row = rows.find((r) => r.name === selectedAccount) || { steps: [], done: 0, total: 0 };
    const steps = row.steps || [];
    const { total, done, failed, settled, complete } = summarizeSteps(steps);

    $("account-pills").innerHTML = rows.map((r) => `
      <button class="account-pill ${r.name === selectedAccount ? "active" : ""}" data-account-pill="${esc(r.name)}" title="绑定名：${esc(r.name)}" type="button">
        ${avatarMarkup(r)}
        <span class="pill-name">${esc(r.nickname || r.name)}</span>
        ${r.nickname && r.nickname !== r.name ? `<span class="pill-alias">${esc(r.name)}</span>` : ""}
      </button>`).join("");

    const badge = $("today-badge");
    badge.className = "pill-status " + (failed ? "failed" : complete ? "done" : "idle");
    badge.textContent = failed ? "需要关注"
      : complete ? (demoMode || data.auto ? "已自动完成" : "已完成")
      : done ? "部分完成" : "等待运行";
    $("today-trigger").textContent = row.time_short ? `${row.time_short} 触发` : "等待触发";
    const secs = row.duration_ms != null ? (row.duration_ms / 1000).toFixed(1) + "s" : "—";
    $("today-subtitle").textContent = `先查状态，未签才领 · 本次用时 ${secs}`;

    const visible = steps.slice(0, revealCount);
    $("steps-list").innerHTML = visible.map((s, i) => `
      <div class="step-row" style="animation-delay:${Math.min(i * 35, 280)}ms">
        <span class="step-icon ${esc(STEP_COLORS[s.key] || "")}">${SVG[s.key] || SVG.check}</span>
        <span class="step-title">${esc(s.title)}</span>
        <span class="step-meta">
          ${s.detail ? `<span class="step-detail">${esc(s.detail)}</span>` : ""}
          ${s.credits ? `<span class="step-credit">+${esc(s.credits)} 积分</span>` : ""}
          ${statusMarkup(s)}
          ${demoMode ? "" : `<button class="step-run" type="button" data-step-action="step-${esc(s.key.replace(/_/g, "-"))}" title="只对当前账号执行这一步">执行</button>`}
        </span>
      </div>`).join("");

    $("today-jump").hidden = demoMode;
    $("today-report").textContent = row.report ? row.report.slice(0, 120) : "";
    const doneAccounts = rows.filter((r) => summarizeSteps(r.steps || []).complete).length;
    $("nav-today-count").textContent = rows.length ? `${doneAccounts}/${rows.length}` : "—";
    $("nav-today-count").title = `今日已完成 ${doneAccounts}/${rows.length} 个账号`;
    $("nav-accounts-count").textContent = String(rows.length);
    $("mode-chip").textContent = demoMode
      ? `运行示例 · ${rows.length} 个账号`
      : `${realToday && realToday.schedule ? realToday.schedule.platform : "—"} · ${rows.length} 个账号`;
    $("demo-btn").textContent = demoMode ? "返回真实数据" : "运行示例";
    $("replay-btn").hidden = !demoMode;

    const next = demoMode ? DEMO.next_run_label : (data.next_run_label || "未检测到定时任务");
    $("next-run").textContent = "下次运行 " + next;
    $("progress-fill").style.width = total ? (settled / total * 100) + "%" : "0%";
    $("progress-text").textContent = `${settled} / ${total} 项完成`;
    $("foot-text").textContent = demoMode ? "示例数据演示中" : (complete ? "今日领取已完成" : "已连接本机控制台");
    $("foot-dot").className = "dot" + (demoMode || !complete ? " off" : "");
    $("status-dot").className = "dot" + (complete ? "" : " off");
    renderCreditStrip();
  }

  function replay() {
    if (!demoMode) return;
    if (replayTimer) clearInterval(replayTimer);
    revealCount = 0;
    renderToday();
    let i = 0;
    replayTimer = setInterval(() => {
      i += 1;
      revealCount = i;
      renderToday();
      if (i >= 6) { clearInterval(replayTimer); replayTimer = null; }
    }, 260);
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
        <td><div class="account-cell">${avatarMarkup(row)}<div><strong>${esc(row.nickname || row.name)}</strong>${row.nickname && row.nickname !== row.name ? `<span class="alias">${esc(row.name)}</span>` : ""}${row.active ? ' <span class="badge badge-blue">当前</span>' : ""}</div></div></td>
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

  function renderCredits() {
    const box = $("credits-box");
    if (!creditsData) { box.innerHTML = '<p class="muted">加载中…</p>'; return; }
    const rows = creditsData.accounts || [];
    if (!rows.length) { box.innerHTML = '<div class="empty">暂无积分数据</div>'; return; }
    box.innerHTML = rows.map((r) => {
      const next = r.next_expire_at
        ? `<div class="credit-next">最近过期 <strong>${esc(r.next_expire_remain)} 积分</strong> · ${esc(r.next_expire_at)} · 倒计时 <strong>${esc(r.countdown_label || "—")}</strong></div>`
        : '<div class="credit-next muted">暂无即将过期的积分</div>';
      const groups = (r.groups || []).filter((g) => g.remain > 0)
        .map((g) => `<span class="credit-group">${esc(g.name)} ${esc(g.remain)}</span>`).join("");
      const expiring = (r.expiring || []).map((e) => `
        <div class="credit-expire-row">
          <span>${esc(e.expire_at)}</span>
          <span>${esc(e.reason || e.name || "赠送积分")}</span>
          <strong>${esc(e.remain)} 积分</strong>
        </div>`).join("");
      return `<div class="card credit-card">
        <div class="credit-card-head">
          <strong>${esc(r.name)}</strong>
          <span class="credit-total">${r.total == null ? "—" : esc(r.total)} <small>积分</small></span>
        </div>
        ${next}
        ${groups ? `<div class="credit-groups">${groups}</div>` : ""}
        ${r.error ? `<p class="hint">${esc(r.error)}</p>` : ""}
        ${expiring ? `<details class="credit-detail"><summary>即将过期明细（${r.expiring.length} 笔）</summary>${expiring}</details>` : ""}
      </div>`;
    }).join("");
  }

  function renderCreditStrip() {
    const strip = $("credit-strip");
    const rows = (creditsData && creditsData.accounts) || [];
    const selected = rows.find((r) => r.name === selectedAccount) || rows[0];
    if (demoMode || !selected || selected.total == null) { strip.hidden = true; return; }
    strip.hidden = false;
    $("credit-strip-text").textContent = selected.next_expire_at
      ? `当前 ${selected.total} 积分 · 最近过期 ${selected.next_expire_remain} 积分（${selected.countdown_label || selected.next_expire_at}）`
      : `当前 ${selected.total} 积分 · 暂无即将过期积分`;
  }

  async function loadUsage() {
    if (usageLoading) return;
    usageLoading = true;
    const days = $("usage-days").value;
    $("usage-box").innerHTML = '<p class="muted">正在查询消耗记录…</p>';
    try {
      usageData = await api("/api/usage?days=" + encodeURIComponent(days));
      renderUsage();
    } catch (err) {
      $("usage-box").innerHTML = `<div class="empty">查询失败：${esc(err.message)}</div>`;
    } finally {
      usageLoading = false;
    }
  }

  function renderUsage() {
    const box = $("usage-box");
    const rows = (usageData && usageData.accounts) || [];
    if (!rows.length) { box.innerHTML = '<div class="empty">暂无消耗记录</div>'; return; }
    box.innerHTML = rows.map((r) => {
      const items = (r.rows || []).map((u) => {
        const title = (u.request || "未命名请求").replace(/\s+/g, " ").slice(0, 90);
        return `<div class="usage-row">
          <div class="usage-main">
            <span class="usage-time">${esc(u.time || "—")}</span>
            <span class="usage-request" title="${esc(u.request)}">${esc(title)}</span>
          </div>
          <div class="usage-meta">
            <span class="usage-model">${esc(u.model || "—")}</span>
            <span class="usage-client">${esc(u.client || "—")}</span>
            <strong class="usage-credit">−${esc(u.credit)}</strong>
          </div>
        </div>`;
      }).join("");
      const summary = r.error
        ? `<p class="hint">${esc(r.error)}</p>`
        : `<p class="usage-summary">扣分请求 <strong>${esc(r.count)}</strong> 笔 · 合计消耗 <strong>${esc(r.spent)}</strong> 积分 · 窗口内共 ${esc(r.total_requests)} 次请求${r.truncated ? "（仅展示最近部分记录）" : ""}</p>`;
      return `<div class="card usage-card">
        <div class="credit-card-head"><strong>${esc(r.name)}</strong><span class="credit-total">${r.spent == null ? "—" : esc(r.spent)} <small>积分</small></span></div>
        ${summary}
        ${items ? `<div class="usage-list">${items}</div>` : '<div class="empty">所选时间范围内暂无消耗记录</div>'}
      </div>`;
    }).join("");
  }

  function renderSchedule(s) {
    const rows = (s.tasks || []).map((t) => `
      <div class="schedule-row">
        <div><code>${esc(t.label)}</code> <span class="muted">· ${esc(t.manager)}</span></div>
        ${t.installed ? '<span class="badge badge-green">已启用</span>' : '<span class="badge badge-gray">未启用</span>'}
      </div>`).join("");
    const next = s.next_run_label ? `<p class="hint">下次触发：${esc(s.next_run_label)}（按已安装任务配置推算）</p>` : "";
    $("schedule-box").innerHTML = rows + next + `<p class="muted">${esc(s.hint || "")}</p>`;
    const cfg = s.config || {};
    $("schedule-manage").hidden = !cfg.editable;
    if (cfg.editable) {
      $("sched-hour").value = cfg.hour == null ? 0 : cfg.hour;
      $("sched-minute").value = cfg.minute == null ? 5 : cfg.minute;
      $("sched-interval").value = cfg.interval_hours == null ? 4 : cfg.interval_hours;
      $("sched-toggle").hidden = !cfg.enabled;
      $("sched-save").textContent = cfg.enabled ? "保存执行时间" : "保存并启用";
    }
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
    $("result-title").textContent = "执行结果 · " + job.action;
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
    $("inline-result").innerHTML = $("result-body").innerHTML;
  }

  let modelRequest = 0, modelRows = [], modelPage = 0;
  const mu = key => $("mu-" + key);
  const points = n => n > 0 && n < 0.005 ? "&lt;0.01" : n.toFixed(2);
  function optionsFor(key, label, values) {
    mu(key).replaceChildren(new Option(label, ""), ...values.map(v => new Option(v, v)));
  }
  function totals(rows) {
    const t = {free: 0, paid: 0, zero: 0, unknown: 0, spent: 0};
    for (const r of rows) {
      if (r.free_model) t.free++;
      t[r.kind]++;
      t.spent += r.credit || 0;
    }
    return t;
  }
  async function loadModels() {
    const id = ++modelRequest;
    mu("account").onchange = null;
    mu("account").disabled = true;
    mu("detail").hidden = true;
    mu("summary").textContent = "";
    mu("time").textContent = demoMode ? "示例模式下不查询账号用量" : "正在读取用量…";
    if (demoMode) return;
    const days = Number(mu("days").value);
    try {
      const data = await api(`/api/usage?scope=models&days=${days}`);
      if (id !== modelRequest || demoMode) return;
      const previous = mu("account").value;
      optionsFor("account", "全部账号", data.accounts.map(a => a.name));
      if (data.accounts.some(a => a.name === previous)) mu("account").value = previous;
      mu("time").textContent = `查询于 ${data.server_time.slice(11, 16)}`;
      const render = () => renderModels(data, days);
      mu("account").disabled = false;
      mu("account").onchange = render;
      render();
    } catch (error) {
      if (id === modelRequest) mu("time").textContent = "查询失败，请刷新重试 · " + error.message;
    }
  }
  function renderModels(data, days) {
    const accounts = data.accounts.filter(a => !mu("account").value || a.name === mu("account").value);
    const issues = accounts.filter(a => a.error || a.truncated).map(a =>
      `${esc(a.name)} · ${a.error ? esc(a.error) : `已读取 ${a.rows.length} / ${a.total_requests || "未知"} 条，可缩短日期范围`}`);
    const warning = issues.length ? `<p class="mu-warning">仅统计已读取的记录<br>${issues.join("<br>")}</p>` : "";
    mu("detail").hidden = true;
    if (!accounts.some(a => !a.error)) {
      mu("summary").innerHTML = warning || "暂无可查询的账号";
      return;
    }
    modelRows = accounts.flatMap(a => a.rows.map(r => ({...r, name:a.name, model:r.model || "未知模型",
      day:(r.time || "").slice(0,10), kind:r.credit == null ? "unknown" : r.credit > 0 ? "paid" : "zero"})))
      .sort((a,b) => (b.time || "").localeCompare(a.time || ""));
    const dates = Array.from({length:days}, (_,i) => {
      const d = new Date(data.server_time.slice(0,10) + "T00:00:00Z");
      d.setUTCDate(d.getUTCDate() - days + 1 + i);
      return d.toISOString().slice(0,10);
    });
    const daily = new Map(dates.map(d => [d, []])), models = new Map();
    for (const r of modelRows) {
      daily.get(r.day)?.push(r);
      if (!models.has(r.model)) models.set(r.model, []);
      models.get(r.model).push(r);
    }
    const t = totals(modelRows), n = modelRows.length;
    const metrics = [["总请求", n], ["免费模型", t.free], ["零扣分", t.zero], ["已扣分", t.paid], ["消耗积分", points(t.spent)]];
    const max = Math.max(1, ...Array.from(daily.values(), a => a.length));
    const bars = dates.map(day => {
      const group = daily.get(day), v = totals(group);
      const text = `${day} · ${group.length} 次 · 免费模型 ${v.free} · 零扣分 ${v.zero} · 扣分 ${v.paid} · ${v.spent.toFixed(2)} 积分`;
      return `<button data-day="${day}" aria-label="${text}" title="${text}"><i style="height:${(group.length-v.free)*100/max}%"></i><i style="height:${v.free*100/max}%"></i><span>${group.length || (issues.length ? "—" : 0)}</span><small>${day.slice(5)}</small></button>`;
    }).join("");
    const ranking = [...models].sort((a,b) => b[1].length-a[1].length);
    const ranks = ranking.map(([model, rows]) => {
      const v = totals(rows), share = 100*rows.length/n;
      return `<tr><td><button data-model="${esc(model)}">${esc(model)}</button><div class="mu-share" style="width:${share}%"></div></td><td>${rows.length}</td><td>${share.toFixed(1)}%</td><td>${v.zero}</td><td>${v.paid}</td><td>${points(v.spent)}</td></tr>`;
    }).join("");
    mu("summary").innerHTML = warning + `<div class="card"><div class="mu-stats">${metrics.map(([k,v]) => `<div>${k}<strong>${v}</strong></div>`).join("")}</div>
      ${t.unknown ? `<p class="mu-warning">${t.unknown} 次扣分未知，未计入消耗积分</p>` : ""}
      ${n ? `<div class="mu-caption"><h2>每日请求</h2><span>免费模型</span><span>其他模型</span></div><div class="mu-scroll"><div class="mu-bars">${bars}</div></div>
      <p class="hint">选择日期或模型查看明细。免费模型与零扣分可能重叠。</p>` : '<div class="empty">所选时段暂无请求记录</div>'}</div>` +
      (n ? `<div class="card"><div class="card-head"><h2>模型分布</h2><span class="muted">共 ${models.size} 个模型</span></div><div class="table-wrap"><table><thead><tr><th>模型</th><th>次数</th><th>占比</th><th>零扣分</th><th>扣分</th><th>积分</th></tr></thead><tbody>${ranks}</tbody></table></div></div>` : "");
    if (!n) return;
    const scroll = mu("summary").querySelector(".mu-scroll");
    if (scroll) scroll.scrollLeft = scroll.scrollWidth;
    optionsFor("model", "全部模型", ranking.map(([name]) => name));
    optionsFor("date", "全部日期", dates.slice().reverse());
    mu("type").value = "all";
    mu("detail").hidden = false;
    renderModelPage(0);
  }
  function renderModelPage(page) {
    const type = mu("type").value, model = mu("model").value, day = mu("date").value;
    const rows = modelRows.filter(r => (!day || day === r.day) && (!model || model === r.model) &&
      (type === "all" || (type === "free" ? r.free_model : r.kind === type)));
    const pages = Math.max(1, Math.ceil(rows.length/20));
    modelPage = Math.max(0, Math.min(page,pages-1));
    mu("count").textContent = `${rows.length} 次请求`;
    mu("page").textContent = `${modelPage+1} / ${pages}`;
    mu("prev").disabled = !modelPage;
    mu("next").disabled = modelPage+1 >= pages;
    mu("list").innerHTML = rows.slice(modelPage*20,modelPage*20+20).map(r => `<div class="mu-item"><div>${esc(r.model)}<small>${esc(r.time)} · ${esc(r.name)} · ${esc(r.client || "未知客户端")}</small></div><span>${r.credit == null ? "未知" : r.credit === 0 ? "零扣分" : points(r.credit)+" 积分"}</span></div>`).join("") || '<p class="empty">没有符合筛选条件的请求</p>';
  }
  mu("summary").onclick = e => {
    const b = e.target.closest("button");
    if (!b) return;
    mu("model").value = b.dataset.model || "";
    mu("date").value = b.dataset.day || "";
    mu("type").value = "all";
    renderModelPage(0);
    mu("detail").scrollIntoView({block:"start"});
  };
  for (const k of ["model","date","type"]) mu(k).onchange = () => renderModelPage(0);
  mu("days").onchange = mu("refresh").onclick = loadModels;
  mu("prev").onclick = () => renderModelPage(modelPage-1);
  mu("next").onclick = () => renderModelPage(modelPage+1);

  function switchView(name) {
    if (name === "models") loadModels();
    document.querySelectorAll(".nav-item").forEach((btn) => btn.classList.toggle("active", btn.dataset.view === name));
    document.querySelectorAll(".view").forEach((sec) => { sec.hidden = sec.id !== "view-" + name; });
    if (name === "today") {
      renderToday();
      if (!demoMode) refreshAll({ credits: false });
    }
    if (name === "usage") {
      if (demoMode) $("usage-box").innerHTML = '<div class="empty">运行示例模式下不查询真实消耗记录</div>';
      else if (!usageData) loadUsage();
    }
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

  async function refreshAll(opts = {}) {
    try {
      const [overview, today, logs, cfg] = await Promise.all([
        api("/api/overview"), api("/api/today"),
        api("/api/logs?source=" + encodeURIComponent($("log-source").value) + "&limit=60"),
        api("/api/config"),
      ]);
      realToday = today;
      renderOverview(overview);
      renderAccounts(overview.accounts);
      renderSchedule(today.schedule || overview.schedule);
      renderLogs(logs.entries || []);
      renderConfig(cfg);
      renderCredits();
      renderToday();
      $("auth-overlay").hidden = true;
      if (opts.credits !== false && !creditsPending) {
        creditsPending = true;
        api("/api/credits").then((credits) => {
          if (credits) { creditsData = credits; renderCredits(); renderCreditStrip(); }
        }).catch(() => {}).finally(() => { creditsPending = false; });
      }
    } catch (err) {
      if (!err.authRequired) $("mode-chip").textContent = "连接失败：" + err.message;
    }
  }

  function renderOverview(o) {
    if (!realToday) $("nav-today-count").textContent = "—";
  }

  function showNotice(title, report) {
    const panel = $("result-panel");
    panel.hidden = false;
    $("result-title").textContent = title;
    $("result-body").innerHTML = `
      <div class="result-meta"><span class="badge badge-blue">${esc(title)}</span></div>
      <div class="result-report">${esc(report)}</div>`;
  }

  document.addEventListener("click", async (ev) => {
    const navBtn = ev.target.closest("button[data-view]");
    if (navBtn) { switchView(navBtn.dataset.view); return; }
    const pill = ev.target.closest("button[data-account-pill]");
    if (pill) {
      selectedAccount = pill.dataset.accountPill;
      revealCount = 99;
      renderToday();
      return;
    }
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

  $("demo-btn").addEventListener("click", () => {
    demoMode = !demoMode;
    if (!$("view-models").hidden) loadModels();
    revealCount = 99;
    if (replayTimer) { clearInterval(replayTimer); replayTimer = null; }
    renderToday();
  });
  $("replay-btn").addEventListener("click", replay);
  $("credit-strip").addEventListener("click", () => switchView("credits"));
  $("usage-days").addEventListener("change", loadUsage);
  $("usage-refresh").addEventListener("click", () => { usageData = null; loadUsage(); });
  $("quick-run").addEventListener("click", () => runAction("workbuddy", "auto"));
  $("steps-list").addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-step-action]");
    if (!btn || demoMode) return;
    ev.stopPropagation();
    const account = selectedAccount;
    btn.disabled = true;
    btn.textContent = "执行中…";
    runAction("workbuddy", btn.dataset.stepAction, account).finally(() => {
      btn.disabled = false;
      btn.textContent = "执行";
    });
  });
  $("bind-btn").addEventListener("click", async () => {
    const name = $("bind-name").value.trim();
    await runAction("workbuddy", "bind", name || null, $("bind-force").checked);
    $("bind-name").value = "";
  });
  const uploadInput = $("upload-file");
  const uploadDrop = $("upload-drop");
  const uploadBtn = $("upload-bind-btn");
  function formatFileSize(bytes) {
    if (bytes < 1024) return bytes + " B";
    return (bytes / 1024).toFixed(1) + " KB";
  }
  function setUploadFile(file) {
    if (!file) {
      $("upload-title").textContent = "选择凭据文件，或拖到这里";
      $("upload-sub").textContent = "支持 .info / .json，不超过 96 KB";
      uploadDrop.classList.remove("has-file");
      uploadBtn.disabled = true;
      return;
    }
    if (file.size > 96 * 1024) {
      alert("凭据文件过大（上限 96 KB）");
      uploadInput.value = "";
      setUploadFile(null);
      return;
    }
    $("upload-title").textContent = file.name;
    $("upload-sub").textContent = formatFileSize(file.size) + " · 点击可更换文件";
    uploadDrop.classList.add("has-file");
    uploadBtn.disabled = false;
  }
  uploadInput.addEventListener("change", () => {
    setUploadFile(uploadInput.files && uploadInput.files[0]);
  });
  uploadDrop.addEventListener("dragover", (e) => {
    e.preventDefault();
    uploadDrop.classList.add("is-drag");
  });
  uploadDrop.addEventListener("dragleave", () => uploadDrop.classList.remove("is-drag"));
  uploadDrop.addEventListener("drop", (e) => {
    e.preventDefault();
    uploadDrop.classList.remove("is-drag");
    const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (!file) return;
    const transfer = new DataTransfer();
    transfer.items.add(file);
    uploadInput.files = transfer.files;
    setUploadFile(file);
  });
  uploadBtn.addEventListener("click", async () => {
    const file = uploadInput.files && uploadInput.files[0];
    if (!file) return alert("请选择凭据文件（workbuddy-desktop.info 或 workbuddy-desktop-ai.info）");
    uploadBtn.disabled = true;
    uploadBtn.textContent = "绑定中…";
    try {
      const content = await file.text();
      const data = await api("/api/accounts/upload", {
        method: "POST",
        body: { content },
      });
      showNotice("已上传并绑定", data.report || "绑定完成");
      uploadInput.value = "";
      setUploadFile(null);
      refreshAll();
    } catch (err) {
      alert("绑定失败：" + err.message);
    } finally {
      uploadBtn.textContent = "上传并绑定";
      uploadBtn.disabled = !(uploadInput.files && uploadInput.files[0]);
    }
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
  $("refresh-schedule").addEventListener("click", refreshAll);
  $("sched-save").addEventListener("click", async () => {
    const body = {
      action: "set-time",
      hour: Number($("sched-hour").value),
      minute: Number($("sched-minute").value),
      interval_hours: Number($("sched-interval").value),
    };
    try {
      const data = await api("/api/schedule", { method: "POST", body });
      showNotice("定时任务已更新", data.report);
      refreshAll();
    } catch (err) { alert("保存失败：" + err.message); }
  });
  $("sched-toggle").addEventListener("click", async () => {
    if (!confirm("确定停用本机的 WorkBuddy 定时签到任务吗？")) return;
    try {
      const data = await api("/api/schedule", { method: "POST", body: { action: "disable" } });
      showNotice("定时任务已停用", data.report);
      refreshAll();
    } catch (err) { alert("停用失败：" + err.message); }
  });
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
    if (!Object.keys(updates).length) return alert("请至少填写一项，或点「清空全部」");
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
