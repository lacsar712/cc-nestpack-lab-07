/* 嵌套展开对抗台 · 封存放行
 * 保留原有在册表 / 写入表单 / 联读；
 * 新增「封存放行队列 · 归档关闸」面：消费 /api/gate/seal-queue，
 * 每报告一行，未过单子的落印按钮禁用；点击落印走专用口
 * POST /api/gate/seal-stamp，退回时就地展开同源裁定缘由。
 * 另保留单报告实时判断（#btn-seal → /api/gate/seal-check）。
 */
(function () {
  const api = "/api/seals";
  const title = "封存放行";
  let queueData = { items: [] };

  function isDispatcher() {
    return !!(NP.currentUser && NP.currentUser.role === "dispatcher");
  }

  async function refresh() {
    const rows = await NP.get(api);
    NP.renderTable(document.getElementById("data-table"), rows.items || [], ['id', 'status', 'seal_no', 'brief']);
    const sum = await NP.get(api + "/summary");
    document.getElementById("summary-box").textContent = JSON.stringify(sum, null, 2);
  }

  function fmtScore(v) {
    if (v === undefined || v === null || v === "") return "—";
    const n = Number(v);
    return Number.isFinite(n) ? String(n) : NP.escapeHtml(String(v));
  }

  function stampButtonHtml(it) {
    const rpt = NP.escapeHtml(it.rpt_no || "");
    const state = it.state || (it.seal_ok ? "可封存" : "拒封存");
    if (state === "已归档" || it.official_count > 0) {
      return '<button type="button" class="seal-stamp-btn" disabled>已归档 · 正式主行唯一</button>';
    }
    if (!it.seal_ok || state === "拒封存") {
      return '<button type="button" class="seal-stamp-btn" disabled title="上游结论未过或禁封存，后端同样会退回">' +
        "拒盖 · 未过拦截</button>";
    }
    if (!isDispatcher()) {
      return '<button type="button" class="seal-stamp-btn" disabled title="只读账号不可落印">只读账号不可落印</button>';
    }
    return '<button type="button" class="seal-stamp-btn" data-action="stamp" data-rpt="' + rpt +
      '">盖归档封存章</button>';
  }

  function queueRowHtml(it) {
    const state = it.state || (it.seal_ok ? "可封存" : "拒封存");
    const cls = state === "拒封存" ? "blocked" : "ok";
    const rpt = NP.escapeHtml(it.rpt_no || "");
    const official = it.official_seal;
    const officialText = official
      ? "正式主行 " + NP.escapeHtml(official.seal_no || ("#" + official.id)) + " · " +
        NP.escapeHtml(official.status || "已封存")
      : "正式归档主行 0 条";
    return '<div class="seal-row ' + cls + '" data-rpt="' + rpt + '">' +
      '<div class="seal-row-head">' +
        '<span class="seal-key">' + rpt + "</span>" +
        NP.sealStateChip(state) +
        '<span class="muted">报告签 ' + NP.chipForStatus(it.report_status || "") +
          " · 裁定 " + NP.escapeHtml(it.verdict || "—") +
          " · 分 " + fmtScore(it.score) + "</span>" +
        stampButtonHtml(it) +
        '<button type="button" class="seal-detail-btn" data-action="check" data-rpt="' + rpt + '">查看缘由</button>' +
      "</div>" +
      '<div class="seal-meta">关联闸 ' + NP.escapeHtml(it.gate_no || "—") +
        " · 账册封存记录 " + (it.seal_count || 0) + " 条 / 正式 " + (it.official_count || 0) +
        " 条 · " + officialText + "</div>" +
      NP.sealReasonBlock({ reason: it.reason || "", blockers: it.blockers || [] }) +
      '<div class="seal-detail"></div>' +
    "</div>";
  }

  async function loadQueue(focus) {
    const box = document.getElementById("seal-queue-box");
    const meta = document.getElementById("seal-queue-meta");
    if (!box) return;
    try {
      queueData = await NP.get("/api/gate/seal-queue");
      const items = queueData.items || [];
      const blocked = items.filter((it) => !it.seal_ok && (it.state || "") !== "已归档").length;
      const archived = items.filter((it) => (it.state || "") === "已归档" || it.official_count > 0).length;
      if (meta) {
        meta.textContent = "校验模块 " + (queueData.guard || "services.seal_guard") +
          " v" + (queueData.guard_version || "?") + " · 队列 " + items.length +
          " 报告 · 拒盖 " + blocked + " · 已归档 " + archived +
          " · 与报告详情 / 深度闸附页同源";
      }
      if (!items.length) {
        box.innerHTML = '<p class="muted">放行队列暂无报告</p>';
        return;
      }
      box.innerHTML = items.map(queueRowHtml).join("");
      if (focus && focus.rpt) {
        const row = box.querySelector('.seal-row[data-rpt="' + String(focus.rpt).replace(/"/g, "") + '"]');
        const detail = row && row.querySelector(".seal-detail");
        if (detail && focus.verdict) NP.renderSealDetail(detail, focus.verdict);
        else if (detail && focus.error) detail.innerHTML = '<div class="seal-reason">' +
          NP.escapeHtml(focus.error) + "</div>";
        if (row) row.scrollIntoView({ behavior: "smooth", block: "center" });
      }
    } catch (e) {
      box.innerHTML = '<div class="seal-reason">放行队列加载失败：' +
        NP.escapeHtml(e.message || String(e)) + "</div>";
    }
  }

  async function judgeRpt(rptNo) {
    const el = document.getElementById("seal-judge-out");
    if (!el) return;
    el.innerHTML = '<span class="muted">校验中…</span>';
    try {
      const verdict = await NP.post("/api/gate/seal-check", { rpt_no: rptNo });
      NP.renderSealDetail(el, verdict);
    } catch (e) {
      el.innerHTML = '<div class="seal-reason">' + NP.escapeHtml(e.message || String(e)) + "</div>";
    }
  }

  async function stampRpt(btn) {
    const rpt = btn.getAttribute("data-rpt");
    btn.disabled = true;
    btn.textContent = "落印中…";
    let status = 0;
    let data = {};
    try {
      const r = await fetch("/api/gate/seal-stamp", {
        method: "POST",
        credentials: "same-origin",
        headers: NP.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ rpt_no: rpt })
      });
      status = r.status;
      data = await r.json().catch(() => ({}));
    } catch (e) {
      NP.flash("落印请求网络异常：" + (e.message || e), true);
      btn.disabled = false;
      btn.textContent = "盖归档封存章";
      return;
    }
    if (status >= 200 && status < 300 && data.ok) {
      const sealNo = data.item && data.item.seal_no ? data.item.seal_no : "";
      NP.flash("报告 " + rpt + " 已盖归档封存章（" + sealNo + "），正式主行已入账", false);
      await Promise.all([refresh().catch(() => {}), loadQueue()]);
      await judgeRpt(rpt);
      return;
    }
    const reason = data.error || ("盖印被退回（HTTP " + status + "）");
    NP.flash("盖印退回：" + reason, true);
    await loadQueue({ rpt: rpt, verdict: data.verdict || null, error: data.verdict ? null : reason });
  }

  function bind() {
    NP.wireChrome();
    document.getElementById("btn-refresh").onclick = () => refresh().catch((e) => NP.flash(e, true));
    const qb = document.getElementById("btn-queue-refresh");
    if (qb) qb.onclick = () => loadQueue().catch((e) => NP.flash(e, true));

    const box = document.getElementById("seal-queue-box");
    if (box) {
      box.addEventListener("click", async (ev) => {
        const stampBtn = ev.target.closest("button[data-action='stamp']");
        if (stampBtn) { await stampRpt(stampBtn); return; }
        const checkBtn = ev.target.closest("button[data-action='check']");
        if (checkBtn) {
          const row = checkBtn.closest(".seal-row");
          const detail = row && row.querySelector(".seal-detail");
          const rpt = checkBtn.getAttribute("data-rpt");
          checkBtn.disabled = true;
          const old = checkBtn.textContent;
          checkBtn.textContent = "校验中…";
          try {
            const verdict = await NP.post("/api/gate/seal-check", { rpt_no: rpt });
            NP.renderSealDetail(detail, verdict);
          } catch (e) {
            if (detail) detail.innerHTML = '<div class="seal-reason">' +
              NP.escapeHtml(e.message || String(e)) + "</div>";
            NP.flash(e, true);
          } finally {
            checkBtn.disabled = false;
            checkBtn.textContent = old;
          }
        }
      });
    }

    document.getElementById("action-form").onsubmit = async (e) => {
      e.preventDefault();
      try {
        const fd = new FormData(e.target);
        const body = {};
        fd.forEach((v, k) => { body[k] = v; });
        await NP.post(api, body);
        NP.flash(title + "已写入（服务端封存门闩已校验）", false);
        e.target.reset();
        await refresh();
        await loadQueue();
      } catch (ex) {
        NP.flash(ex, true);
        await loadQueue();
      }
    };
    document.getElementById("btn-cross").onclick = async () => {
      try {
        const ref = document.getElementById("cross-ref").value.trim();
        const out = await NP.get("/api/gate/snapshot?ref=" + encodeURIComponent(ref));
        document.getElementById("cross-out").textContent = JSON.stringify(out, null, 2);
        NP.renderReadiness(document.getElementById("readiness-box"), out.readiness);
      } catch (ex) { NP.flash(ex, true); }
    };

    const bp = document.getElementById("btn-seal");
    if (bp) bp.onclick = async () => {
      const rpt = document.getElementById("rpt-no").value.trim();
      if (!rpt) { NP.flash("请先填写报告号", true); return; }
      await judgeRpt(rpt);
    };
  }

  function start() {
    bind();
    setTimeout(async () => {
      try {
        await NP.boot(title);
        await Promise.all([refresh(), loadQueue()]);
        const qr = new URLSearchParams(location.search).get("rpt");
        if (qr) {
          const input = document.getElementById("rpt-no");
          if (input) input.value = qr;
          await judgeRpt(qr);
        } else {
          // 默认演示当前种子的收口边：RPT-BAD 未过拦截
          const input = document.getElementById("rpt-no");
          if (input && input.value) await judgeRpt(input.value.trim());
        }
      } catch (e) { NP.flash(e, true); }
    }, 50);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
