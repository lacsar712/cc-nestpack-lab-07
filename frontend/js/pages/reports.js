/* 嵌套展开对抗台 · 展开对抗报告
 * 保留原有在册表 / 写入表单 / 联读 / 试档探测；
 * 新增「报告封存对账」面：消费 /api/gate/report-status，与深度闸附页、
 * 封存放行队列共用 services.seal_guard 的同一判定与缘由。
 */
(function () {
  const api = "/api/reports";
  const title = "展开对抗报告";

  async function refresh() {
    const rows = await NP.get(api);
    NP.renderTable(document.getElementById("data-table"), rows.items || [], ['id', 'status', 'rpt_no', 'brief']);
    const sum = await NP.get(api + "/summary");
    document.getElementById("summary-box").textContent = JSON.stringify(sum, null, 2);
  }

  function fmtScore(v) {
    if (v === undefined || v === null || v === "") return "—";
    const n = Number(v);
    return Number.isFinite(n) ? String(n) : NP.escapeHtml(String(v));
  }

  function officialText(official) {
    if (!official) return "无正式归档主行";
    return "正式归档主行 " + NP.escapeHtml(official.seal_no || ("#" + official.id)) +
      "（状态 " + NP.escapeHtml(official.status || "已封存") + "）";
  }

  function rowHtml(it) {
    const state = it.seal_state || (it.seal_ok ? "可封存" : "拒封存");
    const cls = state === "拒封存" ? "blocked" : "ok";
    const rpt = NP.escapeHtml(it.rpt_no || "");
    const safeRpt = String(it.rpt_no || "").replace(/[^A-Za-z0-9_\-]/g, "_");
    return '<div class="seal-row ' + cls + '" data-rpt="' + rpt + '">' +
      '<div class="seal-row-head">' +
        '<span class="seal-key">' + rpt + "</span>" +
        NP.sealStateChip(state) +
        '<span class="muted">报告签 ' + NP.chipForStatus(it.status || "") +
          " · 裁定 " + NP.escapeHtml(it.verdict || "—") +
          " · 对抗分 " + fmtScore(it.score) + "</span>" +
        '<a class="seal-detail-btn" href="/seals.html?rpt=' + encodeURIComponent(it.rpt_no || "") + '">前往封存放行</a>' +
        '<button type="button" class="seal-detail-btn" data-action="check" data-rpt="' + rpt + '">实时校验缘由</button>' +
      "</div>" +
      '<div class="seal-meta">关联闸 ' + NP.escapeHtml(it.gate_no || "—") + " · " + officialText(it.official_seal) + "</div>" +
      NP.sealReasonBlock({ reason: it.seal_reason || it.reason || "", blockers: it.blockers || [] }) +
      '<div class="seal-detail" id="report-detail-' + NP.escapeHtml(safeRpt) + '"></div>' +
    "</div>";
  }

  async function loadSealReconcile() {
    const box = document.getElementById("report-seal-box");
    const meta = document.getElementById("report-seal-meta");
    if (!box) return;
    try {
      const data = await NP.get("/api/gate/report-status");
      const items = data.items || [];
      if (meta) {
        meta.textContent = "校验模块 " + (data.guard || "services.seal_guard") +
          " v" + (data.guard_version || "?") + " · 共 " + items.length +
          " 条报告 · 三面同源（报告详情 / 深度闸附页 / 放行队列）";
      }
      if (!items.length) {
        box.innerHTML = '<p class="muted">暂无展开对抗报告</p>';
        return;
      }
      box.innerHTML = items.map(rowHtml).join("");
    } catch (e) {
      box.innerHTML = '<div class="seal-reason">封存对账加载失败：' +
        NP.escapeHtml(e.message || String(e)) + "</div>";
    }
  }

  async function showLiveCheck(btn) {
    const row = btn.closest(".seal-row");
    const detail = row && row.querySelector(".seal-detail");
    const rpt = btn.getAttribute("data-rpt");
    btn.disabled = true;
    const old = btn.textContent;
    btn.textContent = "校验中…";
    try {
      const verdict = await NP.post("/api/gate/seal-check", { rpt_no: rpt });
      NP.renderSealDetail(detail, verdict);
    } catch (e) {
      if (detail) detail.innerHTML = '<div class="seal-reason">' +
        NP.escapeHtml(e.message || String(e)) + "</div>";
      NP.flash(e, true);
    } finally {
      btn.disabled = false;
      btn.textContent = old;
    }
  }

  function bind() {
    NP.wireChrome();
    document.getElementById("btn-refresh").onclick = () => refresh().catch((e) => NP.flash(e, true));
    const rb = document.getElementById("btn-report-seal-refresh");
    if (rb) rb.onclick = () => loadSealReconcile().catch((e) => NP.flash(e, true));

    const box = document.getElementById("report-seal-box");
    if (box) {
      box.addEventListener("click", (ev) => {
        const btn = ev.target.closest("button[data-action='check']");
        if (btn) showLiveCheck(btn);
      });
    }

    document.getElementById("action-form").onsubmit = async (e) => {
      e.preventDefault();
      try {
        const fd = new FormData(e.target);
        const body = {};
        fd.forEach((v, k) => { body[k] = v; });
        await NP.post(api, body);
        NP.flash(title + "已写入", false);
        e.target.reset();
        await refresh();
        await loadSealReconcile();
      } catch (ex) { NP.flash(ex, true); }
    };
    document.getElementById("btn-cross").onclick = async () => {
      try {
        const ref = document.getElementById("cross-ref").value.trim();
        const out = await NP.get("/api/gate/snapshot?ref=" + encodeURIComponent(ref));
        document.getElementById("cross-out").textContent = JSON.stringify(out, null, 2);
        NP.renderReadiness(document.getElementById("readiness-box"), out.readiness);
      } catch (ex) { NP.flash(ex, true); }
    };

    const bp = document.getElementById("btn-probe");
    if (bp) bp.onclick = async () => {
      try {
        const body = {
          hex: document.getElementById("probe-hex").value.trim(),
          max_depth: document.getElementById("max-depth").value
        };
        const out = await NP.post("/api/nest/report", body);
        document.getElementById("probe-out").textContent = JSON.stringify(out, null, 2);
      } catch (ex) { NP.flash(ex, true); }
    };
  }

  function start() {
    bind();
    setTimeout(async () => {
      try {
        await NP.boot(title);
        await Promise.all([refresh(), loadSealReconcile()]);
      } catch (e) { NP.flash(e, true); }
    }, 50);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
