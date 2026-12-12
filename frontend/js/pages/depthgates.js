/* 嵌套展开对抗台 · 深度闸
 * 保留原有在册表 / 写入表单 / 联读 / 试档探测；
 * 新增「深度闸策略附页 · 封存对账」面：消费 /api/gate/depth-appendix，
 * 每闸与其关联报告共用 seal_guard 同一判定。
 * 关键约束：RPT-BAD 关联的 GAT-DEEP 必须只呈红签「拒封存」+ 缘由，
 * 任何情况下都不得在本页把该闸标成齐备放行。
 */
(function () {
  const api = "/api/depthgates";
  const title = "深度闸";

  async function refresh() {
    const rows = await NP.get(api);
    NP.renderTable(document.getElementById("data-table"), rows.items || [], ['id', 'status', 'gate_no', 'brief']);
    const sum = await NP.get(api + "/summary");
    document.getElementById("summary-box").textContent = JSON.stringify(sum, null, 2);
  }

  function fmtNum(v) {
    if (v === undefined || v === null || v === "") return "—";
    const n = Number(v);
    return Number.isFinite(n) ? String(n) : NP.escapeHtml(String(v));
  }

  function appendixRowHtml(it) {
    const state = it.state || (it.sealable ? "可封存" : "拒封存");
    const cls = state === "拒封存" ? "blocked" : "ok";
    const gate = NP.escapeHtml(it.gate_no || "");
    const rpt = it.rpt_no ? NP.escapeHtml(it.rpt_no) : "";
    const depthOk = Number(it.measured_depth) <= Number(it.max_depth);
    return '<div class="seal-row ' + cls + '" data-gate="' + gate + '">' +
      '<div class="seal-row-head">' +
        '<span class="seal-key">闸 ' + gate + "</span>" +
        NP.sealStateChip(state) +
        '<span class="muted">闸状态 ' + NP.chipForStatus(it.gate_status || "") +
          " · 实测深度 " + fmtNum(it.measured_depth) + " / 允许 " + fmtNum(it.max_depth) +
          (depthOk ? "" : "（越界）") + "</span>" +
        (rpt
          ? '<a class="seal-detail-btn" href="/reports.html?rpt=' + encodeURIComponent(it.rpt_no) + '">报告详情</a>' +
            '<button type="button" class="seal-detail-btn" data-action="check" data-rpt="' + rpt + '">实时校验缘由</button>'
          : '<span class="chip warn">无关联报告</span>') +
      "</div>" +
      '<div class="seal-meta">作业号 ' + NP.escapeHtml(it.job_no || "—") +
        (rpt ? " · 关联报告 " + rpt + "（报告签 " + NP.escapeHtml(it.report_status || "—") +
          " · 裁定 " + NP.escapeHtml(it.verdict || "—") + " · 分 " + fmtNum(it.score) + "）" : "") +
        " · 判定码 " + NP.escapeHtml(it.code || "") + "</div>" +
      NP.sealReasonBlock({ reason: it.reason || "", blockers: it.blockers || [] }) +
      '<div class="seal-detail"></div>' +
    "</div>";
  }

  async function loadAppendix() {
    const box = document.getElementById("depth-appendix");
    const meta = document.getElementById("depth-appendix-meta");
    if (!box) return;
    try {
      const data = await NP.get("/api/gate/depth-appendix");
      const items = data.items || [];
      const bad = items.filter((it) => !it.sealable).length;
      if (meta) {
        meta.textContent = "校验模块 " + (data.guard || "services.seal_guard") +
          " v" + (data.guard_version || "?") + " · 附页 " + items.length +
          " 闸 · 拒封存 " + bad + " 闸 · 与报告详情 / 放行队列同源";
      }
      if (!items.length) {
        box.innerHTML = '<p class="muted">暂无深度闸记录</p>';
        return;
      }
      box.innerHTML = items.map(appendixRowHtml).join("");
    } catch (e) {
      box.innerHTML = '<div class="seal-reason">附页对账加载失败：' +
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
    const ab = document.getElementById("btn-appendix-refresh");
    if (ab) ab.onclick = () => loadAppendix().catch((e) => NP.flash(e, true));

    const box = document.getElementById("depth-appendix");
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
        await loadAppendix();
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
        const out = await NP.post("/api/nest/depth", body);
        document.getElementById("probe-out").textContent = JSON.stringify(out, null, 2);
      } catch (ex) { NP.flash(ex, true); }
    };
  }

  function start() {
    bind();
    setTimeout(async () => {
      try {
        await NP.boot(title);
        await Promise.all([refresh(), loadAppendix()]);
        const qr = new URLSearchParams(location.search).get("rpt");
        if (qr) {
          const btn = document.querySelector("#depth-appendix button[data-action='check'][data-rpt='" +
            qr.replace(/[^A-Za-z0-9_\-]/g, "") + "']");
          if (btn) showLiveCheck(btn);
        }
      } catch (e) { NP.flash(e, true); }
    }, 50);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
