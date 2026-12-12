/* nestpack-07 前端三面真实 DOM 冒烟（jsdom 执行真实 common.js + 页面脚本）。
 *
 * 用法：
 *   NODE_PATH=/tmp/jsdom-smoke/node_modules node scripts/frontend_dom_smoke.js reject  http://127.0.0.1:15506
 *   NODE_PATH=/tmp/jsdom-smoke/node_modules node scripts/frontend_dom_smoke.js archive http://127.0.0.1:15507
 *
 * reject  ：种子收口边——三页渲染 RPT-BAD/GAT-DEEP 红签拒封存与同源缘由，
 *           行内不得出现“可封存”，落印按钮禁用，“实时校验/查看缘由”可展开裁定。
 * archive ：整改重验边——RPT-BAD 转通过后，队列出现可封存与可用落印按钮，
 *           点击真实 POST /api/gate/seal-stamp，成功后行翻为已归档且按钮禁用。
 *
 * 仅在 jsdom 中运行；结果写 scripts/results/frontend_dom_smoke_result.json。
 */
"use strict";

const fs = require("fs");
const path = require("path");
const { JSDOM, VirtualConsole } = require("jsdom");

const ROOT = path.resolve(__dirname, "..");
const RESULT_PATH = path.join(ROOT, "scripts", "results", "frontend_dom_smoke_result.json");
const mode = process.argv[2] || "reject";
const BASE = (process.argv[3] || "http://127.0.0.1:15506").replace(/\/$/, "");

const checks = [];
const pageErrors = [];
function check(name, ok, detail) {
  checks.push({ name, ok: !!ok, detail: String(detail || "").slice(0, 600) });
  console.log((ok ? "  PASS " : "  FAIL ") + name + (ok ? "" : " — " + detail));
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function login() {
  const r = await fetch(BASE + "/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: "admin", password: "123456" }),
  });
  const d = await r.json();
  if (!d.token) throw new Error("login failed: " + JSON.stringify(d));
  return d.token;
}

async function loadPage(page, token) {
  const htmlResp = await fetch(BASE + "/" + page, { headers: { "X-Nestpack-Token": token } });
  const html = await htmlResp.text();
  if (!html.includes("np-shell")) throw new Error(page + " did not return app html (status " + htmlResp.status + ")");

  const vc = new VirtualConsole();
  vc.on("jsdomError", (e) => pageErrors.push(page + ": jsdomError " + (e && e.message ? e.message : String(e))));
  vc.on("error", (...a) => pageErrors.push(page + ": console.error " + a.map(String).join(" ")));

  const dom = new JSDOM(html, {
    url: BASE + "/" + page,
    runScripts: "dangerously",
    resources: "usable",
    virtualConsole: vc,
    pretendToBeVisual: true,
    beforeParse(window) {
      try { window.sessionStorage.setItem("nestpack_token", token); } catch (e) { /* ignore */ }
      // jsdom 无 fetch：桥接到 Node 全局 fetch，并把相对 URL 解析到被测服务
      window.fetch = (input, init) => {
        const u = typeof input === "string" ? new URL(input, BASE + "/").href : input;
        return fetch(u, init);
      };
      window.Element.prototype.scrollIntoView = function () { /* jsdom 未实现 */ };
    },
  });
  return dom.window;
}

async function waitFor(win, selector, timeoutMs = 12000) {
  const doc = win.document;
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const el = doc.querySelector(selector);
    if (el && el.textContent.trim()) return el;
    await sleep(100);
  }
  throw new Error("timeout waiting for " + selector);
}

function rowByRpt(win, boxSel, rpt) {
  return Array.from(win.document.querySelectorAll(boxSel + " .seal-row"))
    .find((row) => (row.getAttribute("data-rpt") || "") === rpt);
}

async function clickAndWaitDetail(win, btn, detailSelWithin) {
  btn.click();
  const end = Date.now() + 8000;
  while (Date.now() < end) {
    const detail = btn.closest(".seal-row") && btn.closest(".seal-row").querySelector(".seal-detail");
    if (detail && detail.textContent.includes("校验模块")) return detail;
    await sleep(100);
  }
  throw new Error("live detail did not render");
}

async function runReject(token) {
  // ---- 报告详情页 ----
  {
    const win = await loadPage("reports.html", token);
    await waitFor(win, "#report-seal-box .seal-row");
    await sleep(300);
    const box = win.document.getElementById("report-seal-box");
    const rows = box.querySelectorAll(".seal-row");
    check("reports: two report rows rendered", rows.length === 2, "rows=" + rows.length);
    const bad = rowByRpt(win, "#report-seal-box", "RPT-BAD");
    check("reports: RPT-BAD row blocked class", !!bad && bad.classList.contains("blocked"),
      bad ? bad.className : "missing");
    const txt = bad ? bad.textContent : "";
    for (const tok of ["拒封存 · 未过拦截", "报告未过", "禁封存", "RPT-BAD", "GAT-DEEP", "嵌套过深"]) {
      check("reports RPT-BAD text contains " + tok, txt.includes(tok), "not found");
    }
    check("reports RPT-BAD row never shows 可封存 chip", !txt.includes("可封存"), "row contains 可封存");
    const rpt01 = rowByRpt(win, "#report-seal-box", "RPT-01");
    check("reports RPT-01 also blocked by chain inners",
      !!rpt01 && rpt01.classList.contains("blocked") && rpt01.textContent.includes("内层伪装"),
      rpt01 ? rpt01.textContent.slice(0, 200) : "missing");
    const btn = bad.querySelector("button[data-action='check']");
    const detail = await clickAndWaitDetail(win, btn);
    check("reports live check detail shows guard version + reason",
      detail.textContent.includes("1.0.0") && detail.textContent.includes("未过拦截"),
      detail.textContent.slice(0, 200));
    win.close();
  }

  // ---- 深度闸策略附页 ----
  {
    const win = await loadPage("depthgates.html", token);
    await waitFor(win, "#depth-appendix .seal-row");
    await sleep(300);
    const rows = win.document.querySelectorAll("#depth-appendix .seal-row");
    check("appendix: two gate rows rendered", rows.length === 2, "rows=" + rows.length);
    const deep = Array.from(rows).find((r) => (r.getAttribute("data-gate") || "") === "GAT-DEEP");
    check("appendix GAT-DEEP blocked class", !!deep && deep.classList.contains("blocked"),
      deep ? deep.className : "missing");
    const txt = deep ? deep.textContent : "";
    for (const tok of ["拒封存 · 未过拦截", "RPT-BAD", "报告未过", "禁封存", "实测深度 9", "允许 3", "嵌套过深"]) {
      check("appendix GAT-DEEP text contains " + tok, txt.includes(tok), "not found");
    }
    // 失败测乙的 DOM 级硬断言：GAT-DEEP 行内严禁出现“可封存”
    check("appendix GAT-DEEP row has NO 可封存 token", !txt.includes("可封存"), txt.slice(0, 300));
    const meta = win.document.getElementById("depth-appendix-meta").textContent;
    check("appendix meta counts 2 rejected", meta.includes("拒封存 2 闸"), meta);
    const btn = deep.querySelector("button[data-action='check']");
    const detail = await clickAndWaitDetail(win, btn);
    check("appendix live detail shows guard version", detail.textContent.includes("校验模块 1.0.0"),
      detail.textContent.slice(0, 200));
    check("appendix live detail shows same 未过拦截 reason", detail.textContent.includes("未过拦截"),
      detail.textContent.slice(0, 200));
    win.close();
  }

  // ---- 封存放行队列 ----
  {
    const win = await loadPage("seals.html", token);
    await waitFor(win, "#seal-queue-box .seal-row");
    await waitFor(win, "#seal-judge-out .seal-detail-head");
    await sleep(300);
    const rows = win.document.querySelectorAll("#seal-queue-box .seal-row");
    check("queue: two rows rendered", rows.length === 2, "rows=" + rows.length);
    const bad = rowByRpt(win, "#seal-queue-box", "RPT-BAD");
    check("queue RPT-BAD blocked class", !!bad && bad.classList.contains("blocked"), bad ? bad.className : "missing");
    const stampBtn = bad.querySelector("button.seal-stamp-btn");
    check("queue RPT-BAD stamp button exists and disabled",
      !!stampBtn && stampBtn.disabled === true && stampBtn.textContent.includes("拒盖"),
      stampBtn ? stampBtn.textContent + " disabled=" + stampBtn.disabled : "no btn");
    check("queue RPT-BAD row no 可封存", !bad.textContent.includes("可封存"), "contradictory token");
    check("queue RPT-BAD shows zero official count", bad.textContent.includes("正式 0 条"),
      bad.textContent.match(/账册封存记录[^·]*/)?.[0] || "");
    const judge = win.document.getElementById("seal-judge-out").textContent;
    check("queue manual judge auto-shows RPT-BAD rejection",
      judge.includes("拒封存") && judge.includes("报告未过"), judge.slice(0, 200));
    const checkBtn = bad.querySelector("button[data-action='check']");
    const detail = await clickAndWaitDetail(win, checkBtn);
    check("queue row detail renders verdict", detail.textContent.includes("1.0.0") && detail.textContent.includes("RPT-BAD"),
      detail.textContent.slice(0, 200));
    win.close();
  }
}

async function runArchive(token) {
  const win = await loadPage("seals.html", token);
  await waitFor(win, "#seal-queue-box .seal-row");
  await sleep(400);
  const bad = rowByRpt(win, "#seal-queue-box", "RPT-BAD");
  if (!bad) throw new Error("RPT-BAD row missing");
  const chip = bad.querySelector(".chip").textContent;
  check("archive branch: RPT-BAD now 可封存 chip", chip.includes("可封存"), chip);
  const stampBtn = bad.querySelector("button.seal-stamp-btn");
  check("archive branch: stamp button enabled for dispatcher",
    !!stampBtn && !stampBtn.disabled && stampBtn.textContent.includes("盖归档封存章"),
    stampBtn ? stampBtn.textContent + " disabled=" + stampBtn.disabled : "no btn");
  stampBtn.click();
  // 等待成功 flash 或行状态翻为已归档
  const end = Date.now() + 15000;
  let archived = false;
  while (Date.now() < end) {
    await sleep(200);
    const row = rowByRpt(win, "#seal-queue-box", "RPT-BAD");
    if (row && row.textContent.includes("已归档")) { archived = true; break; }
  }
  check("archive branch: click stamp succeeds and row flips to 已归档", archived,
    "row text=" + (rowByRpt(win, "#seal-queue-box", "RPT-BAD")?.textContent || "").slice(0, 300));
  const flash = win.document.getElementById("flash-bar");
  check("archive branch: success flash shown", flash && flash.textContent.includes("已盖归档封存章"),
    flash ? flash.textContent : "no flash");
  const after = rowByRpt(win, "#seal-queue-box", "RPT-BAD");
  const btnAfter = after && after.querySelector("button.seal-stamp-btn");
  check("archive branch: stamp button replaced by disabled archived button",
    !!btnAfter && btnAfter.disabled && btnAfter.textContent.includes("已归档"),
    btnAfter ? btnAfter.textContent : "no btn");
  win.close();
}

(async () => {
  const startedAt = new Date().toISOString();
  let fatal = null;
  try {
    const token = await login();
    console.log("DOM smoke mode=" + mode + " base=" + BASE + " login ok");
    if (mode === "archive") await runArchive(token);
    else await runReject(token);
  } catch (e) {
    fatal = e && e.stack ? e.stack : String(e);
    console.error("FATAL", fatal);
  }
  await sleep(300);
  const failed = checks.filter((c) => !c.ok);
  const result = {
    kind: "frontend_dom_smoke",
    mode,
    base_url: BASE,
    started_at: startedAt,
    finished_at: new Date().toISOString(),
    total: checks.length,
    passed: checks.length - failed.length,
    failed: failed.length,
    page_errors: pageErrors,
    checks,
    fatal,
    verdict: !fatal && failed.length === 0 && pageErrors.length === 0
      ? "PASS · 真实页面脚本 DOM 渲染与交互全部符合三面收口"
      : "FAIL · " + (fatal || failed.map((f) => f.name).join("; ") || pageErrors.join("; ")),
  };
  fs.mkdirSync(path.dirname(RESULT_PATH), { recursive: true });
  // archive 与 reject 分文件，避免互相覆盖
  const out = RESULT_PATH.replace(/\.json$/, "." + mode + ".json");
  fs.writeFileSync(out, JSON.stringify(result, null, 2), "utf8");
  console.log("\n" + result.verdict);
  console.log("result -> " + out);
  process.exit(result.verdict.startsWith("PASS") ? 0 : 1);
})();
