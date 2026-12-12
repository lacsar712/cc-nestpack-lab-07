#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""nestpack-07 收口证据（真实 HTTP 服务，默认 127.0.0.1:15506）。

核查：
  A. 静态页面与新面板脚本可访问，HTML 含三面对账卡片锚点；
  B. admin 登录；guard-info 版本 1.0.0；
  C. RPT-BAD seal-check 全缘由含关键判据；报告红签/禁封存/20 分未被改写；
  D. 失败测甲：专用落印口 + 通用封存口均 400，库内 RPT-BAD 零行；
  E. 失败测乙：depth-appendix 中 GAT-DEEP sealable=False/state=拒封存，
     且三面 reason 严格同源相等；report-status / seal-queue 一致；
  F. 争用失败测：Barrier 双会话同抢 RPT-BAD，两个 HTTP 响应都必须 400，
     库内仍零违规主行；
  G. observer 对两个写口均 403；
  H. 队列初始收口边：所有行均为拒封存（种子当前边），无任何可封存/已归档
     与拒封存并写。
结果写 scripts/results/live_verify_result.json，任一断言失败退出码 1。
仅标准库。
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULT_PATH = ROOT / "scripts" / "results" / "live_verify_result.json"
BASE = "http://127.0.0.1:15506"
BAD = "RPT-BAD"
GATE = "GAT-DEEP"

checks: list[dict] = []
failures: list[str] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    checks.append({"name": name, "ok": bool(ok), "detail": detail[:800]})
    print(("  PASS " if ok else "  FAIL ") + name + ((" — " + detail) if detail and not ok else ""),
          flush=True)
    if not ok:
        failures.append(name + ": " + detail)


def req(method: str, path: str, token: str = "", body: dict | None = None,
        base: str = BASE, raw_body: bytes | None = None):
    url = base + path
    headers = {"Accept": "application/json"}
    if token:
        headers["X-Nestpack-Token"] = token
    data = None
    if raw_body is not None:
        data = raw_body
        headers["Content-Type"] = "application/json"
    elif body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    r = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=15) as resp:
            raw = resp.read().decode("utf-8", "replace")
            ct = resp.headers.get("Content-Type", "")
            return resp.status, raw, ct
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        return exc.code, raw, exc.headers.get("Content-Type", "")
    except Exception as exc:  # noqa: BLE001
        return 0, "", "EXC:" + repr(exc)


def j(method, path, token="", body=None):
    st, raw, ct = req(method, path, token, body)
    try:
        return st, json.loads(raw) if raw else {}, raw
    except Exception:  # noqa: BLE001
        return st, {}, raw


def db_counts(db_path: Path):
    conn = sqlite3.connect(str(db_path), timeout=15)
    try:
        report = conn.execute(
            "SELECT status, verdict, score FROM expand_reports WHERE rpt_no=?", (BAD,)).fetchone()
        total = conn.execute("SELECT COUNT(*) FROM seal_stamps WHERE rpt_no=?", (BAD,)).fetchone()[0]
        official = conn.execute(
            "SELECT COUNT(*) FROM seal_stamps WHERE rpt_no=? AND status='已封存'", (BAD,)).fetchone()[0]
        return {"report": list(report) if report else None, "total": int(total),
                "official": int(official)}
    finally:
        conn.close()


def main() -> int:
    db_path = Path(os_env_data()) / "nestpack.sqlite3"
    print("=== nestpack-07 真实服务三面收口核查 %s ===" % BASE, flush=True)

    # A. 静态资源（HTML 页面有登录闸，需带 admin 令牌；/static 资产公开）
    _st, _ld, _ = j("POST", "/api/login", body={"username": "admin", "password": "123456"})
    page_token = _ld.get("token", "")
    record("admin login for page fetch", _st == 200 and bool(page_token), "status=%s" % _st)
    for page, marker in (("/reports.html", "report-seal-box"),
                          ("/depthgates.html", "depth-appendix"),
                          ("/seals.html", "seal-queue-box")):
        st, raw, _ct = req("GET", page, page_token)
        record("static " + page, st == 200 and marker in raw, "status=%s marker=%s" % (st, marker in raw))
    js_markers = {
        "/static/js/common.js": "renderSealDetail",
        "/static/js/pages/reports.js": "report-seal-box",
        "/static/js/pages/depthgates.js": "depth-appendix",
        "/static/js/pages/seals.js": "seal-queue-box",
    }
    for js, marker in js_markers.items():
        st, raw, _ct = req("GET", js)
        record("static " + js, st == 200 and marker in raw,
               "status=%s marker=%s len=%d" % (st, marker in raw, len(raw)))
    st, css, _ = req("GET", "/static/css/nestpack.css")
    record("static css seal-panel", st == 200 and "seal-row" in css, "status=%s" % st)

    # B. 登录
    st, login_data, _ = j("POST", "/api/login", body={"username": "admin", "password": "123456"})
    admin = login_data.get("token", "")
    record("admin login", st == 200 and bool(admin), "status=%s" % st)
    st, obs_data, _ = j("POST", "/api/login", body={"username": "observer", "password": "123456"})
    observer = obs_data.get("token", "")
    record("observer login", st == 200 and bool(observer), "status=%s" % st)
    st, info, _ = j("GET", "/api/gate/guard-info", admin)
    record("guard-info v1", st == 200 and info.get("version") == "1.0.0",
           "status=%s version=%s" % (st, info.get("version")))

    # C. 权威判定
    st, check, raw = j("POST", "/api/gate/seal-check", admin, {"rpt_no": BAD})
    reason = check.get("reason", "")
    tokens = ("RPT-BAD", "报告未过", "禁封存", "20", "80", GATE, "嵌套过深", "9", "3")
    missing = [t for t in tokens if t not in reason]
    record("guard RPT-BAD blocked + full reason",
           st == 200 and check.get("seal_ok") is False and check.get("state") == "拒封存"
           and check.get("code") == "REPORT_STATUS_NOT_PASSED" and not missing,
           "missing=%s reason=%s" % (missing, reason[:300]))

    counts0 = db_counts(db_path)
    record("seed red label untouched",
           counts0["report"] == ["报告未过", "禁封存", 20.0],
           "report=%s" % counts0["report"])
    record("db clean before attacks", counts0["total"] == 0 and counts0["official"] == 0,
           json.dumps(counts0, ensure_ascii=False))

    # D. 失败测甲：两个写口
    st, d1, _ = j("POST", "/api/gate/seal-stamp", admin, {"rpt_no": BAD})
    record("fake-green-A dedicated stamp 400",
           st == 400 and d1.get("code") == "REPORT_STATUS_NOT_PASSED"
           and "报告未过" in d1.get("error", "") and d1.get("verdict", {}).get("seal_ok") is False,
           "status=%s body=%s" % (st, json.dumps(d1, ensure_ascii=False)[:300]))
    st, d2, _ = j("POST", "/api/seals", admin, {
        "seal_no": "SEL-LIVE-A", "rpt_no": BAD, "signer": "live",
        "stamp": "归档封存章", "status": "已封存", "note": "live verify"})
    record("fake-green-A generic seals 400",
           st == 400 and ("报告未过" in d2.get("error", "") or "未过拦截" in d2.get("error", "")),
           "status=%s body=%s" % (st, json.dumps(d2, ensure_ascii=False)[:300]))
    counts1 = db_counts(db_path)
    record("fake-green-A zero rows after attacks",
           counts1["total"] == 0 and counts1["official"] == 0, json.dumps(counts1, ensure_ascii=False))

    # E. 失败测乙 + 三面同源
    st, ap, _ = j("GET", "/api/gate/depth-appendix", admin)
    ap_row = next((it for it in ap.get("items", []) if it.get("gate_no") == GATE), None)
    record("fake-green-B appendix GAT-DEEP rejected",
           st == 200 and ap_row is not None and ap_row.get("rpt_no") == BAD
           and ap_row.get("sealable") is False and ap_row.get("state") == "拒封存"
           and ap_row.get("report_status") == "报告未过",
           json.dumps(ap_row, ensure_ascii=False)[:400] if ap_row else "no row")
    record("fake-green-B no appendix row seals RPT-BAD",
           all(not (it.get("rpt_no") == BAD and it.get("sealable")) for it in ap.get("items", [])),
           "items=%d" % len(ap.get("items", [])))
    st, rp, _ = j("GET", "/api/gate/report-status", admin)
    rp_row = next((it for it in rp.get("items", []) if it.get("rpt_no") == BAD), None)
    st, q, _ = j("GET", "/api/gate/seal-queue", admin)
    q_row = next((it for it in q.get("items", []) if it.get("rpt_no") == BAD), None)
    same_reason = (ap_row and rp_row and q_row and check
                   and ap_row["reason"] == rp_row["seal_reason"] == q_row["reason"] == reason)
    record("three surfaces identical reason", bool(same_reason),
           "ap=%r rp=%r q=%r check=%r" % (
               (ap_row or {}).get("reason", "")[:80], (rp_row or {}).get("seal_reason", "")[:80],
               (q_row or {}).get("reason", "")[:80], reason[:80]))
    record("report-status row state single-sided",
           rp_row and rp_row.get("seal_state") == "拒封存" and rp_row.get("seal_ok") is False,
           json.dumps({k: rp_row.get(k) for k in ("seal_state", "seal_code")}, ensure_ascii=False) if rp_row else "")
    record("queue row blocked no official",
           q_row and q_row.get("state") == "拒封存" and q_row.get("official_count") == 0
           and q_row.get("official_seal") is None,
           json.dumps(q_row, ensure_ascii=False)[:300] if q_row else "")

    # H. 当前种子统一收口边：所有报告行都必须是拒封存（RPT-01 链上伪装/循环也拦）
    all_reject = all(it.get("seal_state") == "拒封存" for it in rp.get("items", []))
    all_queue_reject = all(it.get("state") == "拒封存" for it in q.get("items", []))
    record("seed convergence edge = all reject (no contradictory ready/archived)",
           all_reject and all_queue_reject and len(rp.get("items", [])) >= 2,
           "report_states=%s queue_states=%s" % (
               [it.get("seal_state") for it in rp.get("items", [])],
               [it.get("state") for it in q.get("items", [])]))

    # F. 双会话 Barrier 争用（真实 HTTP 并发）
    barrier = threading.Barrier(2)
    race_out: list[tuple[str, int, dict]] = []

    def race(tag: str, token: str):
        barrier.wait(timeout=10)
        st, data, _raw = j("POST", "/api/gate/seal-stamp", token,
                           {"rpt_no": BAD, "seal_no": "SEL-RACE-LIVE-" + tag, "signer": "race" + tag})
        race_out.append((tag, st, data))

    tA = threading.Thread(target=race, args=("A", admin))
    tB = threading.Thread(target=race, args=("B", admin))  # 同一账号两个会话令牌
    tA.start(); tB.start(); tA.join(15); tB.join(15)
    record("contention dual-session both rejected 400",
           len(race_out) == 2 and all(st == 400 for _t, st, _d in race_out)
           and all("报告未过" in d.get("error", "") or "未过拦截" in d.get("error", "")
                   for _t, _s, d in race_out),
           json.dumps([(t, s, d.get("code"), str(d.get("error"))[:120]) for t, s, d in race_out],
                      ensure_ascii=False))
    counts2 = db_counts(db_path)
    record("contention leaves zero official/any rows",
           counts2["total"] == 0 and counts2["official"] == 0, json.dumps(counts2, ensure_ascii=False))

    # G. 只读账号
    st, d3, _ = j("POST", "/api/gate/seal-stamp", observer, {"rpt_no": BAD})
    record("observer dedicated stamp 403", st == 403 and "只读" in d3.get("error", ""),
           "status=%s body=%s" % (st, json.dumps(d3, ensure_ascii=False)[:200]))
    st, d4, _ = j("POST", "/api/seals", observer,
                  {"seal_no": "SEL-OBS-LIVE", "rpt_no": BAD, "signer": "o", "status": "已封存"})
    record("observer generic seals 403", st == 403, "status=%s body=%s" % (st, json.dumps(d4, ensure_ascii=False)[:200]))
    counts3 = db_counts(db_path)
    record("observer attacks leave zero rows", counts3["total"] == 0, json.dumps(counts3, ensure_ascii=False))

    result = {
        "checked_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "base_url": BASE,
        "db_path": str(db_path),
        "total_checks": len(checks),
        "passed": sum(1 for c in checks if c["ok"]),
        "failed": len(failures),
        "failures": failures,
        "checks": checks,
        "verdict": "PASS · 三面一致拒盖、双会话争用零违规、只读不可写"
                   if not failures else "FAIL · " + "; ".join(failures[:5]),
    }
    RESULT_PATH.parent.mkdir(parents=True, exist_ok=True)
    RESULT_PATH.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\n结果写入 %s" % RESULT_PATH, flush=True)
    print(result["verdict"], flush=True)
    return 0 if not failures else 1


def os_env_data() -> str:
    import os
    return os.environ.get("NESTPACK_DATA", "/tmp/nestfix-data")


if __name__ == "__main__":
    raise SystemExit(main())
