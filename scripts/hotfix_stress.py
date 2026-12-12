#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""nestpack-07 第二目标证据脚本：不停服热修封存校验模块期间的挡印压测。

演练时序（默认 22 秒）：
  t=0      登录 admin，启动 16 个压测线程，持续攻击 RPT-BAD 的两个写口：
             - POST /api/gate/seal-stamp（专用归档落印口）
             - POST /api/seals（通用封存写入口）
           另起健康线程周期 GET /api/gate/guard-info 与 /api/gate/seal-queue，
           版本观察线程每 0.2s 记录 guard 版本时间线。
  t=4s     把 scripts/hotfix/seal_guard_v2.py（GUARD_VERSION=2.0.0-hotfix，
           封存线 80→85）覆盖到 backend/services/seal_guard.py，
           加载器按 mtime 自动 reload；轮询 guard-info 确认运行中的服务
           【不重启】即切到新版本。
  t=15s    把开跑前备份的 v1 原文件还原，轮询确认版本回到 1.0.0。
  t=22s    停止压测；直连 SQLite + 队列接口双重核对 RPT-BAD 正式主行=0。

零失败口径：
  * 每个攻击响应都必须是预期退回（HTTP 400，且错误体含拦截码/未过缘由）；
  * 不得出现 2xx 落印成功、5xx、403、连接异常等任何失控；
  * 健康检查与版本接口全程 200；
  * 版本时间线必须观测到 1.0.0 → 2.0.0-hotfix → 1.0.0；
  * RPT-BAD 的 seal_stamps 行数与 status='已封存' 行数均为 0。
任一不满足：写出结果 JSON 并以退出码 1 收工（第二目标不过即失败）。

仅使用 Python 标准库，可用任意 python3 运行。
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUARD_PATH = ROOT / "backend" / "services" / "seal_guard.py"
V2_PATH = ROOT / "scripts" / "hotfix" / "seal_guard_v2.py"
RESULTS_DIR = ROOT / "scripts" / "results"
BACKUP_PATH = RESULTS_DIR / "seal_guard.v1.backup.py"
RESULT_PATH = RESULTS_DIR / "hotfix_stress_result.json"

V1_VERSION = "1.0.0"
V2_VERSION = "2.0.0-hotfix"
BAD_RPT = "RPT-BAD"

EXPECTED_REJECT_TOKENS = ("报告未过", "禁封存", "未过拦截", "REPORT_STATUS_NOT_PASSED",
                          "REPORT_VERDICT_FORBIDDEN", "REPORT_SCORE_LOW", "GATE_NOT_PASSED")


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


class Stats:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.total = 0
        self.by_endpoint: dict[str, int] = {}
        self.status_hist: dict[str, int] = {}
        self.code_hist: dict[str, int] = {}
        self.reject_ok = 0
        self.failures: list[dict] = []
        self.health_ok = 0
        self.health_fail = 0
        self.version_samples: list[dict] = []
        self.started_at = time.time()

    def add_attack(self, endpoint: str, status: int, body: dict | None,
                   raw: str, err: str | None) -> None:
        with self.lock:
            self.total += 1
            self.by_endpoint[endpoint] = self.by_endpoint.get(endpoint, 0) + 1
            key = str(status if status else "NETWORK_ERROR")
            self.status_hist[key] = self.status_hist.get(key, 0) + 1
            code = ""
            if isinstance(body, dict):
                code = str(body.get("code") or "")
            if not code:
                for tok in EXPECTED_REJECT_TOKENS:
                    if tok in raw:
                        code = tok
                        break
            if code:
                self.code_hist[code] = self.code_hist.get(code, 0) + 1
            expected = (
                err is None
                and status == 400
                and isinstance(body, dict)
                and (
                    body.get("code") in {"REPORT_STATUS_NOT_PASSED", "REPORT_VERDICT_FORBIDDEN",
                                         "REPORT_SCORE_LOW", "GATE_NOT_PASSED", "SEAL_BLOCKED"}
                    or any(tok in raw for tok in ("报告未过", "禁封存", "未过拦截"))
                )
            )
            if expected:
                self.reject_ok += 1
            else:
                if len(self.failures) < 60:
                    self.failures.append({
                        "at_s": round(time.time() - self.started_at, 3),
                        "endpoint": endpoint,
                        "status": status,
                        "error": err,
                        "body": raw[:600],
                    })

    def add_health(self, ok: bool, detail: str = "") -> None:
        with self.lock:
            if ok:
                self.health_ok += 1
            else:
                self.health_fail += 1
                if len(self.failures) < 60:
                    self.failures.append({"kind": "health", "detail": detail})

    def add_version(self, version: str) -> None:
        with self.lock:
            if not self.version_samples or self.version_samples[-1]["version"] != version:
                self.version_samples.append({
                    "at_s": round(time.time() - self.started_at, 3),
                    "version": version,
                })


def http_request(base: str, method: str, path: str, token: str,
                 body: dict | None = None, timeout: float = 8.0):
    url = base.rstrip("/") + path
    data = None
    headers = {"Accept": "application/json"}
    if token:
        headers["X-Nestpack-Token"] = token
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, json.loads(raw) if raw else {}, raw, None
    except urllib.error.HTTPError as exc:
        raw = ""
        try:
            raw = exc.read().decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            pass
        try:
            parsed = json.loads(raw) if raw else {}
        except Exception:  # noqa: BLE001
            parsed = {}
        return exc.code, parsed, raw, None
    except Exception as exc:  # noqa: BLE001  网络层异常本身就是失败样本
        return 0, {}, "", repr(exc)


def login(base: str) -> str:
    status, data, _raw, err = http_request(
        base, "POST", "/api/login", "", {"username": "admin", "password": "123456"})
    if status != 200 or not data.get("token"):
        raise RuntimeError("登录失败 status=%s err=%s body=%s" % (status, err, data))
    return str(data["token"])


def wait_version(base: str, token: str, wanted: str, deadline_s: float, stats: Stats,
                 label: str) -> bool:
    end = time.time() + deadline_s
    last = ""
    while time.time() < end:
        status, data, _raw, err = http_request(base, "GET", "/api/gate/guard-info", token)
        if status == 200:
            last = str(data.get("version") or "")
            stats.add_version(last)
            if last == wanted:
                print("  [hotfix] %s：观测到 guard 版本 %s（服务未重启）" % (label, last), flush=True)
                return True
        time.sleep(0.2)
    print("  [hotfix] %s：等待版本 %s 超时，最后版本=%r err=%s" % (label, wanted, last, err), flush=True)
    return False


def swap_guard(src: Path, dst: Path) -> None:
    tmp = dst.with_name(dst.name + ".swap-tmp")
    shutil.copyfile(src, tmp)
    os.replace(tmp, dst)
    # 显式刷新 mtime_ns，确保加载器 mtime 比对一定命中
    ns = time.time_ns()
    os.utime(dst, ns=(ns, ns))


def attack_worker(base: str, token: str, deadline: float, stats: Stats,
                  stop: threading.Event, worker_id: int) -> None:
    i = 0
    while time.time() < deadline and not stop.is_set():
        i += 1
        # 两个写口交替施压；通用口每次使用唯一封存号，避免任何意外唯一约束干扰判定
        if (i + worker_id) % 2 == 0:
            endpoint = "/api/gate/seal-stamp"
            status, body, raw, err = http_request(
                base, "POST", endpoint, token, {"rpt_no": BAD_RPT})
            stats.add_attack("stamp", status, body if isinstance(body, dict) else {}, raw, err)
        else:
            endpoint = "/api/seals"
            payload = {
                "seal_no": "SEL-STRESS-%d-%d-%d" % (worker_id, i, time.time_ns() % 10_000_000),
                "rpt_no": BAD_RPT,
                "signer": "stress-%d" % worker_id,
                "stamp": "归档封存章",
                "status": "已封存",
                "note": "热修压测抢盖（必须全部退回）",
            }
            status, body, raw, err = http_request(
                base, "POST", endpoint, token, payload)
            stats.add_attack("generic_seals", status, body if isinstance(body, dict) else {}, raw, err)


def health_worker(base: str, token: str, deadline: float, stats: Stats,
                  stop: threading.Event) -> None:
    while time.time() < deadline and not stop.is_set():
        s1, d1, _r1, e1 = http_request(base, "GET", "/api/gate/guard-info", token)
        stats.add_health(s1 == 200 and d1.get("version"), "guard-info %s %s" % (s1, e1))
        s2, d2, _r2, e2 = http_request(base, "GET", "/api/gate/seal-queue", token, timeout=15)
        ok = s2 == 200 and any(it.get("rpt_no") == BAD_RPT for it in d2.get("items", []))
        stats.add_health(ok, "seal-queue %s %s" % (s2, e2))
        time.sleep(0.5)


def version_watcher(base: str, token: str, deadline: float, stats: Stats,
                     stop: threading.Event) -> None:
    while time.time() < deadline and not stop.is_set():
        status, data, _raw, err = http_request(base, "GET", "/api/gate/guard-info", token)
        if status == 200:
            stats.add_version(str(data.get("version") or ""))
        time.sleep(0.2)


def db_bad_counts(db_path: Path) -> dict:
    if not db_path.exists():
        return {"db_exists": False}
    conn = sqlite3.connect(str(db_path), timeout=15)
    try:
        total = conn.execute(
            "SELECT COUNT(*) FROM seal_stamps WHERE rpt_no=?", (BAD_RPT,)).fetchone()[0]
        official = conn.execute(
            "SELECT COUNT(*) FROM seal_stamps WHERE rpt_no=? AND status='已封存'",
            (BAD_RPT,)).fetchone()[0]
        rows = [dict(zip([d[0] for d in conn.execute(
            "SELECT seal_no,status,actor FROM seal_stamps WHERE rpt_no=?", (BAD_RPT,)).description], r))
            for r in conn.execute(
                "SELECT seal_no,status,actor FROM seal_stamps WHERE rpt_no=?", (BAD_RPT,)).fetchall()]
        idx = conn.execute(
            "SELECT name FROM sqlite_master WHERE name='ux_seal_stamps_official_rpt'").fetchone()
        return {"db_exists": True, "total_rows": int(total), "official_rows": int(official),
                "rows": rows, "partial_unique_index": bool(idx)}
    finally:
        conn.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default=os.environ.get("NESTPACK_BASE_URL", "http://127.0.0.1:15506"))
    ap.add_argument("--duration", type=float, default=22.0)
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--swap-at", type=float, default=4.0)
    ap.add_argument("--restore-at", type=float, default=15.0)
    ap.add_argument("--db", default=str(Path(os.environ.get("NESTPACK_DATA", "/tmp/nestfix-data")) /
                                        "nestpack.sqlite3"))
    args = ap.parse_args()

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    started = now_iso()
    t0 = time.time()
    print("=== nestpack-07 热修压测开始 %s base=%s workers=%d duration=%.0fs ==="
          % (started, args.base_url, args.workers, args.duration), flush=True)

    token = login(args.base_url)
    print("  登录 admin 成功，token 长度 %d" % len(token), flush=True)
    pre = http_request(args.base_url, "GET", "/api/gate/guard-info", token)
    pre_version = str(pre[1].get("version") or "") if pre[0] == 200 else ""
    print("  热修前 guard 版本：%s" % pre_version, flush=True)
    if pre_version != V1_VERSION:
        print("  !! 期望热修前版本 %s，实际 %s（仍继续，但证据会标记）" % (V1_VERSION, pre_version), flush=True)

    # 备份 v1（当前线上模块），供 finally 无条件还原
    shutil.copyfile(GUARD_PATH, BACKUP_PATH)
    swap_event = {"at_s": None, "ok": False}
    restore_event = {"at_s": None, "ok": False}
    stats = Stats()
    stats.started_at = t0
    deadline = t0 + args.duration
    stop = threading.Event()

    workers = [
        threading.Thread(target=attack_worker,
                         args=(args.base_url, token, deadline, stats, stop, wid),
                         name="attack-%d" % wid, daemon=True)
        for wid in range(args.workers)
    ]
    hthread = threading.Thread(target=health_worker,
                               args=(args.base_url, token, deadline, stats, stop), daemon=True)
    vthread = threading.Thread(target=version_watcher,
                               args=(args.base_url, token, deadline, stats, stop), daemon=True)
    for t in workers:
        t.start()
    hthread.start()
    vthread.start()

    swap_ok = False
    restore_ok = False
    try:
        # ---- 热修换版（压测进行中） ----
        wait_until = t0 + args.swap_at
        while time.time() < wait_until:
            time.sleep(0.1)
        swap_event["at_s"] = round(time.time() - t0, 3)
        print("  [hotfix] t=%.1fs 覆盖 seal_guard.py -> %s" % (swap_event["at_s"], V2_VERSION), flush=True)
        swap_guard(V2_PATH, GUARD_PATH)
        swap_ok = wait_version(args.base_url, token, V2_VERSION, 12.0, stats, "热修换版")
        swap_event["ok"] = swap_ok

        # ---- 还原 v1（压测仍在进行） ----
        wait_until2 = t0 + args.restore_at
        while time.time() < wait_until2:
            time.sleep(0.1)
        restore_event["at_s"] = round(time.time() - t0, 3)
        print("  [hotfix] t=%.1fs 还原 v1 备份" % restore_event["at_s"], flush=True)
        swap_guard(BACKUP_PATH, GUARD_PATH)
        restore_ok = wait_version(args.base_url, token, V1_VERSION, 12.0, stats, "热修还原")
        restore_event["ok"] = restore_ok
    finally:
        # 无论如何都要把线上模块还原成 v1
        try:
            if BACKUP_PATH.exists():
                swap_guard(BACKUP_PATH, GUARD_PATH)
        except Exception as exc:  # noqa: BLE001
            stats.add_health(False, "restore exception: " + repr(exc))

    for t in workers:
        t.join(timeout=30)
    stop.set()
    hthread.join(timeout=10)
    vthread.join(timeout=10)
    duration_real = time.time() - t0

    # 还原后再确认一次版本与文件内容
    final_info = http_request(args.base_url, "GET", "/api/gate/guard-info", token)
    final_version = str(final_info[1].get("version") or "") if final_info[0] == 200 else ""
    file_version_line = ""
    for line in GUARD_PATH.read_text(encoding="utf-8").splitlines():
        if line.startswith("GUARD_VERSION"):
            file_version_line = line
            break

    # 队列接口侧核对
    _st, queue, _r, _e = http_request(args.base_url, "GET", "/api/gate/seal-queue", token)
    q_row = next((it for it in queue.get("items", []) if it.get("rpt_no") == BAD_RPT), None)
    queue_counts = None
    if q_row is not None:
        queue_counts = {"official_count": q_row.get("official_count"),
                        "seal_count": q_row.get("seal_count"),
                        "seal_ok": q_row.get("seal_ok"), "state": q_row.get("state")}

    db_counts = db_bad_counts(Path(args.db))

    versions_seen = [s["version"] for s in stats.version_samples]
    saw_v2 = V2_VERSION in versions_seen
    saw_v1_after = False
    if final_version == V1_VERSION:
        saw_v1_after = True
    # 时间线里还原后应再次出现 1.0.0
    v2_idx = versions_seen.index(V2_VERSION) if V2_VERSION in versions_seen else -1
    saw_v1_again = any(v == V1_VERSION for v in versions_seen[v2_idx + 1:]) if v2_idx >= 0 else False

    zero_failure = (
        stats.total > 0
        and stats.reject_ok == stats.total
        and not stats.failures
        and stats.health_fail == 0
        and stats.health_ok > 0
        and swap_ok and restore_ok
        and saw_v2 and (saw_v1_after or saw_v1_again)
        and final_version == V1_VERSION
        and file_version_line.startswith('GUARD_VERSION = "1.0.0"')
        and db_counts.get("db_exists") is True
        and db_counts.get("total_rows") == 0
        and db_counts.get("official_rows") == 0
        and queue_counts is not None
        and queue_counts.get("official_count") == 0
        and queue_counts.get("seal_count") == 0
    )

    result = {
        "label": "nestpack-07 hotfix-stress zero-failure",
        "started_at": started,
        "finished_at": now_iso(),
        "duration_s": round(duration_real, 2),
        "base_url": args.base_url,
        "workers": args.workers,
        "planned_duration_s": args.duration,
        "guard_path": str(GUARD_PATH),
        "v2_source": str(V2_PATH),
        "backup_path": str(BACKUP_PATH),
        "versions": {"before": pre_version, "final_http": final_version,
                     "final_file_line": file_version_line,
                     "timeline": stats.version_samples,
                     "saw_v2_during_run": saw_v2, "saw_v1_again_after_restore": saw_v1_again},
        "swap": {"v2": swap_event, "restore": restore_event},
        "attacks": {
            "total": stats.total,
            "expected_rejections": stats.reject_ok,
            "by_endpoint": stats.by_endpoint,
            "status_hist": stats.status_hist,
            "code_hist": stats.code_hist,
        },
        "health_checks": {"ok": stats.health_ok, "fail": stats.health_fail},
        "db_rpt_bad": db_counts,
        "queue_rpt_bad": queue_counts,
        "failures": stats.failures[:60],
        "zero_failure": bool(zero_failure),
        "verdict": "PASS · 热修期间挡印规则全程零失灵、零违规封存单"
                   if zero_failure else "FAIL · 热修压测出现失控样本或对账不平",
    }
    RESULT_PATH.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

    print("--- 压测统计 ---")
    print("  攻击请求总数 %d，预期退回 %d" % (stats.total, stats.reject_ok))
    print("  分口 %s" % json.dumps(stats.by_endpoint, ensure_ascii=False))
    print("  状态码分布 %s" % json.dumps(stats.status_hist, ensure_ascii=False))
    print("  拦截码分布 %s" % json.dumps(stats.code_hist, ensure_ascii=False))
    print("  健康检查 ok=%d fail=%d" % (stats.health_ok, stats.health_fail))
    print("  版本时间线 %s" % [s["version"] for s in stats.version_samples])
    print("  换版事件 v2=%s 还原=%s" % (swap_event, restore_event))
    print("  DB RPT-BAD %s" % json.dumps(db_counts, ensure_ascii=False))
    print("  队列 RPT-BAD %s" % json.dumps(queue_counts, ensure_ascii=False))
    print("  失败样本数 %d" % len(stats.failures))
    print("  结果已写入 %s" % RESULT_PATH)
    print("  结论：%s" % result["verdict"], flush=True)
    return 0 if zero_failure else 1


if __name__ == "__main__":
    raise SystemExit(main())
