# -*- coding: utf-8 -*-
"""nestpack-07 封存关闸回归：三支假绿 + 双会话争用 + 整改重验放开。

覆盖任务点名的三个核查目标：
* 失败测甲：RPT-BAD 仍挂「报告未过」红签，但正式封存主行不得新增；
* 失败测乙：深度闸策略附页对账不得把 RPT-BAD / GAT-DEEP 标成齐备可封；
* 争用失败测：两个会话并发抢给 RPT-BAD 落印，必须全部退回且零违规主行。

另覆盖：HTTP 写口与专用落印口同闸、只读账号不可写、状态转已封存同闸、
整改重验达标后三面一同放开、并发合格落印只留一条正式主行、校验模块热重载。
"""
from __future__ import annotations

import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from auth import login
from db import connect
from http_core import handle
from seed import seed_data
from services import seal_stamp_service as seals
from services.seal_guard_loader import GUARD_PATH, get_guard


BAD_RPT = "RPT-BAD"
BAD_GATE = "GAT-DEEP"


@pytest.fixture()
def desk(tmp_path, monkeypatch):
    monkeypatch.setenv("NESTPACK_DATA", str(tmp_path))
    seed_data()
    admin_token = login("admin", "123456")
    admin_token_2 = login("admin", "123456")
    observer_token = login("observer", "123456")
    return {
        "admin": admin_token,
        "admin2": admin_token_2,
        "observer": observer_token,
        "tmp": tmp_path,
    }


def call_http(method: str, path: str, token: str | None = None, body: dict | None = None):
    cookies = {"nestpack_session": token} if token else {}
    headers = {"X-Nestpack-Token": token} if token else {}
    status, raw, _ctype, _setc, _delc, _redir = handle(
        method, path, body or {}, cookies, headers
    )
    data = json.loads(raw.decode("utf-8")) if raw else {}
    return status, data


def bad_seal_rows() -> list[dict]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM seal_stamps WHERE rpt_no=?", (BAD_RPT,)
        ).fetchall()
    return [dict(r) for r in rows]


def official_bad_count() -> int:
    with connect() as conn:
        return conn.execute(
            "SELECT COUNT(*) AS c FROM seal_stamps WHERE rpt_no=? AND status='已封存'",
            (BAD_RPT,),
        ).fetchone()["c"]


def attack_payload(seal_no: str, signer: str = "值班员") -> dict:
    return {
        "seal_no": seal_no,
        "rpt_no": BAD_RPT,
        "signer": signer,
        "stamp": "归档封存章",
        "status": "已封存",
        "note": "抢盖归档章",
    }


# ---------------------------------------------------------------------------
# 门闩判定本身
# ---------------------------------------------------------------------------

def test_guard_blocks_rpt_bad_with_full_reason(desk):
    verdict = get_guard().evaluate_rpt(BAD_RPT)
    assert verdict["seal_ok"] is False
    assert verdict["state"] == "拒封存"
    assert verdict["code"] == "REPORT_STATUS_NOT_PASSED"
    reason = verdict["reason"]
    for token in ("RPT-BAD", "报告未过", "禁封存", "20", "80", BAD_GATE, "嵌套过深", "9", "3"):
        assert token in reason, "拦截缘由缺少关键判据: " + token
    surfaces = {b["surface"] for b in verdict["blockers"]}
    assert {"report", "depth_gate"} <= surfaces


def test_seed_report_red_label_remains(desk):
    """失败测甲的前提：RPT-BAD 在报告册里仍是未过红签，绝不被本次修复改写。"""
    with connect() as conn:
        row = conn.execute("SELECT * FROM expand_reports WHERE rpt_no=?", (BAD_RPT,)).fetchone()
    assert row is not None
    assert row["status"] == "报告未过"
    assert row["verdict"] == "禁封存"
    assert float(row["score"]) == 20.0


# ---------------------------------------------------------------------------
# 失败测甲：正式封存主行不得新增（服务层 + 两条 HTTP 写口 + 状态口）
# ---------------------------------------------------------------------------

def test_fake_green_a_service_create_rejected_and_no_row(desk):
    with pytest.raises(ValueError) as excinfo:
        seals.create_item(attack_payload("SEL-A-SVC"), "admin")
    assert "报告未过" in str(excinfo.value)
    assert getattr(excinfo.value, "code", "") == "REPORT_STATUS_NOT_PASSED"
    assert bad_seal_rows() == []
    assert official_bad_count() == 0


def test_fake_green_a_http_seals_post_rejected(desk):
    status, data = call_http("POST", "/api/seals", desk["admin"], attack_payload("SEL-A-HTTP"))
    assert status == 400, data
    assert "报告未过" in data["error"]
    assert bad_seal_rows() == []
    assert official_bad_count() == 0


def test_fake_green_a_http_dedicated_stamp_rejected(desk):
    status, data = call_http(
        "POST", "/api/gate/seal-stamp", desk["admin"], {"rpt_no": BAD_RPT}
    )
    assert status == 400, data
    assert data["code"] == "REPORT_STATUS_NOT_PASSED"
    assert data["verdict"]["code"] == "REPORT_STATUS_NOT_PASSED"
    assert data["verdict"]["seal_ok"] is False
    assert bad_seal_rows() == []
    assert official_bad_count() == 0


def test_seal_check_endpoint_agrees_with_guard(desk):
    status, data = call_http("POST", "/api/gate/seal-check", desk["admin"], {"rpt_no": BAD_RPT})
    assert status == 200
    assert data["seal_ok"] is False
    assert data["status"] == "阻塞"
    assert "禁封存" in data["reason"] and BAD_GATE in data["reason"]


def test_status_transition_to_official_also_gated(desk):
    # 种子里 SEL-01 是 RPT-01 的草稿；RPT-01 链上仍有伪装/循环内层，同样不得转正式。
    with connect() as conn:
        draft = conn.execute(
            "SELECT id FROM seal_stamps WHERE seal_no='SEL-01'"
        ).fetchone()
    assert draft is not None
    with pytest.raises(ValueError):
        seals.update_status(int(draft["id"]), "已封存", "admin")
    with connect() as conn:
        now_status = conn.execute(
            "SELECT status FROM seal_stamps WHERE id=?", (int(draft["id"]),)
        ).fetchone()["status"]
    assert now_status == "草稿"


# ---------------------------------------------------------------------------
# 失败测乙：深度闸策略附页对账
# ---------------------------------------------------------------------------

def test_fake_green_b_depth_appendix_never_marks_bad_sealable(desk):
    status, data = call_http("GET", "/api/gate/depth-appendix", desk["admin"])
    assert status == 200
    items = {it["gate_no"]: it for it in data["items"]}
    assert BAD_GATE in items
    row = items[BAD_GATE]
    assert row["rpt_no"] == BAD_RPT
    assert row["sealable"] is False
    assert row["state"] == "拒封存"
    assert row["report_status"] == "报告未过"
    assert row["verdict"] == "禁封存"
    reason = row["reason"]
    for token in ("RPT-BAD", "报告未过", "禁封存", BAD_GATE, "嵌套过深"):
        assert token in reason, "附页缘由缺少 " + token
    # 任何附页行都不得把 RPT-BAD 关联闸标成可封存
    assert all(not (it["rpt_no"] == BAD_RPT and it["sealable"]) for it in data["items"])


def test_report_status_surface_agrees_with_appendix_and_check(desk):
    st1, appendix = call_http("GET", "/api/gate/depth-appendix", desk["admin"])
    st2, report_status = call_http("GET", "/api/gate/report-status", desk["admin"])
    st3, check = call_http("POST", "/api/gate/seal-check", desk["admin"], {"rpt_no": BAD_RPT})
    assert (st1, st2, st3) == (200, 200, 200)

    ap_row = next(it for it in appendix["items"] if it["gate_no"] == BAD_GATE)
    rp_row = next(it for it in report_status["items"] if it["rpt_no"] == BAD_RPT)
    assert rp_row["seal_ok"] is False
    assert rp_row["seal_state"] == "拒封存"
    # 三面拦截缘由必须同源一致
    assert ap_row["reason"] == check["reason"] == rp_row["seal_reason"]
    # 状态标签严禁并写：同一行只能有一个收口状态
    assert rp_row["seal_state"] in ("拒封存",)
    assert "可封存" not in rp_row["seal_state"]


def test_seal_queue_surface_shows_block_and_no_official(desk):
    status, data = call_http("GET", "/api/gate/seal-queue", desk["admin"])
    assert status == 200
    row = next(it for it in data["items"] if it["rpt_no"] == BAD_RPT)
    assert row["seal_ok"] is False
    assert row["state"] == "拒封存"
    assert row["official_count"] == 0
    assert row["official_seal"] is None


# ---------------------------------------------------------------------------
# 争用失败测：双会话同时抢给 RPT-BAD 落印
# ---------------------------------------------------------------------------

def test_contention_two_sessions_race_bad_rpt_over_http(desk):
    barrier = threading.Barrier(2)
    outcomes: list[tuple[str, int, str]] = []

    def race(token: str, tag: str):
        barrier.wait()
        st, data = call_http(
            "POST",
            "/api/gate/seal-stamp",
            token,
            {"rpt_no": BAD_RPT, "seal_no": "SEL-CONT-" + tag, "signer": "会话" + tag},
        )
        outcomes.append((tag, st, str(data.get("error") or data)))

    t1 = threading.Thread(target=race, args=(desk["admin"], "A"))
    t2 = threading.Thread(target=race, args=(desk["admin2"], "B"))
    t1.start(); t2.start(); t1.join(); t2.join()

    assert len(outcomes) == 2
    assert all(st == 400 for _tag, st, _msg in outcomes), outcomes
    assert all("报告未过" in msg or "未过拦截" in msg for _t, _s, msg in outcomes), outcomes
    assert bad_seal_rows() == []
    assert official_bad_count() == 0


def test_contention_many_threads_service_layer_all_blocked(desk):
    def attempt(i: int):
        try:
            seals.create_item(attack_payload("SEL-THREAD-" + str(i), "u" + str(i)), "u" + str(i))
            return "ok"
        except ValueError as exc:
            return "blocked:" + getattr(exc, "code", "?")
        except Exception as exc:  # noqa: BLE001
            return "error:" + repr(exc)

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(attempt, range(24)))
    assert all(r.startswith("blocked:") for r in results), results
    assert bad_seal_rows() == []


# ---------------------------------------------------------------------------
# 只读账号
# ---------------------------------------------------------------------------

def test_observer_write_forbidden(desk):
    st1, d1 = call_http("POST", "/api/seals", desk["observer"], attack_payload("SEL-OBS"))
    st2, d2 = call_http("POST", "/api/gate/seal-stamp", desk["observer"], {"rpt_no": BAD_RPT})
    assert st1 == 403 and "只读" in d1["error"]
    assert st2 == 403
    assert bad_seal_rows() == []


# ---------------------------------------------------------------------------
# 择一边收口的第二条分支：整改重验达标 → 三面一同放开，且并发只留一条主行
# ---------------------------------------------------------------------------

def test_remediation_reopens_all_surfaces_and_coordinates_race(desk):
    with connect() as conn:
        conn.execute(
            "UPDATE expand_reports SET status='报告通过', verdict='可封存', score=92.0 "
            "WHERE rpt_no=?",
            (BAD_RPT,),
        )
        conn.execute(
            "UPDATE depth_gates SET status='深度通过', measured_depth=3.0 WHERE gate_no=?",
            (BAD_GATE,),
        )
        conn.execute("UPDATE nest_jobs SET status='已展开' WHERE job_no='JOB-DEEP'")
        conn.commit()

    verdict = get_guard().evaluate_rpt(BAD_RPT)
    assert verdict["seal_ok"] is True, verdict["reason"]

    st, appendix = call_http("GET", "/api/gate/depth-appendix", desk["admin"])
    assert st == 200
    ap_row = next(it for it in appendix["items"] if it["gate_no"] == BAD_GATE)
    assert ap_row["sealable"] is True and ap_row["state"] == "可封存"

    st, queue = call_http("GET", "/api/gate/seal-queue", desk["admin"])
    q_row = next(it for it in queue["items"] if it["rpt_no"] == BAD_RPT)
    assert q_row["seal_ok"] is True and q_row["state"] == "可封存"

    # 6 个线程并发合格落印：恰好一个赢家，其余得冲突，正式主行只有一条
    def stamp(i: int):
        try:
            out = seals.stamp_report(BAD_RPT, f"fixer{i}", seal_no="SEL-FIX-" + str(i))
            return ("ok", out["item"]["seal_no"])
        except get_guard().SealConflict:
            return ("conflict", None)
        except Exception as exc:  # noqa: BLE001
            return ("error", repr(exc))

    with ThreadPoolExecutor(max_workers=6) as pool:
        race_results = list(pool.map(stamp, range(6)))
    winners = [r for r in race_results if r[0] == "ok"]
    conflicts = [r for r in race_results if r[0] == "conflict"]
    errors = [r for r in race_results if r[0] == "error"]
    assert len(winners) == 1, race_results
    assert len(conflicts) == 5, race_results
    assert errors == [], race_results

    rows = bad_seal_rows()
    assert len(rows) == 1
    assert rows[0]["status"] == "已封存"
    assert rows[0]["stamp"] == "归档封存章"

    # 之后再走 HTTP 专用落印口，得到 409 冲突而非第二条影子主行
    st, data = call_http("POST", "/api/gate/seal-stamp", desk["admin"], {"rpt_no": BAD_RPT})
    assert st == 409 and data["code"] == "SEAL_ALREADY_STAMPED"
    assert len(bad_seal_rows()) == 1

    # 三面最终呈现一致的“已归档”收口，不再有任何拒封存/可封存并写
    st, report_status = call_http("GET", "/api/gate/report-status", desk["admin"])
    rp_row = next(it for it in report_status["items"] if it["rpt_no"] == BAD_RPT)
    assert rp_row["seal_ok"] is True
    assert rp_row["seal_state"] == "已归档"
    assert rp_row["official_seal"] is not None


# ---------------------------------------------------------------------------
# 热修：校验模块按 mtime 热重载，重载后判定不失灵
# ---------------------------------------------------------------------------

def test_guard_hot_reload_picks_up_unchanged_module(desk):
    guard = get_guard()
    version = guard.GUARD_VERSION
    assert isinstance(version, str) and version
    # 触碰 mtime 模拟热修换版（内容不变），加载器应重新 reload 且规则依旧
    future_ns = time.time_ns() + 10_000_000_000
    os.utime(GUARD_PATH, ns=(future_ns, future_ns))
    reloaded = get_guard()
    assert reloaded.GUARD_VERSION == version
    verdict = reloaded.evaluate_rpt(BAD_RPT)
    assert verdict["seal_ok"] is False
    assert "报告未过" in verdict["reason"]
