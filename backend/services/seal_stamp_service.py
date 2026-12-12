# -*- coding: utf-8 -*-
"""嵌套展开对抗台 · 封存放行。

封存写口是整条主链的最后一道闸：任何落印（通用写入 / 状态转已封存 /
专用归档落印）都必须先过 ``services.seal_guard`` 的同源判定。报告仍停在
``报告未过`` 或结论为 ``禁封存``（典型 RPT-BAD：20 分、关联 GAT-DEEP
嵌套过深）时，提交一律退回，绝不写入 seal_stamps 正式主行。

并发协调分两层：
* 进程内按 rpt_no 的线程锁，把“判定 + 落印”串行化（双会话/多线程抢盖）；
* 数据库部分唯一索引 ``ux_seal_stamps_official_rpt``（status='已封存'）
  加 ``BEGIN IMMEDIATE`` 事务，兜底跨进程并发与主行互相覆盖/重复出单。
"""
from __future__ import annotations

import sqlite3
import threading
import uuid
from datetime import datetime
from typing import Any

from db import audit, connect, now_iso
from services.policy import validate_status
from services.seal_guard_loader import get_guard

TABLE = "seal_stamps"
TITLE = "封存放行"
FIELDS = ['seal_no', 'rpt_no', 'signer', 'stamp']
NUMERIC = []

#: 正式归档状态；与 db.SCHEMA 的部分唯一索引条件保持一致
OFFICIAL_STATUS = "已封存"
DEFAULT_ARCHIVE_STAMP = "归档封存章"

#: 进程内按报告号串行化封存判定+写入（同进程多连接/多线程抢盖）
_LOCKS_GUARD = threading.Lock()
_RPT_LOCKS: dict[str, threading.RLock] = {}


def _rpt_lock(rpt_no: str) -> threading.RLock:
    key = str(rpt_no or "").strip()
    with _LOCKS_GUARD:
        lock = _RPT_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _RPT_LOCKS[key] = lock
        return lock


def guard_for(rpt_no: str) -> dict[str, Any]:
    """取封存校验结论（走热加载器，热修模块后即时生效）。"""
    return get_guard().evaluate_rpt(rpt_no)


def _raise_if_blocked(verdict: dict[str, Any]) -> None:
    if verdict.get("seal_ok"):
        return
    guard = get_guard()
    reason = str(verdict.get("reason") or "上游结论未过，禁止封存放行")
    raise guard.SealBlocked(reason, code=str(verdict.get("code") or "SEAL_BLOCKED"), verdict=verdict)


def _insert_seal_row(data: dict[str, Any], actor: str) -> int:
    """在 IMMEDIATE 事务内插入封存主行；唯一索引冲突转 SealConflict。"""
    cols = FIELDS + ["status", "note", "actor", "created_at", "updated_at"]
    values = [data.get(col) for col in cols]
    placeholders = ", ".join("?" for _ in cols)
    conn = connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        cur = conn.execute(
            "INSERT INTO " + TABLE + " (" + ", ".join(cols) + ") VALUES (" + placeholders + ")",
            values,
        )
        item_id = int(cur.lastrowid)
        conn.commit()
    except sqlite3.IntegrityError as exc:
        conn.rollback()
        guard = get_guard()
        raise guard.SealConflict(
            "该报告已有正式归档封存主行，并发抢盖只允许一条：" + str(data.get("rpt_no") or ""),
            code="SEAL_ALREADY_STAMPED",
        ) from exc
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    audit(TABLE, item_id, "create", TITLE + "写入", actor or "system")
    return item_id


def stamp_report(
    rpt_no: str,
    actor: str,
    *,
    seal_no: str | None = None,
    signer: str | None = None,
    stamp: str | None = None,
    note: str | None = None,
) -> dict[str, Any]:
    """专用归档落印动作：门闩判定 → 并发协调 → 写正式封存主行。

    返回 ``{"item": ..., "verdict": ...}``；未过单子抛 SealBlocked，
    重复/并发败者抛 SealConflict，均不产生任何封存行。
    """
    key = (rpt_no or "").strip()
    if not key:
        guard = get_guard()
        raise guard.SealBlocked("要先点名一条展开对抗报告", code="RPT_NO_EMPTY")
    with _rpt_lock(key):
        verdict = guard_for(key)
        _raise_if_blocked(verdict)
        now = now_iso()
        if (seal_no or "").strip():
            final_seal_no = seal_no.strip()
        else:
            stamp_ts = datetime.now().strftime("%Y%m%d%H%M%S")
            final_seal_no = "SEL-" + key + "-" + stamp_ts + "-" + uuid.uuid4().hex[:6]
        payload = {
            "seal_no": final_seal_no,
            "rpt_no": key,
            "signer": (signer or actor or "值班员").strip(),
            "stamp": (stamp or DEFAULT_ARCHIVE_STAMP).strip(),
            "status": OFFICIAL_STATUS,
            "note": note if note is not None else "归档落印 guard=" + str(get_guard().GUARD_VERSION),
            "created_at": now,
            "updated_at": now,
            "actor": actor or "system",
        }
        item_id = _insert_seal_row(payload, actor)
        item = get_item(item_id)
        if not item:
            raise ValueError("写入后读取失败")
        fresh = guard_for(key)
        return {"item": item, "verdict": fresh}


def list_items(limit: int = 200) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("SELECT * FROM " + TABLE + " ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    out = []
    for row in rows:
        item = dict(row)
        item["brief"] = brief_line(item)
        out.append(item)
    return out


def get_item(item_id: int) -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute("SELECT * FROM " + TABLE + " WHERE id=?", (item_id,)).fetchone()
    if not row:
        return None
    item = dict(row)
    item["brief"] = brief_line(item)
    return item


def brief_line(row: dict[str, Any]) -> str:
    data = {k: row.get(k, "") for k in ['seal_no', 'rpt_no', 'signer', 'stamp', 'status']}
    return "封存{seal_no} 报告{rpt_no} 人{signer} 印{stamp} 状态{status}".format(**data)


def create_item(payload: dict[str, Any], actor: str) -> dict[str, Any]:
    data = dict(payload or {})
    data.setdefault("status", "草稿")
    data.setdefault("note", "")
    for key in FIELDS:
        if data.get(key) in (None, ""):
            raise ValueError(key + "不能为空")
    for key in NUMERIC:
        try:
            data[key] = float(data[key])
        except (TypeError, ValueError) as exc:
            raise ValueError(key + "必须是数字") from exc
    validate_status(TABLE, str(data.get("status") or ""))

    rpt_no = str(data.get("rpt_no") or "").strip()
    data["rpt_no"] = rpt_no
    now = now_iso()
    data["created_at"] = now
    data["updated_at"] = now
    data["actor"] = actor or "system"

    # 封存入口彻底关闸：未过报告/禁封存结论一律退回，且判定与写入在同一把
    # 按报告号的锁内完成，双会话并发抢盖不会多出违规封存单或互相覆盖。
    with _rpt_lock(rpt_no):
        verdict = guard_for(rpt_no)
        _raise_if_blocked(verdict)
        item_id = _insert_seal_row(data, actor)
    item = get_item(item_id)
    if not item:
        raise ValueError("写入后读取失败")
    item["seal_verdict"] = {
        "seal_ok": True,
        "state": verdict.get("state"),
        "reason": verdict.get("reason"),
        "guard_version": verdict.get("guard_version"),
    }
    return item


def update_status(item_id: int, status: str, actor: str) -> dict[str, Any]:
    if not status:
        raise ValueError("状态不能为空")
    validate_status(TABLE, status)
    old = get_item(item_id)
    if not old:
        raise ValueError("记录不存在")
    rpt_no = str(old.get("rpt_no") or "").strip()

    if str(status) == OFFICIAL_STATUS:
        # 把既有封存单转为正式归档主行，同样要过未过单子彻底关闸的门闩，
        # 并在按报告号的锁 + IMMEDIATE 事务内更新，撞部分唯一索引即冲突退回。
        with _rpt_lock(rpt_no):
            verdict = guard_for(rpt_no)
            _raise_if_blocked(verdict)
            conn = connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "UPDATE " + TABLE + " SET status=?, updated_at=? WHERE id=?",
                    (status, now_iso(), item_id),
                )
                conn.commit()
            except sqlite3.IntegrityError as exc:
                conn.rollback()
                guard = get_guard()
                raise guard.SealConflict(
                    "报告 " + rpt_no + " 已存在正式归档封存主行，不能重复落印",
                    code="SEAL_ALREADY_STAMPED",
                ) from exc
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
    else:
        with connect() as conn:
            conn.execute(
                "UPDATE " + TABLE + " SET status=?, updated_at=? WHERE id=?",
                (status, now_iso(), item_id),
            )
            conn.commit()
    audit(TABLE, item_id, "status", str(old.get("status")) + " -> " + status, actor)
    item = get_item(item_id)
    if not item:
        raise ValueError("记录不存在")
    return item


def summarize() -> dict[str, Any]:
    rows = list_items(500)
    by_status: dict[str, int] = {}
    for row in rows:
        key = str(row.get("status") or "未知")
        by_status[key] = by_status.get(key, 0) + 1
    return {
        "title": TITLE,
        "total": len(rows),
        "by_status": by_status,
        "briefs": [row.get("brief") for row in rows[:5]],
    }


def page_bundle() -> dict[str, Any]:
    return {
        "service": "seal_stamp_service",
        "title": TITLE,
        "table": TABLE,
        "summary": summarize(),
        "note": TITLE + "写口接在嵌套展开主链上，联读走 nest_gate。",
        "key_field": "seal_no",
    }

def seal_check_01() -> str:
    """值班核对 1：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(1 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(1 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对1|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_02() -> str:
    """值班核对 2：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(2 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(2 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对2|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_03() -> str:
    """值班核对 3：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(3 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(3 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对3|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_04() -> str:
    """值班核对 4：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(4 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(4 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对4|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_05() -> str:
    """值班核对 5：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(5 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(5 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对5|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_06() -> str:
    """值班核对 6：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(6 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(6 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对6|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_07() -> str:
    """值班核对 7：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(7 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(7 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对7|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_08() -> str:
    """值班核对 8：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(8 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(8 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对8|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_09() -> str:
    """值班核对 9：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(9 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(9 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对9|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_10() -> str:
    """值班核对 10：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(10 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(10 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对10|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_11() -> str:
    """值班核对 11：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(11 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(11 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对11|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_12() -> str:
    """值班核对 12：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(12 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(12 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对12|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_13() -> str:
    """值班核对 13：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(13 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(13 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对13|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_14() -> str:
    """值班核对 14：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(14 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(14 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对14|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_15() -> str:
    """值班核对 15：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(15 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(15 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对15|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_16() -> str:
    """值班核对 16：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(16 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(16 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对16|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_17() -> str:
    """值班核对 17：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(17 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(17 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对17|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_18() -> str:
    """值班核对 18：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(18 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(18 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对18|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_19() -> str:
    """值班核对 19：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(19 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(19 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对19|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_20() -> str:
    """值班核对 20：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(20 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(20 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对20|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_21() -> str:
    """值班核对 21：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(21 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(21 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对21|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_22() -> str:
    """值班核对 22：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(22 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(22 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对22|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_23() -> str:
    """值班核对 23：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(23 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(23 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对23|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_24() -> str:
    """值班核对 24：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(24 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(24 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对24|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_25() -> str:
    """值班核对 25：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(25 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(25 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对25|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_check_26() -> str:
    """值班核对 26：封存放行与嵌套展开链对照。"""
    s = summarize()
    keys = sorted((s.get("by_status") or {}).keys())
    focus = keys[(26 - 1) % len(keys)] if keys else "无"
    briefs = s.get("briefs") or []
    tip = briefs[(26 - 1) % len(briefs)] if briefs else "空册"
    return "封存放行|核对26|total=" + str(s.get("total")) + "|focus=" + str(focus) + "|tip=" + str(tip)

def seal_bundle() -> list[str]:
    return [fn() for fn in [seal_check_01, seal_check_02, seal_check_03, seal_check_04, seal_check_05, seal_check_06, seal_check_07, seal_check_08, seal_check_09, seal_check_10, seal_check_11, seal_check_12, seal_check_13, seal_check_14, seal_check_15, seal_check_16, seal_check_17, seal_check_18, seal_check_19, seal_check_20, seal_check_21, seal_check_22, seal_check_23, seal_check_24, seal_check_25, seal_check_26]]

