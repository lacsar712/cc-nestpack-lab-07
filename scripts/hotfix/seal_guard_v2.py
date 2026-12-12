# -*- coding: utf-8 -*-
"""封存校验模块 · 封存门闩的唯一权威判定（热修可替换）。

三面一致原则
------------
展开对抗报告详情、深度闸策略附页、封存放行队列，以及封存写口
（``seal_stamp_service.create_item`` / ``stamp_report``）都必须调用本模块的
``evaluate_rpt`` 判定，不允许各页面凭状态字符串自行猜测“可封存”。

放行规则（全部满足才允许盖归档封存章）
--------------------------------------
1. 报告存在，且 ``status == 报告通过``、``verdict == 可封存``、
   ``score >= SCORE_MIN``（与对抗报告内核的通过线一致，80 分）；
2. 报告关联的深度闸（``expand_reports.gate_no -> depth_gates.gate_no``）存在，
   状态为 ``深度通过`` 且 ``measured_depth <= max_depth``；
3. 关联作业链（``depth_gates.job_no -> nest_jobs / outer_sniffs`` 与
   ``inner_objects.job_no``）不得残留过深、伪装、循环、核验未过、嗅探失败或外层未闭。

RPT-BAD（20 分 / 禁封存 / 报告未过 / 关联 GAT-DEEP 嵌套过深）在任何数据状态下
都必须得到 ``seal_ok=False`` 与中文拦截缘由。

本模块无请求态、无模块级缓存，可被 ``importlib.reload`` 热升级；
2.0.0-hotfix 为热修压测演练换版（封存线收紧至 85），RPT-BAD 仍必须被拦。
``services.seal_guard_loader`` 按文件 mtime 自动重载，不停服即可热修。
"""
from __future__ import annotations

import sqlite3
from typing import Any

from db import connect, now_iso

GUARD_VERSION = "2.0.0-hotfix"  # 热修换版：封存线收紧，拦截口径不变
GUARD_MODULE = "services.seal_guard"

#: 对抗分封存线（与 services.nest_core.report_view 的 >=80 口径一致）
SCORE_MIN = 85.0  # 热修 v2：对抗分封存线 80 -> 85（更严）

#: 正式归档封存主行的状态（部分唯一索引以此为界，防同一报告重复落印）
OFFICIAL_STATUS = "已封存"

REPORT_PASS_STATUS = "报告通过"
SEALABLE_VERDICT = "可封存"
GATE_GOOD_STATUS = "深度通过"

BAD_GATE_STATUS = ("嵌套过深", "深度未过")
BAD_JOB_STATUS = ("嵌套过深", "展开失败", "深度未过")
BAD_INNER_STATUS = ("内层伪装", "循环嵌套", "核验未过")
BAD_SNIFF_STATUS = ("嗅探失败", "外层未闭")

STATE_REJECT = "拒封存"
STATE_READY = "可封存"
STATE_ARCHIVED = "已归档"


class SealGateError(ValueError):
    """封存门闩业务异常；同时是 ValueError，HTTP 层按 400 退回。"""

    code = "SEAL_GATE_ERROR"

    def __init__(self, message: str, *, code: str | None = None, verdict: dict[str, Any] | None = None):
        super().__init__(message)
        if code:
            self.code = code
        self.verdict = verdict


class SealBlocked(SealGateError):
    """上游结论未过/禁封存，盖印一律退回。"""

    code = "SEAL_BLOCKED"


class SealConflict(SealGateError):
    """同一报告已有正式归档封存主行，并发抢盖的败者。"""

    code = "SEAL_ALREADY_STAMPED"


def _num(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _verdict(
    rpt_no: str,
    *,
    ok: bool,
    code: str,
    reason: str,
    blockers: list[dict[str, Any]],
    report: dict[str, Any] | None = None,
    gate: dict[str, Any] | None = None,
    chain: dict[str, Any] | None = None,
    official_seal: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if not ok:
        state, status = STATE_REJECT, "阻塞"
    elif official_seal:
        state, status = STATE_ARCHIVED, OFFICIAL_STATUS
    else:
        state, status = STATE_READY, STATE_READY
    return {
        "guard": GUARD_MODULE,
        "guard_version": GUARD_VERSION,
        "rpt_no": rpt_no,
        "seal_ok": bool(ok),
        "state": state,
        "status": status,
        "code": code if not ok else "SEAL_READY",
        "reason": reason,
        "blockers": blockers,
        "report": report,
        "gate": gate,
        "chain": chain or {},
        "official_seal": official_seal,
        "generated_at": now_iso(),
    }


def official_seal_of(conn: sqlite3.Connection, rpt_no: str) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT * FROM seal_stamps WHERE rpt_no=? AND status=? ORDER BY id DESC LIMIT 1",
        (rpt_no, OFFICIAL_STATUS),
    ).fetchone()
    return dict(row) if row else None


def evaluate_rpt(rpt_no: str) -> dict[str, Any]:
    """判定一条对抗报告能否盖归档封存章。三面与写口共用此函数。"""
    key = (rpt_no or "").strip()
    if not key:
        return _verdict(
            "",
            ok=False,
            code="RPT_NO_EMPTY",
            reason="要先点名一条展开对抗报告",
            blockers=[{"surface": "report", "code": "RPT_NO_EMPTY", "ref": "", "text": "未提供报告号"}],
        )

    blockers: list[dict[str, Any]] = []
    reason_parts: list[str] = []

    with connect() as conn:
        report_row = conn.execute(
            "SELECT * FROM expand_reports WHERE rpt_no=? ORDER BY id DESC LIMIT 1", (key,)
        ).fetchone()
        if not report_row:
            return _verdict(
                key,
                ok=False,
                code="RPT_MISSING",
                reason="找不到报告号 " + key + "，无法对账封存",
                blockers=[
                    {"surface": "report", "code": "RPT_MISSING", "ref": key, "text": "展开对抗报告册中无此报告号"}
                ],
            )
        report = dict(report_row)
        gate_no = str(report.get("gate_no") or "").strip()

        gate_row = None
        if gate_no:
            gate_row = conn.execute(
                "SELECT * FROM depth_gates WHERE gate_no=? ORDER BY id DESC LIMIT 1", (gate_no,)
            ).fetchone()
        gate = dict(gate_row) if gate_row else None

        job = None
        bad_inners: list[dict[str, Any]] = []
        sniff = None
        if gate:
            job_no = str(gate.get("job_no") or "").strip()
            if job_no:
                job_row = conn.execute(
                    "SELECT * FROM nest_jobs WHERE job_no=? ORDER BY id DESC LIMIT 1", (job_no,)
                ).fetchone()
                job = dict(job_row) if job_row else None
                inner_rows = conn.execute(
                    "SELECT object_no, declared_type, status FROM inner_objects "
                    "WHERE job_no=? AND status IN (" + ",".join("?" for _ in BAD_INNER_STATUS) + ")",
                    (job_no, *BAD_INNER_STATUS),
                ).fetchall()
                bad_inners = [dict(r) for r in inner_rows]
                if job and str(job.get("sniff_no") or "").strip():
                    sniff_row = conn.execute(
                        "SELECT * FROM outer_sniffs WHERE sniff_no=? ORDER BY id DESC LIMIT 1",
                        (str(job["sniff_no"]).strip(),),
                    ).fetchone()
                    sniff = dict(sniff_row) if sniff_row else None
        official = official_seal_of(conn, key)

    # 1) 报告自身结论（RPT-BAD 的核心拦截）
    report_status = str(report.get("status") or "")
    verdict_text = str(report.get("verdict") or "")
    score = _num(report.get("score"))
    if report_status != REPORT_PASS_STATUS:
        text = "报告 " + key + " 当前挂「" + report_status + "」红签，不是「" + REPORT_PASS_STATUS + "」"
        blockers.append({"surface": "report", "code": "REPORT_STATUS_NOT_PASSED", "ref": key, "text": text})
        reason_parts.append(text)
    if verdict_text != SEALABLE_VERDICT:
        if verdict_text == "禁封存":
            text = "报告 " + key + " 裁定「禁封存」（残损异常容器不得盖归档封存章）"
        else:
            text = "报告 " + key + " 结论为「" + (verdict_text or "空") + "」，不是「" + SEALABLE_VERDICT + "」"
        blockers.append({"surface": "report", "code": "REPORT_VERDICT_FORBIDDEN", "ref": key, "text": text})
        reason_parts.append(text)
    if score < SCORE_MIN:
        text = "报告 " + key + " 对抗分 " + ("%g" % score) + " 低于封存线 " + ("%g" % SCORE_MIN)
        blockers.append({"surface": "report", "code": "REPORT_SCORE_LOW", "ref": key, "text": text})
        reason_parts.append(text)

    # 2) 关联深度闸（深度闸策略附页对账的关键）
    if not gate:
        text = "报告 " + key + " 关联闸号「" + (gate_no or "空") + "」在深度闸册中不存在，附页不得标齐备可封"
        blockers.append({"surface": "depth_gate", "code": "GATE_MISSING", "ref": gate_no, "text": text})
        reason_parts.append(text)
    else:
        gate_status = str(gate.get("status") or "")
        measured = _num(gate.get("measured_depth"))
        max_depth = _num(gate.get("max_depth"))
        gate_problems: list[str] = []
        if gate_status != GATE_GOOD_STATUS:
            gate_problems.append("状态「" + gate_status + "」")
        if measured > max_depth:
            gate_problems.append("实测深度 %g 越过允许 %g" % (measured, max_depth))
        if gate_problems:
            text = "关联深度闸 " + gate_no + " 未过（" + "，".join(gate_problems) + "）"
            blockers.append(
                {
                    "surface": "depth_gate",
                    "code": "GATE_NOT_PASSED",
                    "ref": gate_no,
                    "text": text,
                    "gate_no": gate_no,
                    "measured_depth": measured,
                    "max_depth": max_depth,
                }
            )
            reason_parts.append(text)

    # 3) 关联作业 / 内层 / 外层链
    if job is not None and str(job.get("status") or "") in BAD_JOB_STATUS:
        text = "关联展开作业 " + str(job.get("job_no")) + " 状态「" + str(job.get("status")) + "」未闭合"
        blockers.append({"surface": "nest_job", "code": "JOB_NOT_CLOSED", "ref": str(job.get("job_no")), "text": text})
        reason_parts.append(text)
    if bad_inners:
        refs = "、".join(
            str(item.get("object_no")) + "(" + str(item.get("status")) + ")" for item in bad_inners
        )
        text = "关联作业 " + str((job or {}).get("job_no") or gate.get("job_no") or "") + " 仍有 " + str(len(bad_inners)) + " 条内层异常：" + refs
        blockers.append(
            {
                "surface": "inner",
                "code": "CHAIN_INNER_BAD",
                "ref": str((job or {}).get("job_no") or ""),
                "text": text,
                "objects": [dict(item) for item in bad_inners],
            }
        )
        reason_parts.append(text)
    if sniff is not None:
        sniff_status = str(sniff.get("status") or "")
        closed_flag = str(sniff.get("closed_flag") or "")
        if sniff_status in BAD_SNIFF_STATUS or closed_flag == "外层未闭":
            text = "关联外层嗅探 " + str(sniff.get("sniff_no")) + " 为「" + (sniff_status or closed_flag) + "」，外层未闭合"
            blockers.append(
                {"surface": "sniff", "code": "CHAIN_SNIFF_BAD", "ref": str(sniff.get("sniff_no")), "text": text}
            )
            reason_parts.append(text)

    chain = {
        "job": job,
        "sniff": sniff,
        "bad_inners": bad_inners,
    }

    if blockers:
        return _verdict(
            key,
            ok=False,
            code=blockers[0]["code"],
            reason="未过拦截：" + "；".join(reason_parts),
            blockers=blockers,
            report=report,
            gate=gate,
            chain=chain,
            official_seal=official,
        )

    reason = (
        "报告 " + key + " 已报告通过且结论可封存（分 {score:g}≥{floor:g}），关联深度闸 "
        + gate_no + " 深度通过，作业链无未过异常，可以盖归档封存章"
    ).format(score=score, floor=SCORE_MIN)
    return _verdict(
        key,
        ok=True,
        code="SEAL_READY",
        reason=reason,
        blockers=[],
        report=report,
        gate=gate,
        chain=chain,
        official_seal=official,
    )


def depth_appendix() -> dict[str, Any]:
    """深度闸策略附页对账：每个闸号与其关联报告共用同一判定。

    返回的每行 ``sealable`` 与封存写口的放行结果严格同源，
    未过单子绝不可能在这里被标成齐备可封。
    """
    with connect() as conn:
        gates = conn.execute("SELECT * FROM depth_gates ORDER BY id DESC LIMIT 500").fetchall()
    items: list[dict[str, Any]] = []
    for row in gates:
        gate = dict(row)
        gate_no = str(gate.get("gate_no") or "")
        with connect() as conn:
            report_row = conn.execute(
                "SELECT * FROM expand_reports WHERE gate_no=? ORDER BY id DESC LIMIT 1", (gate_no,)
            ).fetchone()
        if not report_row:
            items.append(
                {
                    "gate_no": gate_no,
                    "job_no": gate.get("job_no"),
                    "gate_status": gate.get("status"),
                    "max_depth": gate.get("max_depth"),
                    "measured_depth": gate.get("measured_depth"),
                    "rpt_no": None,
                    "report_status": None,
                    "verdict": None,
                    "score": None,
                    "sealable": False,
                    "state": STATE_REJECT,
                    "code": "NO_REPORT_LINKED",
                    "reason": "深度闸 " + gate_no + " 没有关联展开对抗报告，对账不齐，严禁标可封存",
                    "blockers": [
                        {"surface": "report", "code": "NO_REPORT_LINKED", "ref": gate_no, "text": "缺少关联报告"}
                    ],
                }
            )
            continue
        verdict = evaluate_rpt(str(report_row["rpt_no"]))
        items.append(
            {
                "gate_no": gate_no,
                "job_no": gate.get("job_no"),
                "gate_status": gate.get("status"),
                "max_depth": gate.get("max_depth"),
                "measured_depth": gate.get("measured_depth"),
                "rpt_no": verdict["rpt_no"],
                "report_status": (verdict.get("report") or {}).get("status"),
                "verdict": (verdict.get("report") or {}).get("verdict"),
                "score": (verdict.get("report") or {}).get("score"),
                "sealable": verdict["seal_ok"],
                "state": verdict["state"],
                "code": verdict["code"],
                "reason": verdict["reason"],
                "blockers": verdict["blockers"],
            }
        )
    return {"guard": GUARD_MODULE, "guard_version": GUARD_VERSION, "items": items, "generated_at": now_iso()}


def report_seal_status() -> dict[str, Any]:
    """展开对抗报告页的跨页封存状态：每条报告一行，结论与三面同源。"""
    with connect() as conn:
        rows = conn.execute("SELECT * FROM expand_reports ORDER BY id DESC LIMIT 500").fetchall()
    items: list[dict[str, Any]] = []
    for row in rows:
        report = dict(row)
        verdict = evaluate_rpt(str(report.get("rpt_no") or ""))
        items.append(
            {
                "id": report.get("id"),
                "rpt_no": report.get("rpt_no"),
                "gate_no": report.get("gate_no"),
                "score": report.get("score"),
                "verdict": report.get("verdict"),
                "status": report.get("status"),
                "seal_ok": verdict["seal_ok"],
                "seal_state": verdict["state"],
                "seal_code": verdict["code"],
                "seal_reason": verdict["reason"],
                "blockers": verdict["blockers"],
                "official_seal": verdict.get("official_seal"),
            }
        )
    return {"guard": GUARD_MODULE, "guard_version": GUARD_VERSION, "items": items, "generated_at": now_iso()}


def seal_queue() -> dict[str, Any]:
    """封存放行队列：按报告号汇总上游判定与正式封存主行。"""
    with connect() as conn:
        rpt_rows = conn.execute(
            "SELECT rpt_no, MAX(id) AS mid FROM expand_reports GROUP BY rpt_no ORDER BY mid DESC LIMIT 500"
        ).fetchall()
        seal_rows = conn.execute("SELECT * FROM seal_stamps ORDER BY id DESC LIMIT 500").fetchall()
    seals_by_rpt: dict[str, list[dict[str, Any]]] = {}
    for row in seal_rows:
        item = dict(row)
        seals_by_rpt.setdefault(str(item.get("rpt_no") or ""), []).append(item)
    items: list[dict[str, Any]] = []
    for row in rpt_rows:
        rpt_no = str(row["rpt_no"] or "")
        verdict = evaluate_rpt(rpt_no)
        seals = seals_by_rpt.get(rpt_no, [])
        official = [s for s in seals if str(s.get("status") or "") == OFFICIAL_STATUS]
        items.append(
            {
                "rpt_no": rpt_no,
                "gate_no": (verdict.get("report") or {}).get("gate_no"),
                "report_status": (verdict.get("report") or {}).get("status"),
                "verdict": (verdict.get("report") or {}).get("verdict"),
                "score": (verdict.get("report") or {}).get("score"),
                "seal_ok": verdict["seal_ok"],
                "state": verdict["state"],
                "code": verdict["code"],
                "reason": verdict["reason"],
                "blockers": verdict["blockers"],
                "official_seal": official[0] if official else verdict.get("official_seal"),
                "seal_count": len(seals),
                "official_count": len(official),
                "seals": seals[:10],
            }
        )
    return {"guard": GUARD_MODULE, "guard_version": GUARD_VERSION, "items": items, "generated_at": now_iso()}


def guard_info() -> dict[str, Any]:
    return {
        "module": GUARD_MODULE,
        "version": GUARD_VERSION,
        "score_min": SCORE_MIN,
        "official_status": OFFICIAL_STATUS,
        "rules": [
            "报告状态必须为报告通过",
            "报告结论必须为可封存",
            "对抗分必须不低于 %g" % SCORE_MIN,
            "[热修 2.0.0] 封存线由 80 收紧至 85；报告未过/禁封存拦截口径保持不变",
            "关联深度闸必须深度通过且实测不超过允许深度",
            "关联作业链不得残留过深/伪装/循环/核验未过/嗅探失败/外层未闭",
            "同一报告仅允许一条 status=已封存 的正式封存主行（部分唯一索引 + 事务锁）",
        ],
    }
