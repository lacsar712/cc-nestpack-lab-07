# -*- coding: utf-8 -*-
"""封存校验模块热加载器。

生产服务单进程常驻，热修时直接替换 ``services/seal_guard.py``（或由压测脚本
原子换版）。下一次调用 ``get_guard()`` 发现文件 mtime 变化即
``importlib.reload``，无需停服、无需重启 Sanic。

加载过程用可重入锁保护；判定模块本身无请求态，reload 后所有调用方通过
``get_guard().evaluate_rpt`` 拿到的都是最新版本。
"""
from __future__ import annotations

import importlib
import sys
import threading
from pathlib import Path
from typing import Any

_LOCK = threading.RLock()
_MOD: Any = None
_MTIME_NS: int | None = None

GUARD_PATH = Path(__file__).resolve().parent / "seal_guard.py"
GUARD_MOD_NAME = "services.seal_guard"


def _load_locked(force: bool = False) -> Any:
    global _MOD, _MTIME_NS
    mtime_ns = GUARD_PATH.stat().st_mtime_ns
    if _MOD is None:
        # 首次取用：若调用方已经直接 import 过 seal_guard，就绑定同一个模块对象，
        # 避免无谓 reload 导致异常类身份不一致；仅记录当前 mtime 作为热修基线。
        mod = sys.modules.get(GUARD_MOD_NAME)
        if mod is None:
            mod = importlib.import_module(GUARD_MOD_NAME)
        _MOD = mod
        _MTIME_NS = mtime_ns
        return _MOD
    if force or mtime_ns != _MTIME_NS:
        _MOD = importlib.reload(_MOD)
        _MTIME_NS = mtime_ns
    return _MOD


def get_guard() -> Any:
    """返回当前最新的 seal_guard 模块（按 mtime 自动热重载）。"""
    with _LOCK:
        return _load_locked()


def reload_guard() -> Any:
    """强制重新加载封存校验模块（热修后可显式调用）。"""
    with _LOCK:
        return _load_locked(force=True)


def guard_version() -> str:
    try:
        return str(get_guard().GUARD_VERSION)
    except Exception:  # noqa: BLE001 - 热修瞬间文件异常不应拖垮读接口
        return "unknown"
