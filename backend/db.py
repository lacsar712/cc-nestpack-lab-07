# -*- coding: utf-8 -*-
from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS packs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  pack_code TEXT NOT NULL,
  source_lane TEXT NOT NULL,
  byte_len REAL NOT NULL,
  fixture_tag TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS outer_sniffs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sniff_no TEXT NOT NULL,
  pack_code TEXT NOT NULL,
  outer_type TEXT NOT NULL,
  closed_flag TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS nest_jobs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_no TEXT NOT NULL,
  sniff_no TEXT NOT NULL,
  claimed_depth REAL NOT NULL,
  inner_count REAL NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS depth_gates(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  gate_no TEXT NOT NULL,
  job_no TEXT NOT NULL,
  max_depth REAL NOT NULL,
  measured_depth REAL NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS inner_objects(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  object_no TEXT NOT NULL,
  job_no TEXT NOT NULL,
  declared_type TEXT NOT NULL,
  parent_ref TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS expand_reports(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rpt_no TEXT NOT NULL,
  gate_no TEXT NOT NULL,
  score REAL NOT NULL,
  verdict TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS seal_stamps(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  seal_no TEXT NOT NULL,
  rpt_no TEXT NOT NULL,
  signer TEXT NOT NULL,
  stamp TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  role TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  table_name TEXT,
  row_id INTEGER,
  action TEXT,
  detail TEXT,
  actor TEXT,
  created_at TEXT
);
-- 并发抢盖归档章的数据库级兜底：同一报告只允许一条正式归档封存主行。
-- 草稿/未盖印记录不受此索引限制；封存写口在事务内先过 seal_guard 门闩。
CREATE UNIQUE INDEX IF NOT EXISTS ux_seal_stamps_official_rpt
  ON seal_stamps(rpt_no) WHERE status = '已封存';
CREATE INDEX IF NOT EXISTS ix_seal_stamps_rpt_no ON seal_stamps(rpt_no);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def data_dir() -> Path:
    return Path(os.environ.get("NESTPACK_DATA") or "/data")


def connect() -> sqlite3.Connection:
    folder = data_dir()
    folder.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(folder / "nestpack.sqlite3", timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout=15000")
    except sqlite3.DatabaseError:
        pass
    return conn


def ensure_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)
        conn.commit()


def audit(table: str, row_id: int, action: str, detail: str, actor: str) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT INTO audit_log(table_name, row_id, action, detail, actor, created_at) VALUES (?,?,?,?,?,?)",
            (table, row_id, action, detail, actor, now_iso()),
        )
        conn.commit()
