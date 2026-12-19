"""
OctoRecon SQLite Database Layer
Handles persistent scan history, indexing, retrieval, analytics, and retention.
"""

import asyncio
from contextlib import contextmanager
from datetime import datetime
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Dict, Iterator, List, Optional

from config import DB_PATH

_init_lock = threading.Lock()
_initialized_db_path: Optional[Path] = None


def _get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA temp_store=MEMORY;")
    return conn


@contextmanager
def _db_session(commit: bool = False) -> Iterator[sqlite3.Connection]:
    """Guaranteed commit/rollback AND connection close (prevents sqlite3 FD leaks)."""
    conn = _get_connection()
    try:
        yield conn
        if commit:
            conn.commit()
    except Exception:
        if commit:
            conn.rollback()
        raise
    finally:
        conn.close()


def _ensure_db_initialized() -> None:
    if _initialized_db_path == Path(DB_PATH):
        return
    with _init_lock:
        if _initialized_db_path != Path(DB_PATH):
            init_db_sync()


def init_db_sync() -> None:
    """Initializes SQLite database, WAL mode, tables, and indexes."""
    global _initialized_db_path
    db_path = Path(DB_PATH)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with _db_session(commit=True) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                grade TEXT,
                total_score INTEGER DEFAULT 0,
                max_score INTEGER DEFAULT 0,
                duration REAL DEFAULT 0.0,
                status TEXT DEFAULT 'completed',
                report_json TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_timestamp ON scans(timestamp DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_grade ON scans(grade)")
    _initialized_db_path = db_path


async def init_db() -> None:
    await asyncio.to_thread(init_db_sync)


def save_scan_sync(
    target: str,
    report_dict: Dict[str, Any],
    duration: float,
    grade: str,
) -> int:
    _ensure_db_initialized()
    now_iso = datetime.now().isoformat()
    total_score = int(report_dict.get("total_score", 0) or 0)
    max_score = int(report_dict.get("max_potential_score", 0) or 0)
    report_json = json.dumps(report_dict, default=str)

    with _db_session(commit=True) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (target, timestamp, grade, total_score, max_score, duration, status, report_json)
            VALUES (?, ?, ?, ?, ?, ?, 'completed', ?)
            """,
            (target, now_iso, grade, total_score, max_score, duration, report_json),
        )
        return int(cursor.lastrowid)


async def save_scan(
    target: str,
    report_dict: Dict[str, Any],
    duration: float,
    grade: str,
) -> int:
    return await asyncio.to_thread(save_scan_sync, target, report_dict, duration, grade)


def list_scans_sync(
    limit: int = 50,
    offset: int = 0,
    target: Optional[str] = None,
    grade: Optional[str] = None,
) -> List[Dict[str, Any]]:
    _ensure_db_initialized()
    safe_limit = max(1, min(int(limit), 500))
    safe_offset = max(0, int(offset))

    clauses: List[str] = []
    params: List[Any] = []
    if target:
        clauses.append("target LIKE ?")
        params.append(f"%{target.strip()}%")
    if grade:
        clauses.append("grade = ?")
        params.append(grade.strip().upper())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.extend([safe_limit, safe_offset])

    with _db_session() as conn:
        rows = conn.execute(
            f"""
            SELECT id, target, timestamp, grade, total_score, max_score, duration, status
            FROM scans
            {where_sql}
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            params,
        ).fetchall()
        return [dict(row) for row in rows]


async def list_scans(
    limit: int = 50,
    offset: int = 0,
    target: Optional[str] = None,
    grade: Optional[str] = None,
) -> List[Dict[str, Any]]:
    return await asyncio.to_thread(list_scans_sync, limit, offset, target, grade)


def _row_to_scan_detail(row: Optional[sqlite3.Row]) -> Optional[Dict[str, Any]]:
    if not row:
        return None
    res = dict(row)
    raw_json = res.pop("report_json", "{}")
    try:
        res["report"] = json.loads(raw_json)
    except Exception:
        res["report"] = {}
    return res


def get_scan_sync(scan_id: int) -> Optional[Dict[str, Any]]:
    _ensure_db_initialized()
    with _db_session() as conn:
        row = conn.execute(
            """
            SELECT id, target, timestamp, grade, total_score, max_score, duration, status, report_json
            FROM scans
            WHERE id = ?
            """,
            (scan_id,),
        ).fetchone()
        return _row_to_scan_detail(row)


async def get_scan(scan_id: int) -> Optional[Dict[str, Any]]:
    return await asyncio.to_thread(get_scan_sync, scan_id)


def get_latest_scan_sync(target: str) -> Optional[Dict[str, Any]]:
    _ensure_db_initialized()
    with _db_session() as conn:
        row = conn.execute(
            """
            SELECT id, target, timestamp, grade, total_score, max_score, duration, status, report_json
            FROM scans
            WHERE target = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (target.strip(),),
        ).fetchone()
        return _row_to_scan_detail(row)


async def get_latest_scan(target: str) -> Optional[Dict[str, Any]]:
    return await asyncio.to_thread(get_latest_scan_sync, target)


def get_scan_stats_sync() -> Dict[str, Any]:
    _ensure_db_initialized()
    with _db_session() as conn:
        agg = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                COUNT(DISTINCT target) AS unique_targets,
                COALESCE(ROUND(AVG(total_score), 1), 0.0) AS avg_score,
                COALESCE(ROUND(AVG(duration), 2), 0.0) AS avg_duration
            FROM scans
            """
        ).fetchone()
        grade_rows = conn.execute(
            "SELECT COALESCE(grade, 'N/A') AS grade, COUNT(*) AS cnt FROM scans GROUP BY grade"
        ).fetchall()
        return {
            "total_scans": agg["total_scans"],
            "unique_targets": agg["unique_targets"],
            "avg_score": agg["avg_score"],
            "avg_duration": agg["avg_duration"],
            "grades": {r["grade"]: r["cnt"] for r in grade_rows},
        }


async def get_scan_stats() -> Dict[str, Any]:
    return await asyncio.to_thread(get_scan_stats_sync)


def delete_scan_sync(scan_id: int) -> bool:
    _ensure_db_initialized()
    with _db_session(commit=True) as conn:
        cursor = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cursor.rowcount > 0


async def delete_scan(scan_id: int) -> bool:
    return await asyncio.to_thread(delete_scan_sync, scan_id)


def prune_scans_sync(keep_last: int = 100) -> int:
    """Delete older scan rows beyond the most recent `keep_last` entries."""
    _ensure_db_initialized()
    keep = max(0, int(keep_last))
    with _db_session(commit=True) as conn:
        cursor = conn.execute(
            """
            DELETE FROM scans
            WHERE id NOT IN (
                SELECT id FROM scans ORDER BY id DESC LIMIT ?
            )
            """,
            (keep,),
        )
        return cursor.rowcount


async def prune_scans(keep_last: int = 100) -> int:
    return await asyncio.to_thread(prune_scans_sync, keep_last)
