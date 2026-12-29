"""Очередь задач с арендой, повторами и сохранением прогресса (внутренний документ, раздел 2; Dxxx).

- задача уникальна по `ikey` (идемпотентность): повторная постановка ничего не дублирует;
- аренда с тайм-аутом: задача, взятая упавшим процессом, возвращается в очередь после `lease_until`;
- ошибка — повтор с экспоненциальной задержкой; после `MAX_ATTEMPTS` — `dead`;
- нехватка бюджета или выключенный ИИ — `release` без увеличения счётчика попыток: задача не теряется.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta

from aitrader.intel.store import iso, parse_iso

MAX_ATTEMPTS = 5
BACKOFF_BASE_S = 300
LEASE_S = 900


def _now(now: datetime | None) -> datetime:
    return now or datetime.now(UTC)


def enqueue(con: sqlite3.Connection, kind: str, ref: str, ikey: str, priority: int = 50,
            now: datetime | None = None) -> bool:
    ts = iso(_now(now))
    cur = con.execute("INSERT OR IGNORE INTO tasks (kind, ref, ikey, priority, next_at, created_at, updated_at) "
                      "VALUES (?, ?, ?, ?, ?, ?, ?)", (kind, ref, ikey, priority, ts, ts, ts))
    return cur.rowcount == 1


def lease(con: sqlite3.Connection, kind: str, now: datetime | None = None) -> sqlite3.Row | None:
    """Взять одну готовую задачу (или задачу с истёкшей арендой)."""
    n = _now(now)
    ts = iso(n)
    con.execute("BEGIN IMMEDIATE")
    try:
        r = con.execute(
            "SELECT * FROM tasks WHERE kind = ? AND ((state = 'pending' AND next_at <= ?) OR "
            "(state = 'leased' AND lease_until <= ?)) ORDER BY priority DESC, id LIMIT 1", (kind, ts, ts)).fetchone()
        if r is None:
            con.execute("COMMIT")
            return None
        con.execute("UPDATE tasks SET state = 'leased', lease_until = ?, updated_at = ? WHERE id = ?",
                    (iso(n + timedelta(seconds=LEASE_S)), ts, r["id"]))
        con.execute("COMMIT")
    except Exception:
        con.execute("ROLLBACK")
        raise
    return con.execute("SELECT * FROM tasks WHERE id = ?", (r["id"],)).fetchone()


def complete(con: sqlite3.Connection, task_id: int, result: dict, state: str = "done",
             now: datetime | None = None) -> None:
    con.execute("UPDATE tasks SET state = ?, result = ?, error = NULL, lease_until = NULL, updated_at = ? WHERE id = ?",
                (state, json.dumps(result, ensure_ascii=False), iso(_now(now)), task_id))


def release(con: sqlite3.Connection, task_id: int, reason: str, delay_s: int = 0, now: datetime | None = None) -> None:
    """Вернуть задачу без штрафа (бюджет, выключенный ИИ, остановка)."""
    n = _now(now)
    con.execute("UPDATE tasks SET state = 'pending', lease_until = NULL, next_at = ?, error = ?, updated_at = ? "
                "WHERE id = ?", (iso(n + timedelta(seconds=delay_s)), reason, iso(n), task_id))


def fail(con: sqlite3.Connection, task_id: int, error: str, now: datetime | None = None) -> str:
    n = _now(now)
    r = con.execute("SELECT attempts FROM tasks WHERE id = ?", (task_id,)).fetchone()
    attempts = int(r["attempts"]) + 1
    if attempts >= MAX_ATTEMPTS:
        state, next_at = "dead", iso(n)
    else:
        state, next_at = "pending", iso(n + timedelta(seconds=BACKOFF_BASE_S * 2 ** (attempts - 1)))
    con.execute("UPDATE tasks SET state = ?, attempts = ?, next_at = ?, lease_until = NULL, error = ?, updated_at = ? "
                "WHERE id = ?", (state, attempts, next_at, error[:1000], iso(n), task_id))
    return state


def counts(con: sqlite3.Connection) -> dict[str, int]:
    return {r[0]: r[1] for r in con.execute("SELECT state, COUNT(*) FROM tasks GROUP BY state")}


def is_due(row: sqlite3.Row, now: datetime) -> bool:
    return parse_iso(row["next_at"]) <= now
