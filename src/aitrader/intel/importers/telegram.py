"""Импорт истории канала из экспорта Telegram Desktop (JSON, «машиночитаемый»).

Разрешения (Dxxx): импорт выполняется, только если у источника `import_allowed = 1` и записано основание
`consent_basis` (согласие автора канала). Условия Telegram запрещают использовать данные платформы для ИИ без
явного согласия участников, и собственный экспорт или отдельный аккаунт этого не снимают.

Формат экспорта: `{"name", "type", "id", "messages": [{"id", "type": "message"|"service", "date",
"date_unixtime", "edited", "edited_unixtime", "text": str | [str | {"type", "text", ...}], ...}]}`.
Медиа не копируются: сохраняется только отметка о вложении.
Повторный импорт идемпотентен; правки создают новую версию публикации; при полном экспорте посты, которых
больше нет, получают `missing_since` (удаление — сигнал для оценки честности автора).
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from aitrader.intel.store import (
    iso,
    now_iso,
    require_import_allowed,
    source_row,
    upsert_publication,
)
from aitrader.intel.textutil import sha256

MAX_EXPORT_BYTES = 512 * 1024 * 1024


@dataclass
class ImportReport:
    import_id: int
    seen: int
    new: int
    changed: int
    unchanged: int
    missing: int
    skipped_service: int
    skipped_empty: int


def message_text(msg: dict) -> str:
    """Текст сообщения: строка или список фрагментов (строки и сущности с полем text)."""
    t = msg.get("text", "")
    if isinstance(t, str):
        return t
    parts = []
    for p in t:
        if isinstance(p, str):
            parts.append(p)
        elif isinstance(p, dict):
            parts.append(str(p.get("text", "")))
    return "".join(parts)


def _ts(msg: dict, key: str) -> str | None:
    unix = msg.get(f"{key}_unixtime")
    if unix is not None:
        return iso(datetime.fromtimestamp(int(unix), UTC))
    raw = msg.get(key)
    if raw is None:
        return None
    # старые экспорты: локальное время без зоны — без часового пояса время недостоверно
    raise ValueError(f"сообщение {msg.get('id')}: нет поля {key}_unixtime, время без часового пояса")


def import_export(con: sqlite3.Connection, source_key: str, path: Path, *, full_history: bool = True,
                  capture_mode: str = "retro") -> ImportReport:
    src = source_row(con, source_key)
    require_import_allowed(src)
    if src["platform"] != "telegram":
        raise ValueError(f"источник {source_key} не Telegram")
    size = path.stat().st_size
    if size > MAX_EXPORT_BYTES:
        raise ValueError(f"файл экспорта {size} байт больше предела {MAX_EXPORT_BYTES}")
    raw = path.read_bytes()
    data = json.loads(raw)
    messages = data.get("messages")
    if not isinstance(messages, list):
        raise TypeError("в файле нет списка messages — это не экспорт Telegram Desktop")

    started = now_iso()
    con.execute("BEGIN")
    try:
        imp = int(con.execute(
            "INSERT INTO imports (source_id, kind, file_sha256, full_history, started_at) VALUES (?, ?, ?, ?, ?)",
            (src["id"], "telegram_export", sha256(raw.decode("utf-8", errors="replace")), int(full_history),
             started)).lastrowid)
        seen = new = changed = unchanged = svc = empty = 0
        for msg in messages:
            if msg.get("type") != "message":
                svc += 1
                continue
            text = message_text(msg).strip()
            media = [k for k in ("photo", "file", "media_type") if msg.get(k)]
            if media:
                text = (text + "\n" if text else "") + f"[вложение: {', '.join(media)}]"
            if not text:
                empty += 1
                continue
            seen += 1
            res = upsert_publication(
                con, src, external_id=str(msg["id"]), published_at=_ts(msg, "date"), text=text,
                captured_at=started, capture_mode=capture_mode, edited_at=_ts(msg, "edited"),
                import_id=imp)
            new += res.state == "new"
            changed += res.state == "changed"
            unchanged += res.state == "unchanged"
        missing = 0
        if full_history:
            missing = con.execute(
                "UPDATE publications SET missing_since = ? WHERE source_id = ? AND missing_since IS NULL "
                "AND (last_seen_import IS NULL OR last_seen_import != ?)", (started, src["id"], imp)).rowcount
        con.execute("UPDATE imports SET finished_at = ?, n_seen = ?, n_new = ?, n_changed = ?, n_missing = ? "
                    "WHERE id = ?", (now_iso(), seen, new, changed, missing, imp))
        con.execute("COMMIT")
    except Exception:
        con.execute("ROLLBACK")
        raise
    return ImportReport(imp, seen, new, changed, unchanged, missing, svc, empty)
