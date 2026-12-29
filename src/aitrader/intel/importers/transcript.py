"""Импорт расшифровки, которую автор опубликовал сам или передал с согласием (Э4, Dxxx).

Чужие субтитры YouTube не скачиваются (внутренний документ): `captions.download` требует прав редактора видео, а
неофициальные эндпоинты нарушают условия. Поэтому расшифровка попадает в базу только как файл WebVTT/SRT/текст,
полученный законно (страница автора, письмо автора), и только для источника с разрешением на импорт.
Тайм-коды сохраняются строками «[чч:мм:сс] …» — по ним цитаты получают ссылку на момент видео.
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

from aitrader.intel.connectors.parse import captions_to_text, parse_captions
from aitrader.intel.store import (
    now_iso,
    parse_iso,
    require_import_allowed,
    source_row,
    upsert_publication,
)

MAX_BYTES = 20 * 1024 * 1024


def import_transcript(con: sqlite3.Connection, source_key: str, video_id: str, path: Path, *,
                      published_at: str | None = None) -> dict:
    src = source_row(con, source_key)
    require_import_allowed(src)
    if not re.fullmatch(r"[A-Za-z0-9_-]{6,64}", video_id):
        raise ValueError("идентификатор видео не распознан")
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f"файл больше {MAX_BYTES} байт")
    raw = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() in (".vtt", ".srt") or "-->" in raw[:2000]:
        cues = parse_captions(raw)
        text = captions_to_text(cues)
        n = len(cues)
    else:
        text, n = raw.strip(), 0
    if not text:
        raise ValueError("файл пуст")
    video = con.execute("SELECT published_at, title FROM publications WHERE source_id = ? AND external_id = ?",
                        (src["id"], video_id)).fetchone()
    published = published_at or (video["published_at"] if video else None)
    if not published:
        raise ValueError("дата видео неизвестна: укажите --published (UTC ISO) или сначала получите метаданные видео")
    parse_iso(published)
    con.execute("BEGIN")
    try:
        res = upsert_publication(con, src, external_id=f"transcript:{video_id}", published_at=published, text=text,
                                 captured_at=now_iso(), capture_mode="retro",
                                 url=f"https://www.youtube.com/watch?v={video_id}" if src["platform"] == "youtube" else None,
                                 title=f"Расшифровка: {video['title']}" if video and video["title"] else "Расшифровка")
        meta = {"origin": "author_transcript", "video_id": video_id, "cues": n}
        con.execute("UPDATE publications SET media_kind = 'transcript', meta = ? WHERE id = ?",
                    (json.dumps(meta, ensure_ascii=False), res.publication_id))
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise
    return {"publication_id": res.publication_id, "state": res.state, "version": res.version, "cues": n,
            "chars": len(text)}
