"""Telegram: новые сообщения каналов разрешённым способом (Э4, Dxxx).

Единственный автоматический путь, совместимый с условиями Telegram (внутренний документ): **администратор канала сам добавил
бота исследователя в канал** и дал письменное согласие на сбор и анализ. Бот получает `channel_post` и
`edited_channel_post` через Bot API (`getUpdates`).

- Бот — **отдельный** (не бот ATLAS: `getUpdates` у токена читает только один процесс). Токен —
  в переменной окружения из конфигурации, в базу, журналы и витрины не попадает.
- Сообщения сопоставляются с источником по `external_ref` (chat_id) или публичному адресу `t.me/<имя>`. Источник на
  паузе сообщения сохраняет (Telegram держит обновления только сутки), но в анализ они не идут, пока пауза. Сообщения
  каналов без источника или без согласия (`import_allowed` + `consent_basis`) **не сохраняются** — только счётчик.
- Курсор `offset` хранится в `settings` и сдвигается в той же транзакции, что и запись сообщений: после сбоя
  сообщения придут снова, запись идемпотентна. Правки — новые версии публикаций (`edited_channel_post`).
- Медиа не загружаются: отмечается только вид вложения. Скрейпинг `t.me/s/…` и пользовательский клиент (MTProto)
  не используются.
- История канала до подключения бота — импорт экспорта Telegram Desktop с согласия автора (`import-telegram`).
"""
from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import UTC, datetime

from aitrader.intel import credentials
from aitrader.intel.net import Fetcher, NetError
from aitrader.intel.store import (
    PermissionDenied,
    iso,
    now_iso,
    require_import_allowed,
    upsert_publication,
)

API_HOST = "api.telegram.org"
TOKEN_RE = re.compile(r"^\d{5,}:[A-Za-z0-9_-]{30,}$")
OFFSET_KEY = "telegram_bot_offset"
MEDIA = ("photo", "video", "document", "audio", "voice", "animation", "video_note", "poll")


@dataclass
class BotReport:
    updates: int = 0
    stored_new: int = 0
    stored_changed: int = 0
    ignored: int = 0                                  # каналы без источника или без согласия — не сохранены
    per_source: dict[int, dict] = field(default_factory=dict)


def bot_token(env_name: str) -> str | None:
    v = credentials.get(env_name)          # файл systemd (LoadCredential) или переменная окружения (Dxxx)
    return v if TOKEN_RE.match(v) else None


def _source_for(con: sqlite3.Connection, chat: dict) -> sqlite3.Row | None:
    cid = str(chat.get("id", ""))
    uname = chat.get("username")
    loc = f"https://t.me/{uname}" if isinstance(uname, str) and re.fullmatch(r"[A-Za-z0-9_]{5,32}", uname) else None
    return con.execute("SELECT * FROM sources WHERE platform = 'telegram' AND connector = 'telegram_bot' AND "
                       "status IN ('active', 'paused') AND (external_ref = ? OR (coalesce(external_ref, '') = '' AND ? IS NOT NULL AND "
                       "lower(locator) = lower(?)))",
                       (cid, loc, loc)).fetchone()


def _text(msg: dict) -> str:
    text = msg.get("text") or msg.get("caption") or ""
    media = [k for k in MEDIA if msg.get(k)]
    if media:
        text = (text + "\n" if text else "") + f"[вложение: {', '.join(media)}]"
    return text.strip()


def poll_updates(con: sqlite3.Connection, fetcher: Fetcher, token: str, *, max_updates: int = 100) -> BotReport:
    """Один запрос `getUpdates` и запись разрешённых сообщений. Сетевые ошибки — NetError (без токена в тексте)."""
    if not TOKEN_RE.match(token):
        raise NetError("config", "токен бота исследователя имеет неверный формат")
    r = con.execute("SELECT value FROM settings WHERE key = ?", (OFFSET_KEY,)).fetchone()
    offset = int(r[0]) if r else 0
    allowed = '["channel_post","edited_channel_post"]'
    url = (f"https://{API_HOST}/bot{token}/getUpdates?offset={offset}&limit={max_updates}&timeout=0"
           f"&allowed_updates={allowed.replace(chr(34), '%22')}")
    resp = fetcher.get(url, accept="application/json", max_bytes=4 * 1024 * 1024,
                       allowed_hosts=frozenset({API_HOST}), respect_robots=False)
    try:
        data = json.loads(resp.body)
    except ValueError as e:
        raise NetError("error", "Bot API: ответ не JSON") from e
    if not data.get("ok"):
        raise NetError("forbidden" if data.get("error_code") in (401, 403) else "error",
                       f"Bot API: отказ ({data.get('error_code')})")
    rep = BotReport()
    con.execute("BEGIN IMMEDIATE")
    try:
        new_offset = offset
        captured = now_iso()
        for u in (data.get("result") or [])[:max_updates]:
            if not isinstance(u, dict) or not isinstance(u.get("update_id"), int):
                continue                                    # неожиданная запись Bot API — пропустить, не падать
            rep.updates += 1
            new_offset = max(new_offset, u["update_id"] + 1)
            msg = u.get("channel_post") or u.get("edited_channel_post")
            if not isinstance(msg, dict) or not isinstance(msg.get("chat"), dict):
                continue
            src = _source_for(con, msg["chat"])
            try:
                if src is None:
                    raise PermissionDenied("нет источника")
                require_import_allowed(src)
            except PermissionDenied:
                rep.ignored += 1                    # содержимое не сохраняется вовсе
                continue
            if not (src["external_ref"] or "") and isinstance(msg["chat"].get("id"), int):
                # Первое совпадение по имени: запомнить chat_id. Дальше канал узнаётся только по нему — занявший
                # освободившееся имя посторонний канал не попадёт в материалы автора.
                con.execute("UPDATE sources SET external_ref = ? WHERE id = ?", (str(msg["chat"]["id"]), src["id"]))
            text = _text(msg)
            if not text or not isinstance(msg.get("date"), int):
                continue
            edited = iso(datetime.fromtimestamp(msg["edit_date"], UTC)) if isinstance(msg.get("edit_date"), int) else None
            res = upsert_publication(con, src, external_id=str(msg.get("message_id")),
                                     published_at=iso(datetime.fromtimestamp(msg["date"], UTC)), text=text,
                                     captured_at=captured, capture_mode="live", edited_at=edited)
            con.execute("UPDATE publications SET media_kind = 'post', meta = COALESCE(meta, ?) WHERE id = ?",
                        (json.dumps({"origin": "telegram_bot"}), res.publication_id))
            st = rep.per_source.setdefault(int(src["id"]), {"items": 0, "new": 0, "changed": 0})
            st["items"] += 1
            st["new"] += res.state == "new"
            st["changed"] += res.state == "changed"
            rep.stored_new += res.state == "new"
            rep.stored_changed += res.state == "changed"
        con.execute("INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, 'engine') "
                    "ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                    (OFFSET_KEY, str(new_offset), now_iso()))
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise
    return rep
