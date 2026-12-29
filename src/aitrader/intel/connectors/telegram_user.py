"""Telegram через MTProto от имени отдельного аккаунта — только каналы с согласием автора (Dxxx, внутренний документ).

Владельцы двух закрытых каналов дали согласие на сбор без добавления бота; аккаунт исследователя состоит в каналах.
Условия Telegram (API Terms 1.5) запрещают использовать данные платформы для ИИ без явного согласия правообладателя,
поэтому:

- **Белый список.** Открываются только каналы из реестра согласий `INTEL_TG_CHANNELS` (файл root 600, служба получает
  его через `LoadCredential`), и только если источник в базе активен, `import_allowed = 1` и `consent_basis` не пуст.
  Канал на паузе (ATLAS) или убранный из реестра не открывается вовсе.
- **Только чтение.** Клиент (`ReadOnlyClient`) умеет: проверить авторизацию, прочитать историю канала, скачать фото
  ≤ 5 МБ из канала с согласием на изображения, получить список сеансов аккаунта. Диалоги, личные сообщения, группы,
  отправка, реакции, отметки о прочтении, вступление в каналы не используются (тест проверяет исходный код адаптера).
- **Сессия** (`INTEL_TG_USER`: api_id, api_hash, StringSession) создаётся владельцем в своём терминале
  (`researcher-keys.sh telegram-session`), хранится в `/etc/example-intel` (root 600), в базу, журналы, витрины и
  промпты не попадает. Служба никогда не выполняет вход сама: при потере авторизации шаг останавливается до нового
  входа владельца.
- **Темп.** Не больше `max_requests` запросов истории на канал за проход, пауза между запросами, `FLOOD_WAIT` —
  буквально: шаг откладывается на указанное время.
- **ИИ.** Материалы закрытые: `ai_allowed = 0`, пока владелец отдельно не подтвердит согласие на передачу ИИ.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Protocol

from aitrader.intel import credentials
from aitrader.intel.store import (
    PermissionDenied,
    iso,
    now_iso,
    require_import_allowed,
    upsert_publication,
)

USER_ENV = "INTEL_TG_USER"            # {"api_id": int, "api_hash": str, "session": str}
CHANNELS_ENV = "INTEL_TG_CHANNELS"    # реестр согласий: {"format": 1, "channels": [...]}
CONNECTOR = "telegram_user"
STATE_KEY = "telegram_user_state"     # авторизация, отсрочка, снимок сеансов — без секретов
CURSOR_PREFIX = "telegram_user_cursor:"
API_HASH_RE = re.compile(r"^[0-9a-f]{32}$")
SESSION_RE = re.compile(r"^1[A-Za-z0-9_=-]{100,1000}$")       # StringSession Telethon (версия 1)
CHANNEL_ID_RE = re.compile(r"^-100\d{5,13}$")
USERNAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{4,31}$")


class AuthLost(RuntimeError):
    """Сессия отозвана или недействительна: нужен новый вход владельца."""


class FloodWait(RuntimeError):
    def __init__(self, seconds: int):
        super().__init__(f"Telegram просит подождать {seconds} с")
        self.seconds = int(seconds)


class TgError(RuntimeError):
    """Прочие ошибки Telegram/сети (текст без секретов)."""


@dataclass(frozen=True)
class UserCreds:
    api_id: int
    api_hash: str
    session: str

    def fingerprint(self) -> str:
        """Отпечаток сессии (не сама сессия): новый вход владельца снимает остановку после потери авторизации."""
        return hashlib.sha256(self.session.encode()).hexdigest()[:12]

    def __repr__(self) -> str:                       # сессия не попадает в трассировки и журналы
        return f"UserCreds(api_id=…, session=<{self.fingerprint()}>)"


@dataclass(frozen=True)
class Channel:
    channel_id: int                # формат Bot API: -100…
    access_hash: int | None
    username: str | None
    title: str
    consent_basis: str
    consent_date: str
    history_from: date
    images: bool


@dataclass(frozen=True)
class Msg:
    id: int
    date: datetime
    text: str
    edit_date: datetime | None = None
    photo_bytes: int | None = None          # размер фото, если вложение — фото
    other_media: str | None = None          # видео, документ и т. п. — только отметка
    fwd: dict | None = None                 # ссылка на оригинал пересылки (channel_id, msg_id)


class ReadOnlyClient(Protocol):
    def authorized(self) -> bool: ...
    def history(self, ch: Channel, min_id: int, from_date: datetime, limit: int) -> list[Msg]: ...
    def recent(self, ch: Channel, limit: int) -> list[Msg]: ...
    def photo(self, ch: Channel, msg_id: int, max_bytes: int) -> bytes | None: ...
    def authorizations(self) -> list[dict]: ...
    def close(self) -> None: ...


@dataclass
class TgUserConfig:
    enabled: bool = False
    max_requests: int = 5                    # запросов истории на канал за проход
    per_request: int = 100                   # сообщений за запрос (Telegram отдаёт до 100)
    request_pause_s: float = 2.0
    recent_window: int = 50                  # последние сообщения перечитываются для правок
    media_max_bytes: int = 5 * 1024 * 1024
    media_dir: Path = Path("data/intel/private/media")
    sessions_check_h: int = 24

    @classmethod
    def from_dict(cls, d: dict) -> TgUserConfig:
        c = cls(enabled=d.get("enabled") is True,
                max_requests=int(d.get("max_requests", 5)), per_request=int(d.get("per_request", 100)),
                request_pause_s=float(d.get("request_pause_s", 2.0)), recent_window=int(d.get("recent_window", 50)),
                media_max_bytes=int(d.get("media_max_bytes", 5 * 1024 * 1024)),
                media_dir=Path(d.get("media_dir", "data/intel/private/media")).expanduser(),
                sessions_check_h=int(d.get("sessions_check_h", 24)))
        if not (1 <= c.max_requests <= 20 and 1 <= c.per_request <= 100 and c.request_pause_s >= 1.0
                and 0 <= c.recent_window <= 100 and 0 < c.media_max_bytes <= 5 * 1024 * 1024
                and c.sessions_check_h >= 1):
            raise ValueError("telegram_user: пределы вне допустимых (запросов 1–20, сообщений 1–100, пауза ≥ 1 с, "
                             "окно правок ≤ 100, фото ≤ 5 МБ)")
        return c


# ------------------------------------------------------------------ ключи и реестр согласий

def load_creds() -> UserCreds | None:
    raw = credentials.get(USER_ENV)
    if not raw:
        return None
    try:
        d = json.loads(raw)
        c = UserCreds(int(d["api_id"]), str(d["api_hash"]), str(d["session"]))
    except (ValueError, KeyError, TypeError) as e:
        raise ValueError(f"{USER_ENV}: неверный формат ({type(e).__name__})") from None
    if c.api_id <= 0 or not API_HASH_RE.match(c.api_hash) or not SESSION_RE.match(c.session):
        raise ValueError(f"{USER_ENV}: неверный формат api_id, api_hash или сессии")
    return c


def load_channels() -> list[Channel]:
    raw = credentials.get(CHANNELS_ENV)
    if not raw:
        return []
    try:
        d = json.loads(raw)
    except ValueError:
        raise ValueError(f"{CHANNELS_ENV}: не JSON") from None
    if not isinstance(d, dict) or d.get("format") != 1 or not isinstance(d.get("channels"), list):
        raise ValueError(f"{CHANNELS_ENV}: нужен format = 1 и список channels")
    out: list[Channel] = []
    for n, c in enumerate(d["channels"], 1):
        if not isinstance(c, dict):
            raise ValueError(f"{CHANNELS_ENV}: запись {n} — не объект")  # noqa: TRY004 — ошибка формата реестра, как остальные
        cid = str(c.get("channel_id", ""))
        uname = c.get("username")
        ah = c.get("access_hash")
        basis = str(c.get("consent_basis") or "").strip()
        if not CHANNEL_ID_RE.match(cid):
            raise ValueError(f"{CHANNELS_ENV}: запись {n}: channel_id должен быть вида -100…")
        if uname is not None and not (isinstance(uname, str) and USERNAME_RE.match(uname)):
            raise ValueError(f"{CHANNELS_ENV}: запись {n}: неверное имя канала")
        if ah is not None and (isinstance(ah, bool) or not isinstance(ah, int)):
            raise ValueError(f"{CHANNELS_ENV}: запись {n}: access_hash должен быть целым числом")
        if ah is None and uname is None:
            raise ValueError(f"{CHANNELS_ENV}: запись {n}: нужен access_hash или имя канала")
        if not basis:
            raise ValueError(f"{CHANNELS_ENV}: запись {n}: не записано основание согласия")
        try:
            hist = date.fromisoformat(str(c.get("history_from")))
        except ValueError:
            raise ValueError(f"{CHANNELS_ENV}: запись {n}: history_from — дата ГГГГ-ММ-ДД") from None
        out.append(Channel(int(cid), ah, uname, str(c.get("title") or cid)[:200], basis[:500],
                           str(c.get("consent_date") or "")[:10], hist, c.get("images") is True))
    return out


def source_key(ch: Channel) -> str:
    return f"tg-user-{abs(ch.channel_id)}"


def sync_sources(con: sqlite3.Connection, channels: list[Channel]) -> dict:
    """Реестр согласий → источники. Новый — активен; статус, заданный в ATLAS (пауза), не перезаписывается. Канал,
    убранный из реестра (отзыв согласия), ставится на паузу и больше не открывается. ИИ не включается."""
    keys = {source_key(c) for c in channels}
    added = 0
    ts = now_iso()
    for c in channels:
        k = source_key(c)
        r = con.execute("SELECT id FROM sources WHERE key = ?", (k,)).fetchone()
        if r is None:
            con.execute(
                "INSERT INTO sources (key, platform, locator, title, access, status, import_allowed, ai_allowed, "
                "consent_basis, priority, connector, category, external_ref, added_by, created_at, updated_at) "
                "VALUES (?, 'telegram', NULL, ?, 'private', 'active', 1, 0, ?, 60, ?, 'telegram', ?, 'owner', ?, ?)",
                (k, c.title, c.consent_basis, CONNECTOR, str(c.channel_id), ts, ts))
            added += 1
        else:
            con.execute("UPDATE sources SET title = ?, consent_basis = ?, import_allowed = 1, external_ref = ?, "
                        "connector = ?, updated_at = ? WHERE id = ?",
                        (c.title, c.consent_basis, str(c.channel_id), CONNECTOR, ts, r["id"]))
    paused = 0
    for r in con.execute("SELECT id, key, status, import_allowed FROM sources WHERE connector = ?",
                         (CONNECTOR,)).fetchall():
        if r["key"] in keys or (r["status"] != "active" and not r["import_allowed"]):
            continue
        # отзыв согласия: при любом статусе снимается разрешение импорта, чтобы ATLAS не предлагал «возобновить»
        con.execute("UPDATE sources SET status = CASE WHEN status = 'active' THEN 'paused' ELSE status END, "
                    "import_allowed = 0, updated_at = ? WHERE id = ?", (ts, r["id"]))
        paused += 1
    return {"added": added, "paused_revoked": paused}


# ------------------------------------------------------------------ состояние без секретов

def _get_json(con: sqlite3.Connection, key: str) -> dict:
    r = con.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    try:
        return json.loads(r[0]) if r else {}
    except ValueError:
        return {}


def _put_json(con: sqlite3.Connection, key: str, value: dict) -> None:
    con.execute("INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, 'engine') "
                "ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                (key, json.dumps(value, ensure_ascii=False), now_iso()))


# ------------------------------------------------------------------ запись сообщений

def _text(m: Msg, saved_photo: bool) -> str:
    t = (m.text or "").strip()
    marks = []
    if m.photo_bytes is not None:
        marks.append("изображение сохранено" if saved_photo else "изображение")
    if m.other_media:
        marks.append(m.other_media)
    if marks:
        t = (t + "\n" if t else "") + f"[вложение: {', '.join(marks)}]"
    return t


def _save_photo(cfg: TgUserConfig, key: str, data: bytes) -> dict:
    sha = hashlib.sha256(data).hexdigest()
    rel = Path(key) / sha[:2] / f"{sha}.jpg"
    dst = cfg.media_dir / rel
    if not dst.exists():                                              # одинаковые картинки хранятся один раз
        dst.parent.mkdir(parents=True, exist_ok=True)
        tmp = dst.with_name(f".{dst.name}.{os.getpid()}.tmp")
        tmp.write_bytes(data)
        os.chmod(tmp, 0o640)
        os.replace(tmp, dst)
    return {"kind": "photo", "sha256": sha, "path": str(rel), "bytes": len(data)}


def _store(con: sqlite3.Connection, client: ReadOnlyClient, cfg: TgUserConfig, src: sqlite3.Row, ch: Channel,
           msgs: list[Msg], captured: str, rep: dict) -> None:
    internal = str(abs(ch.channel_id))[3:]                              # -100XXXX → XXXX для ссылки t.me/c/
    for m in msgs:
        media: list[dict] = []
        if m.photo_bytes is not None and ch.images and m.photo_bytes <= cfg.media_max_bytes:
            exists = con.execute("SELECT meta FROM publications WHERE source_id = ? AND external_id = ?",
                                 (src["id"], str(m.id))).fetchone()
            old = json.loads(exists["meta"]).get("media") if exists and exists["meta"] else None
            if old:
                media = old                                              # уже сохранено — не скачивать повторно
            else:
                data = client.photo(ch, m.id, cfg.media_max_bytes)
                if data:
                    media = [_save_photo(cfg, source_key(ch), data)]
                    rep["media"] += 1
        text = _text(m, bool(media))
        if not text:
            continue
        res = upsert_publication(
            con, src, external_id=str(m.id), published_at=iso(m.date), text=text, captured_at=captured,
            capture_mode="live", edited_at=iso(m.edit_date) if m.edit_date else None,
            url=f"https://t.me/{ch.username}/{m.id}" if ch.username else f"https://t.me/c/{internal}/{m.id}")
        meta = {"origin": CONNECTOR, **({"media": media} if media else {}), **({"fwd": m.fwd} if m.fwd else {})}
        con.execute("UPDATE publications SET media_kind = 'post', meta = ? WHERE id = ?",
                    (json.dumps(meta, ensure_ascii=False), res.publication_id))
        rep["new"] += res.state == "new"
        rep["changed"] += res.state == "changed"


def _tx(con: sqlite3.Connection, fn) -> None:
    con.execute("BEGIN IMMEDIATE")
    try:
        fn()
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise


# ------------------------------------------------------------------ проход

def poll(con: sqlite3.Connection, client_factory, creds: UserCreds, channels: list[Channel], cfg: TgUserConfig,
         now: datetime, sleep=None) -> tuple[dict, list[dict]]:
    """Один проход по каналам с согласием. → (отчёт без секретов и текстов, события для ATLAS).

    `client_factory(creds)` создаёт `ReadOnlyClient` (в службе — адаптер Telethon, в тестах — подделка)."""
    events: list[dict] = []
    rep: dict = {"state": "ok", "channels": 0, "new": 0, "changed": 0, "media": 0, "errors": [], "skipped": []}
    st = _get_json(con, STATE_KEY)
    fp = creds.fingerprint()
    if st.get("auth") == "lost" and st.get("session_fp") == fp:
        rep["state"] = "авторизация потеряна — нужен новый вход владельца (researcher-keys.sh telegram-session)"
        return rep, events
    if st.get("backoff_until") and datetime.fromisoformat(st["backoff_until"]) > now:
        rep["state"] = f"ожидание по требованию Telegram до {st['backoff_until']}"
        return rep, events
    _tx(con, lambda: rep.update(sync_sources(con, channels)))
    by_ref = {str(c.channel_id): c for c in channels}
    srcs = [s for s in con.execute("SELECT * FROM sources WHERE platform = 'telegram' AND connector = ? AND "
                                   "status = 'active' ORDER BY id", (CONNECTOR,)).fetchall()
            if s["external_ref"] in by_ref]
    if not srcs:
        rep["state"] = "нет каналов с согласием в реестре"
        return rep, events
    at = now.isoformat(timespec="seconds")
    client: ReadOnlyClient | None = None
    try:
        client = client_factory(creds)            # нет сети — TgError ниже, состояние всё равно записывается
        if not client.authorized():
            raise AuthLost("сессия не авторизована")
        st.update({"auth": "ok", "session_fp": fp, "last_ok_at": at})
        for s in srcs:
            ch = by_ref[s["external_ref"]]
            try:
                require_import_allowed(s)
            except PermissionDenied as e:
                rep["skipped"].append(f"{s['key']}: {e}")
                continue
            rep["channels"] += 1
            cur = _get_json(con, CURSOR_PREFIX + s["key"])
            min_id = int(cur.get("min_id", 0))
            from_dt = datetime.combine(ch.history_from, datetime.min.time(), UTC)
            captured = now_iso()
            for i in range(cfg.max_requests):
                if i and sleep:
                    sleep(cfg.request_pause_s)
                msgs = [m for m in client.history(ch, min_id, from_dt, cfg.per_request) if m.date >= from_dt]
                if not msgs:
                    break
                top = max(m.id for m in msgs)
                _tx(con, lambda s=s, ch=ch, msgs=msgs, top=top, captured=captured: (
                    _store(con, client, cfg, s, ch, msgs, captured, rep),
                    _put_json(con, CURSOR_PREFIX + s["key"], {"min_id": top, "at": at})))
                min_id = top
                if len(msgs) < cfg.per_request:
                    break
            if cfg.recent_window and min_id:
                if sleep:
                    sleep(cfg.request_pause_s)
                recent = [m for m in client.recent(ch, cfg.recent_window) if m.id <= min_id and m.date >= from_dt]
                _tx(con, lambda s=s, ch=ch, recent=recent, captured=captured: _store(con, client, cfg, s, ch, recent, captured, rep))
        last = st.get("sessions_checked_at")
        if not last or now - datetime.fromisoformat(last) >= timedelta(hours=cfg.sessions_check_h):
            snap = {str(a["hash"]): {"device": str(a.get("device", ""))[:60], "country": str(a.get("country", ""))[:40],
                                     "created": str(a.get("created", ""))} for a in client.authorizations()}
            prev = st.get("sessions")
            if prev is not None:
                for h, a in snap.items():
                    if h not in prev:
                        events.append({"at": at, "type": "intel_status",
                                       "text": f"Новый вход в аккаунт исследователя Telegram: {a['device']}, "
                                               f"{a['country']} — если это не вы, завершите сеанс "
                                               f"(Настройки → Устройства)"})
            st.update({"sessions": snap, "sessions_checked_at": at})
        st.pop("backoff_until", None)
    except FloodWait as e:
        until = (now + timedelta(seconds=e.seconds + 5)).isoformat(timespec="seconds")
        st["backoff_until"] = until
        rep["state"] = f"Telegram попросил подождать {e.seconds} с — следующий опрос после {until}"
    except AuthLost:
        st.update({"auth": "lost", "session_fp": fp, "lost_at": at})
        events.append({"at": at, "type": "intel_status",
                       "text": "Сборщик Telegram: авторизация потеряна — нужен новый вход владельца"})
        rep["state"] = "авторизация потеряна"
    except TgError as e:
        rep["errors"].append(str(e)[:200])
        rep["state"] = "ошибка"
    finally:
        if client is not None:
            client.close()
        st["last_poll_at"] = at
        st["last_state"] = rep["state"]
        _tx(con, lambda: _put_json(con, STATE_KEY, st))
    return rep, events


def status(con: sqlite3.Connection) -> dict:
    """Для витрины ATLAS: без сессии, отпечатка и текстов."""
    st = _get_json(con, STATE_KEY)
    rows = con.execute("SELECT s.key, s.title, s.status, (SELECT count(*) FROM publications p WHERE p.source_id = s.id) "
                       "AS n FROM sources s WHERE s.connector = ? ORDER BY s.id", (CONNECTOR,)).fetchall()
    return {"auth": st.get("auth", "нет данных"), "last_poll_at": st.get("last_poll_at"),
            "last_ok_at": st.get("last_ok_at"), "last_state": st.get("last_state"),
            "backoff_until": st.get("backoff_until"), "sessions": len(st.get("sessions") or {}),
            "channels": [{"key": r["key"], "title": r["title"], "status": r["status"], "publications": r["n"]}
                         for r in rows]}
