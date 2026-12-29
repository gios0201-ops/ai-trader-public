"""YouTube (Э4, Dxxx): метаданные каналов, списки видео, новые видео, поиск авторов — только официальными путями.

- **Без ключа:** публичная лента канала `youtube.com/feeds/videos.xml?channel_id=UC…`. **Проверено 28.12.2026:**
  robots.txt YouTube для всех программ содержит `Disallow: /feeds/videos.xml`, поэтому коннектор её не запрашивает
  (состояние «запрещено robots.txt») — путь оставлен на случай изменения правил площадки. Рабочий путь — Data API.
- **С ключом YouTube Data API** (бесплатная квота; ключ заводит владелец, переменная окружения из конфигурации):
  метаданные канала (`channels`, в т. ч. по `@имя`), вся история (`playlistItems` по плейлисту загрузок, с курсором
  `pageToken`), подробности видео (`videos`: длительность, полное описание), поиск каналов по белому списку тем
  (`search`, 100 единиц). Учёт квоты — в `settings`, суточный предел — в конфигурации.
- **Правила API:** данные из API обновляются не реже раза в 30 дней (обновление — с 25-го дня), иначе удаляются
  (`purge_expired_api_data`). Видео и аудио не скачиваются; чужие субтитры не берутся (`captions.download` — только
  с правами редактора видео, неофициальные эндпоинты запрещены, внутренний документ). Расшифровки — только опубликованные
  автором (коннектор `site`) или переданные с его согласия (`import-transcript`).
- Рейтинг авторов строится по их высказываниям и рынку, а не по метрикам API (просмотры, лайки не сохраняются).
"""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timedelta

from aitrader.intel import credentials
from aitrader.intel.connectors.base import ConfigProblem, Item, Poll, PollCtx, clip
from aitrader.intel.connectors.parse import chapters, parse_date, parse_feed
from aitrader.intel.net import Fetcher, NetError
from aitrader.intel.net import urlquote as quote
from aitrader.intel.store import iso, now_iso
from aitrader.intel.textutil import sha256

API = "https://www.googleapis.com/youtube/v3"
FEED = "https://www.youtube.com/feeds/videos.xml?channel_id="
CHANNEL_RE = re.compile(r"UC[A-Za-z0-9_-]{22}")
HANDLE_RE = re.compile(r"/(@[A-Za-z0-9_.-]{3,100})$")
VIDEO_RE = re.compile(r"[A-Za-z0-9_-]{6,64}")          # тип и алфавит id; длину YouTube не фиксируем
API_REFRESH_DAYS = 25
API_TTL_DAYS = 30
COST = {"channels": 1, "playlistItems": 1, "videos": 1, "search": 100}
PURGED_TEXT = "[данные YouTube API удалены: не обновлялись 30 дней (правила YouTube API)]"


class QuotaExceeded(NetError):
    def __init__(self, msg: str):
        super().__init__("rate_limited", msg, retry_after_s=6 * 3600)


class YouTubeApi:
    def __init__(self, con: sqlite3.Connection, fetcher: Fetcher, key: str, daily_quota: int, now: datetime):
        self.con, self.fetcher, self.key, self.cap, self.now = con, fetcher, key, daily_quota, now

    def _quota_key(self) -> str:
        return f"youtube_quota:{self.now:%Y-%m-%d}"

    def used(self) -> int:
        r = self.con.execute("SELECT value FROM settings WHERE key = ?", (self._quota_key(),)).fetchone()
        return int(r[0]) if r else 0

    def call(self, method: str, **params) -> dict:
        cost = COST[method]
        if self.used() + cost > self.cap:
            raise QuotaExceeded(f"квота YouTube API на сутки исчерпана ({self.cap} единиц)")
        self.con.execute("INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, 'engine') "
                         "ON CONFLICT (key) DO UPDATE SET value = CAST(value AS INTEGER) + ?, updated_at = ?",
                         (self._quota_key(), str(cost), now_iso(), cost, now_iso()))
        q = "&".join(f"{k}={quote(str(v), safe='@,')}" for k, v in params.items() if v is not None)
        try:
            r = self.fetcher.get(f"{API}/{method}?{q}&key={quote(self.key, safe='')}", accept="application/json",
                                 max_bytes=2 * 1024 * 1024, allowed_hosts=frozenset({"www.googleapis.com"}),
                                 respect_robots=False)
        except NetError as e:
            if e.kind == "rate_limited" and e.http_status == 403:   # Google сам сказал «квота кончилась»
                self.con.execute("UPDATE settings SET value = ? WHERE key = ?", (str(self.cap), self._quota_key()))
            raise
        try:
            d = json.loads(r.body)
        except ValueError as e:
            raise NetError("error", f"YouTube API: ответ не JSON ({method})") from e
        if not isinstance(d, dict):
            raise NetError("error", f"YouTube API: неожиданный ответ ({method})")
        return d


def api_key(env_name: str) -> str | None:
    v = credentials.get(env_name)          # файл systemd (LoadCredential) или переменная окружения (Dxxx)
    return v if re.fullmatch(r"[A-Za-z0-9_-]{20,80}", v) else None


def _channel_id(src: sqlite3.Row, cursor: dict) -> str | None:
    for v in (src["external_ref"], cursor.get("channel_id"), src["locator"] or "", src["feed_url"] or ""):
        m = CHANNEL_RE.search(v or "")
        if m:
            return m.group(0)
    return None


def _video_item(vid: str, title: str | None, description: str | None, published: str | None, origin: str,
                ctx: PollCtx, extra: dict | None = None) -> Item:
    text, cut = clip("\n\n".join(x for x in (title, description) if x), ctx.limits.max_text_chars)
    meta: dict = {"origin": origin, **(extra or {})}
    ch = chapters(description or "")
    if ch:
        meta["chapters"] = ch
    if cut:
        meta["truncated"] = True
    if origin == "youtube_api":
        meta["api_fetched_at"] = iso(ctx.now)
    return Item(vid, text or f"[видео {vid} без описания]", published, title,
                f"https://www.youtube.com/watch?v={vid}", media_kind="video", meta=meta)


def _iso_duration(s: str | None) -> int | None:
    m = re.fullmatch(r"P(?:(\d+)D)?T?(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?", s or "")
    if not m:
        return None
    d, h, mi, se = (int(x or 0) for x in m.groups())
    return ((d * 24 + h) * 60 + mi) * 60 + se


class YouTubeConnector:
    name = "youtube"
    default_interval_s = 6 * 3600

    def __init__(self, key: str | None = None, daily_quota: int = 2000, max_pages: int = 2):
        self.key, self.daily_quota, self.max_pages = key, daily_quota, max_pages

    def poll(self, src: sqlite3.Row, fetcher: Fetcher, ctx: PollCtx) -> Poll:
        if self.key:
            return self._poll_api(src, fetcher, ctx)
        cid = _channel_id(src, ctx.cursor)
        if not cid:
            raise ConfigProblem("нужен channel_id (UC…): адрес @имя без ключа YouTube Data API не определить "
                                "без скрейпинга")
        try:
            r = fetcher.get(FEED + cid, accept="application/atom+xml, application/xml;q=0.9",
                            max_bytes=ctx.limits.feed_max_bytes, etag=ctx.etag, last_modified=ctx.last_modified,
                            allowed_hosts=frozenset({"www.youtube.com"}))
        except NetError as e:
            if e.kind == "robots":       # проверено 28.12.2026: robots.txt YouTube запрещает /feeds/videos.xml
                raise NetError("robots", "robots.txt YouTube запрещает ленту канала для программ — нужен ключ "
                                         "YouTube Data API (бесплатная квота, заводит владелец)") from e
            raise
        if r.not_modified:
            return Poll(not_modified=True, http_status=304, etag=ctx.etag, last_modified=ctx.last_modified)
        feed = parse_feed(r.body)
        items = [_video_item(fi.extra.get("video_id") or fi.id.split(":")[-1], fi.title, _desc(fi.html),
                             fi.published, "youtube_rss", ctx)
                 for fi in feed.items[: ctx.limits.max_items]]
        return Poll(items, cursor={**ctx.cursor, "channel_id": cid, "channel_title": (feed.title or "")[:200]},
                    etag=r.headers.get("etag"), last_modified=r.headers.get("last-modified"), http_status=200)

    def _poll_api(self, src: sqlite3.Row, fetcher: Fetcher, ctx: PollCtx) -> Poll:
        api = YouTubeApi(ctx.con, fetcher, self.key or "", self.daily_quota, ctx.now)
        cur = dict(ctx.cursor)
        if not cur.get("uploads"):
            cid = _channel_id(src, cur)
            handle = HANDLE_RE.search(src["locator"] or "")
            if cid:
                d = api.call("channels", part="snippet,contentDetails", id=cid)
            elif handle:
                d = api.call("channels", part="snippet,contentDetails", forHandle=handle.group(1))
            else:
                raise ConfigProblem("нужен адрес канала (/channel/UC… или /@имя)")
            if not d.get("items"):
                raise NetError("gone", "YouTube API: канал не найден")
            ch = d["items"][0]
            try:
                cid_got, uploads = ch["id"], ch["contentDetails"]["relatedPlaylists"]["uploads"]
            except (KeyError, TypeError) as e:
                raise NetError("error", "YouTube API: в ответе о канале нет списка загрузок") from e
            cur.update({"channel_id": cid_got, "uploads": uploads,
                        "channel_title": str((ch.get("snippet") or {}).get("title", ""))[:200],
                        "channel_meta_at": iso(ctx.now), "backfill_done": False, "page_token": None})
        ids: list[str] = []
        stale = _stale_api_ids(ctx.con, src["id"], ctx.now)
        # Страница дозагрузки берётся только целиком: обрезать её нельзя — курсор уже ушёл бы дальше и видео
        # с хвоста страницы потерялись бы навсегда. Место под обновление старых (25-й день) резервируется.
        budget = max(ctx.limits.max_items - len(stale), 50)
        d = api.call("playlistItems", part="contentDetails", playlistId=cur["uploads"], maxResults=50)
        ids += _video_ids(d)
        pages = 0
        token = cur.get("page_token") if not cur.get("backfill_done") else None
        if token is None and not cur.get("backfill_done"):
            token = d.get("nextPageToken")
            if token is None:
                cur["backfill_done"] = True
        while token and pages < self.max_pages and (pages == 0 or len(ids) + 50 <= budget):   # ≥ 1 страница: не застрять
            d = api.call("playlistItems", part="contentDetails", playlistId=cur["uploads"], maxResults=50,
                         pageToken=token)
            ids += _video_ids(d)
            token = d.get("nextPageToken")
            pages += 1
        cur["page_token"] = token
        if not token:
            cur["backfill_done"] = True
        ids += stale
        seen: set[str] = set()
        items = []
        uniq = [v for v in ids if not (v in seen or seen.add(v))]
        for i in range(0, len(uniq), 50):
            d = api.call("videos", part="snippet,contentDetails", id=",".join(uniq[i:i + 50]))
            for v in d.get("items", []):
                if not isinstance(v, dict) or not isinstance(v.get("id"), str) or not VIDEO_RE.fullmatch(v["id"]):
                    continue
                sn = v.get("snippet") if isinstance(v.get("snippet"), dict) else {}
                items.append(_video_item(v["id"], sn.get("title"), sn.get("description"),
                                         parse_date(sn.get("publishedAt")), "youtube_api", ctx,
                                         {"duration_s": _iso_duration(v.get("contentDetails", {}).get("duration"))}))
        return Poll(items, cursor=cur, http_status=200, more=bool(token))


def _desc(html: str) -> str:
    return html.strip()


def _stale_api_ids(con: sqlite3.Connection, source_id: int, now: datetime, limit: int = 50) -> list[str]:
    edge = iso(now - timedelta(days=API_REFRESH_DAYS))
    return [r[0] for r in con.execute(
        "SELECT external_id FROM publications WHERE source_id = ? AND json_extract(meta, '$.origin') = 'youtube_api' "
        "AND json_extract(meta, '$.purged_at') IS NULL AND json_extract(meta, '$.api_fetched_at') < ? "
        "ORDER BY json_extract(meta, '$.api_fetched_at') LIMIT ?", (source_id, edge, limit))]


def purge_expired_api_data(con: sqlite3.Connection, now: datetime) -> int:
    """Удалить тексты из YouTube API, не обновлявшиеся 30 дней (все версии). Вызывающий отвечает за транзакцию."""
    edge = iso(now - timedelta(days=API_TTL_DAYS))
    rows = con.execute("SELECT id, meta FROM publications WHERE json_extract(meta, '$.origin') = 'youtube_api' "
                       "AND json_extract(meta, '$.purged_at') IS NULL AND json_extract(meta, '$.api_fetched_at') < ?",
                       (edge,)).fetchall()
    for r in rows:
        meta = {**json.loads(r["meta"]), "purged_at": iso(now)}
        meta.pop("chapters", None)
        meta.pop("duration_s", None)
        con.execute("UPDATE publications SET text = ?, text_sha256 = ?, title = NULL, meta = ? WHERE id = ?",
                    (PURGED_TEXT, sha256(PURGED_TEXT), json.dumps(meta, ensure_ascii=False), r["id"]))
        con.execute("UPDATE publication_versions SET text = ?, text_sha256 = ? WHERE publication_id = ?",
                    (PURGED_TEXT, sha256(PURGED_TEXT), r["id"]))
    return len(rows)


def _video_ids(d: dict) -> list[str]:
    out = []
    for it in d.get("items") or []:
        v = (it.get("contentDetails") or {}).get("videoId") if isinstance(it, dict) else None
        if isinstance(v, str) and VIDEO_RE.fullmatch(v):
            out.append(v)
    return out


def search_channels(api: YouTubeApi, topic: str, max_per_topic: int = 10) -> list[dict]:
    """Один поиск каналов по теме (100 единиц квоты). Вызывать ВНЕ транзакции: учёт квоты не должен откатываться."""
    d = api.call("search", part="snippet", type="channel", q=topic, maxResults=max_per_topic, relevanceLanguage=None)
    return [it for it in d.get("items") or [] if isinstance(it, dict)]


def save_candidates(con: sqlite3.Connection, topic: str, items: list[dict]) -> list[dict]:
    """Найденные каналы → кандидаты «proposed», без разрешений (подтверждает владелец). Транзакция — у вызывающего."""
    found = []
    for it in items:
        sn = it.get("snippet") if isinstance(it.get("snippet"), dict) else {}
        idd = it.get("id") if isinstance(it.get("id"), dict) else {}
        cid = sn.get("channelId") or idd.get("channelId")
        if not isinstance(cid, str) or not CHANNEL_RE.fullmatch(cid):
            continue
        loc = f"https://www.youtube.com/channel/{cid}"
        if con.execute("SELECT 1 FROM sources WHERE locator = ? OR external_ref = ?", (loc, cid)).fetchone():
            continue
        ts = now_iso()
        key = f"disc-yt-{sha256(cid)[:10]}"
        title = str(sn.get("channelTitle") or sn.get("title") or "")[:200]
        con.execute("INSERT INTO sources (key, platform, locator, title, access, status, import_allowed, ai_allowed, "
                    "priority, added_by, reason, connector, external_ref, created_at, updated_at) VALUES "
                    "(?, 'youtube', ?, ?, 'public', 'proposed', 0, 0, 40, 'discovery', ?, 'youtube', ?, ?, ?)",
                    (key, loc, title or None, f"найден поиском YouTube по теме «{topic[:80]}»", cid, ts, ts))
        found.append({"source": key, "title": title, "topic": topic})
    return found
