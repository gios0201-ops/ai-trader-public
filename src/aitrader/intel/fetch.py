"""Автоматическое получение материалов (этап Э4, Dxxx): расписание, разрешения, курсоры, состояние источников.

Порядок для каждого источника, у которого подошло время проверки (`source_health.next_check_at`):
1. **Разрешение** проверяется перед каждым запросом (`require_import_allowed`): отозвали — сети нет, состояние
   «нет разрешения». Разрешение на ИИ проверяется отдельно при анализе (`may_send_to_llm`).
2. Коннектор получает материалы через `net` (HTTPS, SSRF-защита, частота, robots.txt, пределы размера).
3. В одной транзакции: публикации (дедупликация по `(source_id, external_id)` и хэшу текста, правки — новые версии),
   курсор, ETag/Last-Modified, состояние и журнал `fetch_log`. Сбой посередине ничего не записывает наполовину.
4. Следующая проверка: по интервалу, при ошибках — с нарастающей отсрочкой; «доступ закрыт», «не найден», запрет
   robots.txt — через 7 дней; `Retry-After` соблюдается.

Пределы на запуск: число источников, общее время, число материалов и размер текста на опрос. Сеть выключена, пока
не включена в конфигурации (`network.enabled`) и не передан флаг `--allow-network`.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from aitrader.intel.connectors import telegram_bot, youtube
from aitrader.intel.connectors.base import (
    ConfigProblem,
    Connector,
    Limits,
    Poll,
    PollCtx,
)
from aitrader.intel.connectors.edgar import EdgarConnector
from aitrader.intel.connectors.finnhub import FinnhubNewsConnector
from aitrader.intel.connectors.finnhub import api_key as finnhub_key
from aitrader.intel.connectors.parse import ParseError
from aitrader.intel.connectors.web import RssConnector, SiteConnector
from aitrader.intel.net import Fetcher, NetError, NetPolicy, redact
from aitrader.intel.store import (
    PermissionDenied,
    iso,
    parse_iso,
    require_import_allowed,
    upsert_publication,
)

MIN_INTERVAL_S = 900
LIVE_WINDOW = timedelta(hours=24)       # получено в пределах суток от публикации — «живая» фиксация
STATUS_RU = {"ok": "доступен", "not_modified": "без изменений", "unavailable": "недоступен",
             "forbidden": "доступ закрыт", "gone": "адрес не найден", "rate_limited": "ограничение частоты",
             "robots": "запрещено robots.txt", "config": "не настроен", "permission": "нет разрешения",
             "blocked": "адрес запрещён", "bad_content": "неподходящее содержимое", "too_large": "слишком большой ответ",
             "error": "ошибка", "disabled": "сеть выключена"}
OK_STATES = ("ok", "not_modified")
LONG_PAUSE = ("forbidden", "gone", "robots", "blocked", "bad_content", "too_large")
# Ревизия опроса: увеличивается, когда меняется разбор ответа, — источники перечитываются один раз без ETag и без
# ожидания прежнего срока (Dxxx: RSS 1.0 BIS/BoC получили 304 на ETag ответа, который прежний разбор не понял).
FETCH_REV = 2
TARGET_KEY = "fetch_target:"


@dataclass
class FetchConfig:
    enabled: bool = False
    max_sources_per_run: int = 30
    max_run_s: int = 600
    limits: Limits = field(default_factory=Limits)
    policy: NetPolicy = field(default_factory=NetPolicy)
    youtube_api_key_env: str = "INTEL_YOUTUBE_API_KEY"
    youtube_daily_quota: int = 2000
    youtube_max_pages: int = 2
    youtube_discovery_topics: tuple[str, ...] = ()
    telegram_bot_enabled: bool = False
    telegram_bot_token_env: str = "INTEL_TG_BOT_TOKEN"

    @classmethod
    def from_dict(cls, d: dict) -> FetchConfig:
        lim = Limits(**{k: d[k] for k in ("max_items", "max_text_chars", "feed_max_bytes", "page_max_bytes") if k in d})
        yt, tg = d.get("youtube", {}), d.get("telegram_bot", {})
        return cls(enabled=bool(d.get("enabled", False)), max_sources_per_run=int(d.get("max_sources_per_run", 30)),
                   max_run_s=int(d.get("max_run_s", 600)), limits=lim, policy=NetPolicy.from_dict(d.get("http", {})),
                   youtube_api_key_env=yt.get("api_key_env", "INTEL_YOUTUBE_API_KEY"),
                   youtube_daily_quota=int(yt.get("daily_quota", 2000)), youtube_max_pages=int(yt.get("max_pages", 2)),
                   youtube_discovery_topics=tuple(yt.get("discovery_topics", [])),
                   telegram_bot_enabled=bool(tg.get("enabled", False)),
                   telegram_bot_token_env=tg.get("token_env", "INTEL_TG_BOT_TOKEN"))


def connector_name(src: sqlite3.Row) -> str | None:
    """Коннектор источника: явно из каталога или по площадке. None — только ручной импорт."""
    if src["connector"]:
        return None if src["connector"] == "manual" else src["connector"]
    p = src["platform"]
    if p == "youtube":
        return "youtube"
    if p == "rss":
        return "rss"
    if p in ("site", "substack", "podcast"):
        return "rss" if src["feed_url"] else "site"
    if p == "edgar":
        return "edgar"                            # Dxxx: API data.sec.gov (Atom /cgi-bin запрещён robots.txt SEC)
    return None                                   # telegram без бота, x, edgar без ленты, книги — вручную


def source_network(platform: str, feed_url: str | None, locator: str | None = None) -> str:
    """Площадка для показа и фильтра в ATLAS. Bluesky и Mastodon опрашиваются через собственные RSS-ленты площадок
    (платформа `rss`), поэтому сеть определяется по адресу ленты."""
    url = feed_url or locator or ""
    host = url.split("://", 1)[-1].split("/", 1)[0].lower() if url.startswith("https://") else ""
    path = url.split("://", 1)[-1][len(host):] if host else ""
    if host == "finnhub.io":
        return "finnhub"
    if host == "bsky.app" and path.startswith("/profile/"):
        return "bluesky"
    if platform == "rss" and path.startswith("/@") and path.endswith(".rss"):
        return "mastodon"
    if platform in ("rss", "site", "substack") and host.endswith(".substack.com"):
        return "substack"
    return {"rss": "blog", "site": "blog"}.get(platform, platform)


def connectors(cfg: FetchConfig) -> dict[str, Connector]:
    return {"rss": RssConnector(), "site": SiteConnector(),
            "youtube": youtube.YouTubeConnector(youtube.api_key(cfg.youtube_api_key_env), cfg.youtube_daily_quota,
                                                cfg.youtube_max_pages),
            "finnhub": FinnhubNewsConnector(finnhub_key()), "edgar": EdgarConnector()}


def interval_s(src: sqlite3.Row, conn: Connector | None) -> int:
    base = src["fetch_interval_s"] or (conn.default_interval_s if conn else 86400)
    return max(MIN_INTERVAL_S, int(base))


def next_check(status: str, failures: int, interval: int, now: datetime, retry_after: int | None) -> datetime:
    if status in OK_STATES:
        return now + timedelta(seconds=interval)
    if status == "rate_limited":
        return now + timedelta(seconds=max(retry_after or 3600, MIN_INTERVAL_S))
    if status in LONG_PAUSE:
        return now + timedelta(days=7)
    if status == "config":                        # отказ до сети: повтор дёшев, исправленная настройка подхватится
        return now + timedelta(hours=1)
    if status == "permission":
        return now + timedelta(days=1)
    return now + timedelta(seconds=min(86400, MIN_INTERVAL_S * 2 ** max(0, failures - 1)))


def poll_target(src: sqlite3.Row) -> str:
    """Отпечаток того, что и как опрашивается. Изменился (новый адрес в каталоге, коннектор, ревизия разбора) —
    прежние пауза и ETag к источнику больше не относятся."""
    raw = json.dumps([connector_name(src), src["feed_url"], src["locator"], src["external_ref"], FETCH_REV])
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _target_changed(con: sqlite3.Connection, src: sqlite3.Row) -> bool:
    r = con.execute("SELECT value FROM settings WHERE key = ?", (f"{TARGET_KEY}{src['id']}",)).fetchone()
    return r is None or r[0] != poll_target(src)


def due_sources(con: sqlite3.Connection, now: datetime, cfg: FetchConfig, only: str | None = None) -> list[sqlite3.Row]:
    conns = connectors(cfg)
    rows = con.execute(
        "SELECT s.*, h.next_check_at FROM sources s LEFT JOIN source_health h ON h.source_id = s.id "
        "WHERE s.status = 'active' AND (? IS NULL OR s.key = ?) ORDER BY s.priority DESC, h.next_check_at, s.id",
        (only, only)).fetchall()
    out = []
    for r in rows:
        name = connector_name(r)
        if name not in conns:
            continue
        if only is None and r["next_check_at"] and parse_iso(r["next_check_at"]) > now \
                and not _target_changed(con, r):
            continue
        out.append(r)
    return out


def _health(con: sqlite3.Connection, source_id: int) -> sqlite3.Row | None:
    return con.execute("SELECT * FROM source_health WHERE source_id = ?", (source_id,)).fetchone()


def _record(con: sqlite3.Connection, src: sqlite3.Row, now: datetime, status: str, interval: int, *,
            error: str | None = None, http_status: int | None = None, retry_after: int | None = None,
            poll: Poll | None = None, counts: tuple[int, int, int] = (0, 0, 0), duration_ms: int = 0,
            nbytes: int = 0) -> dict:
    h = _health(con, src["id"])
    if h is not None and _target_changed(con, src):
        # прежние ETag/Last-Modified относятся к старой цели: стираются и при неудаче, иначе следующий опрос получил бы
        # 304 на старый ETag (ревью Dxxx)
        con.execute("UPDATE source_health SET etag = NULL, last_modified = NULL WHERE source_id = ?", (src["id"],))
    con.execute("INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, 'engine') "
                "ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                (f"{TARGET_KEY}{src['id']}", poll_target(src), iso(now)))
    failures = 0 if status in OK_STATES else (h["failures"] if h else 0) + 1
    nxt = next_check(status, failures, interval, now, retry_after)
    ok = status in OK_STATES
    newest = con.execute("SELECT MAX(published_at) FROM publications WHERE source_id = ?", (src["id"],)).fetchone()[0]
    con.execute(
        "INSERT INTO source_health (source_id, last_checked_at, last_ok_at, last_status, last_error, failures, "
        "unavailable_since, next_check_at, etag, last_modified, newest_published_at, items_last, new_last, changed_last) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (source_id) DO UPDATE SET "
        "last_checked_at = excluded.last_checked_at, last_ok_at = COALESCE(excluded.last_ok_at, last_ok_at), "
        "last_status = excluded.last_status, last_error = excluded.last_error, failures = excluded.failures, "
        "unavailable_since = CASE WHEN excluded.last_status IN ('ok','not_modified') THEN NULL "
        "ELSE COALESCE(unavailable_since, excluded.unavailable_since) END, next_check_at = excluded.next_check_at, "
        "etag = COALESCE(excluded.etag, etag), last_modified = COALESCE(excluded.last_modified, last_modified), "
        "newest_published_at = excluded.newest_published_at, items_last = excluded.items_last, "
        "new_last = excluded.new_last, changed_last = excluded.changed_last",
        (src["id"], iso(now), iso(now) if ok else None, status, redact(error)[:300] if error else None, failures,
         None if ok else iso(now), iso(nxt), poll.etag if poll and ok else None,
         poll.last_modified if poll and ok else None, newest, *counts))
    con.execute("INSERT INTO fetch_log (source_id, started_at, duration_ms, status, http_status, items, new, changed, "
                "bytes, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (src["id"], iso(now), duration_ms, status, http_status, *counts, nbytes,
                 redact(error)[:300] if error else None))
    # переход состояния — для уведомления владельца (ATLAS, категория intel_status): первый сбой и восстановление
    was_ok = h is None or (h["failures"] or 0) == 0
    transition = "down" if (not ok and was_ok and status != "config") else ("up" if ok and h and (h["failures"] or 0) > 0
                                                                           else None)
    return {"source": src["key"], "status": status, "items": counts[0], "new": counts[1], "changed": counts[2],
            "next_check_at": iso(nxt), "error": redact(error)[:300] if error else None, "transition": transition}


def status_events(results: list[dict], now: datetime) -> list[dict]:
    """События для ATLAS о первом сбое и восстановлении источников (без адресов с ключами)."""
    out = []
    for r in results:
        if r.get("transition") == "down":
            out.append({"at": iso(now), "type": "intel_status",
                        "text": f"источник {r['source']} {STATUS_RU.get(r['status'], r['status'])}"})
        elif r.get("transition") == "up":
            out.append({"at": iso(now), "type": "intel_status", "text": f"источник {r['source']} снова доступен"})
    return out


def _store(con: sqlite3.Connection, src: sqlite3.Row, poll: Poll, now: datetime) -> tuple[int, int, int]:
    new = changed = 0
    for it in poll.items:
        published = it.published_at or iso(now)
        meta = dict(it.meta)
        if it.published_at is None:
            meta["date_unknown"] = True
        live = it.published_at is not None and now - parse_iso(it.published_at) <= LIVE_WINDOW
        res = upsert_publication(con, src, external_id=it.external_id[:500], published_at=published, text=it.text,
                                 captured_at=iso(now), capture_mode="live" if live else "retro",
                                 edited_at=it.edited_at, url=it.url, title=(it.title or "")[:500] or None)
        old = con.execute("SELECT meta FROM publications WHERE id = ?", (res.publication_id,)).fetchone()[0]
        merged = {**(json.loads(old) if old else {}), **{k: v for k, v in meta.items() if v is not None}}
        if "api_fetched_at" in meta:
            merged.pop("purged_at", None)
        con.execute("UPDATE publications SET media_kind = ?, meta = ?, title = COALESCE(?, title) WHERE id = ?",
                    (it.media_kind, json.dumps(merged, ensure_ascii=False), (it.title or "")[:500] or None,
                     res.publication_id))
        new += res.state == "new"
        changed += res.state == "changed"
    return len(poll.items), new, changed


def process_source(con: sqlite3.Connection, src: sqlite3.Row, conn: Connector, fetcher: Fetcher, now: datetime,
                   limits: Limits, monotonic: Callable[[], float] = time.monotonic) -> dict:
    interval = interval_s(src, conn)
    t0 = monotonic()
    try:
        require_import_allowed(src)
    except PermissionDenied as e:
        why = str(e)
        return _tx(con, lambda: _record(con, src, now, "permission", interval, error=why))
    h = _health(con, src["id"])
    if h is not None and _target_changed(con, src):
        h = None                                  # новый адрес или разбор: условный запрос по старому ETag неверен
    cursor = json.loads(src["cursor"]) if src["cursor"] else {}
    ctx = PollCtx(con, now, cursor, h["etag"] if h else None, h["last_modified"] if h else None, limits)
    try:
        poll = conn.poll(src, fetcher, ctx)
    except ConfigProblem as e:
        why = str(e)
        return _tx(con, lambda: _record(con, src, now, "config", interval, error=why))
    except NetError as e:
        if e.kind == "disabled":
            raise
        err = e
        return _tx(con, lambda: _record(con, src, now, err.kind if err.kind in STATUS_RU else "error", interval,
                                        error=str(err), http_status=err.http_status, retry_after=err.retry_after_s,
                                        duration_ms=int((monotonic() - t0) * 1000)))
    except ParseError as e:
        why = f"разбор: {e}"
        return _tx(con, lambda: _record(con, src, now, "error", interval, error=why,
                                        duration_ms=int((monotonic() - t0) * 1000)))
    except Exception as e:  # noqa: BLE001 — сбой коннектора на одном источнике не должен ронять весь запуск
        why = redact(f"сбой коннектора: {type(e).__name__}: {e}")[:300]
        return _tx(con, lambda: _record(con, src, now, "error", interval, error=why,
                                        duration_ms=int((monotonic() - t0) * 1000)))

    def write() -> dict:
        counts = (0, 0, 0) if poll.not_modified else _store(con, src, poll, now)
        if poll.cursor is not None or poll.note:
            cur = {**(poll.cursor if poll.cursor is not None else cursor), "note": poll.note,
                   "more": poll.more or None}
            con.execute("UPDATE sources SET cursor = ? WHERE id = ?",
                        (json.dumps({k: v for k, v in cur.items() if v is not None}, ensure_ascii=False), src["id"]))
        status = "not_modified" if poll.not_modified else "ok"
        return _record(con, src, now, status, MIN_INTERVAL_S if poll.more else interval, http_status=poll.http_status,
                       poll=poll, counts=counts, duration_ms=int((monotonic() - t0) * 1000))
    return _tx(con, write)


def _tx(con: sqlite3.Connection, fn: Callable[[], dict]) -> dict:
    con.execute("BEGIN IMMEDIATE")
    try:
        out = fn()
        con.execute("COMMIT")
        return out
    except BaseException:
        con.execute("ROLLBACK")
        raise


def _telegram(con: sqlite3.Connection, fetcher: Fetcher, cfg: FetchConfig, now: datetime) -> dict | None:
    srcs = con.execute("SELECT * FROM sources WHERE platform = 'telegram' AND connector = 'telegram_bot' "
                       "AND status = 'active'").fetchall()
    if not srcs:
        return None
    token = telegram_bot.bot_token(cfg.telegram_bot_token_env) if cfg.telegram_bot_enabled else None
    if token is None:
        why = ("бот исследователя выключен в конфигурации" if not cfg.telegram_bot_enabled
               else "нет токена бота исследователя в окружении")
        for s in srcs:
            _tx(con, lambda s=s: _record(con, s, now, "config", 86400, error=why))
        return {"telegram_bot": why}
    try:
        rep = telegram_bot.poll_updates(con, fetcher, token)
    except NetError as e:
        if e.kind == "disabled":
            raise
        err = e
        for s in srcs:
            _tx(con, lambda s=s: _record(con, s, now, err.kind if err.kind in STATUS_RU else "error", 3600,
                                         error=str(err), http_status=err.http_status, retry_after=err.retry_after_s))
        return {"telegram_bot": f"ошибка: {err.kind}"}
    except Exception as e:  # noqa: BLE001 — неожиданный ответ Bot API: записать ошибку, остальные источники опросить
        why = redact(f"сбой обработки обновлений: {type(e).__name__}")
        for s in srcs:
            _tx(con, lambda s=s: _record(con, s, now, "error", 3600, error=why))
        return {"telegram_bot": "ошибка: error"}
    for s in srcs:
        st = rep.per_source.get(int(s["id"]), {"items": 0, "new": 0, "changed": 0})
        status = "permission"
        err = None
        try:
            require_import_allowed(s)
            status = "ok"
        except PermissionDenied as e:
            err = str(e)
        _tx(con, lambda s=s, st=st, status=status, err=err: _record(
            con, s, now, status, interval_s(s, None) if s["fetch_interval_s"] else 3600, error=err,
            counts=(st["items"], st["new"], st["changed"])))
    return {"telegram_bot": {"updates": rep.updates, "new": rep.stored_new, "changed": rep.stored_changed,
                             "ignored": rep.ignored}}


def run(con: sqlite3.Connection, fetcher: Fetcher, cfg: FetchConfig, now: datetime, *, only: str | None = None,
        monotonic: Callable[[], float] = time.monotonic, stop: Callable[[], bool] | None = None) -> dict:
    """Опросить источники, у которых подошло время (или один `only`). → отчёт для CLI.
    `stop()` (срок цикла или предел диска, Dxxx) проверяется перед каждым источником: начатый доводится."""
    t0 = monotonic()
    out: dict = {"sources": [], "skipped_by_limit": 0, "youtube_api_purged": purge(con, now)}
    if stop is not None and stop():
        out["stopped"] = True
        out["checked"] = out["ok"] = 0
        return out
    if only is None:
        tg = _telegram(con, fetcher, cfg, now)
        if tg:
            out.update(tg)
    conns = connectors(cfg)
    due = due_sources(con, now, cfg, only)
    for i, src in enumerate(due):
        if i >= cfg.max_sources_per_run or monotonic() - t0 > cfg.max_run_s:
            out["skipped_by_limit"] = len(due) - i
            break
        if stop is not None and stop():
            out["stopped"] = True
            out["skipped_by_limit"] = len(due) - i
            break
        out["sources"].append(process_source(con, src, conns[connector_name(src)], fetcher, now, cfg.limits,
                                             monotonic))
    out["checked"] = len(out["sources"])
    out["ok"] = sum(r["status"] in OK_STATES for r in out["sources"])
    return out


def purge(con: sqlite3.Connection, now: datetime) -> int:
    """Правило YouTube API о 30 днях — выполняется при каждом запуске, даже когда сеть выключена."""
    return _tx(con, lambda: {"n": youtube.purge_expired_api_data(con, now)})["n"]


def discover(con: sqlite3.Connection, fetcher: Fetcher, cfg: FetchConfig, now: datetime) -> dict:
    key = youtube.api_key(cfg.youtube_api_key_env)
    if not key:
        return {"discover": "нужен ключ YouTube Data API (бесплатная квота, заводит владелец) — поиск не выполнялся"}
    if not cfg.youtube_discovery_topics:
        return {"discover": "в конфигурации нет тем поиска (network.youtube.discovery_topics)"}
    api = youtube.YouTubeApi(con, fetcher, key, cfg.youtube_daily_quota, now)
    found: list[dict] = []
    for topic in cfg.youtube_discovery_topics:
        # Запрос — вне транзакции: учёт квоты фиксируется сразу и не откатывается при сбое следующей темы.
        try:
            items = youtube.search_channels(api, topic)
        except NetError as e:
            if e.kind == "disabled":
                raise
            return {"discover": found, "error": f"{e.kind}: {e}"}
        found += _tx(con, lambda t=topic, it=items: {"f": youtube.save_candidates(con, t, it)})["f"]
    return {"discover": found}


def summary(con: sqlite3.Connection, now: datetime) -> dict:
    """Сводка получения для витрин: по источникам и в целом."""
    conns = connectors(FetchConfig())
    per: dict[int, dict] = {}
    for r in con.execute(
            "SELECT s.id, s.key, s.status, s.access, s.platform, s.connector, s.feed_url, s.fetch_interval_s, s.cursor, "
            "h.*, (SELECT COUNT(*) FROM publications p WHERE p.source_id = s.id) AS n_pub, "
            "(SELECT COUNT(*) FROM tasks t WHERE t.kind = 'analyze_publication' AND t.state IN ('done','skipped') AND "
            " CAST(substr(t.ref, 1, instr(t.ref, ':') - 1) AS INTEGER) IN (SELECT id FROM publications WHERE source_id "
            " = s.id)) AS n_done, "
            "(SELECT COUNT(*) FROM tasks t WHERE t.kind = 'analyze_publication' AND t.state IN ('pending','leased') AND "
            " CAST(substr(t.ref, 1, instr(t.ref, ':') - 1) AS INTEGER) IN (SELECT id FROM publications WHERE source_id "
            " = s.id)) AS n_wait FROM sources s LEFT JOIN source_health h ON h.source_id = s.id"):
        name = connector_name(r)
        conn = conns.get(name or "")
        interval = interval_s(r, conn) if conn or name in ("telegram_bot", "telegram_user") else None
        stale = None
        if r["last_checked_at"] and interval:
            last_ok = parse_iso(r["last_ok_at"]) if r["last_ok_at"] else None
            stale = last_ok is None or now - last_ok > timedelta(seconds=3 * interval)
        private = r["access"] != "public"
        err = r["last_error"]
        if err and private:
            err = STATUS_RU.get(r["last_status"] or "", "ошибка")           # закрытый источник — только вид ошибки
        cur = json.loads(r["cursor"]) if r["cursor"] else {}
        per[r["id"]] = {
            "connector": name or "manual", "interval_s": interval, "last_checked_at": r["last_checked_at"],
            "last_ok_at": r["last_ok_at"], "status": r["last_status"],
            "status_ru": STATUS_RU.get(r["last_status"] or "", None), "error": err, "failures": r["failures"] or 0,
            "unavailable_since": r["unavailable_since"], "next_check_at": r["next_check_at"] if r["status"] == "active"
            else None, "stale": stale, "items_total": r["n_pub"], "analyzed": r["n_done"], "pending_analysis": r["n_wait"],
            "new_last": r["new_last"] or 0, "changed_last": r["changed_last"] or 0,
            "newest_published_at": r["newest_published_at"], "note": None if private else cur.get("note"),
            "backfill_more": bool(cur.get("more")), "active": r["status"] == "active"}
    polled = [v for v in per.values() if v["connector"] != "manual" and v["active"]]
    bad = [v for v in polled if v["status"] and v["status"] not in OK_STATES]
    nxt = sorted(v["next_check_at"] for v in polled if v["next_check_at"])
    return {"per_source": per, "polled": len(polled), "checked": sum(1 for v in polled if v["last_checked_at"]),
            "ok": sum(1 for v in polled if v["status"] in OK_STATES), "unavailable": len(bad),
            "stale": sum(1 for v in polled if v["stale"]), "next_check_at": nxt[0] if nxt else None,
            "last_checked_at": max((v["last_checked_at"] for v in polled if v["last_checked_at"]), default=None)}
