"""RSS/Atom и страницы сайтов (Э4, Dxxx): официальные сайты, интервью, публикации, отчёты фондов, новости и макро.

- Запросы только к хосту источника (белый список из `feed_url`/`locator`), с robots.txt и условными заголовками.
- Пейволлы, капчи и входы не обходятся: 401/403/451 — состояние «доступ закрыт», опрос откладывается.
- Страница без даты получает время первого получения (`meta.date_unknown`) — для проверки прогнозов такая
  публикация не годится как «живая» фиксация, и это видно в данных.
"""
from __future__ import annotations

import sqlite3

from aitrader.intel.connectors.base import (
    ConfigProblem,
    Item,
    Poll,
    PollCtx,
    clip,
    host_of,
)
from aitrader.intel.connectors.parse import (
    captions_to_text,
    html_to_text,
    parse_captions,
    parse_feed,
    parse_page,
)
from aitrader.intel.net import Fetcher

# */* с низким весом: часть официальных статистических сайтов отвечает 406 на Accept без него (проверено 29.12.2026)
FEED_ACCEPT = "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.8, */*;q=0.1"


def _target(src: sqlite3.Row) -> str:
    url = src["feed_url"] or src["locator"]
    if not url or not url.startswith("https://"):
        raise ConfigProblem("у источника нет адреса https:// для опроса (feed_url или locator)")
    return url


def _hosts(src: sqlite3.Row) -> frozenset[str]:
    return frozenset(host_of(u) for u in (src["feed_url"], src["locator"]) if u and u.startswith("https://"))


class RssConnector:
    name = "rss"
    default_interval_s = 6 * 3600

    def poll(self, src: sqlite3.Row, fetcher: Fetcher, ctx: PollCtx) -> Poll:
        url = _target(src)
        r = fetcher.get(url, accept=FEED_ACCEPT, max_bytes=ctx.limits.feed_max_bytes, etag=ctx.etag,
                        last_modified=ctx.last_modified, allowed_hosts=_hosts(src))
        if r.not_modified:
            return Poll(not_modified=True, http_status=304, etag=ctx.etag, last_modified=ctx.last_modified)
        feed = parse_feed(r.body)
        items = []
        for fi in feed.items[: ctx.limits.max_items]:
            body = html_to_text(fi.html)
            text, cut = clip("\n\n".join(x for x in (fi.title, body) if x), ctx.limits.max_text_chars)
            if not text.strip():
                continue
            meta = {"origin": "feed"}
            if cut:
                meta["truncated"] = True
            items.append(Item(fi.id, text, fi.published or fi.updated, fi.title, fi.url,
                              edited_at=fi.updated if fi.updated and fi.updated != fi.published else None,
                              media_kind=src["category"] or "article", meta=meta))
        return Poll(items, etag=r.headers.get("etag"), last_modified=r.headers.get("last-modified"), http_status=200,
                    cursor={"feed_title": (feed.title or "")[:200], "seen": len(feed.items)})


class SiteConnector:
    """Одна страница источника (официальный сайт, страница интервью или отчётов) либо расшифровка, которую автор
    сам опубликовал (WebVTT/SRT). Изменения страницы сохраняются версиями."""
    name = "site"
    default_interval_s = 24 * 3600

    def poll(self, src: sqlite3.Row, fetcher: Fetcher, ctx: PollCtx) -> Poll:
        url = _target(src)
        r = fetcher.get(url, accept="text/html, application/xhtml+xml, text/vtt;q=0.9, text/plain;q=0.8",
                        max_bytes=ctx.limits.page_max_bytes, etag=ctx.etag, last_modified=ctx.last_modified,
                        allowed_hosts=_hosts(src))
        if r.not_modified:
            return Poll(not_modified=True, http_status=304, etag=ctx.etag, last_modified=ctx.last_modified)
        meta: dict = {"origin": "page"}
        if r.content_type in ("text/vtt", "application/x-subrip") or url.lower().endswith((".vtt", ".srt")):
            text = captions_to_text(parse_captions(r.text()))
            item = Item(url, text, None, src["title"], url, media_kind="transcript",
                        meta={"origin": "author_transcript", "date_unknown": True})
            text, cut = clip(item.text, ctx.limits.max_text_chars)
            item.text = text
            item.meta["truncated"] = cut or None
            return Poll([item], etag=r.headers.get("etag"), last_modified=r.headers.get("last-modified"),
                        http_status=200)
        page = parse_page(r.text())
        text, cut = clip("\n\n".join(x for x in (page.title, page.text) if x), ctx.limits.max_text_chars)
        if cut:
            meta["truncated"] = True
        if not page.published:
            meta["date_unknown"] = True
        note = None
        if page.feeds and not src["feed_url"]:
            feed = page.feeds[0] if page.feeds[0].startswith("https://") else None
            note = f"у сайта есть лента: {feed[:200]}" if feed else "у сайта есть лента RSS/Atom"
        ext = page.canonical if page.canonical and page.canonical.startswith("https://") and \
            host_of(page.canonical) in _hosts(src) else url
        return Poll([Item(ext, text, page.published, page.title, ext, edited_at=page.modified,
                          media_kind=src["category"] or "article", meta=meta)],
                    etag=r.headers.get("etag"), last_modified=r.headers.get("last-modified"), http_status=200,
                    note=note)
