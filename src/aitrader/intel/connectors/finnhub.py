"""Finnhub: лента новостей рынка (бесплатный тариф, Dxxx).

Только `GET /api/v1/news?category=…` — заголовки и аннотации сторонних изданий со ссылкой на оригинал. Ключ уходит в
заголовке `X-Finnhub-Token` и только хосту finnhub.io (Fetcher отбрасывает его при перенаправлении на другой хост).
Условия Finnhub не запрещают хранение; запрещена передача третьим лицам — материалы видит только владелец в ATLAS,
во внешний ИИ они не идут (`ai_allowed = 0`). Экономический календарь Finnhub — только платно, не используется.
"""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import UTC, datetime

from aitrader.intel import credentials
from aitrader.intel.connectors.base import ConfigProblem, Item, Poll, PollCtx, clip
from aitrader.intel.connectors.parse import ParseError
from aitrader.intel.net import Fetcher
from aitrader.intel.store import iso

HOST = "finnhub.io"
API = f"https://{HOST}/api/v1/news"
KEY_ENV = "INTEL_FINNHUB_API_KEY"
CATEGORIES = frozenset({"general", "forex", "crypto", "merger"})
LOCATOR_RE = re.compile(r"^https://finnhub\.io/api/v1/news\?category=([a-z]+)$")
MAX_JSON = 2 * 1024 * 1024


def api_key(env_name: str = KEY_ENV) -> str | None:
    v = credentials.get(env_name)
    return v if re.fullmatch(r"[A-Za-z0-9]{16,64}", v or "") else None


def category_of(src: sqlite3.Row) -> str:
    m = LOCATOR_RE.match(src["feed_url"] or src["locator"] or "")
    if not m or m.group(1) not in CATEGORIES:
        raise ConfigProblem(f"адрес источника Finnhub: {API}?category=<{'|'.join(sorted(CATEGORIES))}>")
    return m.group(1)


class FinnhubNewsConnector:
    name = "finnhub"
    default_interval_s = 3600

    def __init__(self, key: str | None) -> None:
        self.key = key

    def poll(self, src: sqlite3.Row, fetcher: Fetcher, ctx: PollCtx) -> Poll:
        cat = category_of(src)
        if not self.key:
            raise ConfigProblem("нужен ключ Finnhub (researcher-keys.sh finnhub)")
        min_id = int(ctx.cursor.get("max_id") or 0)
        url = f"{API}?category={cat}" + (f"&minId={min_id}" if min_id else "")
        r = fetcher.get(url, accept="application/json", max_bytes=MAX_JSON, allowed_hosts=frozenset({HOST}),
                        respect_robots=False, auth_headers={"X-Finnhub-Token": self.key})
        try:
            data = json.loads(r.body)
        except (ValueError, UnicodeDecodeError) as e:
            raise ParseError("Finnhub: ответ не JSON") from e
        if not isinstance(data, list):
            raise ParseError("Finnhub: ожидался список новостей")
        items: list[Item] = []
        for n in data:
            if not isinstance(n, dict):
                continue
            nid, ts = n.get("id"), n.get("datetime")
            if not isinstance(nid, int) or isinstance(nid, bool) or nid <= min_id:
                continue
            head = str(n.get("headline") or "").strip()
            summary = str(n.get("summary") or "").strip()
            text, cut = clip("\n\n".join(x for x in (head, summary) if x), ctx.limits.max_text_chars)
            if not text.strip():
                continue
            published = iso(datetime.fromtimestamp(ts, UTC)) if isinstance(ts, int) and ts > 0 else None
            link = n.get("url") if isinstance(n.get("url"), str) and n["url"].startswith("https://") else None
            meta = {"origin": "finnhub", "category": cat, "publisher": str(n.get("source") or "")[:100]}
            if cut:
                meta["truncated"] = True
            items.append(Item(str(nid), text, published, head[:500] or None, link, media_kind="news", meta=meta))
        # сначала старые: при обрезке по max_items курсор не перескочит непрочитанные
        items = sorted(items, key=lambda i: int(i.external_id))[: ctx.limits.max_items]
        top = max([min_id, *(int(i.external_id) for i in items)])
        return Poll(items, cursor={**ctx.cursor, "max_id": top}, http_status=200)
