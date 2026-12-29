"""SEC EDGAR: отчёты 13F фондов через официальный API `data.sec.gov` (Dxxx).

Лента Atom `www.sec.gov/cgi-bin/browse-edgar` запрещена robots.txt SEC (`/cgi-bin`) — не используется. Для программ
SEC публикует `https://data.sec.gov/submissions/CIK##########.json` (developer resources, Fair Access): JSON с
последними подачами организации. Берутся только формы 13F-HR и 13F-HR/A; ссылка ведёт на документ в архиве EDGAR
(для владельца, коннектор её не запрашивает). Контакт в User-Agent обязателен — его подставляет `net` для хостов SEC.
"""
from __future__ import annotations

import json
import re
import sqlite3

from aitrader.intel.connectors.base import ConfigProblem, Item, Poll, PollCtx
from aitrader.intel.connectors.parse import ParseError, parse_date
from aitrader.intel.net import Fetcher

HOST = "data.sec.gov"
FORMS = frozenset({"13F-HR", "13F-HR/A"})
CIK_RE = re.compile(r"CIK[ 0]*(\d{1,10})\b")
ACC_RE = re.compile(r"\d{10}-\d{2}-\d{6}")
DOC_RE = re.compile(r"[A-Za-z0-9._-]{1,200}")
MAX_JSON = 5 * 1024 * 1024        # = network.http.max_bytes; filings.recent (≤ 1000 подач) у фондов 13F < 1 МиБ


def cik_of(src: sqlite3.Row) -> int:
    for v in (src["external_ref"], src["locator"], src["feed_url"]):
        m = CIK_RE.search(str(v or "")) or re.fullmatch(r"\d{1,10}", str(v or ""))
        if m:
            return int(m.group(1) if m.re is CIK_RE else m.group(0))
    raise ConfigProblem("у источника EDGAR нет CIK (locator «CIK 123456» или external_ref)")


def submissions_url(cik: int) -> str:
    return f"https://{HOST}/submissions/CIK{cik:010d}.json"


class EdgarConnector:
    name = "edgar"
    default_interval_s = 24 * 3600

    def poll(self, src: sqlite3.Row, fetcher: Fetcher, ctx: PollCtx) -> Poll:
        cik = cik_of(src)
        r = fetcher.get(submissions_url(cik), accept="application/json", max_bytes=MAX_JSON,
                        etag=ctx.etag, last_modified=ctx.last_modified, allowed_hosts=frozenset({HOST}))
        if r.not_modified:
            return Poll(not_modified=True, http_status=304, etag=ctx.etag, last_modified=ctx.last_modified)
        try:
            data = json.loads(r.body)
            recent = data["filings"]["recent"]
            cols = {k: recent[k] for k in ("accessionNumber", "form", "filingDate", "reportDate",
                                           "acceptanceDateTime", "primaryDocument")}
        except (ValueError, UnicodeDecodeError, KeyError, TypeError) as e:
            raise ParseError("EDGAR: ответ submissions не в ожидаемом формате") from e
        if not all(isinstance(v, list) for v in cols.values()) or len({len(v) for v in cols.values()}) != 1:
            raise ParseError("EDGAR: столбцы submissions разной длины")
        name = str(data.get("name") or "")[:200]
        items: list[Item] = []
        for acc, form, filed, period, accepted, doc in zip(*cols.values(), strict=True):
            if form not in FORMS or not isinstance(acc, str) or not ACC_RE.fullmatch(acc):
                continue
            url = None
            if isinstance(doc, str) and DOC_RE.fullmatch(doc):
                url = f"https://www.sec.gov/Archives/edgar/data/{cik}/{acc.replace('-', '')}/{doc}"
            title = f"{form}: {name} — отчётный период {period or '—'}"
            text = f"{title}\nПодан в SEC {filed or '—'}. Номер подачи {acc}."
            items.append(Item(acc, text, parse_date(accepted if isinstance(accepted, str) else None), title, url,
                              media_kind="report", meta={"origin": "edgar", "form": form, "cik": cik,
                                                         "period": period or None, "filed": filed or None}))
        items = items[: ctx.limits.max_items]
        return Poll(items, etag=r.headers.get("etag"), last_modified=r.headers.get("last-modified"), http_status=200,
                    cursor={"name": name, "cik": cik})
