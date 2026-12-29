"""Коннектор новостей Finnhub (Dxxx). Сети нет: площадка подменена, все новости — СИНТЕТИКА."""
from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from aitrader.intel import fetch
from aitrader.intel.connectors import finnhub
from aitrader.intel.connectors.base import ConfigProblem, Limits, PollCtx
from aitrader.intel.connectors.parse import ParseError
from aitrader.intel.net import Response

URL = "https://finnhub.io/api/v1/news?category=crypto"
KEY = "synthetic" + "0" * 12   # не ключ: синтетика (литерал похожего вида gitleaks считал ключом)


def _news(*ids):
    return [{"id": i, "datetime": 1798531200 + i, "headline": f"SYNTHETIC headline {i}", "summary": "SYNTHETIC summary",
             "url": f"https://news.example.org/{i}", "source": "Example Wire", "category": "crypto"} for i in ids]


class Fetcher:
    def __init__(self, body):
        self.body, self.calls = body, []

    def get(self, url, **kw):
        self.calls.append((url, kw))
        return Response(url, 200, {"content-type": "application/json"},
                        self.body if isinstance(self.body, bytes) else json.dumps(self.body).encode())


def _ctx(cursor=None, max_items=100):
    return PollCtx(None, datetime(2026, 12, 29, tzinfo=UTC), cursor or {}, None, None, Limits(max_items=max_items))


SRC = {"feed_url": URL, "locator": URL}


def test_poll_parses_news_and_sends_key_only_in_header():
    f = Fetcher([*_news(7, 5), {"id": "bad"}, {"id": True}, "junk", {"id": 9, "headline": "", "summary": ""}])
    p = finnhub.FinnhubNewsConnector(KEY).poll(SRC, f, _ctx())
    assert [i.external_id for i in p.items] == ["5", "7"]          # старые первыми, мусор и пустые отброшены
    it = p.items[0]
    assert it.title == "SYNTHETIC headline 5" and it.url == "https://news.example.org/5" and it.media_kind == "news"
    assert it.published_at == "2026-12-29T08:00:05+00:00" and it.meta["publisher"] == "Example Wire"
    assert p.cursor == {"max_id": 7}
    url, kw = f.calls[0]
    assert url == URL and KEY not in url
    assert kw["auth_headers"] == {"X-Finnhub-Token": KEY} and kw["allowed_hosts"] == frozenset({"finnhub.io"})
    assert kw["respect_robots"] is False


def test_poll_uses_min_id_cursor_and_skips_seen():
    f = Fetcher(_news(7, 8))
    p = finnhub.FinnhubNewsConnector(KEY).poll(SRC, f, _ctx({"max_id": 7}))
    assert f.calls[0][0] == URL + "&minId=7"
    assert [i.external_id for i in p.items] == ["8"] and p.cursor["max_id"] == 8


def test_truncation_does_not_skip_unread():
    p = finnhub.FinnhubNewsConnector(KEY).poll(SRC, Fetcher(_news(3, 1, 2)), _ctx(max_items=2))
    assert [i.external_id for i in p.items] == ["1", "2"] and p.cursor["max_id"] == 2


def test_config_problems_and_bad_payload():
    with pytest.raises(ConfigProblem):
        finnhub.FinnhubNewsConnector(None).poll(SRC, Fetcher([]), _ctx())
    bad = {"feed_url": "https://finnhub.io/api/v1/calendar/economic", "locator": None}
    with pytest.raises(ConfigProblem):
        finnhub.FinnhubNewsConnector(KEY).poll(bad, Fetcher([]), _ctx())
    with pytest.raises(ParseError):
        finnhub.FinnhubNewsConnector(KEY).poll(SRC, Fetcher(b"<html>"), _ctx())
    with pytest.raises(ParseError):
        finnhub.FinnhubNewsConnector(KEY).poll(SRC, Fetcher({"error": "x"}), _ctx())


def test_api_key_validation(monkeypatch):
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    monkeypatch.setenv(finnhub.KEY_ENV, KEY)
    assert finnhub.api_key() == KEY
    monkeypatch.setenv(finnhub.KEY_ENV, "bad key\nX")
    assert finnhub.api_key() is None


def test_registered_and_shown_as_finnhub():
    assert isinstance(fetch.connectors(fetch.FetchConfig())["finnhub"], finnhub.FinnhubNewsConnector)
    assert fetch.source_network("other", URL) == "finnhub"
