"""Коннектор EDGAR через data.sec.gov (Dxxx). Сети нет: ответы SEC подменены, все данные — СИНТЕТИКА."""
from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from aitrader.intel import fetch
from aitrader.intel.connectors import edgar
from aitrader.intel.connectors.base import ConfigProblem, Limits, PollCtx
from aitrader.intel.connectors.parse import ParseError
from aitrader.intel.net import Response

SUB = {"cik": "9990001", "name": "SYNTHETIC FUND LP", "filings": {"recent": {
    "accessionNumber": ["0009990001-26-000012", "0009990001-26-000011", "0009990001-26-000010", "bad"],
    "form": ["4", "13F-HR", "13F-HR/A", "13F-HR"],
    "filingDate": ["2026-12-01", "2026-11-14", "2026-08-20", "2026-05-15"],
    "reportDate": ["", "2026-09-30", "2026-06-30", "2026-03-31"],
    "acceptanceDateTime": ["2026-12-01T10:00:00.000Z", "2026-11-14T16:05:23.000Z", "2026-08-20T09:00:00.000Z", ""],
    "primaryDocument": ["x.xml", "primary_doc.xml", "../evil", "a.xml"]}}}


class Fetcher:
    def __init__(self, body, status=200):
        self.body, self.status, self.calls = body, status, []

    def get(self, url, **kw):
        self.calls.append((url, kw))
        body = self.body if isinstance(self.body, bytes) else json.dumps(self.body).encode()
        return Response(url, self.status, {"content-type": "application/json", "etag": '"s1"'}, body)


def _ctx(etag=None):
    return PollCtx(None, datetime(2026, 12, 29, tzinfo=UTC), {}, etag, None, Limits())


SRC = {"locator": "CIK 9990001", "feed_url": "https://data.sec.gov/submissions/CIK0009990001.json", "external_ref": None}


def test_only_13f_filings_from_official_api():
    f = Fetcher(SUB)
    p = edgar.EdgarConnector().poll(SRC, f, _ctx())
    assert f.calls[0][0] == "https://data.sec.gov/submissions/CIK0009990001.json"
    assert f.calls[0][1]["allowed_hosts"] == frozenset({"data.sec.gov"})
    assert [i.external_id for i in p.items] == ["0009990001-26-000011", "0009990001-26-000010"]
    a, b = p.items
    assert a.published_at == "2026-11-14T16:05:23+00:00" and a.media_kind == "report"
    assert a.url == "https://www.sec.gov/Archives/edgar/data/9990001/000999000126000011/primary_doc.xml"
    assert "SYNTHETIC FUND LP" in a.title and "2026-09-30" in a.text and a.meta["form"] == "13F-HR"
    assert b.url is None                                   # подозрительное имя документа не превращается в ссылку
    assert p.etag == '"s1"' and p.cursor == {"name": "SYNTHETIC FUND LP", "cik": 9990001}


def test_not_modified_and_bad_payloads():
    p = edgar.EdgarConnector().poll(SRC, Fetcher(b"", status=304), _ctx('"s1"'))
    assert p.not_modified
    for body in (b"<html>", {"filings": {}}, {"filings": {"recent": {**SUB["filings"]["recent"], "form": ["4"]}}}):
        with pytest.raises(ParseError):
            edgar.EdgarConnector().poll(SRC, Fetcher(body), _ctx())


@pytest.mark.parametrize("src,cik", [
    ({"locator": "CIK 9990002", "feed_url": None, "external_ref": None}, 9990002),
    ({"locator": None, "feed_url": "https://data.sec.gov/submissions/CIK0009990003.json", "external_ref": None}, 9990003),
    ({"locator": None, "feed_url": None, "external_ref": "9990004"}, 9990004),
])
def test_cik_sources(src, cik):
    assert edgar.cik_of(src) == cik


def test_missing_cik_is_config_problem():
    with pytest.raises(ConfigProblem):
        edgar.cik_of({"locator": "Synthetic Fund", "feed_url": None, "external_ref": None})


def test_registered():
    assert isinstance(fetch.connectors(fetch.FetchConfig())["edgar"], edgar.EdgarConnector)