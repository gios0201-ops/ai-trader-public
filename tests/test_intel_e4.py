"""Этап Э4 (Dxxx): коннекторы, сеть, надёжность. Сети в тестах НЕТ: транспорт, DNS и площадки подменены,
все материалы — СИНТЕТИКА."""
from __future__ import annotations

import itertools
import json
import sqlite3
import time
from datetime import UTC, datetime, timedelta

import pytest
from ops_files import need_file

from aitrader.intel import budget, fetch, net
from aitrader.intel.connectors import parse, youtube
from aitrader.intel.connectors.base import Limits
from aitrader.intel.importers import transcript
from aitrader.intel.net import NetError, NetPolicy, Response
from aitrader.intel.schema import connect
from aitrader.intel.store import load_catalog

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)
CID = "UC" + "a" * 22
TOKEN = "123456789:" + "A" * 35
CANARY = "КАНАРЕЙКА-БЕЗ-СОГЛАСИЯ"


# ------------------------------------------------------------------ сеть: адреса и SSRF

@pytest.mark.parametrize("url", [
    "http://example.org/feed", "https://user:pw@example.org/", "https://example.org:8443/", "https://127.0.0.1/",
    "https://[::1]/", "https://localhost/", "https://printer.local/", "https://host.tail0.ts.net/",
    "https://metadata.internal/", "ftp://example.org/", "https://exa mple.org/", "https://example.org/\n",
    "file:///etc/passwd", "https://0x7f000001/",
])
def test_check_url_rejects(url):
    with pytest.raises(NetError) as e:
        net.check_url(url)
    assert e.value.kind == "blocked"


def test_check_url_allowed_hosts():
    assert net.check_url("https://Example.org/a?b=1") == ("example.org", "/a?b=1")
    with pytest.raises(NetError):
        net.check_url("https://evil.example.com/", frozenset({"example.org"}))


@pytest.mark.parametrize("addrs", [["10.0.0.5"], ["192.168.1.1"], ["127.0.0.1"], ["169.254.169.254"], ["100.64.0.7"],
                                   ["::1"], ["fd00::1"], ["::ffff:10.0.0.1"], ["224.0.0.1"], ["93.184.216.34", "10.0.0.1"],
                                   ["0.0.0.0"]])
def test_internal_addresses_blocked(addrs):
    with pytest.raises(NetError) as e:
        net.public_addresses("example.org", lambda h: addrs)
    assert e.value.kind == "blocked"


def test_public_addresses_ok():
    assert net.public_addresses("example.org", lambda h: ["93.184.216.34", "2606:2800:220:1::1"])


class FakeBody:
    def __init__(self, data: bytes, chunk: int = 65536):
        self.data, self.chunk, self.closed = data, chunk, False

    def read(self, n: int) -> bytes:
        out, self.data = self.data[:min(n, self.chunk)], self.data[min(n, self.chunk):]
        return out

    def close(self) -> None:
        self.closed = True


class FakeTransport:
    """Ответы по (хост, путь). Запоминает, к какому IP шло соединение."""

    def __init__(self, routes: dict):
        self.routes, self.calls = routes, []

    def __call__(self, host, ip, path, headers, timeout):
        self.calls.append((host, ip, path, headers))
        r = self.routes.get((host, path))
        if r is None:
            return 404, {"content-type": "text/plain"}, FakeBody(b"")
        status, hdrs, body = r
        return status, {k.lower(): v for k, v in hdrs.items()}, FakeBody(body)


def _fetcher(routes, dns=None, **pol):
    sleeps = []
    clock = [NOW]
    f = net.HttpsFetcher(NetPolicy(min_interval_s=pol.pop("min_interval_s", 0), **pol), None,
                         resolver=lambda h: (dns or {}).get(h, ["93.184.216.34"]), transport=FakeTransport(routes),
                         clock=lambda: clock[0], sleep=lambda s: (sleeps.append(s), clock.__setitem__(0, clock[0] +
                                                                                                    timedelta(seconds=s))))
    return f, sleeps


ROBOTS_OK = (200, {"content-type": "text/plain"}, b"User-agent: *\nDisallow: /private\n")


def test_fetch_pins_vetted_ip_and_follows_safe_redirect():
    f, _ = _fetcher({("example.org", "/robots.txt"): ROBOTS_OK,
                     ("example.org", "/old"): (301, {"Location": "/new"}, b""),
                     ("example.org", "/new"): (200, {"content-type": "text/html"}, b"<p>hi</p>")},
                    dns={"example.org": ["93.184.216.34"]})
    r = f.get("https://example.org/old")
    assert r.status == 200 and r.url == "https://example.org/new" and r.body == b"<p>hi</p>"
    calls = f.transport.calls
    assert all(ip == "93.184.216.34" for _, ip, _, _ in calls)
    assert calls[-1][3]["Accept-Encoding"] == "identity" and "AI-TRADER" in calls[-1][3]["User-Agent"]


@pytest.mark.parametrize("location, dns, allowed", [
    ("https://internal.example.net/x", {"internal.example.net": ["10.1.2.3"]}, None),     # во внутреннюю сеть
    ("http://example.org/x", {}, None),                                                  # с https на http
    ("https://other.example.com/x", {}, frozenset({"example.org"})),                     # чужой хост источника
    ("https://169.254.169.254/latest/meta-data", {}, None),                              # метаданные облака
])
def test_redirect_revalidated(location, dns, allowed):
    f, _ = _fetcher({("example.org", "/r"): (302, {"Location": location}, b"")}, dns=dns)
    with pytest.raises(NetError) as e:
        f.get("https://example.org/r", allowed_hosts=allowed, respect_robots=False)
    assert e.value.kind == "blocked"


def test_too_many_redirects():
    f, _ = _fetcher({("example.org", "/r"): (302, {"Location": "/r"}, b"")})
    with pytest.raises(NetError) as e:
        f.get("https://example.org/r", respect_robots=False)
    assert "перенаправлений" in str(e.value)


@pytest.mark.parametrize("hdrs, body, kind", [
    ({"content-type": "video/mp4"}, b"x", "bad_content"),                       # видео не скачивается
    ({"content-type": "audio/mpeg"}, b"x", "bad_content"),
    ({"content-type": "text/html", "content-encoding": "gzip"}, b"x", "bad_content"),
    ({"content-type": "text/html", "content-length": "99999999"}, b"x", "too_large"),
    ({"content-type": "text/html"}, b"x" * 3000, "too_large"),                  # без Content-Length — по факту
])
def test_content_limits(hdrs, body, kind):
    f, _ = _fetcher({("example.org", "/p"): (200, hdrs, body)}, max_bytes=2048)
    with pytest.raises(NetError) as e:
        f.get("https://example.org/p", respect_robots=False)
    assert e.value.kind == kind


@pytest.mark.parametrize("status, kind", [(403, "forbidden"), (451, "forbidden"), (404, "gone"), (410, "gone"),
                                          (500, "unavailable"), (418, "error")])
def test_status_mapping(status, kind):
    f, _ = _fetcher({("example.org", "/p"): (status, {"content-type": "text/html"}, b"")})
    with pytest.raises(NetError) as e:
        f.get("https://example.org/p", respect_robots=False)
    assert e.value.kind == kind and e.value.http_status == status


def test_retry_after_and_host_rate_limit():
    f, sleeps = _fetcher({("example.org", "/p"): (429, {"Retry-After": "120", "content-type": "text/plain"}, b""),
                          ("example.org", "/q"): (200, {"content-type": "text/plain"}, b"ok")},
                         min_interval_s=5, max_wait_s=200)
    with pytest.raises(NetError) as e:
        f.get("https://example.org/p", respect_robots=False)
    assert e.value.kind == "rate_limited" and e.value.retry_after_s == 120
    assert f.get("https://example.org/q", respect_robots=False).body == b"ok"
    assert sleeps and sleeps[-1] == pytest.approx(120)          # дождались Retry-After, а не долбили сервер
    f2, _ = _fetcher({("example.org", "/p"): (429, {"Retry-After": "3600", "content-type": "text/plain"}, b"")},
                     max_wait_s=30)
    with pytest.raises(NetError):
        f2.get("https://example.org/p", respect_robots=False)
    with pytest.raises(NetError) as e:                          # ждать час нельзя — откладываем до следующего запуска
        f2.get("https://example.org/p", respect_robots=False)
    assert e.value.kind == "rate_limited"


def test_rate_limit_between_requests():
    f, sleeps = _fetcher({("example.org", "/a"): (200, {"content-type": "text/plain"}, b"1"),
                          ("example.org", "/b"): (200, {"content-type": "text/plain"}, b"2")}, min_interval_s=5)
    f.get("https://example.org/a", respect_robots=False)
    f.get("https://example.org/b", respect_robots=False)
    assert sleeps == [pytest.approx(5)]


def test_robots():
    f, _ = _fetcher({("example.org", "/robots.txt"): ROBOTS_OK,
                     ("example.org", "/private/x"): (200, {"content-type": "text/html"}, b"secret")})
    with pytest.raises(NetError) as e:
        f.get("https://example.org/private/x")
    assert e.value.kind == "robots" and len(f.transport.calls) == 1      # запрещённый адрес не запрашивался
    f2, _ = _fetcher({("example.org", "/p"): (200, {"content-type": "text/html"}, b"ok")})     # robots.txt 404
    assert f2.get("https://example.org/p").body == b"ok"
    f3, _ = _fetcher({("example.org", "/robots.txt"): (503, {"content-type": "text/plain"}, b""),
                      ("example.org", "/p"): (200, {"content-type": "text/html"}, b"ok")})
    with pytest.raises(NetError) as e:                                     # RFC 9309: 5xx — нельзя ничего
        f3.get("https://example.org/p")
    assert e.value.kind == "unavailable"                                   # но временно: обычная отсрочка, не 7 дней
    assert len(f3.transport.calls) == 1


def test_robots_429_not_cached_as_allow():
    f, _ = _fetcher({("example.org", "/robots.txt"): (429, {"content-type": "text/plain", "Retry-After": "60"}, b""),
                     ("example.org", "/private/x"): (200, {"content-type": "text/html"}, b"secret")})
    with pytest.raises(NetError) as e:
        f.get("https://example.org/private/x")
    assert e.value.kind == "rate_limited" and f.robots._cached("example.org") is None
    assert all(path != "/private/x" for _, _, path, _ in f.transport.calls)


def test_robots_large_file_truncated_not_refused():
    big = b"User-agent: *\nDisallow: /private\n" + b"# " + b"x" * (net.MAX_ROBOTS + 10) + b"\n"
    f, _ = _fetcher({("example.org", "/robots.txt"): (200, {"content-type": "text/plain",
                                                             "Content-Length": str(len(big))}, big),
                     ("example.org", "/p"): (200, {"content-type": "text/html"}, b"ok")})
    assert f.get("https://example.org/p").body == b"ok"
    with pytest.raises(NetError) as e:
        f.get("https://example.org/private/y")
    assert e.value.kind == "robots"


def test_non_ascii_path_is_encoded():
    f, _ = _fetcher({("example.org", "/%D1%81%D1%82%D0%B0%D1%82%D1%8C%D1%8F?a=1"):
                     (200, {"content-type": "text/html"}, b"ok")})
    assert f.get("https://example.org/статья?a=1", respect_robots=False).body == b"ok"


def test_missing_content_type_refused():
    f, _ = _fetcher({("example.org", "/blob"): (200, {}, b"\x00\x01")})
    with pytest.raises(NetError) as e:
        f.get("https://example.org/blob", respect_robots=False)
    assert e.value.kind == "bad_content"


@pytest.mark.parametrize("addr", ["64:ff9b::a00:1", "::a00:1", "64:ff9b::7f00:1"])
def test_nat64_embedded_private_blocked(addr):
    with pytest.raises(NetError) as e:
        net.public_addresses("example.org", lambda h: [addr])
    assert e.value.kind == "blocked"


def test_youtube_quota_403_is_rate_limited_until_reset():
    body = b'{"error": {"code": 403, "errors": [{"reason": "quotaExceeded"}]}}'
    f, _ = _fetcher({("www.googleapis.com", "/youtube/v3/videos?id=1"): (403, {"content-type": "application/json"},
                                                                        body)})
    with pytest.raises(NetError) as e:
        f.get("https://www.googleapis.com/youtube/v3/videos?id=1", respect_robots=False)
    assert e.value.kind == "rate_limited" and 0 < e.value.retry_after_s <= 25 * 3600


def test_watchdog_stops_trickling_server():
    """Настоящий сокет: сервер шлёт по байту, общий срок 1 с должен оборвать чтение, а не ждать часами."""
    import socket as so
    import threading
    a, b = so.socketpair()
    stop = threading.Event()

    def trickle():
        b.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100000\r\n\r\n")
        while not stop.wait(0.2):
            try:
                b.sendall(b"x")
            except OSError:
                return
    th = threading.Thread(target=trickle, daemon=True)
    th.start()

    class Conn:
        sock = a

        def close(self):
            a.close()
    import http.client
    a.settimeout(5)
    r = http.client.HTTPResponse(a)
    r.begin()
    dog = net._Watchdog(Conn(), 1.0)
    body = net._Body(r, Conn(), dog)
    t0 = time.monotonic()
    with pytest.raises(NetError) as e:
        while True:
            if not body.read(65536):
                break
    stop.set()
    body.close()
    b.close()
    assert "срок" in str(e.value) and time.monotonic() - t0 < 4


def test_not_modified_and_conditional_headers():
    f, _ = _fetcher({("example.org", "/feed"): (304, {}, b"")})
    r = f.get("https://example.org/feed", etag='"v1"', last_modified="Mon, 28 Dec 2026 10:00:00 GMT",
              respect_robots=False)
    assert r.not_modified
    h = f.transport.calls[-1][3]
    assert h["If-None-Match"] == '"v1"' and h["If-Modified-Since"].startswith("Mon")


def test_total_timeout():
    t = [0.0]

    class Slow(FakeBody):
        def read(self, n):
            t[0] += 40
            return b"x" * 10

    f = net.HttpsFetcher(NetPolicy(min_interval_s=0, total_timeout_s=60), None, resolver=lambda h: ["93.184.216.34"],
                         transport=lambda *a: (200, {"content-type": "text/plain"}, Slow(b"")), monotonic=lambda: t[0])
    with pytest.raises(NetError) as e:
        f.get("https://example.org/slow", respect_robots=False)
    assert "срок" in str(e.value)


def test_redact():
    assert TOKEN not in net.redact(f"https://api.telegram.org/bot{TOKEN}/getUpdates")
    assert "SECRETKEY" not in net.redact("https://www.googleapis.com/youtube/v3/videos?id=1&key=SECRETKEY")


def test_offline_fetcher_refuses():
    with pytest.raises(NetError) as e:
        net.OfflineFetcher().get("https://example.org/")
    assert e.value.kind == "disabled"


# ------------------------------------------------------------------ разбор

RSS = b"""<?xml version="1.0"?><rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel>
<title>Synt blog</title>
<item><guid>p1</guid><link>https://example.org/p1</link><title>BTC outlook</title>
<pubDate>Mon, 28 Dec 2026 09:00:00 +0000</pubDate><description>&lt;p&gt;SYNTHETIC. Long BTC from 90000&lt;/p&gt;</description></item>
<item><guid>p2</guid><title>Macro</title><pubDate>Sun, 27 Dec 2026 09:00:00 GMT</pubDate>
<content:encoded><![CDATA[<p>Rates <script>evil()</script>commentary</p>]]></content:encoded></item>
</channel></rss>"""

ATOM_YT = b"""<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom" xmlns:yt="http://www.youtube.com/xml/schemas/2015"
xmlns:media="http://search.yahoo.com/mrss/"><title>Synt channel</title>
<entry><id>yt:video:vid000001</id><yt:videoId>vid000001</yt:videoId><title>Weekly plan</title>
<link rel="alternate" href="https://www.youtube.com/watch?v=vid000001"/>
<published>2026-12-28T08:00:00+00:00</published><updated>2026-12-28T09:00:00+00:00</updated>
<media:group><media:description>SYNTHETIC
00:00 Intro
02:10 BTC levels
05:30 Risk</media:description></media:group></entry></feed>"""


def test_parse_rss_and_atom():
    f = parse.parse_feed(RSS)
    assert f.title == "Synt blog" and [i.id for i in f.items] == ["p1", "p2"]
    assert f.items[0].published == "2026-12-28T09:00:00+00:00"
    assert "evil" not in parse.html_to_text(f.items[1].html) and "commentary" in parse.html_to_text(f.items[1].html)
    y = parse.parse_feed(ATOM_YT)
    assert y.items[0].extra["video_id"] == "vid000001" and "BTC levels" in y.items[0].html
    assert [c["t"] for c in parse.chapters(y.items[0].html)] == ["00:00:00", "00:02:10", "00:05:30"]


RSS10 = b"""<?xml version="1.0" encoding="utf-8"?>
<rdf:RDF xmlns="http://purl.org/rss/1.0/" xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
 xmlns:dc="http://purl.org/dc/elements/1.1/"><channel rdf:about="https://cb.example/feed"><title>SYNTHETIC CB</title>
<items><rdf:Seq><rdf:li rdf:resource="https://cb.example/a"/></rdf:Seq></items></channel>
<item rdf:about="https://cb.example/a"><title>Rate decision</title><link>https://cb.example/a</link>
<description>SYNTHETIC text</description><dc:date>2026-12-09T09:47:11-05:00</dc:date></item>
<item rdf:about="https://cb.example/b"><title>No link element</title><dc:date>2026-12-10T10:00:00Z</dc:date></item>
</rdf:RDF>"""


def test_parse_rss10_rdf():
    """RSS 1.0 (формат некоторых центральных банков): поля item в пространстве имён RSS 1.0; без <link> — адрес из rdf:about."""
    f = parse.parse_feed(RSS10)
    assert f.title == "SYNTHETIC CB"
    assert [(i.id, i.url, i.title) for i in f.items] == [
        ("https://cb.example/a", "https://cb.example/a", "Rate decision"),
        ("https://cb.example/b", "https://cb.example/b", "No link element")]
    assert f.items[0].published == "2026-12-09T14:47:11+00:00" and "SYNTHETIC" in f.items[0].html


def test_feed_accept_allows_any_type_last():
    """Часть официальных сайтов отвечает 406 без */*; подстановочный тип — с наименьшим весом."""
    from aitrader.intel.connectors.web import FEED_ACCEPT
    parts = [p.strip() for p in FEED_ACCEPT.split(",")]
    assert parts[0] == "application/rss+xml" and parts[-1] == "*/*;q=0.1"


def test_xml_entities_rejected():
    bomb = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><rss><channel/></rss>'
    with pytest.raises(parse.ParseError):
        parse.parse_feed(bomb)
    with pytest.raises(parse.ParseError):
        parse.parse_feed(b"<html>not a feed</html>")


def test_parse_page():
    html = """<html><head><title>T</title><meta property="article:published_time" content="2026-12-20T10:00:00Z">
    <link rel="canonical" href="https://example.org/a"><link rel="alternate" type="application/rss+xml" href="https://example.org/feed">
    </head><body><nav>menu</nav><article><h1>Letter to investors</h1><p>""" + "SYNTHETIC text. " * 20 + \
        """</p><script>x()</script></article><footer>(c)</footer></body></html>"""
    p = parse.parse_page(html)
    assert p.published == "2026-12-20T10:00:00+00:00" and p.canonical == "https://example.org/a"
    assert p.feeds == ["https://example.org/feed"] and "menu" not in p.text and "x()" not in p.text
    assert p.text.startswith("Letter to investors")


VTT = """WEBVTT

00:00:01.000 --> 00:00:04.000
<c>SYNTHETIC</c> hello traders

00:00:04.000 --> 00:00:07.000
SYNTHETIC hello traders today BTC

00:00:35.500 --> 00:00:39.000
risk one percent per trade
"""


def test_captions_and_timecodes():
    cues = parse.parse_captions(VTT)
    assert [c.text for c in cues] == ["SYNTHETIC hello traders", "today BTC", "risk one percent per trade"]
    text = parse.captions_to_text(cues)
    assert text.splitlines()[0].startswith("[00:00:01] ") and "[00:00:35] risk" in text
    assert parse.timecode_at(text, text.index("risk")) == "00:00:35"
    srt = "1\n00:01:00,000 --> 00:01:02,000\nSYNTHETIC srt line\n"
    assert parse.parse_captions(srt)[0].start_ms == 60_000
    with pytest.raises(parse.ParseError):
        parse.parse_captions("no cues here")


def test_plan_chunks_on_line_boundaries():
    text = "\n".join(f"[00:{i // 60:02d}:{i % 60:02d}] " + "слово " * 30 for i in range(300))
    plan = parse.plan_chunks(text, 5000)
    assert plan[0][0] == 0 and plan[-1][1] == len(text)
    assert all(a[1] == b[0] for a, b in itertools.pairwise(plan))
    assert all(text[s] == "[" for s, _ in plan) and all(e - s <= 5000 for s, e in plan)


# ------------------------------------------------------------------ оркестровка на синтетической базе

CATALOG = {
    "authors": [{"key": "synt-a", "name": "СИНТЕТИКА А", "markets": ["crypto"]}],
    "sources": [
        {"key": "a-blog", "author": "synt-a", "platform": "site", "locator": "https://example.org/",
         "feed_url": "https://example.org/feed", "status": "active", "import_allowed": True, "ai_allowed": True,
         "category": "publication"},
        {"key": "a-letters", "author": "synt-a", "platform": "site", "locator": "https://fund.example.org/letters",
         "status": "active", "import_allowed": True, "category": "fund_report"},
        {"key": "a-yt", "author": "synt-a", "platform": "youtube", "locator": f"https://www.youtube.com/channel/{CID}",
         "status": "active", "import_allowed": True},
        {"key": "a-yt-handle", "author": "synt-a", "platform": "youtube", "locator": "https://www.youtube.com/@synt",
         "status": "active", "import_allowed": True},
        {"key": "a-noperm", "author": "synt-a", "platform": "rss", "locator": "https://noperm.example.org/feed",
         "status": "active", "import_allowed": False},
        {"key": "a-paused", "author": "synt-a", "platform": "rss", "locator": "https://paused.example.org/feed",
         "status": "paused", "import_allowed": True},
        {"key": "a-tg", "author": "synt-a", "platform": "telegram", "locator": "https://t.me/synt_channel",
         "connector": "telegram_bot", "external_ref": -1001, "status": "active", "import_allowed": True,
         "consent_basis": "СИНТЕТИКА: согласие для теста"},
        {"key": "a-tg-noconsent", "author": "synt-a", "platform": "telegram", "locator": "https://t.me/other_channel",
         "connector": "telegram_bot", "external_ref": -1002, "status": "active", "import_allowed": True},
        {"key": "a-private", "author": "synt-a", "platform": "site", "access": "private",
         "locator": "https://club.example.org/members", "status": "active", "import_allowed": True,
         "consent_basis": "СИНТЕТИКА"},
    ],
}


class FakeFetcher:
    """Площадки на подмене: адрес → Response или NetError. Запоминает запросы."""

    def __init__(self, routes: dict):
        self.routes, self.calls = routes, []

    def get(self, url, **kw):
        self.calls.append((url, kw))
        r = self.routes.get(url.split("&key=")[0])
        if r is None:
            raise NetError("gone", "адрес не найден (HTTP 404)", http_status=404)
        if isinstance(r, Exception):
            raise r
        if callable(r):
            return r(url, kw)
        return r


def _ok(body: bytes, ctype="application/xml", **hdrs) -> Response:
    return Response("https://x/", 200, {"content-type": ctype, **{k.lower(): v for k, v in hdrs.items()}}, body)


LETTER = (b"<html><head><title>Q4 letter</title></head><body><main><h1>Q4 letter</h1><p>"
          + b"SYNTHETIC fund commentary. " * 20 + b"</p></main></body></html>")


@pytest.fixture
def db():
    con = connect(":memory:")
    load_catalog(con, CATALOG)
    yield con
    con.close()


def _routes(**over):
    r = {"https://example.org/feed": _ok(RSS, ETag='"e1"'),
         "https://fund.example.org/letters": _ok(LETTER, "text/html"),
         youtube.FEED + CID: _ok(ATOM_YT, "application/atom+xml"),
         "https://club.example.org/members": NetError("forbidden", "club.example.org: доступ закрыт (HTTP 403)",
                                                      http_status=403)}
    r.update(over)
    return r


def _status(con, key):
    return con.execute("SELECT h.* FROM source_health h JOIN sources s ON s.id = h.source_id WHERE s.key = ?",
                       (key,)).fetchone()


def test_fetch_run_end_to_end(db):
    ff = FakeFetcher(_routes())
    out = fetch.run(db, ff, fetch.FetchConfig(), NOW)
    st = {r["source"]: r["status"] for r in out["sources"]}
    assert st["a-blog"] == "ok" and st["a-letters"] == "ok" and st["a-yt"] == "ok"
    assert st["a-yt-handle"] == "config" and st["a-noperm"] == "permission" and st["a-private"] == "forbidden"
    assert "a-paused" not in st                                        # на паузе — не опрашивается
    assert not any("noperm" in u for u, _ in ff.calls)                 # без разрешения — без сети
    n = db.execute("SELECT COUNT(*) FROM publications").fetchone()[0]
    assert n == 2 + 1 + 1
    p1 = db.execute("SELECT * FROM publications WHERE external_id = 'p1'").fetchone()
    assert p1["capture_mode"] == "live" and p1["media_kind"] == "publication"
    vid = db.execute("SELECT * FROM publications WHERE external_id = 'vid000001'").fetchone()
    assert vid["media_kind"] == "video" and json.loads(vid["meta"])["chapters"][1]["t"] == "00:02:10"
    letter = db.execute("SELECT * FROM publications WHERE external_id = 'https://fund.example.org/letters'").fetchone()
    assert json.loads(letter["meta"])["date_unknown"] is True and letter["capture_mode"] == "retro"
    h = _status(db, "a-blog")
    assert h["etag"] == '"e1"' and h["next_check_at"] == (NOW + timedelta(hours=6)).isoformat()
    assert _status(db, "a-private")["next_check_at"] == (NOW + timedelta(days=7)).isoformat()
    # + 2 записи о Telegram-источниках: бот выключен в конфигурации — состояние «не настроен»
    assert db.execute("SELECT COUNT(*) FROM fetch_log").fetchone()[0] == len(out["sources"]) + 2
    assert _status(db, "a-tg")["last_status"] == "config"


def test_dedup_versions_and_schedule(db):
    fetch.run(db, FakeFetcher(_routes()), fetch.FetchConfig(), NOW)
    assert fetch.run(db, FakeFetcher(_routes()), fetch.FetchConfig(), NOW + timedelta(minutes=5))["checked"] == 0
    edited = RSS.replace(b"Long BTC from 90000", b"Long BTC from 91000 (edited)")
    later = NOW + timedelta(hours=7)
    out = fetch.run(db, FakeFetcher(_routes(**{"https://example.org/feed": _ok(edited)})), fetch.FetchConfig(), later)
    blog = next(r for r in out["sources"] if r["source"] == "a-blog")
    assert blog["new"] == 0 and blog["changed"] == 1
    pid = db.execute("SELECT id FROM publications WHERE external_id = 'p1'").fetchone()[0]
    assert db.execute("SELECT COUNT(*) FROM publication_versions WHERE publication_id = ?", (pid,)).fetchone()[0] == 2
    assert db.execute("SELECT COUNT(*) FROM publications WHERE external_id = 'p1'").fetchone()[0] == 1
    out = fetch.run(db, FakeFetcher(_routes(**{"https://example.org/feed": Response("u", 304, {})})),
                    fetch.FetchConfig(), later + timedelta(hours=7))
    assert next(r for r in out["sources"] if r["source"] == "a-blog")["status"] == "not_modified"


def test_backoff_and_recovery(db):
    err = NetError("unavailable", "example.org: ошибка сервера (HTTP 503)", http_status=503)
    t = NOW
    nexts = []
    for _ in range(3):
        fetch.run(db, FakeFetcher(_routes(**{"https://example.org/feed": err})), fetch.FetchConfig(), t, only="a-blog")
        h = _status(db, "a-blog")
        nexts.append(datetime.fromisoformat(h["next_check_at"]) - t)
    assert nexts == [timedelta(minutes=15), timedelta(minutes=30), timedelta(hours=1)]
    assert h["failures"] == 3 and h["unavailable_since"] == NOW.isoformat() and h["last_ok_at"] is None
    fetch.run(db, FakeFetcher(_routes()), fetch.FetchConfig(), t + timedelta(hours=2), only="a-blog")
    h = _status(db, "a-blog")
    assert h["failures"] == 0 and h["unavailable_since"] is None and h["last_status"] == "ok"


def test_changed_target_polls_now_without_etag(db):
    """Dxxx: новый адрес в каталоге (или новая ревизия разбора) снимает прежнюю паузу и не шлёт старый ETag."""
    blocked = NetError("blocked", "хост не входит в разрешённые для источника")
    fetch.run(db, FakeFetcher(_routes(**{"https://example.org/feed": blocked})), fetch.FetchConfig(), NOW, only="a-blog")
    assert datetime.fromisoformat(_status(db, "a-blog")["next_check_at"]) - NOW == timedelta(days=7)
    later = NOW + timedelta(hours=1)
    assert "a-blog" not in [r["key"] for r in fetch.due_sources(db, later, fetch.FetchConfig())]
    cat = json.loads(json.dumps(CATALOG))
    cat["sources"][0]["feed_url"] = "https://example.org/feed2"
    load_catalog(db, cat)
    assert "a-blog" in [r["key"] for r in fetch.due_sources(db, later, fetch.FetchConfig())]
    f = FakeFetcher(_routes(**{"https://example.org/feed2": _ok(RSS, ETag='"e2"')}))
    fetch.run(db, f, fetch.FetchConfig(), later)
    assert _status(db, "a-blog")["last_status"] == "ok"
    assert "a-blog" not in [r["key"] for r in fetch.due_sources(db, later + timedelta(minutes=5), fetch.FetchConfig())]
    # ревизия разбора: тот же адрес, но прежний ETag не отправляется
    f2 = FakeFetcher(_routes(**{"https://example.org/feed2": _ok(RSS, ETag='"e3"')}))
    fetch.run(db, f2, fetch.FetchConfig(), later + timedelta(hours=7), only="a-blog")
    assert f2.calls[-1][1]["etag"] == '"e2"'
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(fetch, "FETCH_REV", fetch.FETCH_REV + 1)
        f3 = FakeFetcher(_routes(**{"https://example.org/feed2": _ok(RSS)}))
        assert "a-blog" in [r["key"] for r in fetch.due_sources(db, later + timedelta(hours=8), fetch.FetchConfig())]
        fetch.run(db, f3, fetch.FetchConfig(), later + timedelta(hours=8), only="a-blog")
        assert f3.calls[-1][1]["etag"] is None
    # ревью: первый опрос после смены цели упал — старый ETag всё равно не возвращается
    f4 = FakeFetcher(_routes(**{"https://example.org/feed2": _ok(RSS, ETag='"e4"')}))
    fetch.run(db, f4, fetch.FetchConfig(), later + timedelta(hours=16), only="a-blog")
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(fetch, "FETCH_REV", fetch.FETCH_REV + 2)
        err = NetError("unavailable", "example.org: ошибка сервера (HTTP 503)", http_status=503)
        fetch.run(db, FakeFetcher(_routes(**{"https://example.org/feed2": err})), fetch.FetchConfig(),
                  later + timedelta(hours=24), only="a-blog")
        f5 = FakeFetcher(_routes(**{"https://example.org/feed2": _ok(RSS)}))
        fetch.run(db, f5, fetch.FetchConfig(), later + timedelta(hours=25), only="a-blog")
        assert f5.calls[-1][1]["etag"] is None


def test_config_problem_retried_hourly():
    assert fetch.next_check("config", 3, 86400, NOW, None) == NOW + timedelta(hours=1)
    assert fetch.next_check("permission", 1, 86400, NOW, None) == NOW + timedelta(days=1)


def test_rate_limited_respects_retry_after(db):
    err = NetError("rate_limited", "example.org: сервер просит подождать", http_status=429, retry_after_s=7200)
    fetch.run(db, FakeFetcher(_routes(**{"https://example.org/feed": err})), fetch.FetchConfig(), NOW, only="a-blog")
    assert _status(db, "a-blog")["next_check_at"] == (NOW + timedelta(hours=2)).isoformat()


def test_permission_revoked_stops_network(db):
    fetch.run(db, FakeFetcher(_routes()), fetch.FetchConfig(), NOW)
    cat = json.loads(json.dumps(CATALOG))
    cat["sources"][0]["import_allowed"] = False
    load_catalog(db, cat)
    ff = FakeFetcher(_routes())
    out = fetch.run(db, ff, fetch.FetchConfig(), NOW + timedelta(days=1), only="a-blog")
    assert out["sources"][0]["status"] == "permission" and ff.calls == []


def test_run_limits(db):
    cfg = fetch.FetchConfig(max_sources_per_run=2)
    out = fetch.run(db, FakeFetcher(_routes()), cfg, NOW)
    assert out["checked"] == 2 and out["skipped_by_limit"] > 0
    t = [0.0]

    def mono():
        t[0] += 400
        return t[0]
    out = fetch.run(db, FakeFetcher(_routes()), fetch.FetchConfig(max_run_s=600), NOW + timedelta(seconds=1),
                    monotonic=mono)
    assert out["skipped_by_limit"] > 0


def test_item_and_text_limits(db):
    many = b"<rss><channel>" + b"".join(
        f"<item><guid>g{i}</guid><title>t{i}</title><pubDate>Mon, 28 Dec 2026 09:00:00 +0000</pubDate>"
        f"<description>{'SYNTHETIC ' * 50}</description></item>".encode() for i in range(30)) + b"</channel></rss>"
    cfg = fetch.FetchConfig(limits=Limits(max_items=5, max_text_chars=100))
    fetch.run(db, FakeFetcher(_routes(**{"https://example.org/feed": _ok(many)})), cfg, NOW, only="a-blog")
    rows = db.execute("SELECT text, meta FROM publications").fetchall()
    assert len(rows) == 5 and all(len(r["text"]) < 140 and json.loads(r["meta"])["truncated"] for r in rows)


def test_parse_error_is_recorded(db):
    fetch.run(db, FakeFetcher(_routes(**{"https://example.org/feed": _ok(b"<html>oops</html>")})),
              fetch.FetchConfig(), NOW, only="a-blog")
    h = _status(db, "a-blog")
    assert h["last_status"] == "error" and "разбор" in h["last_error"]


def test_site_discovers_feed_note(db):
    page = (b'<html><head><link rel="alternate" type="application/rss+xml" href="https://fund.example.org/rss">'
            b"</head><body><p>SYNTHETIC</p></body></html>")
    fetch.run(db, FakeFetcher(_routes(**{"https://fund.example.org/letters": _ok(page, "text/html")})),
              fetch.FetchConfig(), NOW, only="a-letters")
    cur = json.loads(db.execute("SELECT cursor FROM sources WHERE key = 'a-letters'").fetchone()[0])
    assert "fund.example.org/rss" in cur["note"]


# ------------------------------------------------------------------ Telegram: бот в канале с согласием

def _updates(*msgs):
    return _ok(json.dumps({"ok": True, "result": list(msgs)}).encode(), "application/json")


def test_telegram_bot_consent_dedup_edits(db, monkeypatch):
    monkeypatch.setenv("INTEL_TG_BOT_TOKEN", TOKEN)
    cfg = fetch.FetchConfig(telegram_bot_enabled=True)
    base = int(NOW.timestamp())
    msgs = [{"update_id": 10, "channel_post": {"message_id": 1, "chat": {"id": -1001, "type": "channel"},
                                               "date": base - 60, "text": "СИНТЕТИКА: BTC лонг от 90000"}},
            {"update_id": 11, "channel_post": {"message_id": 7, "chat": {"id": -1002, "type": "channel"},
                                               "date": base - 30, "text": CANARY}},
            {"update_id": 12, "channel_post": {"message_id": 2, "chat": {"id": -1001, "username": "synt_channel",
                                                                         "type": "channel"},
                                               "date": base - 20, "caption": "СИНТЕТИКА с фото", "photo": [{}]}},
            # самозванец: занял имя канала автора, но chat_id другой — не принимается
            {"update_id": 13, "channel_post": {"message_id": 3, "chat": {"id": -1009, "username": "synt_channel",
                                                                         "type": "channel"},
                                               "date": base - 10, "text": CANARY + " самозванец"}}]
    seen = []

    def api(url, kw):
        seen.append(url)
        if "offset=0" in url:
            return _updates(*msgs)
        return _updates({"update_id": 14, "edited_channel_post": {
            "message_id": 1, "chat": {"id": -1001, "type": "channel"}, "date": base - 60, "edit_date": base,
            "text": "СИНТЕТИКА: BTC лонг от 91000"}})
    url = f"https://api.telegram.org/bot{TOKEN}/getUpdates"
    routes = {k: v for k, v in _routes().items()}
    ff = FakeFetcher(routes)
    ff.routes = {**routes}
    ff.get = lambda u, **kw: (ff.calls.append((u, kw)), api(u, kw))[1] if u.startswith(url) else FakeFetcher.get(ff, u, **kw)
    out = fetch.run(db, ff, cfg, NOW)
    assert out["telegram_bot"] == {"updates": 4, "new": 2, "changed": 0, "ignored": 2}
    texts = [r[0] for r in db.execute("SELECT text FROM publications p JOIN sources s ON s.id = p.source_id "
                                      "WHERE s.platform = 'telegram'")]
    assert CANARY not in " ".join(texts) and any("[вложение: photo]" in t for t in texts)
    assert db.execute("SELECT value FROM settings WHERE key = 'telegram_bot_offset'").fetchone()[0] == "14"
    out = fetch.run(db, ff, cfg, NOW + timedelta(minutes=10))
    assert out["telegram_bot"]["changed"] == 1 and "offset=14" in seen[-1]
    pid = db.execute("SELECT id FROM publications WHERE external_id = '1'").fetchone()[0]
    assert db.execute("SELECT COUNT(*) FROM publication_versions WHERE publication_id = ?", (pid,)).fetchone()[0] == 2
    dump = "\n".join(str(tuple(r)) for t in ("fetch_log", "source_health", "settings", "sources")
                     for r in db.execute(f"SELECT * FROM {t}"))
    assert TOKEN not in dump and CANARY not in dump
    assert _status(db, "a-tg-noconsent")["last_status"] == "permission"


def test_telegram_bot_disabled_without_token(db, monkeypatch):
    monkeypatch.delenv("INTEL_TG_BOT_TOKEN", raising=False)
    out = fetch.run(db, FakeFetcher(_routes()), fetch.FetchConfig(telegram_bot_enabled=True), NOW)
    assert "нет токена" in out["telegram_bot"] and _status(db, "a-tg")["last_status"] == "config"


def test_telegram_bot_error_hides_token(db, monkeypatch):
    monkeypatch.setenv("INTEL_TG_BOT_TOKEN", TOKEN)
    url = f"https://api.telegram.org/bot{TOKEN}/getUpdates"
    ff = FakeFetcher(_routes())
    ff.get = lambda u, **kw: (_ for _ in ()).throw(NetError("unavailable", net.redact(f"обрыв {u}"))) \
        if u.startswith(url) else FakeFetcher.get(ff, u, **kw)
    fetch.run(db, ff, fetch.FetchConfig(telegram_bot_enabled=True), NOW)
    h = _status(db, "a-tg")
    assert h["last_status"] == "unavailable" and TOKEN not in (h["last_error"] or "")


# ------------------------------------------------------------------ YouTube Data API (ключ подменён)

def _yt_api(pages: int = 2):
    calls = []

    def respond(url, kw):
        calls.append(url)
        assert "key=" in url and kw["allowed_hosts"] == frozenset({"www.googleapis.com"})
        if "/channels?" in url:
            return _ok(json.dumps({"items": [{"id": CID, "snippet": {"title": "Synt"},
                                              "contentDetails": {"relatedPlaylists": {"uploads": "UU" + "a" * 22}}}]}
                                  ).encode(), "application/json")
        if "/playlistItems?" in url:
            if "pageToken=P2" in url:
                return _ok(json.dumps({"items": [{"contentDetails": {"videoId": "old0000001"}}]}).encode(),
                           "application/json")
            return _ok(json.dumps({"items": [{"contentDetails": {"videoId": "new0000001"}}],
                                   "nextPageToken": "P2" if pages > 1 else None}).encode(), "application/json")
        if "/videos?" in url:
            ids = url.split("id=")[1].split("&")[0].split("%2C") if "%2C" in url else \
                url.split("id=")[1].split("&")[0].split(",")
            return _ok(json.dumps({"items": [{"id": v, "snippet": {"title": f"SYNT {v}", "description": "SYNTHETIC",
                                                                    "publishedAt": "2026-12-01T00:00:00Z"},
                                              "contentDetails": {"duration": "PT1H2M3S"}} for v in ids]}).encode(),
                       "application/json")
        raise AssertionError(url)
    return respond, calls


def test_youtube_api_backfill_quota_refresh_purge(db, monkeypatch):
    monkeypatch.setenv("INTEL_YOUTUBE_API_KEY", "K" * 39)
    respond, calls = _yt_api()
    ff = FakeFetcher({})
    ff.get = lambda u, **kw: respond(u, kw)
    cfg = fetch.FetchConfig()
    out = fetch.run(db, ff, cfg, NOW, only="a-yt")
    assert out["sources"][0]["status"] == "ok" and out["sources"][0]["new"] == 2
    meta = json.loads(db.execute("SELECT meta FROM publications WHERE external_id = 'old0000001'").fetchone()[0])
    assert meta["origin"] == "youtube_api" and meta["duration_s"] == 3723 and meta["api_fetched_at"] == NOW.isoformat()
    cur = json.loads(db.execute("SELECT cursor FROM sources WHERE key = 'a-yt'").fetchone()[0])
    assert cur["backfill_done"] is True and cur["uploads"].startswith("UU")
    assert db.execute("SELECT value FROM settings WHERE key = 'youtube_quota:2026-12-28'").fetchone()[0] == "4"
    # через 26 дней старые видео обновляются через API (правило 30 дней)
    calls.clear()
    fetch.run(db, ff, cfg, NOW + timedelta(days=26), only="a-yt")
    assert any("old0000001" in c for c in calls if "/videos?" in c)
    # ключа больше нет — данные API старше 30 дней удаляются
    monkeypatch.delenv("INTEL_YOUTUBE_API_KEY")
    out = fetch.run(db, FakeFetcher(_routes()), cfg, NOW + timedelta(days=60), only="a-yt")
    assert out["youtube_api_purged"] == 2
    row = db.execute("SELECT id, text, title FROM publications WHERE external_id = 'old0000001'").fetchone()
    assert row["text"] == youtube.PURGED_TEXT and row["title"] is None
    assert {r[0] for r in db.execute("SELECT text FROM publication_versions WHERE publication_id = ?",
                                     (row["id"],))} == {youtube.PURGED_TEXT}


def test_youtube_quota_cap(db, monkeypatch):
    monkeypatch.setenv("INTEL_YOUTUBE_API_KEY", "K" * 39)
    respond, _ = _yt_api()
    ff = FakeFetcher({})
    ff.get = lambda u, **kw: respond(u, kw)
    out = fetch.run(db, ff, fetch.FetchConfig(youtube_daily_quota=2), NOW, only="a-yt")
    assert out["sources"][0]["status"] == "rate_limited"


def test_youtube_discovery_creates_proposed_only(db, monkeypatch):
    monkeypatch.setenv("INTEL_YOUTUBE_API_KEY", "K" * 39)
    ff = FakeFetcher({})
    ff.get = lambda u, **kw: _ok(json.dumps({"items": [
        {"snippet": {"channelId": "UC" + "b" * 22, "channelTitle": "SYNT trader"}},
        {"snippet": {"channelId": CID, "channelTitle": "already known"}}]}).encode(), "application/json")
    out = fetch.discover(db, ff, fetch.FetchConfig(youtube_discovery_topics=("swing trading",)), NOW)
    assert len(out["discover"]) == 1
    s = db.execute("SELECT * FROM sources WHERE added_by = 'discovery'").fetchone()
    assert s["status"] == "proposed" and not s["import_allowed"] and not s["ai_allowed"]
    assert db.execute("SELECT value FROM settings WHERE key = 'youtube_quota:2026-12-28'").fetchone()[0] == "100"
    monkeypatch.delenv("INTEL_YOUTUBE_API_KEY")
    assert "ключ" in fetch.discover(db, ff, fetch.FetchConfig(youtube_discovery_topics=("x",)), NOW)["discover"]


# ------------------------------------------------------------------ расшифровки и анализ частями

def _long_vtt(n: int = 400) -> str:
    """Синтетическая расшифровка ~1 ч 07 мин: реплика каждые 10 с; на 01:00:00 — правило риска."""
    def ts(s: int) -> str:
        return f"{s // 3600:02d}:{s // 60 % 60:02d}:{s % 60:02d}.000"
    out = ["WEBVTT", ""]
    for i in range(n):
        s = i * 10
        body = ("SYNTHETIC: риск 1% на сделку, это правило" if s == 3600
                else f"SYNTHETIC segment {i}: BTC long above {90000 + i}, stop below support " * 3)
        out += [f"{ts(s)} --> {ts(s + 9)}", body, ""]
    return "\n".join(out)


def test_transcript_chunked_analysis_with_progress(db, tmp_path):
    need_file("src/aitrader/intel/analysis.py")                    # закрытый модуль (Dxxx)
    from aitrader.intel import analysis
    from aitrader.intel.llm import FakeProvider, LLMConfig
    db.execute("UPDATE sources SET ai_allowed = 1 WHERE key = 'a-yt'")
    f = tmp_path / "subs.vtt"
    f.write_text(_long_vtt(), encoding="utf-8")
    res = transcript.import_transcript(db, "a-yt", "vid000001", f, published_at="2026-12-01T00:00:00+00:00")
    assert res["state"] == "new" and res["cues"] > 300
    text = db.execute("SELECT text FROM publications WHERE id = ?", (res["publication_id"],)).fetchone()[0]
    assert text.startswith("[00:00:00] ")
    analysis.enqueue_publications(db, now=NOW)

    def fake(req):
        base = {"language": "en", "summary_ru": "СИНТЕТИКА", "injection_detected": False, "promo_detected": False,
                "forecasts": [], "methods": [], "claims": [], "knowledge": []}
        if "риск 1% на сделку" in req.prompt:
            base["knowledge"] = [{"kind": "risk_rule", "text_ru": "Риск на сделку 1 %", "quote": "риск 1% на сделку",
                                  "quote_ru": "риск 1% на сделку", "method_key": None, "tags": ["risk"]}]
        return base
    llm = LLMConfig(enabled=True, max_input_tokens=6000)
    cap = budget.BudgetConfig(llm_tokens_per_day=12_000, night_window_utc=None)
    rep = analysis.run(db, FakeProvider(fake), llm, cap, max_tasks=5, now=NOW)
    chunks = db.execute("SELECT state, timecode_start FROM analysis_chunks ORDER BY idx").fetchall()
    assert len(chunks) > 3 and rep.paused                                     # бюджет кончился посередине
    done_before = sum(c["state"] != "pending" for c in chunks)
    assert 0 < done_before < len(chunks) and chunks[1]["timecode_start"]
    t = db.execute("SELECT state FROM tasks WHERE kind = 'analyze_publication' AND ref LIKE ?",
                   (f"{res['publication_id']}:%",)).fetchone()
    assert t["state"] == "pending"                                            # задача ждёт, прогресс сохранён
    rep = analysis.run(db, FakeProvider(fake), llm, budget.BudgetConfig(llm_tokens_per_day=10**7, night_window_utc=None),
                       max_tasks=5, now=NOW + timedelta(days=1))
    assert all(c[0] != "pending" for c in db.execute("SELECT state FROM analysis_chunks"))
    loc = db.execute("SELECT locator FROM citations WHERE publication_id = ?", (res["publication_id"],)).fetchone()
    assert loc and loc[0] == "t=01:00:00"                                     # цитата получила тайм-код видео
    calls_parts = rep.llm_calls
    assert calls_parts < len(chunks)                                          # готовые части повторно не отправлялись


def test_transcript_requires_permission(db, tmp_path):
    f = tmp_path / "s.vtt"
    f.write_text(VTT, encoding="utf-8")
    from aitrader.intel.store import PermissionDenied
    with pytest.raises(PermissionDenied):
        transcript.import_transcript(db, "a-noperm", "vid000001", f, published_at="2026-12-01T00:00:00+00:00")
    with pytest.raises(ValueError):
        transcript.import_transcript(db, "a-yt", "vid000002", f)               # дата неизвестна


# ------------------------------------------------------------------ витрины: что видит ATLAS

def test_views_show_fetch_state(db, tmp_path):
    need_file("src/aitrader/intel/views.py")                       # закрытый модуль (Dxxx)
    from aitrader.intel import views
    fetch.run(db, FakeFetcher(_routes()), fetch.FetchConfig(), NOW)
    out = tmp_path / "v"
    views.build(db, out, now=NOW + timedelta(hours=1))
    src = {s["key"]: s for s in json.loads((out / "sources.json").read_text())["items"]}
    f = src["a-blog"]["fetch"]
    assert f["status"] == "ok" and f["items_total"] == 2 and f["pending_analysis"] == 0 and f["stale"] is False
    assert f["next_check_at"] == (NOW + timedelta(hours=6)).isoformat()
    priv = src["a-private"]["fetch"]
    assert priv["status"] == "forbidden" and priv["error"] == "доступ закрыт"       # без подробностей закрытого
    assert src["a-paused"]["fetch"]["next_check_at"] is None
    st = json.loads((out / "status.json").read_text())["fetch"]
    assert st["unavailable"] >= 3 and st["next_check_at"] and st["last_checked_at"] == NOW.isoformat()
    # второй сбой подряд — событие «недоступен», восстановление — «снова доступен»
    err = NetError("unavailable", "x", http_status=503)
    for i in (1, 2):
        fetch.run(db, FakeFetcher(_routes(**{"https://example.org/feed": err})), fetch.FetchConfig(),
                  NOW + timedelta(hours=7 * i), only="a-blog")
    views.build(db, out, now=NOW + timedelta(hours=15))
    fetch.run(db, FakeFetcher(_routes()), fetch.FetchConfig(), NOW + timedelta(hours=16), only="a-blog")
    views.build(db, out, now=NOW + timedelta(hours=16))
    views.build(db, out, now=NOW + timedelta(hours=17))
    ev = [json.loads(x) for x in (out / "events.jsonl").read_text().splitlines()]
    texts = [e["text"] for e in ev if e.get("health", "").startswith("a-blog:")]
    assert texts == ["источник a-blog недоступен: недоступен", "источник a-blog снова доступен"]


def test_cli_fetch_offline_by_default(tmp_path, capsys):
    need_file("src/aitrader/intel/__main__.py")                    # закрытый модуль (Dxxx)
    from aitrader.intel.__main__ import main as cli
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps({"db": str(tmp_path / "i.db"), "views": str(tmp_path / "v"),
                               "private_catalog": str(tmp_path / "none.json"), "control_dir": str(tmp_path / "u"),
                               "network": {"enabled": True}}))
    assert cli(["--config", str(cfg), "fetch"]) == 0                     # включено, но без --allow-network
    assert "сеть выключена" in json.loads(capsys.readouterr().out)["fetch"]
    cfg.write_text(json.dumps({"db": str(tmp_path / "i.db"), "views": str(tmp_path / "v"),
                               "private_catalog": str(tmp_path / "none.json"), "control_dir": str(tmp_path / "u")}))
    assert cli(["--config", str(cfg), "fetch", "--allow-network"]) == 0  # флаг есть, в конфигурации выключено
    assert "сеть выключена" in json.loads(capsys.readouterr().out)["fetch"]


def test_catalog_rejects_unsafe_feed(db):
    from aitrader.intel.store import PermissionDenied
    bad = {"sources": [{"key": "x", "platform": "rss", "feed_url": "http://example.org/feed"}]}
    with pytest.raises(PermissionDenied):
        load_catalog(db, bad)
    with pytest.raises(ValueError):
        load_catalog(db, {"sources": [{"key": "y", "platform": "rss", "connector": "scraper"}]})
    assert isinstance(db, sqlite3.Connection)


# ------------------------------------------------------------------ после независимого ревью Э4

def test_connector_crash_isolated_from_run(db):
    def boom(url, kw):
        raise UnicodeEncodeError("ascii", "статья", 0, 1, "synthetic")
    ff = FakeFetcher(_routes(**{"https://example.org/feed": boom}))
    out = fetch.run(db, ff, fetch.FetchConfig(), NOW)
    by = {r["source"]: r for r in out["sources"]}
    bad = [r for r in out["sources"] if r["status"] == "error"]
    assert bad and "UnicodeEncodeError" in (_status(db, bad[0]["source"])["last_error"] or "")
    assert any(r["status"] == "ok" for r in by.values())                    # остальные источники опрошены
    assert _status(db, bad[0]["source"])["next_check_at"] > NOW.isoformat()  # не встанет первым в очередь снова


def test_telegram_binds_chat_id_on_first_name_match(db, monkeypatch):
    monkeypatch.setenv("INTEL_TG_BOT_TOKEN", TOKEN)
    db.execute("UPDATE sources SET external_ref = NULL WHERE key = 'a-tg'")
    base = int(NOW.timestamp())
    batches = [[{"update_id": 20, "channel_post": {"message_id": 1, "chat": {"id": -1005, "username": "synt_channel"},
                                                   "date": base - 60, "text": "СИНТЕТИКА: первое"}}],
               [{"update_id": 21, "channel_post": {"message_id": 2, "chat": {"id": -1006, "username": "synt_channel"},
                                                   "date": base - 30, "text": "СИНТЕТИКА: самозванец"}}]]
    ff = FakeFetcher(_routes())
    ff.get = lambda u, **kw: _updates(*batches.pop(0)) if "getUpdates" in u else FakeFetcher.get(ff, u, **kw)
    cfg = fetch.FetchConfig(telegram_bot_enabled=True)
    assert fetch.run(db, ff, cfg, NOW)["telegram_bot"]["new"] == 1
    assert db.execute("SELECT external_ref FROM sources WHERE key = 'a-tg'").fetchone()[0] == "-1005"
    assert fetch.run(db, ff, cfg, NOW + timedelta(minutes=5))["telegram_bot"]["ignored"] == 1


def test_telegram_malformed_update_skipped(db, monkeypatch):
    monkeypatch.setenv("INTEL_TG_BOT_TOKEN", TOKEN)
    ff = FakeFetcher({})
    ff.get = lambda u, **kw: _updates({"update_id": "x"}, "мусор", {"update_id": 30, "channel_post": {
        "message_id": 9, "chat": {"id": -1001}, "date": int(NOW.timestamp()), "text": "СИНТЕТИКА"}})
    out = fetch.run(db, ff, fetch.FetchConfig(telegram_bot_enabled=True), NOW)
    assert out["telegram_bot"]["new"] == 1
    assert db.execute("SELECT value FROM settings WHERE key = 'telegram_bot_offset'").fetchone()[0] == "31"


def test_youtube_backfill_loses_nothing_with_small_max_items(db, monkeypatch):
    monkeypatch.setenv("INTEL_YOUTUBE_API_KEY", "K" * 39)
    vids = [f"v{i:09d}" for i in range(200)]

    def respond(url, kw):
        if "/channels?" in url:
            return _ok(json.dumps({"items": [{"id": CID, "snippet": {"title": "Synt"},
                                              "contentDetails": {"relatedPlaylists": {"uploads": "UU" + "a" * 22}}}]}
                                  ).encode(), "application/json")
        if "/playlistItems?" in url:
            page = int(url.split("pageToken=P")[1].split("&")[0]) if "pageToken=P" in url else 0
            nxt = f"P{page + 1}" if page < 3 else None
            return _ok(json.dumps({"items": [{"contentDetails": {"videoId": v}} for v in vids[page * 50:page * 50 + 50]],
                                   "nextPageToken": nxt}).encode(), "application/json")
        if "/videos?" in url:
            ids = url.split("id=")[1].split("&")[0].replace("%2C", ",").split(",")
            return _ok(json.dumps({"items": [{"id": v, "snippet": {"title": v, "publishedAt": "2026-12-01T00:00:00Z"}}
                                             for v in ids]}).encode(), "application/json")
        raise AssertionError(url)
    ff = FakeFetcher({})
    ff.get = lambda u, **kw: respond(u, kw)
    cfg = fetch.FetchConfig(limits=Limits(max_items=60))
    for i in range(6):
        fetch.run(db, ff, cfg, NOW + timedelta(hours=i), only="a-yt")
    got = {r[0] for r in db.execute("SELECT external_id FROM publications p JOIN sources s ON s.id = p.source_id "
                                    "WHERE s.key = 'a-yt' AND p.external_id LIKE 'v%'")}
    assert got == set(vids)
    assert json.loads(db.execute("SELECT cursor FROM sources WHERE key = 'a-yt'").fetchone()[0])["backfill_done"]


def test_discover_quota_kept_when_later_topic_fails(db, monkeypatch):
    monkeypatch.setenv("INTEL_YOUTUBE_API_KEY", "K" * 39)
    n = [0]

    def get(u, **kw):
        n[0] += 1
        if n[0] == 2:
            raise NetError("unavailable", "www.googleapis.com: ошибка сервера (HTTP 503)", http_status=503)
        return _ok(json.dumps({"items": [{"snippet": {"channelId": "UC" + "c" * 22, "channelTitle": "SYNT"}}]}
                              ).encode(), "application/json")
    ff = FakeFetcher({})
    ff.get = get
    out = fetch.discover(db, ff, fetch.FetchConfig(youtube_discovery_topics=("a", "b")), NOW)
    assert len(out["discover"]) == 1 and "unavailable" in out["error"]
    assert db.execute("SELECT value FROM settings WHERE key = 'youtube_quota:2026-12-28'").fetchone()[0] == "200"
    assert not db.in_transaction


@pytest.mark.parametrize("body", [
    b"<?xml version='1.0'?><!--" + b"x" * 70000 + b"--><!DOCTYPE r [<!ENTITY a 'b'>]><rss><channel/></rss>",
    "<?xml version='1.0' encoding='utf-16'?><!DOCTYPE r [<!ENTITY a 'b'>]><rss><channel/></rss>".encode("utf-16"),
    # UTF-16BE и LE без BOM: expat распознаёт их сам, проверка не должна зависеть от угадывания кодировки
    "<!DOCTYPE r [<!ENTITY a 'b'>]><rss><channel><title>&a;</title></channel></rss>".encode("utf-16-be"),
    "<!DOCTYPE r [<!ENTITY a 'b'>]><rss><channel><title>&a;</title></channel></rss>".encode("utf-16-le"),
])
def test_entities_rejected_anywhere_and_in_utf16(body):
    """Ревью Dxxx: проверка сущностей не ограничена первыми 64 КБ и однобайтовой кодировкой."""
    from aitrader.intel.connectors.parse import ParseError, parse_feed
    with pytest.raises(ParseError):
        parse_feed(body)
