"""Бесплатные зарубежные источники (Dxxx): Substack, Bluesky, Mastodon, блоги, подкасты, SEC EDGAR.
Сети в тестах НЕТ: транспорт и DNS подменены, материалы — СИНТЕТИКА."""
from __future__ import annotations

from pathlib import Path

import pytest

from aitrader.intel import fetch, net
from aitrader.intel.net import NetError, NetPolicy
from aitrader.intel.schema import connect
from aitrader.intel.store import load_catalog

ROOT = Path(__file__).resolve().parents[1]
EDGAR = "https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK=0009990002&type=13F-HR&output=atom"


class Transport:
    def __init__(self):
        self.calls = []

    def __call__(self, host, ip, path, headers, timeout):
        self.calls.append((host, path, headers))
        if path == "/robots.txt":
            return 200, {"content-type": "text/plain"}, _Body(b"")
        return 200, {"content-type": "application/atom+xml"}, _Body(b"<feed xmlns='http://www.w3.org/2005/Atom'/>")


class _Body:
    def __init__(self, b):
        self.b = b

    def read(self, n=-1):
        b, self.b = self.b, b""
        return b

    def close(self):
        pass


def _fetcher(**pol):
    t = Transport()
    return net.HttpsFetcher(NetPolicy(min_interval_s=0, **pol), None, resolver=lambda h: ["93.184.216.34"],
                            transport=t), t


def test_sec_requests_refused_without_owner_contact():
    f, t = _fetcher()
    with pytest.raises(NetError) as e:
        f.get(EDGAR)
    assert e.value.kind == "config" and t.calls == []                     # ни одного запроса, даже robots.txt
    f, t = _fetcher(host_user_agents={"www.sec.gov": "AI TRADER research"})  # без почты — тоже отказ
    with pytest.raises(NetError):
        f.get(EDGAR)
    assert t.calls == []


def test_sec_contact_user_agent_used_only_for_sec():
    ua = "Research Lab admin@example.org"                                 # СИНТЕТИКА: не настоящий контакт
    f, t = _fetcher(host_user_agents={"www.sec.gov": ua})
    f.get(EDGAR)
    assert t.calls and all(h["User-Agent"] == ua for host, _, h in t.calls if host == "www.sec.gov")
    f.get("https://example.org/feed")
    assert ua not in t.calls[-1][2]["User-Agent"]                         # контакт не уходит другим сайтам


def test_network_label_for_atlas_filter():
    sn = fetch.source_network
    assert sn("rss", "https://bsky.app/profile/example.bsky.social/rss") == "bluesky"
    assert sn("rss", "https://mastodon.example/@trader.rss") == "mastodon"
    assert sn("substack", "https://x.substack.com/feed") == "substack"
    assert sn("site", "https://example.org/feed/") == "blog"
    assert sn("podcast", "https://example.org/podcast.xml") == "podcast"
    assert sn("edgar", EDGAR) == "edgar"
    assert sn("rss", "http://bsky.app/profile/a/rss") == "blog"           # не https — не опознаётся


def test_sec_source_without_contact_gets_config_state_not_long_pause():
    from datetime import UTC, datetime
    now = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
    con = connect(":memory:")
    load_catalog(con, {"authors": [], "sources": [
        {"key": "edgar-x", "platform": "edgar", "locator": "CIK 1", "feed_url": EDGAR, "status": "active",
         "import_allowed": True, "consent_basis": "СИНТЕТИКА: публичные формы SEC"}]})
    f, t = _fetcher()
    out = fetch.run(con, f, fetch.FetchConfig(enabled=True), now)
    st = {r["source"]: r["status"] for r in out["sources"]}
    assert st == {"edgar-x": "config"} and t.calls == []


def test_collection_layer_does_not_import_control_discovery_or_llm():
    """Граница публичной копии (Dxxx): слой сбора работает без модулей управления, поиска источников и вызова ИИ."""
    import subprocess
    import sys
    code = ("import sys\n"
            "import aitrader.intel.store, aitrader.intel.fetch, aitrader.intel.scheduler, aitrader.intel.marketfeed\n"
            "import aitrader.intel.exchanges, aitrader.intel.market, aitrader.intel.sourceurl\n"
            "bad = [m for m in ('control', 'discovery', 'llm', 'claude_cli', 'tglogin', 'analysis')"
            " if 'aitrader.intel.' + m in sys.modules]\n"
            "print(bad); sys.exit(1 if bad else 0)\n")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=ROOT,
                       env={"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"}, timeout=60, check=False)
    assert r.returncode == 0, r.stdout + r.stderr
