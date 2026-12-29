"""Поток рыночных данных «вперёд» (Dxxx): Alpaca (только данные) и FRED. Сети в тестах НЕТ: площадки подменены,
все ключи, свечи и значения — СИНТЕТИКА."""
from __future__ import annotations

import json
import os
import pickle
import re
import subprocess
from datetime import timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import duckdb
import pytest
from ops_files import need_file

from aitrader.intel import marketfeed as mf
from aitrader.intel import net
from aitrader.intel.market import FORWARD_MIN, ForwardSource, HoldoutClosed
from aitrader.intel.net import NetError, NetPolicy, Response

ROOT = Path(__file__).resolve().parents[1]
NOW = FORWARD_MIN + timedelta(days=2, minutes=10, seconds=30)   # даты — от начала потока «вперёд», без явной границы


def _d(days: int = 0) -> str:
    return (FORWARD_MIN + timedelta(days=days)).strftime("%Y-%m-%d")


def _t(minutes: int) -> str:
    return (FORWARD_MIN + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
KID, SEC = "PK" + "A" * 18, "s" * 40                       # СИНТЕТИКА
FRED_KEY = "a" * 32                                        # СИНТЕТИКА


@pytest.fixture
def keys(monkeypatch):
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    monkeypatch.setenv(mf.CRED_ALPACA_ID, KID)
    monkeypatch.setenv(mf.CRED_ALPACA_SECRET, SEC)
    monkeypatch.setenv(mf.CRED_FRED, FRED_KEY)


def _bar(t: str, c: float) -> dict:
    return {"t": t, "o": c, "h": c + 1, "l": c - 1, "c": c, "v": 10}


class Alpaca:
    """Подмена data.alpaca.markets и api.stlouisfed.org: две страницы свечей, наблюдения FRED."""

    def __init__(self, fred_value="4.10"):
        self.calls, self.fred_value = [], fred_value

    def get(self, url, **kw):
        self.calls.append((url, kw))
        u = urlsplit(url)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.hostname == mf.FRED_HOST:
            obs = [{"date": _d(-3), "value": "9.99", "realtime_start": _d(2)},     # до начала — отброс
                   {"date": _d(0), "value": self.fred_value, "realtime_start": _d(2)},
                   {"date": _d(1), "value": ".", "realtime_start": _d(2)}]
            return Response(url, 200, {"content-type": "application/json"}, json.dumps({"observations": obs}).encode())
        sym = q["symbols"]
        if "page_token" not in q:
            body = {"bars": {sym: [_bar(_t(0), 100), _bar(_t(1), 101)]},
                    "next_page_token": "p2"}
        else:
            body = {"bars": {sym: [_bar(_t(1), 101), _bar(_t(2), 102)]},
                    "next_page_token": None}
        return Response(url, 200, {"content-type": "application/json"}, json.dumps(body).encode())


def test_alpaca_data_only_and_auth_only_in_headers(tmp_path, keys):
    f = Alpaca()
    out = mf.run(f, tmp_path, mf.FeedConfig(enabled=True, stocks=("SPY",), crypto=("BTC/USD",), fred_series=()), NOW)
    assert out["errors"] == []
    assert out["alpaca"]["alpaca_iex:SPY"] == {"new": 3, "more": False}           # повтор 00:01 отброшен
    for url, kw in f.calls:
        assert urlsplit(url).hostname == "data.alpaca.markets"
        assert kw["allowed_hosts"] == frozenset({"data.alpaca.markets"})
        assert KID not in url and SEC not in url                                  # ключ — только в заголовках
        assert kw["auth_headers"] == {"APCA-API-KEY-ID": KID, "APCA-API-SECRET-KEY": SEC}
        assert parse_qs(urlsplit(url).query)["start"][0] >= _t(0)
    src = ForwardSource(tmp_path / "forward")
    b = src.bars("alpaca_crypto", "BTCUSD", FORWARD_MIN, FORWARD_MIN + timedelta(minutes=5))
    assert list(b.close) == [100.0, 101.0, 102.0]


def test_repeat_run_continues_from_last_bar_and_never_rewrites(tmp_path, keys):
    cfg = mf.FeedConfig(enabled=True, stocks=("SPY",), crypto=(), fred_series=())
    mf.run(Alpaca(), tmp_path, cfg, NOW)
    f2 = Alpaca()
    mf.run(f2, tmp_path, cfg, NOW)
    q = parse_qs(urlsplit(f2.calls[0][0]).query)
    assert q["start"][0] == _t(3)                               # с минуты после последней свечи
    con = duckdb.connect()
    n = con.execute("SELECT count(*), count(DISTINCT open_time) FROM read_parquet(?)",
                    [str(tmp_path / f"forward/alpaca_iex/SPY/{_d(0)[:7]}.parquet")]).fetchone()
    assert n[0] == n[1] == 3


def test_trading_api_unreachable_even_by_mistake():
    f = net.HttpsFetcher(NetPolicy(min_interval_s=0), None, resolver=lambda h: ["93.184.216.34"],
                         transport=lambda *a: (200, {}, None))
    for url in ("https://paper-api.alpaca.markets/v2/orders", "https://api.alpaca.markets/v2/account"):
        with pytest.raises(NetError) as e:
            f.get(url, allowed_hosts=frozenset({mf.ALPACA_DATA_HOST}), respect_robots=False)
        assert e.value.kind == "blocked"
    assert not hasattr(f, "post")                                                 # сетевой слой умеет только GET
    src = (ROOT / "src/aitrader/intel/marketfeed.py").read_text()
    assert "paper-api" not in re.sub(r'""".*?"""', "", src, flags=re.DOTALL)           # в коде нет торгового адреса


def test_holdout_window_refused(tmp_path, keys):
    with pytest.raises(HoldoutClosed):
        mf._alpaca_bars(Alpaca(), {"a": "b"}, "stock", "SPY", FORWARD_MIN - timedelta(days=30),
                        FORWARD_MIN - timedelta(days=29), mf.FeedConfig())


def test_fred_live_contour_stores_nothing_and_reports_counts_only(tmp_path, keys):
    cfg = mf.FeedConfig(enabled=True, stocks=(), crypto=(), fred_series=("DGS10",))
    out = mf.run(Alpaca("4.10"), tmp_path, cfg, NOW)
    assert out["fred"] == {"DGS10": {"available": 1}}                        # 28.11 (до начала) и «.» отброшены
    assert list(tmp_path.rglob("*")) == []                                    # на диск не записано ничего (условия FRED)
    assert "4.1" not in json.dumps(out)                                       # значения не попадают в отчёт
    live = mf.FredLive(Alpaca("4.10"))
    assert live.observations("DGS10", _d(-334)) == [(_d(0), 4.10)]  # раньше конца Holdout не запрашивается
    with pytest.raises(TypeError):
        pickle.dumps(live)                                                    # объект нельзя сохранить
    with pytest.raises(ValueError):
        live.observations("VIXCLS", _d(0))                             # сторонний правообладатель (Cboe)
    with pytest.raises(ValueError):
        mf.FeedConfig.from_dict({"fred_series": ["SP500"]})

    class Boom:
        def get(self, url, **kw):
            raise NetError("unavailable", f"сбой {url}")
    out = mf.run(Boom(), tmp_path, cfg, NOW)
    assert out["errors"] and FRED_KEY not in json.dumps(out)                  # ключ в адресе маскируется


def test_missing_keys_reported_without_requests(tmp_path, monkeypatch):
    for k in (mf.CRED_ALPACA_ID, mf.CRED_ALPACA_SECRET, mf.CRED_FRED, "CREDENTIALS_DIRECTORY"):
        monkeypatch.delenv(k, raising=False)
    f = Alpaca()
    out = mf.run(f, tmp_path, mf.FeedConfig(enabled=True), NOW)
    assert f.calls == [] and "нет ключа" in out["alpaca"]["state"] and "нет ключа" in out["fred"]["state"]
    r = mf.readiness()
    assert r["alpaca"] == {"key_id": "none", "secret": "none"} and r["fred"] == "none" and r["tiingo"] in ("none", "env")


def test_feed_config_validates_and_is_off_by_default():
    assert mf.FeedConfig().enabled is False
    for bad in ({"stocks": ["spy;rm"]}, {"crypto": ["BTCUSD"]}, {"fred_series": ["VIXCLS"]}, {"max_pages": 0}):
        with pytest.raises(ValueError):
            mf.FeedConfig.from_dict(bad)
    cfg = json.loads(need_file("config/intel/intel.json").read_text())   # реальной конфигурации нет в публичной копии
    assert cfg["market_feed"]["enabled"] is False


def test_auth_headers_dropped_on_redirect_to_other_host():
    seen = []

    def transport(host, ip, path, headers, timeout):
        seen.append((host, dict(headers)))
        if host == "data.alpaca.markets":
            return 302, {"location": "https://elsewhere.example/x"}, _Body(b"")
        return 200, {"content-type": "application/json"}, _Body(b"{}")

    f = net.HttpsFetcher(NetPolicy(min_interval_s=0), None, resolver=lambda h: ["93.184.216.34"], transport=transport)
    f.get("https://data.alpaca.markets/v2/stocks/bars", respect_robots=False, auth_headers={"APCA-API-KEY-ID": KID})
    assert seen[0][1]["APCA-API-KEY-ID"] == KID
    assert all("APCA-API-KEY-ID" not in h for host, h in seen[1:])


class _Body:
    def __init__(self, b):
        self.b = b

    def read(self, n=-1):
        b, self.b = self.b, b""
        return b

    def close(self):
        pass


def _keys_py() -> str:
    t = (ROOT / "scripts/ops/researcher-keys.sh").read_text()
    return t.split("<<'PY'", 1)[1].split("\nPY\n", 1)[0].split("\n", 1)[1]


def _claude_json(tmp_path, env) -> Path:
    p = tmp_path / "claude.json"
    p.write_text(json.dumps({"projects": {"/home/x/example-project": {"mcpServers": {"alpaca": {"env": env}}}}}))
    return p


@pytest.mark.ops
def test_keys_script_imports_paper_alpaca_key_without_printing(tmp_path):
    dst = tmp_path / "cred"
    dst.mkdir()
    src = _claude_json(tmp_path, {"ALPACA_API_KEY": KID, "ALPACA_SECRET_KEY": SEC, "ALPACA_PAPER_TRADE": "true"})
    r = subprocess.run(["python3", "-I", "-", str(src), str(dst)], input=_keys_py(), capture_output=True, text=True,
                       check=False)
    assert r.returncode == 0, r.stderr
    assert KID not in r.stdout + r.stderr and SEC not in r.stdout + r.stderr
    assert (dst / "alpaca.key-id").read_text() == KID + "\n" and (dst / "alpaca.secret").read_text() == SEC + "\n"
    assert all(oct(os.stat(dst / n).st_mode & 0o777) == "0o600" for n in ("alpaca.key-id", "alpaca.secret"))


@pytest.mark.ops
def test_keys_script_refuses_live_alpaca_key(tmp_path):
    dst = tmp_path / "cred"
    dst.mkdir()
    for env in ({"ALPACA_API_KEY": "AK" + "B" * 18, "ALPACA_SECRET_KEY": SEC, "ALPACA_PAPER_TRADE": "true"},
                {"ALPACA_API_KEY": KID, "ALPACA_SECRET_KEY": SEC, "ALPACA_PAPER_TRADE": "false"}):
        r = subprocess.run(["python3", "-I", "-", str(_claude_json(tmp_path, env)), str(dst)], input=_keys_py(),
                           capture_output=True, text=True, check=False)
        assert r.returncode != 0 and list(dst.iterdir()) == []


@pytest.mark.ops
def test_unit_and_root_setup_know_market_keys():
    unit = (ROOT / "ops/systemd/researcher/example-intel.service").read_text()
    for name, f in ((mf.CRED_FRED, "fred.key"), (mf.CRED_ALPACA_ID, "alpaca.key-id"),
                    (mf.CRED_ALPACA_SECRET, "alpaca.secret")):
        assert f"LoadCredential={name}:/etc/example-intel/{f}" in unit
    for s in ("researcher-root-setup.sh", "researcher-keys.sh"):
        t = (ROOT / "scripts/ops" / s).read_text()
        assert 'KEY_FILES="intel-control.env youtube.key telegram.token fred.key alpaca.key-id alpaca.secret tiingo.key finnhub.key alphavantage.key telegram-user.json telegram-channels.json"' in t
