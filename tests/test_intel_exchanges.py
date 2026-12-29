"""Биржи без ключей, резерв и сверка котировок (Dxxx). Сети в тестах НЕТ: ответы бирж подменены, все свечи — СИНТЕТИКА."""
from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pandas as pd
import pytest

from aitrader.intel import exchanges as ex
from aitrader.intel import reconcile as rc
from aitrader.intel.market import (
    FORWARD_MIN,
    ForwardSource,
    HoldoutClosed,
)
from aitrader.intel.marketfeed import append_bars
from aitrader.intel.net import Response

NOW = FORWARD_MIN + timedelta(minutes=30, seconds=20)   # даты — от начала потока «вперёд», без явной границы
T0 = int(FORWARD_MIN.timestamp() * 1000)
MIN = 60_000
PUBLIC_PATHS = {"/api/v3/klines", "/fapi/v1/klines", "/v5/market/kline", "/api/v5/market/history-candles",
                "/fapi/v1/fundingRate", "/v5/market/funding/history", "/api/v5/public/funding-rate-history",
                "/fapi/v1/openInterest", "/v5/market/open-interest", "/api/v5/public/open-interest",
                "/futures/data/openInterestHist", "/futures/data/globalLongShortAccountRatio"}


class Exch:
    """Подмена бирж: минутные свечи с ценой 100 + номер минуты; Bybit — по убыванию, последние в окне."""

    def __init__(self, okx_shift=0.0):
        self.calls, self.okx_shift = [], okx_shift

    def get(self, url, **kw):
        self.calls.append((url, kw))
        u = urlsplit(url)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        ok = lambda body: Response(url, 200, {"content-type": "application/json"}, json.dumps(body).encode())
        k = lambda t, px: [t, str(px), str(px + 1), str(px - 1), str(px), "5"]
        px = lambda t: 100 + (t - T0) // MIN
        if u.path in ("/api/v3/klines", "/fapi/v1/klines"):
            s, e = int(q["startTime"]), int(q["endTime"])
            return ok([k(t, px(t)) for t in range(s, min(e, s + 1000 * MIN), MIN)][: int(q["limit"])])
        if u.path == "/v5/market/kline":
            s, e = int(q["start"]), int(q["end"])
            ts = list(range(s - s % MIN, e + 1, MIN))[-1000:]
            return ok({"retCode": 0, "result": {"list": [k(t, px(t)) for t in reversed(ts)]}})
        if u.path == "/api/v5/market/history-candles":
            before, after = int(q["before"]), int(q["after"])
            ts = [t for t in range(before + 1, after) if (t - T0) % MIN == 0][-100:]
            return ok({"code": "0", "data": [k(t, px(t) * (1 + self.okx_shift)) + ["0", "0", "1"] for t in reversed(ts)]})
        if u.path == "/fapi/v1/fundingRate":
            return ok([{"fundingTime": T0 - 8 * 3600_000, "fundingRate": "0.0009"},   # до начала — отброс
                       {"fundingTime": T0, "fundingRate": "0.0001"}])
        if u.path == "/v5/market/funding/history":
            return ok({"retCode": 0, "result": {"list": [{"fundingRateTimestamp": str(T0), "fundingRate": "0.0002"}]}})
        if u.path == "/api/v5/public/funding-rate-history":
            return ok({"code": "0", "data": [{"fundingTime": str(T0), "fundingRate": "0.0003", "realizedRate": ""}]})
        if u.path == "/fapi/v1/openInterest":
            return ok({"openInterest": "10.5", "time": T0 + MIN})
        if u.path == "/v5/market/open-interest":
            return ok({"retCode": 0, "result": {"list": [{"openInterest": "11", "timestamp": str(T0 + MIN)}]}})
        if u.path == "/api/v5/public/open-interest":
            return ok({"code": "0", "data": [{"oiCcy": "12", "ts": str(T0 + MIN)}]})
        if u.path in ("/futures/data/openInterestHist", "/futures/data/globalLongShortAccountRatio"):
            s = int(q["startTime"])
            return ok([{"timestamp": t, "sumOpenInterest": "10", "longShortRatio": "1.5"}
                       for t in range(s - s % (5 * MIN), T0 + 30 * MIN, 5 * MIN) if t >= s])
        if u.path == "/api/v5/public/liquidation-orders":
            return ok({"code": "0", "data": [{"details": [{"ts": str(T0 + MIN), "side": "buy", "posSide": "short",
                                                            "bkPx": "100", "sz": "0.5"}]}]})
        raise AssertionError(f"неожиданный адрес {url}")


def test_full_pass_public_only_and_holdout_safe(tmp_path, monkeypatch):
    monkeypatch.setattr(ex, "datetime", _FrozenDT)
    f = Exch()
    cfg = ex.ExchangeConfig(enabled=True, backup_symbols=("BTCUSDT",), deriv_symbols=("BTCUSDT",))
    out = ex.run(f, tmp_path, cfg, NOW, ("BTCUSDT",))
    assert out["errors"] == []
    # Bybit и OKX выключены по умолчанию: их условия исключают Узбекистан
    assert {k: v["new"] for k, v in out["klines"].items()} == {"binance_spot:BTCUSDT": 30, "binance_um:BTCUSDT": 30}
    assert not any(urlsplit(u).hostname in ("api.bybit.com", "www.okx.com") for u, _ in f.calls)
    assert "Узбекистан" in out["restricted_venues"]
    assert out["funding"] == {"binance:BTCUSDT": {"new": 1}}                    # запись до FORWARD_MIN отброшена
    assert out["oi"]["binance:BTCUSDT"]["new"] == 6 and out["long_short"]["binance:BTCUSDT"]["new"] == 6
    assert "liquidations" not in out                                            # полного публичного REST нет
    for url, kw in f.calls:
        assert urlsplit(url).hostname in ex.ALLOWED and kw["allowed_hosts"] == ex.ALLOWED
        assert urlsplit(url).path in PUBLIC_PATHS                               # только публичные рыночные пути
    again = ex.run(Exch(), tmp_path, cfg, NOW, ("BTCUSDT",))                    # повтор: ничего нового, без перезаписи
    assert all(v["new"] == 0 for v in again["klines"].values())
    assert again["funding"]["binance:BTCUSDT"] == {"new": 0} and again["oi"]["binance:BTCUSDT"] == {"new": 0}


def test_restricted_venues_only_by_owner_decision(tmp_path, monkeypatch):
    monkeypatch.setattr(ex, "datetime", _FrozenDT)
    cfg = ex.ExchangeConfig.from_dict({"enabled": True, "backup_symbols": ["BTCUSDT"], "deriv_symbols": ["BTCUSDT"],
                                       "restricted_venues_allowed": True})
    out = ex.run(Exch(), tmp_path, cfg, NOW, ("BTCUSDT",))
    assert out["errors"] == [] and out["klines"]["okx_spot:BTCUSDT"]["new"] == 30
    assert set(out["funding"]) == {"binance:BTCUSDT", "bybit:BTCUSDT", "okx:BTCUSDT"}
    assert ex.ExchangeConfig.from_dict({"restricted_venues_allowed": "yes"}).restricted_venues_allowed is False


class _FrozenDT(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW


def test_bybit_window_bounded_so_no_gap(tmp_path):
    now = FORWARD_MIN + timedelta(minutes=2500)
    r = ex.collect_klines(Exch(), tmp_path, "bybit_spot", "BTCUSDT", now, 1)
    b = ForwardSource(tmp_path / "forward").bars("bybit_spot", "BTCUSDT", FORWARD_MIN, FORWARD_MIN + timedelta(minutes=1000))
    assert r == {"new": 1000, "more": True} and len(b) == 1000 and b.close[0] == 100.0   # с начала, без пропуска


def test_holdout_refused():
    with pytest.raises(HoldoutClosed):
        ex.klines_page(Exch(), "binance_spot", "BTCUSDT", FORWARD_MIN - timedelta(days=1), FORWARD_MIN)


def test_config_validation():
    assert ex.ExchangeConfig().enabled is False
    for bad in ({"primary": ["btcusdt"]}, {"deriv_symbols": ["BTC-USD"]}, {"max_pages": 0}, {"reconcile_tolerance": 1}):
        with pytest.raises(ValueError):
            ex.ExchangeConfig.from_dict(bad)


def test_reconcile_flags_deviating_venue(tmp_path):
    ex.run(Exch(okx_shift=0.01), tmp_path, ex.ExchangeConfig(enabled=True, backup_symbols=("BTCUSDT",),
                                                             deriv_symbols=(), restricted_venues_allowed=True),
           NOW, ("BTCUSDT",))
    r = rc.reconcile(tmp_path, "BTCUSDT", NOW, hours=1, tolerance=0.005)
    assert r["ok"] is False and r["compared_minutes"] == 30
    assert r["venues"]["okx_spot"]["deviations"] == 30 and r["venues"]["binance_spot"]["deviations"] == 0
    assert "close" not in json.dumps(r)                                            # наружу только доли и счётчики


def _bars(root: Path, market: str, minutes: range) -> None:
    rows = [(FORWARD_MIN + timedelta(minutes=m), 1.0, 1.0, 1.0, 1.0, 1.0) for m in minutes]
    df = pd.DataFrame(rows, columns=["open_time", "open", "high", "low", "close", "volume"])
    df["open_time"] = df["open_time"].dt.tz_convert(None).astype("datetime64[us]")
    append_bars(root / "forward" / market / "BTCUSDT", df)


def test_fallback_uses_backup_when_primary_has_gaps(tmp_path):
    _bars(tmp_path, "binance_spot", range(0, 60, 2))                               # пропуски: покрытие 50 %
    _bars(tmp_path, "bybit_spot", range(60))
    fs = rc.FallbackSource(ForwardSource(tmp_path / "forward"))
    b = fs.bars("binance_spot", "BTCUSDT", FORWARD_MIN, FORWARD_MIN + timedelta(hours=1))
    assert fs.last_used == "bybit_spot" and len(b) == 60
    _bars(tmp_path, "binance_spot", range(1, 60, 2))                               # основной поток дополнен
    fs.bars("binance_spot", "BTCUSDT", FORWARD_MIN, FORWARD_MIN + timedelta(hours=1))
    assert fs.last_used == "binance_spot"


def test_fallback_returns_best_stream_instead_of_refusing(tmp_path):
    _bars(tmp_path, "binance_spot", range(0, 60, 3))                                # 33 %
    _bars(tmp_path, "bybit_spot", range(0, 60, 2))                                  # 50 %: лучше, но неполон
    fs = rc.FallbackSource(ForwardSource(tmp_path / "forward"))
    b = fs.bars("binance_spot", "BTCUSDT", FORWARD_MIN, FORWARD_MIN + timedelta(hours=1))
    assert fs.last_used == "bybit_spot" and len(b) == 30                           # решает потребитель (verify, 0.99)


def test_fallback_without_backup_keeps_old_behaviour(tmp_path):
    _bars(tmp_path, "binance_um", range(0, 60, 3))                                  # резерва для рынка нет
    fs = rc.FallbackSource(ForwardSource(tmp_path / "forward"))
    b = fs.bars("binance_um", "BTCUSDT", FORWARD_MIN, FORWARD_MIN + timedelta(hours=1))
    assert len(b) == 20 and fs.last_used == "binance_um"


def test_binance_funding_continues_from_last_saved(tmp_path):
    base = int(FORWARD_MIN.timestamp() * 1000)
    seen: list[int] = []

    class F:
        def get(self, url, **kw):
            q = parse_qs(urlsplit(url).query)
            st = int(q["startTime"][0])
            seen.append(st)
            n = 1000 if st == base else 3                                       # первая страница полная
            first = 0 if st == base else 1000
            data = [{"fundingTime": base + (first + i) * 3_600_000, "fundingRate": "0.0001"} for i in range(n)]
            return Response(url, 200, {}, json.dumps(data).encode())

    dst = tmp_path / "f.parquet"
    assert ex._append_rows(dst, ex.funding(F(), "binance", "BTCUSDT", ex._last_ts(dst)), ["ts"]) == 1003
    assert seen == [base, base + 999 * 3_600_000 + 1]                               # вторая страница от последней
    seen.clear()
    ex.funding(F(), "binance", "BTCUSDT", ex._last_ts(dst))
    assert seen[0] == base + 1002 * 3_600_000 + 1                                   # следующий проход — от сохранённой


def test_append_rows_dedups_by_key_and_tolerates_quote_in_path(tmp_path):
    d = tmp_path / "it's" / "oi.parquet"
    t = pd.Timestamp(FORWARD_MIN.replace(tzinfo=None))
    df = pd.DataFrame({"ts": [t, t], "oi": [1.0, 2.0]})                             # один ts — два значения
    assert ex._append_rows(d, df, ["ts"]) == 1
    assert ex._append_rows(d, pd.DataFrame({"ts": [t], "oi": [3.0]}), ["ts"]) == 0  # прежняя строка не меняется
    assert ex._last_ts(d) > FORWARD_MIN


def test_reconcile_uses_alpaca_usd_when_restricted_venues_off(tmp_path):
    _bars(tmp_path, "binance_spot", range(60))
    rows = [(FORWARD_MIN + timedelta(minutes=m), 1.001, 1.001, 1.001, 1.001, 1.0) for m in range(60)]
    df = pd.DataFrame(rows, columns=["open_time", "open", "high", "low", "close", "volume"])
    df["open_time"] = df["open_time"].dt.tz_convert(None).astype("datetime64[us]")
    append_bars(tmp_path / "forward" / "alpaca_crypto" / "BTCUSD", df)
    r = rc.reconcile(tmp_path, "BTCUSDT", FORWARD_MIN + timedelta(hours=1), hours=1)
    assert r["ok"] and r["compared_minutes"] == 60 and r["venues"]["alpaca_crypto"]["coverage"] == 1.0

