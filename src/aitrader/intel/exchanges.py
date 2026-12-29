"""Публичные рыночные данные бирж без ключей (Dxxx): Binance, Bybit, OKX. Только чтение, только GET.

Что собирается (всё — только после окончания Holdout, `market.FORWARD_MIN`; дописыванием, повторы отбрасываются):
- минутные свечи → `forward/<рынок>/<символ>/<ГГГГ-ММ>.parquet` (формат `market.ForwardSource`):
  `binance_spot` (основной поток проверки прогнозов: инструменты каталога; адрес `data-api.binance.vision`, который
  Binance рекомендует для одних рыночных данных), деривативы — `binance_um`;
- фандинг → `deriv/funding/<биржа>/<символ>.parquet` (ts, rate);
- открытый интерес → `deriv/oi/<биржа>/<символ>.parquet` (ts, oi в монетах): у Binance — история 5 мин (биржа хранит
  только 30 дней, поэтому собирается с первого дня), у прочих — снимок на каждом проходе;
- соотношение long/short счетов Binance → `deriv/lsr/binance/<символ>.parquet` (ts, ratio), 5 мин, 30 дней у биржи.

**Bybit и OKX выключены по умолчанию** (`restricted_venues_allowed = false`): их условия прямо исключают
Узбекистан (Bybit Platform T&C п. 11.3, OKX Restricted Locations). Включаются только решением владельца; обход
(VPN, прокси) не применяется. **Ликвидации** не собираются: полного публичного REST нет ни у одной биржи (только
websocket, для него нужна постоянная служба); недокументированный REST OKX не используется.

Условия Binance (архив Vision, CC BY-NC-SA 4.0): только личное некоммерческое исследование, без передачи данных и
выводов третьим лицам; внешний ИИ — только как обработчик без хранения и обучения. Поэтому наружу (в ИИ, ATLAS)
уходят только производные числа и доли, не сырые ряды.

Ключи не нужны и не передаются. Торговые и приватные адреса не вызываются (пути — только из `ENDPOINTS`).
Хосты — по белому списку; частота — `net.NetPolicy.host_intervals` (с запасом ниже лимитов бирж).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import duckdb
import pandas as pd

from aitrader.intel.market import FORWARD_MIN, guard_forward_window
from aitrader.intel.marketfeed import _sql_path, _write_atomic, append_bars, last_bar
from aitrader.intel.net import Fetcher, NetError, redact, urlquote

HOSTS = {"binance_spot": "data-api.binance.vision", "binance_um": "fapi.binance.com", "bybit": "api.bybit.com",
         "okx": "www.okx.com"}
ALLOWED = frozenset(HOSTS.values())
MAX_JSON = 8 * 1024 * 1024
MINUTE_MS = 60_000
RESTRICTED_VENUES = ("bybit", "okx")      # условия площадок исключают Узбекистан — только решением владельца


@dataclass(frozen=True)
class ExchangeConfig:
    enabled: bool = False
    primary: tuple[str, ...] = ()                     # символы binance_spot (пусто — инструменты каталога)
    backup_symbols: tuple[str, ...] = ("BTCUSDT", "ETHUSDT")   # резерв и сверка: bybit_spot, okx_spot
    deriv_symbols: tuple[str, ...] = ("BTCUSDT", "ETHUSDT")    # фандинг, OI, ликвидации, свечи binance_um
    max_pages: int = 5
    reconcile_tolerance: float = 0.005               # расхождение закрытия минутной свечи между биржами, доля
    restricted_venues_allowed: bool = False          # Bybit/OKX: решение владельца (их условия исключают Узбекистан)

    @classmethod
    def from_dict(cls, d: dict) -> ExchangeConfig:
        cfg = cls(enabled=bool(d.get("enabled", False)), primary=tuple(d.get("primary", ())),
                  backup_symbols=tuple(d.get("backup_symbols", cls.backup_symbols)),
                  deriv_symbols=tuple(d.get("deriv_symbols", cls.deriv_symbols)),
                  max_pages=int(d.get("max_pages", 5)),
                  reconcile_tolerance=float(d.get("reconcile_tolerance", 0.005)),
                  restricted_venues_allowed=d.get("restricted_venues_allowed", False) is True)
        for s in (*cfg.primary, *cfg.backup_symbols, *cfg.deriv_symbols):
            if not (s.isalnum() and s.isupper() and s.endswith("USDT") and 5 <= len(s) <= 20):
                raise ValueError(f"exchanges: символ {s!r} — ожидается вида BTCUSDT")
        if not 1 <= cfg.max_pages <= 50 or not 0 < cfg.reconcile_tolerance < 0.2:
            raise ValueError("exchanges: max_pages 1–50, reconcile_tolerance 0–0.2")
        return cfg


@dataclass
class Report:
    klines: dict = field(default_factory=dict)
    funding: dict = field(default_factory=dict)
    oi: dict = field(default_factory=dict)
    lsr: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def okx_inst(symbol: str, swap: bool = False) -> str:
    base = symbol[: -len("USDT")]
    return f"{base}-USDT-SWAP" if swap else f"{base}-USDT"


def _get(fetcher: Fetcher, host: str, path: str) -> object:
    r = fetcher.get(f"https://{host}{path}", accept="application/json", max_bytes=MAX_JSON,
                    allowed_hosts=ALLOWED, respect_robots=False)
    body = json.loads(r.body)
    if isinstance(body, dict) and "retCode" in body and body["retCode"] != 0:        # Bybit
        raise NetError("error", f"{host}: retCode {body['retCode']}")
    if isinstance(body, dict) and "code" in body and str(body["code"]) not in ("0", "200"):   # OKX
        raise NetError("error", f"{host}: code {body['code']}")
    return body


def _ms(ts: datetime) -> int:
    return int(ts.timestamp() * 1000)


def _frame(rows: list[tuple]) -> pd.DataFrame:
    df = pd.DataFrame(rows, columns=["open_time", "open", "high", "low", "close", "volume"])
    if not df.empty:
        df["open_time"] = pd.to_datetime(df["open_time"], unit="ms").astype("datetime64[us]")
    return df


# ------------------------------------------------------------------ свечи

def klines_page(fetcher: Fetcher, market: str, symbol: str, start: datetime, end: datetime) -> list[tuple]:
    """Одна страница минутных свечей с `start` (не раньше FORWARD_MIN), по возрастанию; только завершённые < end."""
    guard_forward_window(start, end)
    s, e = _ms(start), _ms(end) - 1
    if market in ("binance_spot", "binance_um"):
        path = ("/api/v3/klines" if market == "binance_spot" else "/fapi/v1/klines")
        data = _get(fetcher, HOSTS[market], f"{path}?symbol={symbol}&interval=1m&startTime={s}&endTime={e}&limit=1000")
        rows = [(int(k[0]), float(k[1]), float(k[2]), float(k[3]), float(k[4]), float(k[5])) for k in data]
    elif market == "bybit_spot":
        # Bybit отдаёт ПОСЛЕДНИЕ свечи окна (по убыванию): окно ограничено 1000 минутами от начала, иначе
        # указатель перепрыгнул бы к концу окна и оставил пропуск
        e = min(e, s + 1000 * MINUTE_MS - 1)
        data = _get(fetcher, HOSTS["bybit"],
                    f"/v5/market/kline?category=spot&symbol={symbol}&interval=1&start={s}&end={e}&limit=1000")
        rows = [(int(k[0]), float(k[1]), float(k[2]), float(k[3]), float(k[4]), float(k[5]))
                for k in data["result"]["list"]]                       # Bybit отдаёт по убыванию
    elif market == "okx_spot":
        # history-candles: before/after — по времени; after=t → свечи раньше t; берём окно [s, s+100 мин)
        after = min(e + 1, s + 100 * MINUTE_MS)
        data = _get(fetcher, HOSTS["okx"], f"/api/v5/market/history-candles?instId={urlquote(okx_inst(symbol))}"
                                           f"&bar=1m&after={after}&before={s - 1}&limit=100")
        rows = [(int(k[0]), float(k[1]), float(k[2]), float(k[3]), float(k[4]), float(k[5]))
                for k in data["data"] if len(k) < 9 or k[8] == "1"]    # только подтверждённые свечи
    else:
        raise ValueError(f"неизвестный рынок {market}")
    return sorted(r for r in rows if s <= r[0] <= e)


def collect_klines(fetcher: Fetcher, root: Path, market: str, symbol: str, now: datetime, max_pages: int) -> dict:
    d = root / "forward" / market / symbol
    end = now.astimezone(UTC).replace(second=0, microsecond=0)        # текущая минута не завершена
    last = last_bar(d)
    start = max(FORWARD_MIN, last + timedelta(minutes=1)) if last else FORWARD_MIN
    added, pages = 0, 0
    if market == "okx_spot":
        max_pages *= 4                          # OKX отдаёт по 100 свечей; лимит площадки 20 запросов за 2 с
    while start < end and pages < max_pages:
        rows = klines_page(fetcher, market, symbol, start, end)
        pages += 1
        if not rows:
            # окно без сделок (или биржа не отдала): у OKX окно ограничено 100 минутами — сдвигаемся дальше
            step = {"okx_spot": 100, "bybit_spot": 1000}.get(market)
            start = start + timedelta(minutes=step) if step else end
            continue
        added += append_bars(d, _frame(rows))
        start = datetime.fromtimestamp(rows[-1][0] / 1000, UTC) + timedelta(minutes=1)
    return {"new": added, "more": start < end}


# ------------------------------------------------------------------ деривативы

def _append_rows(dst: Path, df: pd.DataFrame, key: list[str]) -> int:
    """Дописать строки; повторы по ключу отбрасываются, прежние строки не меняются."""
    if df.empty:
        return 0
    dst.parent.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect()
    try:
        con.register("new", df)
        on = " AND ".join(f"o.{k} = n.{k}" for k in key)
        uniq = f"SELECT DISTINCT ON ({', '.join(key)}) * FROM new"        # один ключ — одна строка (первая)
        lit = _sql_path(dst)
        if dst.exists():
            before = con.execute("SELECT count(*) FROM read_parquet(?)", [str(dst)]).fetchone()[0]
            q = (f"SELECT * FROM read_parquet({lit}) UNION ALL SELECT n.* FROM ({uniq}) n "
                 f"WHERE NOT EXISTS (SELECT 1 FROM read_parquet({lit}) o WHERE {on}) ORDER BY ts")
        else:
            before, q = 0, f"{uniq} ORDER BY ts"
        _write_atomic(con, q, dst)
        return con.execute("SELECT count(*) FROM read_parquet(?)", [str(dst)]).fetchone()[0] - before
    finally:
        con.close()


def _ts(ms: int) -> pd.Timestamp:
    return pd.Timestamp(int(ms), unit="ms")


def _df(rows: list[dict]) -> pd.DataFrame:
    df = pd.DataFrame(rows)
    if not df.empty:
        df["ts"] = df["ts"].astype("datetime64[us]")
    return df


def funding(fetcher: Fetcher, venue: str, symbol: str, since: datetime = FORWARD_MIN, pages: int = 5) -> pd.DataFrame:
    if venue == "binance":
        # Binance отдаёт записи по возрастанию от startTime: продолжаем с последней сохранённой, иначе после 1000
        # записей приходили бы одни и те же первые 1000.
        s = max(_ms(since), _ms(FORWARD_MIN))
        rows = []
        for _ in range(pages):
            data = _get(fetcher, HOSTS["binance_um"], f"/fapi/v1/fundingRate?symbol={symbol}&startTime={s}&limit=1000")
            rows += [{"ts": _ts(x["fundingTime"]), "rate": float(x["fundingRate"])} for x in data]
            if len(data) < 1000:
                break
            s = int(data[-1]["fundingTime"]) + 1
    elif venue == "bybit":
        data = _get(fetcher, HOSTS["bybit"], f"/v5/market/funding/history?category=linear&symbol={symbol}&limit=200")
        rows = [{"ts": _ts(x["fundingRateTimestamp"]), "rate": float(x["fundingRate"])} for x in data["result"]["list"]]
    elif venue == "okx":
        data = _get(fetcher, HOSTS["okx"],
                    f"/api/v5/public/funding-rate-history?instId={urlquote(okx_inst(symbol, True))}&limit=100")
        rows = [{"ts": _ts(x["fundingTime"]), "rate": float(x["realizedRate"] or x["fundingRate"])} for x in data["data"]]
    else:
        raise ValueError(venue)
    return _df([r for r in rows if r["ts"] >= pd.Timestamp(FORWARD_MIN.replace(tzinfo=None))])


def open_interest(fetcher: Fetcher, venue: str, symbol: str) -> pd.DataFrame:
    """Текущий открытый интерес в монетах (снимок со временем биржи)."""
    if venue == "binance":
        x = _get(fetcher, HOSTS["binance_um"], f"/fapi/v1/openInterest?symbol={symbol}")
        rows = [{"ts": _ts(x["time"]), "oi": float(x["openInterest"])}]
    elif venue == "bybit":
        data = _get(fetcher, HOSTS["bybit"],
                    f"/v5/market/open-interest?category=linear&symbol={symbol}&intervalTime=5min&limit=1")
        rows = [{"ts": _ts(x["timestamp"]), "oi": float(x["openInterest"])} for x in data["result"]["list"]]
    elif venue == "okx":
        data = _get(fetcher, HOSTS["okx"],
                    f"/api/v5/public/open-interest?instType=SWAP&instId={urlquote(okx_inst(symbol, True))}")
        rows = [{"ts": _ts(x["ts"]), "oi": float(x["oiCcy"])} for x in data["data"]]
    else:
        raise ValueError(venue)
    return _df(rows)


def binance_hist(fetcher: Fetcher, kind: str, symbol: str, since: datetime, pages: int) -> pd.DataFrame:
    """История 5 мин Binance: открытый интерес (`oi`) или long/short счетов (`lsr`). Биржа хранит 30 дней."""
    path = {"oi": "/futures/data/openInterestHist", "lsr": "/futures/data/globalLongShortAccountRatio"}[kind]
    start = max(_ms(since), _ms(datetime.now(UTC) - timedelta(days=29)), _ms(FORWARD_MIN))
    rows: list[dict] = []
    for _ in range(pages):
        data = _get(fetcher, HOSTS["binance_um"], f"{path}?symbol={symbol}&period=5m&startTime={start}&limit=500")
        if not data:
            break
        for x in data:
            rows.append({"ts": _ts(x["timestamp"]),
                         **({"oi": float(x["sumOpenInterest"])} if kind == "oi" else {"ratio": float(x["longShortRatio"])})})
        start = int(data[-1]["timestamp"]) + 1
        if len(data) < 500:
            break
    return _df(rows)


def _last_ts(dst: Path) -> datetime:
    if not dst.exists():
        return FORWARD_MIN
    con = duckdb.connect()
    try:
        v = con.execute("SELECT max(ts) FROM read_parquet(?)", [str(dst)]).fetchone()[0]
    finally:
        con.close()
    return v.replace(tzinfo=UTC) + timedelta(milliseconds=1) if v is not None else FORWARD_MIN


# ------------------------------------------------------------------ проход

def run(fetcher: Fetcher, root: Path, cfg: ExchangeConfig, now: datetime, catalog_symbols: tuple[str, ...]) -> dict:
    rep = Report()

    def guarded(key: str, bucket: dict, fn) -> None:
        try:
            bucket[key] = fn()
        except NetError as e:
            rep.errors.append(redact(f"{key}: {e.kind}: {e}")[:300])
        except (ValueError, KeyError, TypeError, IndexError) as e:
            rep.errors.append(f"{key}: неподходящий ответ: {type(e).__name__}")
        except (duckdb.Error, OSError, RuntimeError) as e:     # битый parquet, нет места, Holdout — шаг идёт дальше
            rep.errors.append(f"{key}: сбой записи или проверки: {type(e).__name__}")

    primary = cfg.primary or catalog_symbols
    for sym in primary:
        guarded(f"binance_spot:{sym}", rep.klines, lambda s=sym: collect_klines(fetcher, root, "binance_spot", s, now,
                                                                                    cfg.max_pages))
    venues = ("binance", *RESTRICTED_VENUES) if cfg.restricted_venues_allowed else ("binance",)
    if cfg.restricted_venues_allowed:
        for market in ("bybit_spot", "okx_spot"):
            for sym in cfg.backup_symbols:
                guarded(f"{market}:{sym}", rep.klines, lambda m=market, s=sym: collect_klines(fetcher, root, m, s, now,
                                                                                             cfg.max_pages))
    for sym in cfg.deriv_symbols:
        guarded(f"binance_um:{sym}", rep.klines, lambda s=sym: collect_klines(fetcher, root, "binance_um", s, now,
                                                                                  cfg.max_pages))
        for kind in ("oi", "lsr"):
            dst = root / "deriv" / kind / "binance" / f"{sym}.parquet"
            guarded(f"binance:{sym}", rep.oi if kind == "oi" else rep.lsr, lambda k=kind, s=sym, d=dst: {
                "new": _append_rows(d, binance_hist(fetcher, k, s, _last_ts(d), cfg.max_pages), ["ts"])})
        for venue in venues:
            fdst = root / "deriv" / "funding" / venue / f"{sym}.parquet"
            guarded(f"{venue}:{sym}", rep.funding, lambda v=venue, s=sym, d=fdst: {"new": _append_rows(
                d, funding(fetcher, v, s, _last_ts(d), cfg.max_pages), ["ts"])})
            if venue != "binance":
                guarded(f"{venue}:{sym}", rep.oi, lambda v=venue, s=sym: {"new": _append_rows(
                    root / "deriv" / "oi" / v / f"{s}.parquet", open_interest(fetcher, v, s), ["ts"])})
    return {"klines": rep.klines, "funding": rep.funding, "oi": rep.oi, "long_short": rep.lsr, "errors": rep.errors,
            "restricted_venues": "включены решением владельца" if cfg.restricted_venues_allowed else
            "выключены: условия Bybit и OKX исключают Узбекистан"}
