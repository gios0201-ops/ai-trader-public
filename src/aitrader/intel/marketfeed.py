"""Поток рыночных данных «вперёд» (Dxxx): свечи Alpaca Market Data и макроряды FRED. Только чтение данных.

Зачем: проверять чужие прогнозы на ценах, которые появились после окончания Holdout. Исследования эти данные не
получают (`market.ForwardSource` и `RoutedSource` разделяют потоки).

Ограничения:
- **Alpaca — только рыночные данные.** Запросы уходят только к `data.alpaca.markets`. Торговый API (`api.`,
  `paper-api.alpaca.markets`) в белый список не входит, а сетевой слой умеет только GET, поэтому ордер или любое
  изменение счёта отправить нельзя. Используется существующий ключ учебного счёта владельца.
- **FRED — отдельный аналитический контур без хранения и без ИИ.** Условия FRED API запрещают «storing, caching,
  or archiving» данных (п. (l)) и их использование в связи с разработкой или обучением ИИ (п. (k)). Поэтому значения
  FRED запрашиваются живьём только в момент расчёта (`FredLive`), используются в памяти и сразу отбрасываются: они не
  пишутся на диск, в базу, витрины, журналы и не передаются в ИИ. Ряды — только без сторонних правообладателей
  (`FRED_PUBLIC`: ФРС, BLS); ряды Cboe, S&P, Nasdaq, ICE запрещены. Атрибуция: «This product uses the FRED® API but is
  not endorsed or certified by the Federal Reserve Bank of St. Louis.»
- **Holdout:** запрашиваются только данные начиная с `market.FORWARD_MIN`; более раннее окно — `HoldoutClosed`.
- **Ключи:** `INTEL_ALPACA_KEY_ID`, `INTEL_ALPACA_SECRET`, `INTEL_FRED_API_KEY` — файлы root 600 через systemd
  `LoadCredential` (`intel.credentials`). Ключ Alpaca уходит в заголовках, только хосту данных; ключ FRED — в адресе,
  и в ошибках он маскируется (`net.redact`). Значения не пишутся в файлы, базу, витрины и журналы.
- Ничего не включается само: шаг работает, только если включены сеть исследователя и `market_feed.enabled`.

Хранение (дописывание, повторы по времени свечи отбрасываются):
- `forward/alpaca_iex/<тикер>/<ГГГГ-ММ>.parquet`, `forward/alpaca_crypto/<BTCUSD>/<ГГГГ-ММ>.parquet` —
  open_time (UTC), open, high, low, close, volume; формат читает `market.ForwardSource`;
- FRED — не хранится (см. выше).
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import duckdb
import pandas as pd

from aitrader.intel import credentials
from aitrader.intel.market import FORWARD_MIN, guard_forward_window
from aitrader.intel.net import Fetcher, NetError, redact, urlquote

ALPACA_DATA_HOST = "data.alpaca.markets"
FRED_HOST = "api.stlouisfed.org"
CRED_ALPACA_ID = "INTEL_ALPACA_KEY_ID"
CRED_ALPACA_SECRET = "INTEL_ALPACA_SECRET"
CRED_FRED = "INTEL_FRED_API_KEY"
# прочие ключи — для отчёта о готовности (значения не читаются): ATLAS показывает, какие заданы
OTHER_KEYS = {"youtube": "INTEL_YOUTUBE_API_KEY", "telegram_bot": "INTEL_TG_BOT_TOKEN",
              "tiingo": "INTEL_TIINGO_API_KEY", "finnhub": "INTEL_FINNHUB_API_KEY",
              "alphavantage": "INTEL_ALPHAVANTAGE_API_KEY"}
STOCK_RE = re.compile(r"[A-Z]{1,5}(\.[A-Z])?")
CRYPTO_RE = re.compile(r"[A-Z]{2,10}/[A-Z]{3,4}")
# Ряды FRED без сторонних правообладателей (ФРС, BLS — общественное достояние). Ряды Cboe (VIXCLS), S&P (SP500),
# Nasdaq (NASDAQ100), ICE BofA требуют разрешения правообладателя и сюда не входят.
FRED_PUBLIC = frozenset({"DGS10", "DGS2", "DGS3MO", "FEDFUNDS", "DFF", "CPIAUCSL", "CPILFESL", "PCEPI", "UNRATE",
                         "PAYEMS", "DTWEXBGS", "T10Y2Y", "WALCL", "M2SL"})
FRED_ATTRIBUTION = ("This product uses the FRED® API but is not endorsed or certified by the Federal Reserve Bank of "
                    "St. Louis.")
PAGE_LIMIT = 10_000
MAX_JSON_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True)
class FeedConfig:
    enabled: bool = False
    stocks: tuple[str, ...] = ("SPY", "QQQ")
    crypto: tuple[str, ...] = ("BTC/USD", "ETH/USD")
    stock_feed: str = "iex"                 # бесплатная лента; SIP — тоже бесплатно, но с задержкой 15 минут
    fred_series: tuple[str, ...] = ("DGS10", "DGS2", "FEDFUNDS", "CPIAUCSL", "UNRATE", "DTWEXBGS")
    max_pages: int = 5                      # страниц по 10 000 свечей на инструмент за запуск (догрузка — дальше)

    @classmethod
    def from_dict(cls, d: dict) -> FeedConfig:
        cfg = cls(enabled=bool(d.get("enabled", False)),
                  stocks=tuple(d.get("stocks", cls.stocks)), crypto=tuple(d.get("crypto", cls.crypto)),
                  stock_feed=str(d.get("stock_feed", "iex")),
                  fred_series=tuple(d.get("fred_series", cls.fred_series)),
                  max_pages=int(d.get("max_pages", 5)))
        for s in cfg.stocks:
            if not STOCK_RE.fullmatch(s):
                raise ValueError(f"market_feed.stocks: недопустимый тикер {s!r}")
        for s in cfg.crypto:
            if not CRYPTO_RE.fullmatch(s):
                raise ValueError(f"market_feed.crypto: недопустимая пара {s!r} (ожидается BTC/USD)")
        for s in cfg.fred_series:
            if s not in FRED_PUBLIC:
                raise ValueError(f"market_feed.fred_series: ряд {s!r} не в списке рядов без сторонних правообладателей")
        if cfg.stock_feed not in ("iex", "sip"):
            raise ValueError("market_feed.stock_feed: iex или sip")
        if not 1 <= cfg.max_pages <= 50:
            raise ValueError("market_feed.max_pages: от 1 до 50")
        return cfg


@dataclass
class FeedReport:
    alpaca: dict = field(default_factory=dict)
    fred: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def readiness() -> dict:
    """Откуда берутся ключи — без значений (credential / env / none)."""
    return {"alpaca": {"key_id": credentials.source(CRED_ALPACA_ID), "secret": credentials.source(CRED_ALPACA_SECRET)},
            "fred": credentials.source(CRED_FRED),
            **{k: credentials.source(v) for k, v in OTHER_KEYS.items()}}


def _alpaca_auth() -> dict[str, str] | None:
    kid, sec = credentials.get(CRED_ALPACA_ID), credentials.get(CRED_ALPACA_SECRET)
    if not (re.fullmatch(r"[A-Z0-9]{16,40}", kid) and re.fullmatch(r"[A-Za-z0-9/+=]{20,80}", sec)):
        return None
    return {"APCA-API-KEY-ID": kid, "APCA-API-SECRET-KEY": sec}


def _fred_key() -> str | None:
    k = credentials.get(CRED_FRED)
    return k if re.fullmatch(r"[a-z0-9]{32}", k) else None


def _iso(ts: datetime) -> str:
    return ts.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------ хранение

def _month_files(d: Path) -> list[Path]:
    return sorted(d.glob("*.parquet")) if d.is_dir() else []


def last_bar(d: Path) -> datetime | None:
    files = _month_files(d)
    if not files:
        return None
    con = duckdb.connect()
    try:
        v = con.execute("SELECT max(open_time) FROM read_parquet(?)", [[str(files[-1])]]).fetchone()[0]
    finally:
        con.close()
    return v.replace(tzinfo=UTC) if v is not None else None


def _sql_path(p: Path) -> str:
    """Путь как строковый литерал SQL (COPY и подзапросы не принимают параметры): кавычки экранируются."""
    return "'" + str(p).replace("'", "''") + "'"


def _write_atomic(con: duckdb.DuckDBPyConnection, query: str, dst: Path) -> None:
    tmp = dst.with_name(f".{dst.name}.{os.getpid()}.tmp")
    try:
        con.execute(f"COPY ({query}) TO {_sql_path(tmp)} (FORMAT PARQUET)")
        os.replace(tmp, dst)
    finally:
        if tmp.exists():
            tmp.unlink()


def append_bars(d: Path, df: pd.DataFrame) -> int:
    """Дописать свечи по месяцам; повторы по open_time отбрасываются (прежние строки не меняются). → новых строк."""
    if df.empty:
        return 0
    d.mkdir(parents=True, exist_ok=True)
    added = 0
    for ym, part in df.groupby(df["open_time"].dt.strftime("%Y-%m")):
        dst = d / f"{ym}.parquet"
        con = duckdb.connect()
        try:
            con.register("new", part)
            lit = _sql_path(dst)
            if dst.exists():
                q = (f"SELECT * FROM read_parquet({lit}) UNION ALL SELECT n.* FROM "
                     f"(SELECT DISTINCT ON (open_time) * FROM new) n WHERE n.open_time NOT IN "
                     f"(SELECT open_time FROM read_parquet({lit})) ORDER BY open_time")
                before = con.execute("SELECT count(*) FROM read_parquet(?)", [str(dst)]).fetchone()[0]
            else:
                q, before = "SELECT DISTINCT ON (open_time) * FROM new ORDER BY open_time", 0
            _write_atomic(con, q, dst)
            added += con.execute("SELECT count(*) FROM read_parquet(?)", [str(dst)]).fetchone()[0] - before
        finally:
            con.close()
    return added


# ------------------------------------------------------------------ Alpaca

def _alpaca_bars(fetcher: Fetcher, auth: dict[str, str], kind: str, symbol: str, start: datetime, end: datetime,
                 cfg: FeedConfig) -> tuple[pd.DataFrame, bool]:
    """Свечи 1Min за [start, end). → (таблица, есть ли ещё страницы)."""
    guard_forward_window(start, end)
    base = ("/v2/stocks/bars" if kind == "stock" else "/v1beta3/crypto/us/bars")
    q = (f"symbols={urlquote(symbol)}&timeframe=1Min&start={_iso(start)}&end={_iso(end)}&limit={PAGE_LIMIT}"
         f"&sort=asc" + (f"&feed={cfg.stock_feed}&adjustment=raw" if kind == "stock" else ""))
    rows: list[dict] = []
    token, pages = None, 0
    while pages < cfg.max_pages:
        url = f"https://{ALPACA_DATA_HOST}{base}?{q}" + (f"&page_token={urlquote(token)}" if token else "")
        r = fetcher.get(url, accept="application/json", max_bytes=MAX_JSON_BYTES,
                        allowed_hosts=frozenset({ALPACA_DATA_HOST}), respect_robots=False, auth_headers=auth)
        body = json.loads(r.body)
        rows.extend((body.get("bars") or {}).get(symbol) or [])
        token, pages = body.get("next_page_token"), pages + 1
        if not token:
            break
    df = pd.DataFrame([{"open_time": pd.Timestamp(b["t"]).tz_convert(None), "open": float(b["o"]),
                        "high": float(b["h"]), "low": float(b["l"]), "close": float(b["c"]),
                        "volume": float(b.get("v") or 0.0)} for b in rows],
                      columns=["open_time", "open", "high", "low", "close", "volume"])
    if not df.empty:
        df["open_time"] = df["open_time"].astype("datetime64[us]")
    return df, bool(token)


def run_alpaca(fetcher: Fetcher, root: Path, cfg: FeedConfig, now: datetime, rep: FeedReport) -> None:
    auth = _alpaca_auth()
    if auth is None:
        rep.alpaca = {"state": "нет ключа Alpaca (INTEL_ALPACA_KEY_ID / INTEL_ALPACA_SECRET)"}
        return
    end = now.astimezone(UTC).replace(second=0, microsecond=0) - timedelta(minutes=1)   # только завершённые минуты
    for kind, market, symbols in (("stock", "alpaca_iex", cfg.stocks), ("crypto", "alpaca_crypto", cfg.crypto)):
        for sym in symbols:
            d = root / "forward" / market / sym.replace("/", "")
            last = last_bar(d)
            start = max(FORWARD_MIN, last + timedelta(minutes=1)) if last else FORWARD_MIN
            key = f"{market}:{sym}"
            if start >= end:
                rep.alpaca[key] = {"new": 0, "more": False}
                continue
            try:
                df, more = _alpaca_bars(fetcher, auth, kind, sym, start, end, cfg)
                rep.alpaca[key] = {"new": append_bars(d, df), "more": more}
            except NetError as e:
                rep.errors.append(redact(f"{key}: {e.kind}: {e}")[:300])
                if e.kind in ("config", "rate_limited", "forbidden"):
                    return                           # ключ не подходит или просят подождать — остальные не трогать
            except (ValueError, KeyError, TypeError, IndexError) as e:
                rep.errors.append(f"{key}: неподходящий ответ: {type(e).__name__}")
            except (duckdb.Error, OSError, RuntimeError) as e:   # битый parquet, нет места, Holdout
                rep.errors.append(f"{key}: сбой записи или проверки: {type(e).__name__}")


# ------------------------------------------------------------------ FRED: живой контур без хранения

class FredLive:
    """Значения FRED по запросу — только в памяти этого объекта на время расчёта. Ничего не пишется на диск;
    объект не сериализуется; в ИИ значения не передаются (вызывающий код — только детерминированная проверка)."""

    def __init__(self, fetcher: Fetcher):
        self.fetcher = fetcher
        self._mem: dict[str, list[tuple[str, float]]] = {}

    def __getstate__(self):
        raise TypeError("значения FRED не сохраняются (условия FRED API)")

    def observations(self, series: str, start: str) -> list[tuple[str, float]]:
        """[(дата, значение)] с `start` (не раньше конца Holdout). Пропуски («.») отбрасываются."""
        if series not in FRED_PUBLIC:
            raise ValueError(f"ряд {series} не разрешён (сторонний правообладатель или не в списке)")
        start = max(start, FORWARD_MIN.date().isoformat())
        key = f"{series}:{start}"
        if key not in self._mem:
            k = _fred_key()
            if k is None:
                raise NetError("config", "нет ключа FRED (INTEL_FRED_API_KEY)")
            url = (f"https://{FRED_HOST}/fred/series/observations?series_id={series}&api_key={k}&file_type=json"
                   f"&observation_start={start}")
            r = self.fetcher.get(url, accept="application/json", max_bytes=MAX_JSON_BYTES,
                                 allowed_hosts=frozenset({FRED_HOST}), respect_robots=False)
            obs = json.loads(r.body).get("observations") or []
            self._mem[key] = [(o["date"], float(o["value"])) for o in obs
                              if o.get("value") not in (".", "", None) and o["date"] >= start]
        return self._mem[key]

    def close(self) -> None:
        self._mem.clear()


def run_fred(fetcher: Fetcher, root: Path, cfg: FeedConfig, now: datetime, rep: FeedReport) -> None:
    """Проверка доступности контура FRED: сколько наблюдений отдаёт каждый ряд. Значения не сохраняются и не
    выводятся — в отчёт попадают только счётчики."""
    if _fred_key() is None:
        rep.fred = {"state": "нет ключа FRED (INTEL_FRED_API_KEY)"}
        return
    live = FredLive(fetcher)
    try:
        for s in cfg.fred_series:
            try:
                rep.fred[s] = {"available": len(live.observations(s, FORWARD_MIN.date().isoformat()))}
            except NetError as e:
                rep.errors.append(redact(f"FRED {s}: {e.kind}: {e}")[:300])
                if e.kind in ("config", "rate_limited", "forbidden"):
                    return
            except (ValueError, KeyError) as e:
                rep.errors.append(f"FRED {s}: неподходящий ответ: {type(e).__name__}")
    finally:
        live.close()


def run(fetcher: Fetcher, root: Path, cfg: FeedConfig, now: datetime) -> dict:
    """Один проход: Alpaca, затем FRED. `root` — каталог `data/intel/market`."""
    rep = FeedReport()
    run_alpaca(fetcher, root, cfg, now, rep)
    run_fred(fetcher, root, cfg, now, rep)
    return {"alpaca": rep.alpaca, "fred": rep.fred, "errors": rep.errors}
