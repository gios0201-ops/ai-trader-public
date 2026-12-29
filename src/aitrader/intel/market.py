"""Рыночные данные для проверки прогнозов, с защитой Holdout (Dxxx).

Два потока, которые не пересекаются:
- `ParquetMinuteSource` — исследовательские минутные свечи Binance проекта. Отдаёт только окна, целиком
  лежащие **до** `HOLDOUT_START` (<начало Holdout>). Запрос, задевающий Holdout, — `HoldoutClosed`.
- `ForwardSource` — отдельный поток «вперёд» для оперативной проверки чужих прогнозов. Свечи собираются после
  окончания периода Holdout (`engine.HOLDOUT_END`) в отдельный каталог `data/intel/market/forward/` и в
  исследования не попадают. Окна, начинающиеся раньше `FORWARD_MIN`, — `HoldoutClosed`. Сборщик потока —
  этап Э4/Э5 (нужна служба); здесь — только формат и чтение.

Прогнозы, окно которых задевает период Holdout, не проверяются: статус `holdout_closed`.
Движок отдаёт наружу только исходы прогнозов, а не сами цены.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Protocol

import duckdb
import numpy as np

from aitrader.holdout import HOLDOUT_END, HOLDOUT_START

HOLDOUT_FROM = datetime(HOLDOUT_START.year, HOLDOUT_START.month, HOLDOUT_START.day, tzinfo=UTC)
# Период Holdout включает весь день HOLDOUT_END; поток «вперёд» начинается со следующего дня.
FORWARD_MIN = datetime(HOLDOUT_END.year, HOLDOUT_END.month, HOLDOUT_END.day, tzinfo=UTC) + timedelta(days=1)

MARKET_DIRS = {"binance_spot": "spot", "binance_um": "um"}


class HoldoutClosed(RuntimeError):
    """Окно задевает закрытый период Holdout."""


class DataUnavailable(RuntimeError):
    """Нужных свечей нет (нет файлов, пропуски, инструмент не поддерживается)."""


@dataclass(frozen=True)
class Bars:
    ts: np.ndarray       # int64, секунды UTC начала минуты, по возрастанию
    open: np.ndarray
    high: np.ndarray
    low: np.ndarray
    close: np.ndarray

    def __len__(self) -> int:
        return len(self.ts)


class MarketSource(Protocol):
    name: str
    synthetic: bool

    def bars(self, market: str, symbol: str, start: datetime, end: datetime) -> Bars: ...


def guard_research_window(start: datetime, end: datetime) -> None:
    if end > HOLDOUT_FROM:
        raise HoldoutClosed(f"окно {start:%Y-%m-%d}…{end:%Y-%m-%d} задевает Holdout (с {HOLDOUT_FROM:%Y-%m-%d})")


def guard_forward_window(start: datetime, end: datetime) -> None:
    if start < FORWARD_MIN:
        raise HoldoutClosed(f"поток «вперёд» начинается с {FORWARD_MIN:%Y-%m-%d}; окно с {start:%Y-%m-%d}")


def _months(start: datetime, end: datetime) -> list[str]:
    out, y, m = [], start.year, start.month
    while (y, m) <= (end.year, end.month):
        out.append(f"{y:04d}-{m:02d}")
        y, m = (y + 1, 1) if m == 12 else (y, m + 1)
    return out


def _read_parquet(files: list[Path], start: datetime, end: datetime) -> Bars:
    if not files:
        raise DataUnavailable("нет файлов свечей за окно")
    con = duckdb.connect()
    try:
        rows = con.execute(
            "SELECT epoch(open_time)::BIGINT, open, high, low, close FROM read_parquet(?) "
            "WHERE open_time >= ? AND open_time < ? ORDER BY open_time",
            [[str(f) for f in files], start.replace(tzinfo=None), end.replace(tzinfo=None)],
        ).fetchall()
    finally:
        con.close()
    if not rows:
        raise DataUnavailable("в окне нет свечей")
    a = np.array(rows, dtype=float)
    return Bars(a[:, 0].astype(np.int64), a[:, 1], a[:, 2], a[:, 3], a[:, 4])


class ParquetMinuteSource:
    """Минутные свечи Binance проекта (только чтение, только до Holdout)."""

    synthetic = False

    def __init__(self, root: Path = Path("data/parquet/binance")):
        self.root = root
        self.name = f"binance-parquet:{root}"

    def bars(self, market: str, symbol: str, start: datetime, end: datetime) -> Bars:
        guard_research_window(start, end)
        if market not in MARKET_DIRS:
            raise DataUnavailable(f"рынок {market} не поддерживается")
        d = self.root / MARKET_DIRS[market] / "klines_1m" / f"symbol={symbol}"
        files = [d / f"{symbol}-1m-{ym}.parquet" for ym in _months(start, end - timedelta(seconds=1))]
        return _read_parquet([f for f in files if f.exists()], start, end)


class ForwardSource:
    """Отдельный поток свечей после Holdout (каталог `data/intel/market/forward/<market>/<symbol>/*.parquet`)."""

    synthetic = False

    def __init__(self, root: Path = Path("data/intel/market/forward")):
        self.root = root
        self.name = f"forward:{root}"

    def bars(self, market: str, symbol: str, start: datetime, end: datetime) -> Bars:
        guard_forward_window(start, end)
        d = self.root / market / symbol
        files = sorted(d.glob("*.parquet")) if d.is_dir() else []
        return _read_parquet(files, start, end)


class RoutedSource:
    """Выбор потока по окну: до Holdout — исследовательские свечи, после — поток «вперёд», между — отказ."""

    synthetic = False

    def __init__(self, research: MarketSource, forward: MarketSource | None = None):
        self.research, self.forward = research, forward
        self.name = f"routed({research.name}|{forward.name if forward else '-'})"

    def bars(self, market: str, symbol: str, start: datetime, end: datetime) -> Bars:
        if end <= HOLDOUT_FROM:
            return self.research.bars(market, symbol, start, end)
        if start >= FORWARD_MIN:
            if self.forward is None:
                raise DataUnavailable("поток «вперёд» не подключён")
            return self.forward.bars(market, symbol, start, end)
        raise HoldoutClosed(f"окно {start:%Y-%m-%d}…{end:%Y-%m-%d} задевает Holdout")


class SyntheticSource:
    """СИНТЕТИЧЕСКИЕ свечи для тестов: path(ts_seconds) → цена; high/low = цена ± spread."""

    synthetic = True

    def __init__(self, path: Callable[[np.ndarray], np.ndarray], spread: float = 0.0,
                 bars_override: dict[int, tuple[float, float, float, float]] | None = None):
        self.path, self.spread = path, spread
        self.override = bars_override or {}
        self.name = "synthetic"

    def bars(self, market: str, symbol: str, start: datetime, end: datetime) -> Bars:
        guard_research_window(start, end) if end <= FORWARD_MIN else guard_forward_window(start, end)
        t0 = int(start.timestamp()) // 60 * 60
        ts = np.arange(t0, int(end.timestamp()), 60, dtype=np.int64)
        if len(ts) == 0:
            raise DataUnavailable("пустое окно")
        c = np.asarray(self.path(ts), dtype=float)
        o = np.concatenate([[c[0]], c[:-1]])
        h = np.maximum(o, c) + self.spread
        lo = np.minimum(o, c) - self.spread
        for t, ohlc in self.override.items():
            i = (t - t0) // 60
            if 0 <= i < len(ts) and ts[i] == t:
                o[i], h[i], lo[i], c[i] = ohlc
        return Bars(ts, o, h, lo, c)
