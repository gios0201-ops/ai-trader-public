"""Сверка котировок и резервные источники (Dxxx).

- `FallbackSource` — поток «вперёд» с резервом: для рынка `binance_spot` при отсутствии свечей или пропусках
  (покрытие окна меньше `min_coverage`) берётся первый резерв с полным покрытием (`bybit_spot`, затем `okx_spot`).
  Источники не смешиваются внутри окна: окно целиком берётся из одного потока, а какой — видно в `last_used`.
- `reconcile` — расхождение минутных закрытий одного символа между биржами относительно медианы бирж и пропуски
  по каждой бирже. Результат — витрина качества данных для ATLAS; цены наружу не отдаются, только доли и счётчики.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import duckdb

from aitrader.intel.market import Bars, DataUnavailable, ForwardSource

BACKUPS = {"binance_spot": ("bybit_spot", "okx_spot")}
VENUES = ("binance_spot", "bybit_spot", "okx_spot", "alpaca_crypto")


def venue_symbol(venue: str, symbol: str) -> str:
    """Символ в потоке биржи: у Alpaca крипта котируется к USD (BTCUSDT → BTCUSD; разница USDT/USD обычно < 0,1 %)."""
    return symbol[:-1] if venue == "alpaca_crypto" and symbol.endswith("USDT") else symbol


class FallbackSource:
    synthetic = False

    def __init__(self, forward: ForwardSource, backups: dict[str, tuple[str, ...]] | None = None,
                 min_coverage: float = 0.99):
        # Порог как у verify.resolve (0.99): основной поток с меньшим покрытием заменяется резервом, если тот полнее.
        self.forward, self.backups, self.min_coverage = forward, backups or BACKUPS, min_coverage
        self.name = f"fallback({forward.name})"
        self.last_used: str | None = None

    def _coverage(self, b: Bars, start: datetime, end: datetime) -> float:
        expected = max(1, int((end - start).total_seconds() // 60))
        return len(b) / expected

    def bars(self, market: str, symbol: str, start: datetime, end: datetime) -> Bars:
        """Рынок без резерва читается как раньше (неполные окна не отвергаются: решает потребитель). С резервом —
        основной поток, если он полон, иначе самый полный из основного и резервных."""
        if market not in self.backups:
            self.last_used = market
            return self.forward.bars(market, symbol, start, end)
        best: tuple[float, str, Bars] | None = None
        for m in (market, *self.backups[market]):
            try:
                b = self.forward.bars(m, symbol, start, end)
            except DataUnavailable:
                continue
            cov = self._coverage(b, start, end)
            if cov >= self.min_coverage:
                self.last_used = m
                return b
            if best is None or cov > best[0]:
                best = (cov, m, b)
        if best is None:
            raise DataUnavailable(f"нет свечей {symbol} ни в основном, ни в резервных потоках")
        self.last_used = best[1]
        return best[2]


def _closes(root: Path, venue: str, symbol: str, start: datetime, end: datetime) -> dict[int, float]:
    d = root / "forward" / venue / symbol
    files = sorted(d.glob("*.parquet")) if d.is_dir() else []
    if not files:
        return {}
    con = duckdb.connect()
    try:
        rows = con.execute("SELECT epoch(open_time)::BIGINT, close FROM read_parquet(?) WHERE open_time >= ? AND "
                           "open_time < ?", [[str(f) for f in files], start.replace(tzinfo=None),
                                             end.replace(tzinfo=None)]).fetchall()
    finally:
        con.close()
    return dict(rows)


def reconcile(root: Path, symbol: str, now: datetime, hours: int = 24, tolerance: float = 0.005) -> dict:
    """Сверка за последние `hours` часов (завершённые минуты)."""
    end = now.astimezone(UTC).replace(second=0, microsecond=0)
    start = end - timedelta(hours=hours)
    data = {v: _closes(root, v, venue_symbol(v, symbol), start, end) for v in VENUES}
    expected = hours * 60
    out: dict = {"symbol": symbol, "window_h": hours, "tolerance": tolerance, "venues": {}}
    minutes = sorted(set().union(*[set(x) for x in data.values()]))
    worst = 0.0
    for v in VENUES:
        out["venues"][v] = {"coverage": round(len(data[v]) / expected, 4), "deviations": 0, "max_dev": 0.0}
    compared = 0
    for t in minutes:
        vals = {v: data[v][t] for v in VENUES if t in data[v]}
        if len(vals) < 2:
            continue
        compared += 1
        xs = sorted(vals.values())
        med = xs[len(xs) // 2] if len(xs) % 2 else (xs[len(xs) // 2 - 1] + xs[len(xs) // 2]) / 2
        for v, x in vals.items():
            dev = abs(x / med - 1) if med else 0.0
            st = out["venues"][v]
            st["max_dev"] = round(max(st["max_dev"], dev), 6)
            if dev > tolerance:
                st["deviations"] += 1
            worst = max(worst, dev)
    out["compared_minutes"] = compared
    out["ok"] = compared > 0 and worst <= tolerance
    return out
