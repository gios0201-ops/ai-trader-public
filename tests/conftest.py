"""Общие фикстуры. ВСЕ данные в тестах СИНТЕТИЧЕСКИЕ (инвариант 8): сгенерированы здесь, не с биржи."""

from __future__ import annotations

import datetime as dt
import io
import math
import zipfile
from pathlib import Path

import pytest

SYNTHETIC = "SYNTHETIC"  # маркер: в тестах нет реальных рыночных данных
OPS_PRESENT = (Path(__file__).resolve().parents[1] / "ops" / "systemd").is_dir()


def pytest_collection_modifyitems(config, items):
    """Публичная копия (Dxxx) не содержит юнитов systemd и скриптов выкладки: их проверки пропускаются явно.
    В закрытом репозитории каталог есть — проверки выполняются как прежде."""
    if OPS_PRESENT:
        return
    skip = pytest.mark.skip(reason="эксплуатация сервера не входит в публичную копию (Dxxx)")
    for item in items:
        if "ops" in item.keywords:
            item.add_marker(skip)


def kline_rows(month: str, unit: str = "ms", *, skip: set[int] = frozenset(), dup: set[int] = frozenset(),
               overrides: dict[int, dict] | None = None) -> list[list]:
    """Синтетические минутные свечи на весь месяц. unit: ms | us. Индекс = номер минуты в месяце."""
    y, m = map(int, month.split("-"))
    start = dt.datetime(y, m, 1, tzinfo=dt.UTC)
    nxt = dt.datetime(y + (m == 12), m % 12 + 1, 1, tzinfo=dt.UTC)
    minutes = int((nxt - start).total_seconds() // 60)
    mul = 1000 if unit == "ms" else 1_000_000
    one = 1
    rows = []
    for i in range(minutes):
        if i in skip:
            continue
        t = int(start.timestamp()) + 60 * i
        price = round(100.0 + 0.5 * math.sin(i / 50.0), 6)  # плавная синтетическая цена
        r = {"open": price, "high": price + 0.05, "low": price - 0.05, "close": round(100.0 + 0.5 * math.sin((i + 1) / 50.0), 6),
             "volume": 1.5, "trades": 10}
        r.update((overrides or {}).get(i, {}))
        row = [t * mul, r["open"], r["high"], r["low"], r["close"], r["volume"],
               (t + 60) * mul - one, r["volume"] * price, r["trades"], 0.7, 0.7 * price, 0]
        rows.append(row)
        if i in dup:
            rows.append(list(row))
    return rows


def make_zip(path: Path, csv_name: str, rows: list[list], header: str | None = None) -> Path:
    buf = io.StringIO()
    if header:
        buf.write(header + "\n")
    for r in rows:
        buf.write(",".join(str(x) for x in r) + "\n")
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(csv_name, buf.getvalue())
    return path


@pytest.fixture
def tmp_root(tmp_path: Path) -> Path:
    return tmp_path


@pytest.fixture(autouse=True)
def _intel_disk_is_ample(monkeypatch):
    """Предел диска исследователя (Dxxx) в тестах не зависит от свободного места на машине, где они идут
    (у раннеров CI бывает < 15 ГБ). Подменяется только замер раздела; квота считается по настоящему размеру
    каталога, а тесты предела задают `usage` явно."""
    try:
        from aitrader.intel import diskguard
    except ImportError:
        return
    gib = 1024 ** 3
    monkeypatch.setattr(diskguard, "disk_usage", lambda p: (1000 * gib, 100 * gib, 900 * gib), raising=True)
