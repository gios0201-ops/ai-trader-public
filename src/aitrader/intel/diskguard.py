"""Ограничение диска исследователя во время цикла (Dxxx, подготовка запуска П1).

Решение владельца (29.12.2026): квота данных исследователя 3 ГБ; ресурсоёмкие операции (получение материалов, анализ
ИИ, поиск источников) останавливаются, если на разделе свободно меньше 15 ГБ или он заполнен на 90 % и больше.

Три уровня, от мягкого к жёсткому:
1. **Перед шагом** планировщик спрашивает `DiskGuard.reason()`; при нарушении ресурсоёмкий шаг пропускается
   (статус `disk_guard`, без отсрочки и без ошибки), лёгкие шаги и витрины выполняются.
2. **Во время шага** тот же вопрос — сигнал остановки: получение материалов проверяет его перед каждым источником,
   анализ — перед каждой задачей. Начатая единица работы доводится, новая не берётся. Ответ кэшируется на
   `recheck_s` секунд, чтобы не обходить каталог на каждой задаче.
3. **Жёсткий предел базы**: `PRAGMA max_page_count` (см. `db_page_limit`). SQLite не даст базе вырасти больше
   доли квоты — запись получит «database or disk is full», шаг завершится ошибкой, цикл продолжится.
   Размер одного ответа сети ограничен отдельно (`net.py`, `feed_max_bytes`/`page_max_bytes`).

Без root каталог нельзя ограничить квотой файловой системы. Жёсткая квота 3 ГБ — образ ext4, смонтированный в
`data/intel` (вариант с отдельным пользователем, `docs/…`); тогда этот модуль —
ранняя мягкая остановка, а образ — предел, который не обойти.

Свободное место и заполнение меряются на **общем** разделе, а не внутри образа: если `data/intel` — точка
монтирования, берётся первый предок, который ей не является (`fs_path`), либо явный `disk.fs_path` из конфигурации.
Иначе `statvfs` вернул бы размеры образа (≈ 3 ГиБ) и предел «< 15 ГБ свободно» срабатывал бы всегда.
Квота считается по размеру самого каталога (`dir_size`, внутри образа).
"""
from __future__ import annotations

import os
import shutil
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

GIB = 1024 ** 3
disk_usage = shutil.disk_usage      # точка подмены в тестах
DB_SHARE = 0.8          # доля квоты, которую может занять база (остальное — витрины, рабочий каталог ИИ, импорт)


@dataclass(frozen=True)
class DiskLimits:
    min_free_gb: float = 15.0
    max_used_pct: float = 90.0
    quota_gb: float = 3.0
    recheck_s: float = 30.0
    fs_path: str | None = None      # где мерить общий раздел; по умолчанию — первый предок вне точек монтирования

    @classmethod
    def from_dict(cls, d: dict | None) -> DiskLimits:
        d = d or {}
        lim = cls(float(d.get("min_free_gb", cls.min_free_gb)), float(d.get("max_used_pct", cls.max_used_pct)),
                  float(d.get("quota_gb", cls.quota_gb)), float(d.get("recheck_s", cls.recheck_s)),
                  str(d["fs_path"]) if d.get("fs_path") else None)
        if not (0 < lim.max_used_pct <= 100 and lim.min_free_gb >= 0 and lim.quota_gb > 0 and lim.recheck_s >= 0):
            raise ValueError("disk: min_free_gb ≥ 0, 0 < max_used_pct ≤ 100, quota_gb > 0, recheck_s ≥ 0")
        return lim


def dir_size(root: Path) -> int:
    """Размер каталога в байтах (по выделенным блокам, без перехода по ссылкам и на другие разделы)."""
    total = 0
    try:
        dev = root.stat().st_dev
    except FileNotFoundError:
        return 0
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            it = os.scandir(d)
        except (FileNotFoundError, PermissionError, NotADirectoryError):
            continue
        with it:
            for e in it:
                try:
                    st = e.stat(follow_symlinks=False)
                except (FileNotFoundError, PermissionError):
                    continue
                if e.is_dir(follow_symlinks=False):
                    if st.st_dev == dev:
                        stack.append(Path(e.path))
                else:
                    total += st.st_blocks * 512
    return total


def fs_path(data_dir: Path, ismount: Callable[[Path], bool] = os.path.ismount) -> Path:
    """Каталог на общем разделе для замера: `data_dir` (или его ближайший существующий предок), поднятый выше
    всех точек монтирования, кроме корня. Для образа в `data/intel` это `data/`."""
    p = Path(data_dir)
    while not p.exists() and p != p.parent:
        p = p.parent
    while ismount(p) and p != p.parent:
        p = p.parent
    return p


def db_page_limit(limits: DiskLimits, page_size: int) -> int:
    return max(1, int(limits.quota_gb * GIB * DB_SHARE) // page_size)


class DiskGuard:
    """`reason()` → None, если ресурсоёмкая работа разрешена, иначе понятная причина на русском."""

    def __init__(self, data_dir: Path, limits: DiskLimits = DiskLimits(),
                 usage: Callable[[Path], tuple[int, int, int]] | None = None,
                 size: Callable[[Path], int] = dir_size, monotonic: Callable[[], float] = time.monotonic,
                 ismount: Callable[[Path], bool] = os.path.ismount):
        self.data_dir, self.limits = Path(data_dir), limits
        self._ismount = ismount
        self._usage = usage or (lambda p: tuple(disk_usage(p)))
        self._size, self._mono = size, monotonic
        self._at: float | None = None
        self._last: str | None = None
        self.snapshot: dict = {}

    def _measure(self) -> str | None:
        p = Path(self.limits.fs_path) if self.limits.fs_path else fs_path(self.data_dir, self._ismount)
        _total, used, free = self._usage(p)
        own = self._size(self.data_dir)
        # как df и ATLAS disk-guard: от места, доступного без резерва root (used + free), а не от полного объёма —
        # иначе при резерве 5 % порог «90 %» срабатывал бы, только когда df показывает ≈ 95 %
        pct = 100.0 * used / (used + free) if used + free else 100.0
        lim = self.limits
        self.snapshot = {"free_gb": round(free / GIB, 2), "used_pct": round(pct, 1), "intel_gb": round(own / GIB, 3),
                         "min_free_gb": lim.min_free_gb, "max_used_pct": lim.max_used_pct, "quota_gb": lim.quota_gb}
        if free < lim.min_free_gb * GIB:
            return f"на диске свободно {free / GIB:.1f} ГБ < {lim.min_free_gb:g} ГБ"
        if pct >= lim.max_used_pct:
            return f"диск заполнен на {pct:.1f} % ≥ {lim.max_used_pct:g} %"
        if own >= lim.quota_gb * GIB:
            return f"данные исследователя {own / GIB:.2f} ГБ ≥ квоты {lim.quota_gb:g} ГБ"
        return None

    def reason(self, force: bool = False) -> str | None:
        now = self._mono()
        if force or self._at is None or now - self._at >= self.limits.recheck_s:
            try:
                self._last = self._measure()
            except OSError as e:                 # не удалось измерить — считаем, что работать нельзя
                self._last = f"не удалось проверить диск: {type(e).__name__}"
            self._at = now
        return self._last

    def blocked(self) -> bool:
        return self.reason() is not None
