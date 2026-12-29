"""Чтение юнитов systemd и скриптов выкладки для тестов с маркером `ops` (Dxxx).

В публичной копии этих файлов нет: возвращается пустая строка, а сами тесты пропускаются (conftest).
"""
from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def ops_text(rel: str) -> str:
    f = ROOT / rel
    return f.read_text(encoding="utf-8") if f.exists() else ""


def need_file(rel: str) -> Path:
    """Закрытый модуль или реальная конфигурация, которых нет в публичной копии (Dxxx): тест пропускается по
    отсутствию файла, а не по ошибке импорта — в закрытом проекте сломанный импорт должен ронять тест."""
    f = ROOT / rel
    if not f.exists():
        pytest.skip(f"{rel} не входит в публичную копию")
    return f
