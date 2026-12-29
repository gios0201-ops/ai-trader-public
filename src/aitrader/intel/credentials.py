"""Ключи исследователя (Dxxx): YouTube Data API, бот-сборщик Telegram, белый список управления.

Порядок поиска:
1. `$CREDENTIALS_DIRECTORY/<имя>` — файлы, которые systemd передаёт службе через `LoadCredential=` (рекомендуемый
   вариант запуска: отдельный пользователь `example-intel`). Исходные файлы принадлежат root, копии видит только
   процесс службы — другие процессы учётной записи владельца их прочитать не могут.
2. Переменная окружения с тем же именем — пользовательская служба (`EnvironmentFile=researcher.env`) и ручной запуск.
   Защиты от других процессов той же учётной записи этот вариант не даёт (`/proc/<pid>/environ`, сам файл 600).

Значения не печатаются, не пишутся в базу, витрины и журналы.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
MAX_BYTES = 4096


def credential_path(name: str) -> Path | None:
    """Путь к файлу ключа, переданному systemd, или None."""
    d = os.environ.get("CREDENTIALS_DIRECTORY")
    if not d or not NAME_RE.fullmatch(name):
        return None
    p = Path(d) / name
    return p if p.is_file() else None


def get(name: str) -> str:
    """Значение ключа ('' — не задан). Файл systemd сильнее переменной окружения."""
    p = credential_path(name)
    if p is not None:
        with p.open("rb") as fh:
            raw = fh.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError(f"ключ {name}: файл больше {MAX_BYTES} байт")
        return raw.decode("utf-8", errors="strict").strip()
    return os.environ.get(name, "").strip()


def source(name: str) -> str:
    """Откуда берётся ключ — для отчёта о готовности, без значения: credential / env / none."""
    p = credential_path(name)
    if p is not None:
        return "credential" if p.stat().st_size > 0 else "none"       # пустой файл LoadCredential — ключ не задан
    return "env" if os.environ.get(name, "").strip() else "none"
