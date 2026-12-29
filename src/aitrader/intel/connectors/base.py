"""Общие типы коннекторов (Э4, Dxxx).

Коннектор только получает и разбирает материалы. Разрешения, дедупликацию, версии правок, курсоры, состояние
источника и ограничения частоты держит `intel.fetch` — одинаково для всех площадок.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol

from aitrader.intel.net import Fetcher


@dataclass
class Item:
    external_id: str
    text: str
    published_at: str | None            # None — площадка не сообщила дату: берётся время первого получения
    title: str | None = None
    url: str | None = None
    edited_at: str | None = None
    media_kind: str = "post"
    meta: dict = field(default_factory=dict)


@dataclass
class Poll:
    items: list[Item] = field(default_factory=list)
    cursor: dict | None = None          # новый курсор (None — не менять)
    etag: str | None = None
    last_modified: str | None = None
    not_modified: bool = False
    http_status: int | None = None
    note: str | None = None             # подсказка владельцу (например, найдена лента RSS)
    more: bool = False                  # есть ещё данные (дозагрузка истории продолжится следующим запуском)


@dataclass
class Limits:
    max_items: int = 100
    max_text_chars: int = 200_000
    feed_max_bytes: int = 2 * 1024 * 1024
    page_max_bytes: int = 5 * 1024 * 1024


@dataclass
class PollCtx:
    con: sqlite3.Connection
    now: datetime
    cursor: dict
    etag: str | None
    last_modified: str | None
    limits: Limits


class ConfigProblem(ValueError):
    """Источник описан так, что его нельзя опросить (нет адреса ленты, channel_id и т. п.)."""


class Connector(Protocol):
    name: str
    default_interval_s: int

    def poll(self, src: sqlite3.Row, fetcher: Fetcher, ctx: PollCtx) -> Poll: ...


def host_of(url: str) -> str:
    rest = url.split("://", 1)[-1]
    return rest.split("/", 1)[0].split("?", 1)[0].lower()


def clip(text: str, limit: int) -> tuple[str, bool]:
    return (text, False) if len(text) <= limit else (text[:limit] + "\n[… текст обрезан по пределу]", True)
