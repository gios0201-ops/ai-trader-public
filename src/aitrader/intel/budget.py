"""Бюджет внешних ресурсов (токены ИИ и пр.). Используется с этапа Э2; на Э1 — только учёт и проверка.

Решение владельца (Dxxx): бюджет Claude настраиваемый, приоритет — рабочим сессиям владельца, при исчерпании
исследователь приостанавливает обработку (задачи откладываются, не теряются). Платные API не подключаются.

Защита подписки (Dxxx): ИИ идёт через `claude -p` по той же подписке, что и `example-llm-filter` (виртуальный бот) и рабочие сессии владельца. Поэтому:
- бюджет по умолчанию 50 000 токенов в сутки, **жёсткий потолок** 100 000 — действует при каждой проверке, даже если
  через ATLAS сохранено большее значение;
- окно 01:00–05:00 UTC — между запусками фильтра;
- ответ подписки «лимит исчерпан» ставит ИИ на паузу до начала следующего окна (`pause_llm_until`) — без повторов;
- проверка идёт до вызова по оценке токенов; превышение за сутки — не больше одного вызова.
"""
from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from aitrader.intel.store import iso

DEFAULT_TOKENS_PER_DAY = 50_000
DEFAULT_HARD_CAP = 100_000
PAUSE_KEY = "llm_paused_until"
# ответы `claude -p`, означающие исчерпание лимита подписки или перегрузку: не повторять, ждать следующего окна
LIMIT_RE = re.compile(r"usage limit|rate.?limit|limit reached|limit will reset|quota|too many requests|\b429\b|"
                      r"credit balance", re.IGNORECASE)      # «overloaded» — временно: обычный повтор с отсрочкой


@dataclass(frozen=True)
class BudgetConfig:
    llm_tokens_per_day: int = DEFAULT_TOKENS_PER_DAY
    night_window_utc: tuple[int, int] | None = (1, 5)    # (с, до) часов UTC; None — без ограничения окна
    paused: bool = False                                  # ручная пауза владельцем
    hard_cap: int = DEFAULT_HARD_CAP                      # потолок: сильнее любого сохранённого значения

    @classmethod
    def from_dict(cls, d: dict) -> BudgetConfig:
        w = d.get("night_window_utc", cls.night_window_utc)
        if w is not None and (len(w) != 2 or not all(isinstance(h, int) and 0 <= h <= 23 for h in w) or w[0] == w[1]):
            raise ValueError("budget.night_window_utc: два разных часа UTC от 0 до 23 или null")
        cap = int(d.get("max_llm_tokens_per_day", cls.hard_cap))
        if cap < 0:
            raise ValueError("budget.max_llm_tokens_per_day: не меньше 0")
        return cls(int(d.get("llm_tokens_per_day", cls.llm_tokens_per_day)), tuple(w) if w else None,
                   bool(d.get("paused", False)), cap)

    @property
    def limit(self) -> int:
        return max(0, min(self.llm_tokens_per_day, self.hard_cap))


class BudgetExhausted(RuntimeError):
    """Бюджет исчерпан или обработка приостановлена — задачу отложить."""


def spent_today(con: sqlite3.Connection, kind: str = "llm_tokens", now: datetime | None = None) -> float:
    day = (now or datetime.now(UTC)).date().isoformat()
    return float(con.execute("SELECT COALESCE(SUM(amount), 0) FROM budget_ledger WHERE day = ? AND kind = ?",
                             (day, kind)).fetchone()[0])


def in_window(cfg: BudgetConfig, now: datetime) -> bool:
    if cfg.night_window_utc is None:
        return True
    a, b = cfg.night_window_utc
    h = now.hour
    return (a <= h or h < b) if a > b else (a <= h < b)


def paused_until(con: sqlite3.Connection, now: datetime) -> datetime | None:
    r = con.execute("SELECT value FROM settings WHERE key = ?", (PAUSE_KEY,)).fetchone()
    if not r:
        return None
    try:
        t = datetime.fromisoformat(r[0])
    except (TypeError, ValueError):
        return None
    return t if t > now else None


def next_window_start(cfg: BudgetConfig, now: datetime) -> datetime:
    """Начало следующего окна строго после текущих суток UTC (без окна — завтра 00:00 UTC)."""
    start_h = cfg.night_window_utc[0] if cfg.night_window_utc else 0
    t = (now + timedelta(days=1)).replace(hour=start_h, minute=0, second=0, microsecond=0)
    return t


def pause_llm_until(con: sqlite3.Connection, until: datetime, reason: str, now: datetime) -> None:
    """Пауза ИИ после ответа «лимит подписки». Вызывать вне транзакции (одна запись — автокоммит)."""
    con.execute("INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, 'engine') ON CONFLICT (key) "
                "DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = 'engine'",
                (PAUSE_KEY, iso(until), iso(now)))
    record(con, 0, kind="llm_pause", note=reason[:200], now=now)


def is_limit_error(error: str | None) -> bool:
    return bool(error) and LIMIT_RE.search(error) is not None


def check(con: sqlite3.Connection, cfg: BudgetConfig, need_tokens: int, now: datetime | None = None) -> None:
    now = now or datetime.now(UTC)
    if cfg.paused:
        raise BudgetExhausted("обработка приостановлена владельцем")
    if not in_window(cfg, now):
        raise BudgetExhausted("вне окна работы (приоритет рабочим сессиям владельца)")
    until = paused_until(con, now)
    if until is not None:
        raise BudgetExhausted(f"лимит подписки: пауза ИИ до {iso(until)}")
    if spent_today(con, now=now) + need_tokens > cfg.limit:
        raise BudgetExhausted("суточный бюджет токенов исчерпан")


def record(con: sqlite3.Connection, amount: float, kind: str = "llm_tokens", note: str = "",
           now: datetime | None = None) -> None:
    now = now or datetime.now(UTC)
    con.execute("INSERT INTO budget_ledger (at, day, kind, amount, note) VALUES (?, ?, ?, ?, ?)",
                (iso(now), now.date().isoformat(), kind, amount, note))
