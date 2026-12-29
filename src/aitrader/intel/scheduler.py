"""Автономная работа исследователя (этап Э5, Dxxx): цикл, расписание шагов, блокировка, восстановление после сбоев.

Один **цикл** (`python -m aitrader.intel cycle`) — короткий процесс. Его запускает таймер systemd (шаблон в
`ops/systemd/example-intel.*`, устанавливает только владелец) или человек вручную. Долгоживущего демона нет:
упавший цикл не оставляет зависшую службу, следующий запуск продолжает с сохранённого места.

- **Блокировка.** `flock` на файле `engine.lock` рядом с базой берут все команды движка, кроме `status`. Второй
  процесс, пока работает первый, сразу выходит и ничего не меняет.
- **Восстановление.** Раз блокировка наша, никакой другой процесс движка не работает. Поэтому цикл в состоянии
  `running` в `engine_runs` упал (`crashed`), его шаг получает отсрочку как при ошибке, а аренда задачи в очереди
  осиротела: задача возвращается в очередь, и это считается попыткой (процесс упал на ней — после `MAX_ATTEMPTS`
  она уходит в `dead`, иначе одна «тяжёлая» задача роняла бы каждый цикл и тратила бюджет ИИ бесконечно).
  Курсоры источников, `offset` бота и прогресс анализа частями хранятся в базе и переживают сбой (Э4).
- **Расписание.** У каждого шага свой интервал (`engine_steps.next_due_at`). Ошибка шага не останавливает
  остальные: шаг получает отсрочку 5 мин → 10 → … ≤ 6 ч, ошибка записывается, выполняется следующий шаг.
- **Пределы.** У цикла общий срок: после него новые шаги не начинаются (`deferred`, выполнятся в следующем цикле),
  но витрины строятся всегда. Анализ — последним среди шагов и сам перестаёт брать задачи по сроку цикла, поэтому
  не вытесняет проверки и статистику. Срок цикла ограничен (≤ 1200 с), а `TimeoutStartSec` службы больше него на
  время одной задачи ИИ.
- Сеть и ИИ в цикле — только если они включены в конфигурации И переданы флаги `--allow-network` / `--allow-llm`.
"""
from __future__ import annotations

import fcntl
import json
import os
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Self

from aitrader.intel.net import redact
from aitrader.intel.store import iso, parse_iso
from aitrader.intel.tasks import MAX_ATTEMPTS

LOCK_NAME = "engine.lock"
BACKOFF_BASE_S = 300
BACKOFF_MAX_S = 6 * 3600
TIMER_PERIOD_S = 300                    # шаблон таймера: раз в 5 минут
SERVICE_STALE_S = 6 * TIMER_PERIOD_S    # нет цикла по таймеру дольше — служба считается остановленной
MAX_CYCLE_LIMIT_S = 1200                # TimeoutStartSec шаблона (1800) ≥ срок цикла + одна задача ИИ (2 × 300 с)

# Порядок шагов: запросы владельца → каталог → получение → очередь → проверки → анализ → витрины.
# Анализ последним: он может занять весь остаток срока и не должен вытеснять дешёвые проверки и статистику.
DEFAULT_INTERVALS: dict[str, int] = {
    "control": 0,           # запросы управления из ATLAS — каждый цикл
    "catalog": 900,         # каталог и решения владельца (отзыв разрешений применяется не позже чем через 15 мин)
    "fetch": 0,             # у каждого источника своё расписание (Э4), шаг только опрашивает подошедшие
    "market": 3600,         # поток цен Alpaca и рядов FRED «вперёд» (Dxxx), раз в час
    "telegram": 240,        # каналы Telegram с согласием через MTProto (Dxxx): каждый запуск таймера (5 мин)
    "enqueue": 0,
    "verify": 3600,
    "claims": 3600,
    "stats": 3600,
    "dossiers": 6 * 3600,
    "discovery": 6 * 3600,  # поиск новых источников по ссылкам в собранных материалах (Э6), без сети
    "analyze": 0,           # ограничен бюджетом, окном работы ИИ и сроком цикла
    "views": 0,             # всегда, даже после срока цикла
}
STEP_RU = {"control": "запросы из ATLAS", "catalog": "каталог", "fetch": "получение материалов",
           "market": "рыночные данные", "telegram": "Telegram (MTProto)",
           "enqueue": "очередь анализа", "analyze": "анализ", "verify": "проверка прогнозов",
           "claims": "проверка утверждений", "stats": "статистика", "dossiers": "досье", "discovery": "поиск новых источников",
           "views": "витрины"}
RUN_RU = {"running": "идёт", "ok": "успешно", "partial": "с ошибками шагов", "crashed": "прерван"}


class EngineBusy(RuntimeError):
    """Другой процесс движка держит блокировку."""


MIN_NEXT_IN_S = 60


def _next_in(st: Step, res: object) -> int:
    """Срок следующего запуска шага. Шаг может попросить раньше обычного (`next_in_s` в результате) — например, пока
    дозагружается история рынка (Dxxx); позже интервала шаг не откладывается, чаще раза в минуту — тоже."""
    want = res.get("next_in_s") if isinstance(res, dict) else None
    if isinstance(want, int) and not isinstance(want, bool) and want > 0:
        return max(MIN_NEXT_IN_S, min(st.interval_s, want))
    return st.interval_s


@dataclass(frozen=True)
class Step:
    name: str
    fn: Callable[..., dict]
    interval_s: int = 0
    always: bool = False                # выполнять и после срока цикла (витрины)
    takes_stop: bool = False            # fn(stop): stop() — истёк ли срок цикла или нарушен предел диска
    heavy: bool = False                 # ресурсоёмкий шаг (сеть, ИИ, рост базы): не выполняется при нарушении предела диска


@dataclass(frozen=True)
class SchedulerConfig:
    max_cycle_s: int = 900
    intervals: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_INTERVALS))
    keep_runs_days: int = 60

    @classmethod
    def from_dict(cls, d: dict) -> SchedulerConfig:
        iv = dict(DEFAULT_INTERVALS)
        for k, v in (d.get("intervals") or {}).items():
            if k not in DEFAULT_INTERVALS:
                raise ValueError(f"scheduler.intervals: неизвестный шаг {k!r}")
            if not isinstance(v, int) or v < 0:
                raise ValueError(f"scheduler.intervals.{k}: нужно целое число секунд ≥ 0")
            iv[k] = v
        max_cycle = int(d.get("max_cycle_s", 900))
        if not 60 <= max_cycle <= MAX_CYCLE_LIMIT_S:
            raise ValueError(f"scheduler.max_cycle_s: от 60 до {MAX_CYCLE_LIMIT_S} секунд (TimeoutStartSec службы)")
        return cls(max_cycle_s=max_cycle, intervals=iv, keep_runs_days=max(int(d.get("keep_runs_days", 60)), 7))


class EngineLock:
    """Исключительная блокировка движка (flock). Снимается ядром и при аварийном завершении процесса."""

    def __init__(self, db_path: Path | str):
        self.path = Path(str(db_path)).with_name(LOCK_NAME) if str(db_path) != ":memory:" else None
        self.fd: int | None = None

    def __enter__(self) -> Self:
        if self.path is None:
            return self
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            os.close(fd)
            raise EngineBusy("движок уже работает в другом процессе — команда не выполнена") from e
        except BaseException:
            os.close(fd)
            raise
        self.fd = fd
        return self

    def __exit__(self, *exc) -> None:
        if self.fd is not None:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)
            self.fd = None


def _tx(con: sqlite3.Connection, fn: Callable[[], object]) -> object:
    con.execute("BEGIN IMMEDIATE")
    try:
        out = fn()
        con.execute("COMMIT")
        return out
    except BaseException:
        con.execute("ROLLBACK")
        raise


def _backoff_s(failures: int) -> int:
    return min(BACKOFF_BASE_S * 2 ** max(failures - 1, 0), BACKOFF_MAX_S)


def recover(con: sqlite3.Connection, now: datetime) -> dict:
    """Вызывать только под блокировкой: всё «идущее» в базе осталось от упавшего процесса."""
    ts = iso(now)

    def fix() -> dict:
        runs = con.execute("UPDATE engine_runs SET state = 'crashed', finished_at = ?, current_step = NULL, "
                           "error = COALESCE(error, 'процесс завершился, не закрыв цикл (сбой, сигнал или "
                           "перезагрузка)') WHERE state = 'running'", (ts,)).rowcount
        steps = 0
        for r in con.execute("SELECT name, failures FROM engine_steps WHERE last_status = 'running'").fetchall():
            fails = r["failures"] + 1
            con.execute("UPDATE engine_steps SET last_status = 'crashed', last_finished_at = ?, failures = ?, "
                        "last_error = 'шаг прерван вместе с циклом', next_due_at = ? WHERE name = ?",
                        (ts, fails, iso(now + timedelta(seconds=_backoff_s(fails))), r["name"]))
            steps += 1
        dead = con.execute("UPDATE tasks SET state = 'dead', attempts = attempts + 1, lease_until = NULL, "
                           "error = 'процесс движка падал при обработке этой задачи', updated_at = ? "
                           "WHERE state = 'leased' AND attempts + 1 >= ?", (ts, MAX_ATTEMPTS)).rowcount
        back = con.execute("UPDATE tasks SET state = 'pending', attempts = attempts + 1, lease_until = NULL, "
                           "next_at = ?, updated_at = ? WHERE state = 'leased'", (ts, ts)).rowcount
        return {"crashed_runs": runs, "crashed_steps": steps, "released_tasks": back, "dead_tasks": dead}
    return _tx(con, fix)  # type: ignore[return-value]


def _brief(res: object) -> dict:
    """Краткая сводка шага для журнала: только числа, флаги, короткие строки и размеры списков."""
    if not isinstance(res, dict):
        return {}
    out: dict = {}
    for k, v in list(res.items())[:30]:
        if isinstance(v, bool | int | float) or v is None:
            out[k] = v
        elif isinstance(v, str):
            out[k] = redact(v)[:120]
        elif isinstance(v, list | tuple | dict):
            out[k] = f"[{len(v)}]"
    return out


def _step_row(con: sqlite3.Connection, name: str) -> sqlite3.Row | None:
    return con.execute("SELECT * FROM engine_steps WHERE name = ?", (name,)).fetchone()


def run_cycle(con: sqlite3.Connection, steps: list[Step], cfg: SchedulerConfig, *, trigger: str = "manual",
              clock: Callable[[], datetime] = lambda: datetime.now(UTC),
              monotonic: Callable[[], float] = time.monotonic,
              guard: Callable[[], str | None] | None = None) -> dict:
    """Один цикл. Вызывать под `EngineLock`. → отчёт для CLI.

    `guard()` — предел диска (Dxxx, `diskguard.DiskGuard.reason`): None — можно, иначе причина. Проверяется перед
    каждым ресурсоёмким шагом и передаётся долгим шагам как сигнал остановки вместе со сроком цикла."""
    if trigger not in ("manual", "timer"):
        raise ValueError("trigger: manual или timer")
    start = clock()
    recovered = recover(con, start)
    run_id = con.execute("INSERT INTO engine_runs (started_at, state, trigger, pid, recovered) VALUES (?, 'running', "
                         "?, ?, ?)", (iso(start), trigger, os.getpid(), json.dumps(recovered))).lastrowid
    t0 = monotonic()
    report: dict = {"run_id": run_id, "trigger": trigger, "recovered": recovered, "steps": {}}
    counts = {"ok": 0, "failed": 0, "deferred": 0}

    def expired() -> bool:
        return monotonic() - t0 > cfg.max_cycle_s

    def disk_reason() -> str | None:
        r = guard() if guard is not None else None
        if r:
            report["disk_guard"] = r
        return r

    def stop() -> bool:
        return expired() or disk_reason() is not None

    def book(sql: str, args: tuple) -> None:
        """Служебная запись. Её сбой (например, «диск заполнен») не срывает цикл и витрины — только отмечается."""
        try:
            if con.in_transaction:
                con.execute("ROLLBACK")
            con.execute(sql, args)
        except sqlite3.Error as e:
            report.setdefault("bookkeeping_errors", []).append(f"{type(e).__name__}: {e}"[:200])

    def progress() -> None:
        book("UPDATE engine_runs SET steps_ok = ?, steps_failed = ?, steps_deferred = ? WHERE id = ?",
             (counts["ok"], counts["failed"], counts["deferred"], run_id))

    def failed(st: Step, row: sqlite3.Row | None, err: str, s0: float) -> None:
        counts["failed"] += 1
        fails = (row["failures"] if row else 0) + 1
        end = clock()
        nxt = end + timedelta(seconds=_backoff_s(fails))
        book("UPDATE engine_steps SET last_status = 'error', last_finished_at = ?, last_error = ?, failures = ?, "
             "next_due_at = ?, last_duration_ms = ? WHERE name = ?",
             (iso(end), err, fails, iso(nxt), int((monotonic() - s0) * 1000), st.name))
        report["steps"][st.name] = {"status": "error", "error": err, "retry_at": iso(nxt)}
        progress()

    try:
        for st in steps:
            now = clock()
            try:
                row = _step_row(con, st.name)
            except sqlite3.Error:
                row = None
            due = row is None or not row["next_due_at"] or parse_iso(row["next_due_at"]) <= now
            if not st.always and not due:
                report["steps"][st.name] = {"status": "not_due", "next_due_at": row["next_due_at"] if row else None}
                continue
            if not st.always and expired():
                counts["deferred"] += 1
                report["steps"][st.name] = {"status": "deferred"}
                progress()
                continue
            if st.heavy and (why := disk_reason()):
                # не ошибка и не отсрочка: шаг попробует снова в следующем цикле, когда место освободится. В счётчики
                # не входит, чтобы цикл не числился «с ошибками» всё время действия предела: состояние предела
                # показывается отдельно (`disk_guard`).
                report["steps"][st.name] = {"status": "disk_guard", "reason": why}
                progress()
                continue
            book("INSERT INTO engine_steps (name, last_status, last_started_at, last_run_id) VALUES (?, 'running', ?, ?) "
                 "ON CONFLICT (name) DO UPDATE SET last_status = 'running', last_started_at = excluded.last_started_at, "
                 "last_run_id = excluded.last_run_id", (st.name, iso(now), run_id))
            book("UPDATE engine_runs SET current_step = ? WHERE id = ?", (st.name, run_id))
            s0 = monotonic()
            try:
                res = st.fn(stop) if st.takes_stop else st.fn()
            except Exception as e:  # noqa: BLE001 — изоляция шага: сбой одного не останавливает остальные
                failed(st, row, redact(f"{type(e).__name__}: {e}")[:500], s0)
                continue
            if con.in_transaction:                      # шаг не закрыл свою транзакцию — его работа не принимается
                con.execute("ROLLBACK")
                failed(st, row, "RuntimeError: шаг оставил незавершённую транзакцию — изменения отменены", s0)
                continue
            counts["ok"] += 1
            end = clock()
            nxt = end + timedelta(seconds=_next_in(st, res))
            book("UPDATE engine_steps SET last_status = 'ok', last_finished_at = ?, last_ok_at = ?, last_error = NULL, "
                 "failures = 0, next_due_at = ?, last_duration_ms = ?, last_summary = ? WHERE name = ?",
                 (iso(end), iso(end), iso(nxt), int((monotonic() - s0) * 1000),
                  json.dumps(_brief(res), ensure_ascii=False), st.name))
            report["steps"][st.name] = {"status": "ok", "result": res}
            progress()
    except BaseException as e:
        # SIGTERM (SystemExit) или Ctrl+C: цикл закрывается как прерванный, шаг получает отсрочку, исключение — дальше.
        why = f"прерван: {type(e).__name__}"
        end = clock()
        book("UPDATE engine_runs SET state = 'crashed', finished_at = ?, current_step = NULL, error = ?, steps_ok = ?, "
             "steps_failed = ?, steps_deferred = ? WHERE id = ?",
             (iso(end), why, counts["ok"], counts["failed"], counts["deferred"], run_id))
        try:
            running = con.execute("SELECT name, failures FROM engine_steps WHERE last_status = 'running'").fetchall()
        except sqlite3.Error:
            running = []
        for r in running:
            fails = r["failures"] + 1
            book("UPDATE engine_steps SET last_status = 'crashed', last_finished_at = ?, last_error = ?, failures = ?, "
                 "next_due_at = ? WHERE name = ?",
                 (iso(end), why, fails, iso(end + timedelta(seconds=_backoff_s(fails))), r["name"]))
        raise
    state = "ok" if not counts["failed"] and not counts["deferred"] else "partial"
    end = clock()
    summary = {k: v["status"] for k, v in report["steps"].items()}
    book("UPDATE engine_runs SET state = ?, finished_at = ?, current_step = NULL, steps_ok = ?, steps_failed = ?, "
         "steps_deferred = ?, summary = ? WHERE id = ?",
         (state, iso(end), counts["ok"], counts["failed"], counts["deferred"],
          json.dumps(summary, ensure_ascii=False), run_id))
    book("DELETE FROM engine_runs WHERE state != 'running' AND started_at < ?",
         (iso(end - timedelta(days=cfg.keep_runs_days)),))
    report.update({"state": state, "steps_ok": counts["ok"], "steps_failed": counts["failed"],
                   "steps_deferred": counts["deferred"], "duration_s": round(monotonic() - t0, 1)})
    return report


def _error_kind(text: str | None) -> str | None:
    """В витрину — только вид ошибки (класс исключения), как у ошибок очереди закрытых источников: полный текст
    мог бы содержать имя закрытого источника, путь или фрагмент материала. Полный текст остаётся в базе."""
    if not text:
        return None
    return text.split(":", 1)[0][:80]


def state(con: sqlite3.Connection, now: datetime) -> dict:
    """Состояние автономной работы для витрин ATLAS (без содержимого материалов).

    Витрины строятся шагом `views` внутри цикла. Поэтому собственный, ещё не закрытый цикл этого процесса
    показывается как **последний** (снимок: итог по уже выполненным шагам), а не как «идущий шаг витрины».
    «Идущим» считается только цикл другого процесса.
    """
    pid = os.getpid()

    def run_view(r: sqlite3.Row | None, snapshot: bool = False) -> dict | None:
        if r is None:
            return None
        st = r["state"]
        if snapshot:
            st = "partial" if r["steps_failed"] or r["steps_deferred"] else "ok"
        return {"id": r["id"], "started_at": r["started_at"], "finished_at": iso(now) if snapshot else r["finished_at"],
                "state": st, "state_ru": RUN_RU.get(st, st), "trigger": r["trigger"],
                "current_step": None if snapshot else r["current_step"],
                "current_step_ru": None if snapshot else STEP_RU.get(r["current_step"] or "", None),
                "steps_ok": r["steps_ok"], "steps_failed": r["steps_failed"], "steps_deferred": r["steps_deferred"],
                "error": _error_kind(r["error"]), "snapshot": snapshot}
    own = con.execute("SELECT * FROM engine_runs WHERE state = 'running' AND pid = ? ORDER BY id DESC LIMIT 1",
                      (pid,)).fetchone()
    other = con.execute("SELECT * FROM engine_runs WHERE state = 'running' AND (pid IS NULL OR pid != ?) "
                        "ORDER BY id DESC LIMIT 1", (pid,)).fetchone()
    last = run_view(own, snapshot=True) if own else run_view(
        con.execute("SELECT * FROM engine_runs WHERE state != 'running' ORDER BY id DESC LIMIT 1").fetchone())
    timer = con.execute("SELECT MAX(started_at) FROM engine_runs WHERE trigger = 'timer'").fetchone()[0]
    week = iso(now - timedelta(days=7))
    agg = con.execute("SELECT COUNT(*), SUM(state = 'ok'), SUM(state = 'partial'), SUM(state = 'crashed') "
                      "FROM engine_runs WHERE started_at >= ? AND state != 'running'", (week,)).fetchone()
    wk = {"runs": agg[0] or 0, "ok": agg[1] or 0, "partial": agg[2] or 0, "crashed": agg[3] or 0}
    if own:
        wk["runs"] += 1
        wk[last["state"]] += 1
    steps = []
    for r in con.execute("SELECT * FROM engine_steps"):
        status = r["last_status"]
        if own and status == "running" and r["last_run_id"] == own["id"]:
            status = "ok"                               # это сам шаг витрин: если он упадёт, витрина не запишется
        steps.append({"name": r["name"], "name_ru": STEP_RU.get(r["name"], r["name"]), "status": status,
                      "last_ok_at": r["last_ok_at"], "last_finished_at": r["last_finished_at"],
                      "next_due_at": r["next_due_at"], "failures": r["failures"], "error": _error_kind(r["last_error"]),
                      "duration_ms": r["last_duration_ms"]})
    order = {k: i for i, k in enumerate(DEFAULT_INTERVALS)}
    steps.sort(key=lambda s: order.get(s["name"], 99))
    # шаги «каждый цикл» всегда уже пора — показываем ближайший шаг со своим интервалом или отсрочкой
    due = [s["next_due_at"] for s in steps if s["next_due_at"] and s["last_finished_at"]
           and s["next_due_at"] > s["last_finished_at"]]
    service = bool(timer and now - parse_iso(timer) <= timedelta(seconds=SERVICE_STALE_S))
    return {"service": service, "service_stale_s": SERVICE_STALE_S, "last_timer_run_at": timer, "last_run": last,
            "current_run": run_view(other), "next_due_at": min(due) if due else None, "steps": steps,
            "failing_steps": [s["name"] for s in steps if s["status"] in ("error", "crashed")], "week": wk,
            "disk_guard": disk_guard_state(con)}


DISK_GUARD_KEY = "disk_guard"


def disk_guard_state(con: sqlite3.Connection) -> dict | None:
    """Последнее состояние предела диска (Dxxx): {active, reason, since, snapshot} или None (не проверялось)."""
    try:
        r = con.execute("SELECT value FROM settings WHERE key = ?", (DISK_GUARD_KEY,)).fetchone()
    except sqlite3.Error:
        return None
    if not r:
        return None
    try:
        d = json.loads(r[0])
    except (TypeError, ValueError):
        return None
    return d if isinstance(d, dict) else None


def record_disk_guard(con: sqlite3.Connection, reason: str | None, snapshot: dict, now: datetime) -> dict | None:
    """Сохранить состояние предела диска. → событие для ATLAS, если состояние сменилось (иначе None)."""
    prev = disk_guard_state(con) or {}
    active = reason is not None
    changed = bool(prev.get("active")) != active
    since = iso(now) if changed or not prev.get("since") else prev["since"]
    state_ = {"active": active, "reason": reason, "since": since, "checked_at": iso(now), "snapshot": snapshot}
    con.execute("INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, 'engine') ON CONFLICT (key) "
                "DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = 'engine'",
                (DISK_GUARD_KEY, json.dumps(state_, ensure_ascii=False), iso(now)))
    if not changed and prev:
        return None
    if active:
        return {"at": iso(now), "type": "intel_status",
                "text": f"⛔ сбор и анализ остановлены: {reason}. Витрины и проверка прогнозов продолжаются"}
    if prev:                                            # первое «в норме» без прежней остановки не сообщаем
        return {"at": iso(now), "type": "intel_status", "text": "✅ место на диске в норме — сбор и анализ возобновлены"}
    return None
