"""Запись в базу знаний: каталог, публикации с версиями и дедупликацией, знания, прогнозы.

Правила (внутренний документ, раздел 3):
- публикация уникальна по (источник, внешний id); изменение текста создаёт новую версию, старые не удаляются;
- близкие тексты (simhash) помечаются `near_dup_of`, но не склеиваются автоматически;
- одно знание — одна запись, каждая публикация-подтверждение — отдельная цитата;
- импорт закрытых и Telegram-источников требует записанного разрешения (`import_allowed` + `consent_basis`).
"""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from aitrader.intel.sourceurl import identity
from aitrader.intel.textutil import hamming, normalize, sha256, simhash

NEAR_DUP_MAX_DIST = 6          # расстояние Хэмминга simhash (из 64); только пометка, без склейки
NEAR_DUP_WINDOW_DAYS = 7
NEAR_DUP_MIN_CHARS = 80        # короткие посты («🚀», «+») не сравниваются


class PermissionDenied(RuntimeError):
    """Действие не разрешено решением владельца или согласием автора (Dxxx)."""


def now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        raise ValueError("время без часового пояса")
    return dt.astimezone(UTC).replace(microsecond=0).isoformat()


def parse_iso(s: str) -> datetime:
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        raise ValueError(f"время без часового пояса: {s}")
    return dt.astimezone(UTC)


# ---------------------------------------------------------------- каталог

def upsert_author(con: sqlite3.Connection, a: dict) -> int:
    ts = now_iso()
    cols = ("name", "kind", "language", "specialization", "verifiability", "value", "notes", "catalog_ref")
    vals = {c: a.get(c) for c in cols}
    vals["kind"] = vals["kind"] or "trader"
    markets = json.dumps(a.get("markets", []), ensure_ascii=False)
    flags = json.dumps(a.get("red_flags", []), ensure_ascii=False)
    row = con.execute("SELECT id FROM authors WHERE key = ?", (a["key"],)).fetchone()
    if row:
        con.execute(
            f"UPDATE authors SET {', '.join(f'{c} = ?' for c in cols)}, markets = ?, red_flags = ?, updated_at = ? "
            "WHERE id = ?", (*vals.values(), markets, flags, ts, row["id"]))
        author_id = row["id"]
    else:
        cur = con.execute(
            f"INSERT INTO authors (key, {', '.join(cols)}, markets, red_flags, created_at, updated_at) "
            f"VALUES (?, {', '.join('?' * len(cols))}, ?, ?, ?, ?)",
            (a["key"], *vals.values(), markets, flags, ts, ts))
        author_id = cur.lastrowid
    for al in a.get("aliases", []):
        con.execute(
            "INSERT INTO author_aliases (author_id, platform, handle, confirmed, basis) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT (platform, handle) DO UPDATE SET confirmed = excluded.confirmed, basis = excluded.basis",
            (author_id, al["platform"], al["handle"], int(al.get("confirmed", False)), al.get("basis")))
    return int(author_id)


def _absorb_discovered(con: sqlite3.Connection, key: str, locator: str, added_by: str) -> sqlite3.Row | None:
    """Э6 (Dxxx): владелец внёс в каталог канал, который поиск уже предложил (`added_by='discovery'`). Вместо дубля
    запись поиска получает ключ каталога и дальше обновляется его полями; ссылка кандидата переводится на новый ключ."""
    ident = identity(locator)
    if ident is None:
        return None
    for r in con.execute("SELECT id, key, locator FROM sources WHERE added_by = 'discovery'").fetchall():
        if identity(r["locator"]) == ident:
            con.execute("UPDATE sources SET key = ?, added_by = ? WHERE id = ?", (key, added_by, r["id"]))
            if con.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'source_candidates'").fetchone():
                con.execute("UPDATE source_candidates SET source_key = ? WHERE source_key = ?", (key, r["key"]))
            return con.execute("SELECT id FROM sources WHERE id = ?", (r["id"],)).fetchone()
    return None


def upsert_source(con: sqlite3.Connection, s: dict, *, added_by: str = "catalog") -> int:
    locator = s.get("locator") or ""
    if "t.me/+" in locator or "joinchat" in locator:
        raise PermissionDenied("пригласительные ссылки Telegram не хранятся в каталоге источников")
    author_id = None
    if s.get("author"):
        r = con.execute("SELECT id FROM authors WHERE key = ?", (s["author"],)).fetchone()
        if r is None:
            raise KeyError(f"автор {s['author']} не найден в каталоге")
        author_id = r["id"]
    ts = now_iso()
    fields = {
        "author_id": author_id, "platform": s["platform"], "locator": s.get("locator"), "title": s.get("title"),
        "language": s.get("language"), "access": s.get("access", "public"), "status": s.get("status", "proposed"),
        "import_allowed": int(bool(s.get("import_allowed", False))), "ai_allowed": int(bool(s.get("ai_allowed", False))),
        "consent_basis": s.get("consent_basis"), "priority": int(s.get("priority", 50)), "reason": s.get("reason"),
        # Э4 (Dxxx): как опрашивать источник
        "connector": s.get("connector"), "feed_url": s.get("feed_url"), "category": s.get("category"),
        "fetch_interval_s": int(s["fetch_interval_h"] * 3600) if s.get("fetch_interval_h") else None,
        "external_ref": str(s["external_ref"]) if s.get("external_ref") is not None else None,
    }
    for k in ("feed_url",):
        v = fields[k]
        if v and ("t.me/+" in v or "joinchat" in v or not v.startswith("https://")):
            raise PermissionDenied(f"{s['key']}: адрес опроса должен быть https:// и не пригласительной ссылкой")
    if fields["connector"] not in (None, "rss", "site", "youtube", "telegram_bot", "finnhub", "edgar", "manual"):   # telegram_user — только из реестра согласий
        raise ValueError(f"{s['key']}: неизвестный коннектор {fields['connector']}")
    row = con.execute("SELECT id FROM sources WHERE key = ?", (s["key"],)).fetchone()
    if row is None and locator:
        row = _absorb_discovered(con, s["key"], locator, added_by)
    if row:
        con.execute(f"UPDATE sources SET {', '.join(f'{k} = ?' for k in fields)}, updated_at = ? WHERE id = ?",
                    (*fields.values(), ts, row["id"]))
        return int(row["id"])
    cur = con.execute(
        f"INSERT INTO sources (key, {', '.join(fields)}, added_by, created_at, updated_at) "
        f"VALUES (?, {', '.join('?' * len(fields))}, ?, ?, ?)", (s["key"], *fields.values(), added_by, ts, ts))
    return int(cur.lastrowid)


def load_catalog(con: sqlite3.Connection, catalog: dict, *, added_by: str = "catalog") -> dict[str, int]:
    """Загрузить каталог (идемпотентно). Формат — config/intel/catalog.json."""
    con.execute("BEGIN")
    try:
        for a in catalog.get("authors", []):
            upsert_author(con, a)
        for s in catalog.get("sources", []):
            upsert_source(con, s, added_by=added_by)
        for i in catalog.get("instruments", []):
            con.execute(
                "INSERT INTO instruments (key, market, symbol, aliases) VALUES (?, ?, ?, ?) ON CONFLICT (key) DO "
                "UPDATE SET market = excluded.market, symbol = excluded.symbol, aliases = excluded.aliases",
                (i["key"], i["market"], i["symbol"], json.dumps(i.get("aliases", []), ensure_ascii=False)))
        con.execute("COMMIT")
    except Exception:
        con.execute("ROLLBACK")
        raise
    return {
        "authors": con.execute("SELECT COUNT(*) FROM authors").fetchone()[0],
        "sources": con.execute("SELECT COUNT(*) FROM sources").fetchone()[0],
        "instruments": con.execute("SELECT COUNT(*) FROM instruments").fetchone()[0],
    }


def source_row(con: sqlite3.Connection, key: str) -> sqlite3.Row:
    r = con.execute("SELECT * FROM sources WHERE key = ?", (key,)).fetchone()
    if r is None:
        raise KeyError(f"источник {key} не найден")
    return r


def require_import_allowed(src: sqlite3.Row) -> None:
    """Импорт разрешён только с записанным основанием.

    Для закрытых и платных источников и для любого Telegram нужен `consent_basis`: условия Telegram (Content
    Licensing and AI Scraping Terms) запрещают использование данных платформы для ИИ без явного согласия
    участников, и собственный экспорт этого не снимает (Dxxx).
    """
    if src["status"] == "rejected":
        raise PermissionDenied(f"источник {src['key']} отклонён")
    if not src["import_allowed"]:
        raise PermissionDenied(f"импорт из {src['key']} не разрешён владельцем (import_allowed = 0)")
    needs_consent = src["access"] != "public" or src["platform"] == "telegram"
    if needs_consent and not (src["consent_basis"] or "").strip():
        raise PermissionDenied(f"для {src['key']} не записано основание (согласие автора) — consent_basis пуст")


def may_send_to_llm(src: sqlite3.Row) -> bool:
    """Можно ли передавать тексты источника внешнему ИИ-провайдеру (используется с этапа Э2)."""
    if not src["ai_allowed"]:
        return False
    if src["access"] != "public" or src["platform"] == "telegram":
        return bool((src["consent_basis"] or "").strip())
    return True


# ---------------------------------------------------------------- публикации

@dataclass
class PubResult:
    publication_id: int
    state: str                 # new / unchanged / changed
    version: int


def _near_dup(con: sqlite3.Connection, pub_id: int, sh: int, published_at: str, text: str) -> tuple[int, int] | None:
    if len(text) < NEAR_DUP_MIN_CHARS:
        return None
    t = parse_iso(published_at)
    lo, hi = iso(t - timedelta(days=NEAR_DUP_WINDOW_DAYS)), iso(t + timedelta(days=NEAR_DUP_WINDOW_DAYS))
    best: tuple[int, int] | None = None
    for r in con.execute("SELECT id, simhash FROM publications WHERE id != ? AND published_at BETWEEN ? AND ? "
                         "AND length(text) >= ?", (pub_id, lo, hi, NEAR_DUP_MIN_CHARS)):
        d = hamming(sh, int(r["simhash"], 16))
        if d <= NEAR_DUP_MAX_DIST and (best is None or d < best[1]):
            best = (int(r["id"]), d)
    return best


def upsert_publication(con: sqlite3.Connection, src: sqlite3.Row, *, external_id: str, published_at: str,
                       text: str, captured_at: str | None = None, capture_mode: str = "retro",
                       edited_at: str | None = None, url: str | None = None, title: str | None = None,
                       language: str | None = None, import_id: int | None = None) -> PubResult:
    """Добавить публикацию или новую версию её текста. Вызывающий отвечает за транзакцию."""
    captured_at = captured_at or now_iso()
    parse_iso(published_at)
    text_sha = sha256(text)
    private = int(src["access"] != "public")
    row = con.execute("SELECT id, text_sha256 FROM publications WHERE source_id = ? AND external_id = ?",
                      (src["id"], external_id)).fetchone()
    if row is None:
        sh = simhash(text)
        cur = con.execute(
            "INSERT INTO publications (source_id, external_id, url, published_at, captured_at, capture_mode, "
            "edited_at, language, title, text, text_sha256, simhash, last_seen_import, private) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (src["id"], external_id, url, published_at, captured_at, capture_mode, edited_at, language, title,
             text, text_sha, f"{sh:016x}", import_id, private))
        pid = int(cur.lastrowid)
        con.execute("INSERT INTO publication_versions (publication_id, version, captured_at, edited_at, text, "
                    "text_sha256) VALUES (?, 1, ?, ?, ?, ?)", (pid, captured_at, edited_at, text, text_sha))
        dup = _near_dup(con, pid, sh, published_at, text)
        if dup:
            con.execute("UPDATE publications SET near_dup_of = ?, near_dup_dist = ? WHERE id = ?", (*dup, pid))
        return PubResult(pid, "new", 1)
    pid = int(row["id"])
    con.execute("UPDATE publications SET last_seen_import = COALESCE(?, last_seen_import), missing_since = NULL "
                "WHERE id = ?", (import_id, pid))
    last = con.execute("SELECT MAX(version) FROM publication_versions WHERE publication_id = ?", (pid,)).fetchone()[0]
    if row["text_sha256"] == text_sha:
        return PubResult(pid, "unchanged", int(last))
    version = int(last) + 1
    con.execute("INSERT INTO publication_versions (publication_id, version, captured_at, edited_at, text, "
                "text_sha256) VALUES (?, ?, ?, ?, ?, ?)", (pid, version, captured_at, edited_at, text, text_sha))
    con.execute("UPDATE publications SET text = ?, text_sha256 = ?, simhash = ?, edited_at = ? WHERE id = ?",
                (text, text_sha, f"{simhash(text):016x}", edited_at, pid))
    return PubResult(pid, "changed", version)


def publication_text(con: sqlite3.Connection, publication_id: int, version: int | None = None) -> tuple[str, int]:
    if version is None:
        r = con.execute("SELECT text, version FROM publication_versions WHERE publication_id = ? "
                        "ORDER BY version DESC LIMIT 1", (publication_id,)).fetchone()
    else:
        r = con.execute("SELECT text, version FROM publication_versions WHERE publication_id = ? AND version = ?",
                        (publication_id, version)).fetchone()
    if r is None:
        raise KeyError(f"публикация {publication_id} версия {version} не найдена")
    return r["text"], int(r["version"])


# ---------------------------------------------------------------- знания

@dataclass
class KnowledgeItem:
    kind: str
    text_ru: str
    claim_status: str
    publication_id: int
    quote: str
    locator: str | None = None
    language: str | None = None
    tags: list[str] = field(default_factory=list)


def add_knowledge(con: sqlite3.Connection, item: KnowledgeItem) -> tuple[int, bool]:
    """Добавить знание с цитатой. Повтор того же знания добавляет только новую цитату. → (id, создано ли)."""
    text, _ = publication_text(con, item.publication_id)
    if normalize(item.quote) not in normalize(text):
        raise ValueError("цитата не найдена в тексте публикации")
    norm = sha256(normalize(item.text_ru))
    r = con.execute("SELECT id FROM knowledge WHERE norm_sha256 = ?", (norm,)).fetchone()
    created = r is None
    if created:
        kid = int(con.execute(
            "INSERT INTO knowledge (kind, text_ru, norm_sha256, claim_status, tags, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (item.kind, item.text_ru, norm, item.claim_status, json.dumps(item.tags, ensure_ascii=False), now_iso()),
        ).lastrowid)
    else:
        kid = int(r["id"])
    con.execute("INSERT OR IGNORE INTO citations (knowledge_id, publication_id, locator, quote, language) "
                "VALUES (?, ?, ?, ?, ?)", (kid, item.publication_id, item.locator, item.quote, item.language))
    return kid, created


def knowledge_confidence(con: sqlite3.Connection, knowledge_id: int) -> float:
    """Достоверность знания по правилам (внутренний документ, раздел 3): база по статусу + независимые подтверждения."""
    r = con.execute("SELECT claim_status FROM knowledge WHERE id = ?", (knowledge_id,)).fetchone()
    base = {"F": 0.9, "Z": 0.5, "V": 0.4}[r["claim_status"]]
    n_authors = con.execute(
        "SELECT COUNT(DISTINCT COALESCE(s.author_id, -s.id)) FROM citations c JOIN publications p ON p.id = c.publication_id "
        "JOIN sources s ON s.id = p.source_id WHERE c.knowledge_id = ?", (knowledge_id,)).fetchone()[0]
    conf = min(0.95, base + 0.05 * max(0, n_authors - 1))
    # защита от недостоверной информации (Dxxx): все подтверждения — из публикаций с признаками внедрения команд
    n_clean = con.execute("SELECT COUNT(*) FROM citations c JOIN publications p ON p.id = c.publication_id "
                          "WHERE c.knowledge_id = ? AND p.injection_suspected = 0", (knowledge_id,)).fetchone()[0]
    if n_clean == 0:
        conf -= 0.2
    flagged = con.execute(
        "SELECT COUNT(*) FROM citations c JOIN publications p ON p.id = c.publication_id JOIN sources s "
        "ON s.id = p.source_id JOIN authors a ON a.id = s.author_id WHERE c.knowledge_id = ? AND (a.red_flags != '[]' "
        "OR EXISTS (SELECT 1 FROM flags f WHERE f.entity_type = 'author' AND f.entity_id = a.id))",
        (knowledge_id,)).fetchone()[0]
    if flagged:
        conf -= 0.1
    return round(max(0.05, conf), 3)


def search_knowledge(con: sqlite3.Connection, query: str, limit: int = 20) -> list[sqlite3.Row]:
    return list(con.execute(
        "SELECT k.* FROM knowledge_fts f JOIN knowledge k ON k.id = f.rowid WHERE knowledge_fts MATCH ? "
        "ORDER BY rank LIMIT ?", (query, limit)))


def iter_rows(con: sqlite3.Connection, sql: str, params: Iterable = ()) -> list[dict]:
    return [dict(r) for r in con.execute(sql, tuple(params))]


def apply_owner_decisions(con: sqlite3.Connection, d: dict) -> dict:
    """Решения владельца вне git (Dxxx): включить публичные источники каталога.

    Формат: {"format": 1, "basis": "<основание>", "activate": ["ключ", ...]}. Действует только на источники с
    access = 'public', которые не отклонены; ИИ не включается (ai_allowed остаётся как есть). Неизвестные ключи
    возвращаются в отчёте, не применяются.
    """
    if d.get("format") != 1 or not isinstance(d.get("activate"), list):
        raise ValueError("owner-decisions: нужен format = 1 и список activate")
    basis = str(d.get("basis") or "").strip()
    if not basis:
        raise ValueError("owner-decisions: нужно основание (basis)")
    done, skipped = [], []
    con.execute("BEGIN")
    try:
        for key in d["activate"]:
            cur = con.execute("UPDATE sources SET status = 'active', import_allowed = 1, consent_basis = ?, "
                              "updated_at = ? WHERE key = ? AND access = 'public' AND status != 'rejected'",
                              (basis[:500], now_iso(), str(key)))
            (done if cur.rowcount else skipped).append(str(key))
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise
    return {"activated": len(done), "skipped": skipped}
