"""Схема базы знаний исследователя (SQLite, stdlib). Проект — docs/…, раздел 3.

Версия схемы хранится в `PRAGMA user_version`. Изменения схемы — только новыми миграциями в `MIGRATIONS`:
старые записи не переписываются.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA_VERSION = 6

_V1 = """
CREATE TABLE authors (
    id            INTEGER PRIMARY KEY,
    key           TEXT NOT NULL UNIQUE,          -- стабильный ключ каталога (латиница, kebab-case)
    name          TEXT NOT NULL,
    kind          TEXT NOT NULL DEFAULT 'trader' CHECK (kind IN ('trader','fund','analyst','company','channel')),
    language      TEXT,
    markets       TEXT NOT NULL DEFAULT '[]',    -- JSON: ["crypto","stocks","macro","ta",...]
    specialization TEXT,
    verifiability TEXT,                          -- текст из каталога (внутренний документ)
    value         TEXT,
    red_flags     TEXT NOT NULL DEFAULT '[]',    -- JSON: ["ads","paid_signals","token_promo","referral",...]
    notes         TEXT,
    catalog_ref   TEXT,                          -- где описан (например, "внутренний документ")
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

CREATE TABLE author_aliases (
    id         INTEGER PRIMARY KEY,
    author_id  INTEGER NOT NULL REFERENCES authors(id),
    platform   TEXT NOT NULL,
    handle     TEXT NOT NULL,
    confirmed  INTEGER NOT NULL DEFAULT 0,
    basis      TEXT,                             -- как подтверждена связь
    UNIQUE (platform, handle)
);

CREATE TABLE sources (
    id             INTEGER PRIMARY KEY,
    key            TEXT NOT NULL UNIQUE,
    author_id      INTEGER REFERENCES authors(id),
    platform       TEXT NOT NULL CHECK (platform IN
                   ('telegram','youtube','x','site','rss','substack','edgar','competition','book','podcast','other')),
    locator        TEXT,                         -- публичный адрес; для закрытых — НЕ ссылка-приглашение
    title          TEXT,
    language       TEXT,
    access         TEXT NOT NULL DEFAULT 'public' CHECK (access IN ('public','private','paid')),
    status         TEXT NOT NULL DEFAULT 'proposed' CHECK (status IN ('proposed','active','paused','rejected')),
    import_allowed INTEGER NOT NULL DEFAULT 0,   -- разрешён ли импорт материалов (решение владельца)
    ai_allowed     INTEGER NOT NULL DEFAULT 0,   -- разрешена ли передача текста внешнему ИИ-провайдеру
    consent_basis  TEXT,                         -- основание разрешений (чьё согласие, когда)
    priority       INTEGER NOT NULL DEFAULT 50,
    added_by       TEXT NOT NULL DEFAULT 'owner' CHECK (added_by IN ('owner','catalog','discovery')),
    reason         TEXT,
    cursor         TEXT,                         -- JSON: курсор коннектора
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);

CREATE TABLE imports (
    id           INTEGER PRIMARY KEY,
    source_id    INTEGER NOT NULL REFERENCES sources(id),
    kind         TEXT NOT NULL,                  -- telegram_export, ...
    file_sha256  TEXT NOT NULL,
    full_history INTEGER NOT NULL,               -- 1: экспорт всей истории (можно отмечать исчезнувшие посты)
    started_at   TEXT NOT NULL,
    finished_at  TEXT,
    n_seen       INTEGER NOT NULL DEFAULT 0,
    n_new        INTEGER NOT NULL DEFAULT 0,
    n_changed    INTEGER NOT NULL DEFAULT 0,
    n_missing    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE publications (
    id              INTEGER PRIMARY KEY,
    source_id       INTEGER NOT NULL REFERENCES sources(id),
    external_id     TEXT NOT NULL,
    url             TEXT,
    published_at    TEXT NOT NULL,               -- время площадки, UTC ISO
    captured_at     TEXT NOT NULL,               -- когда мы впервые увидели
    capture_mode    TEXT NOT NULL CHECK (capture_mode IN ('live','retro')),
    edited_at       TEXT,                        -- время правки по площадке
    language        TEXT,
    title           TEXT,
    text            TEXT NOT NULL,
    text_sha256     TEXT NOT NULL,
    simhash         TEXT NOT NULL,               -- 64 бита, hex
    near_dup_of     INTEGER REFERENCES publications(id),
    near_dup_dist   INTEGER,
    last_seen_import INTEGER REFERENCES imports(id),
    missing_since   TEXT,                        -- не найдена в более позднем полном экспорте
    private         INTEGER NOT NULL,
    UNIQUE (source_id, external_id)
);
CREATE INDEX publications_sha ON publications(text_sha256);
CREATE INDEX publications_time ON publications(published_at);

CREATE TABLE publication_versions (
    id             INTEGER PRIMARY KEY,
    publication_id INTEGER NOT NULL REFERENCES publications(id),
    version        INTEGER NOT NULL,
    captured_at    TEXT NOT NULL,
    edited_at      TEXT,
    text           TEXT NOT NULL,
    text_sha256    TEXT NOT NULL,
    UNIQUE (publication_id, version)
);

CREATE TABLE knowledge (
    id            INTEGER PRIMARY KEY,
    kind          TEXT NOT NULL CHECK (kind IN ('rule','method','indicator','risk_rule','observation','fact','error')),
    text_ru       TEXT NOT NULL,
    norm_sha256   TEXT NOT NULL UNIQUE,          -- нормализованный текст: одно знание — одна запись
    claim_status  TEXT NOT NULL CHECK (claim_status IN ('F','Z','V')),  -- факт / заявление автора / наш вывод
    tags          TEXT NOT NULL DEFAULT '[]',
    created_at    TEXT NOT NULL
);

CREATE TABLE citations (
    id             INTEGER PRIMARY KEY,
    knowledge_id   INTEGER REFERENCES knowledge(id),
    forecast_id    INTEGER REFERENCES forecasts(id),
    publication_id INTEGER NOT NULL REFERENCES publications(id),
    locator        TEXT,                         -- тайм-код или смещение
    quote          TEXT NOT NULL,
    language       TEXT,
    CHECK ((knowledge_id IS NULL) != (forecast_id IS NULL))
);
CREATE UNIQUE INDEX citations_k ON citations(knowledge_id, publication_id, quote) WHERE knowledge_id IS NOT NULL;

CREATE TABLE instruments (
    key       TEXT PRIMARY KEY,                  -- каноническое имя: BTC, ETH, ...
    market    TEXT NOT NULL,                     -- binance_spot, binance_um, ...
    symbol    TEXT NOT NULL,
    aliases   TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE forecasts (
    id              INTEGER PRIMARY KEY,
    fkey            TEXT NOT NULL UNIQUE,        -- идемпотентность регистрации
    author_id       INTEGER NOT NULL REFERENCES authors(id),
    publication_id  INTEGER NOT NULL REFERENCES publications(id),
    pub_version     INTEGER NOT NULL,            -- версия публикации, по которой зарегистрирован
    instrument      TEXT NOT NULL,               -- ключ instruments или 'unmapped:<имя>'
    kind            TEXT NOT NULL CHECK (kind IN ('level','directional','target','probabilistic')),
    direction       TEXT NOT NULL CHECK (direction IN ('long','short')),
    entry_low       REAL,                        -- зона входа; NULL — «по рынку»
    entry_high      REAL,
    stop            REAL,
    targets         TEXT NOT NULL DEFAULT '[]',  -- JSON: [T1, T2, ...]
    target_weights  TEXT,                        -- JSON или NULL (поровну)
    horizon_hours   REAL NOT NULL,
    horizon_default INTEGER NOT NULL DEFAULT 0,  -- горизонт не задан автором
    probability     REAL,                        -- только если названа автором
    condition       TEXT,
    t0              TEXT NOT NULL,               -- момент отсчёта, UTC ISO
    capture_mode    TEXT NOT NULL CHECK (capture_mode IN ('live','retro')),
    source_kind     TEXT NOT NULL DEFAULT 'text' CHECK (source_kind IN ('text','image','transcript')),
    method_keys     TEXT NOT NULL DEFAULT '[]',  -- JSON: ключи методик (для оценки методик отдельно)
    extractor       TEXT NOT NULL,               -- manual / версия извлекателя
    quote           TEXT NOT NULL,
    registered_at   TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'registered' CHECK (status IN ('registered','invalid','ambiguous')),
    status_reason   TEXT
);
CREATE INDEX forecasts_author ON forecasts(author_id);

CREATE TABLE resolutions (
    id             INTEGER PRIMARY KEY,
    forecast_id    INTEGER NOT NULL REFERENCES forecasts(id),
    method_version TEXT NOT NULL,
    data_source    TEXT NOT NULL,                -- откуда цены (и пометка synthetic)
    outcome        TEXT NOT NULL,
    detail         TEXT NOT NULL,                -- JSON: времена, цены, R, MFE/MAE, база
    resolved_at    TEXT NOT NULL,
    UNIQUE (forecast_id, method_version)
);

CREATE TABLE author_stats (
    id             INTEGER PRIMARY KEY,
    group_kind     TEXT NOT NULL CHECK (group_kind IN ('author','method')),
    group_key      TEXT NOT NULL,
    sample         TEXT NOT NULL,                -- ex_ante / retro / all
    method_version TEXT NOT NULL,
    stats          TEXT NOT NULL,                -- JSON
    computed_at    TEXT NOT NULL,
    UNIQUE (group_kind, group_key, sample, method_version)
);

CREATE TABLE ratings (
    id             INTEGER PRIMARY KEY,
    author_id      INTEGER NOT NULL REFERENCES authors(id),
    method_version TEXT NOT NULL,
    rating         REAL,
    components     TEXT NOT NULL,
    computed_at    TEXT NOT NULL,
    UNIQUE (author_id, method_version)
);

CREATE TABLE budget_ledger (
    id        INTEGER PRIMARY KEY,
    at        TEXT NOT NULL,
    day       TEXT NOT NULL,
    kind      TEXT NOT NULL,                     -- llm_tokens, ...
    amount    REAL NOT NULL,
    note      TEXT
);

CREATE VIRTUAL TABLE knowledge_fts USING fts5(text_ru, content='knowledge', content_rowid='id');
CREATE TRIGGER knowledge_ai AFTER INSERT ON knowledge BEGIN
    INSERT INTO knowledge_fts(rowid, text_ru) VALUES (new.id, new.text_ru);
END;
"""

_V2 = """
-- Э2 (Dxxx): очередь задач, прогресс анализа, методики, утверждения, флаги, память исследователя
ALTER TABLE publications ADD COLUMN injection_suspected INTEGER NOT NULL DEFAULT 0;
ALTER TABLE citations ADD COLUMN quote_ru TEXT;

CREATE TABLE tasks (
    id          INTEGER PRIMARY KEY,
    kind        TEXT NOT NULL,                   -- analyze_publication, ...
    ref         TEXT NOT NULL,                   -- ключ объекта (например, "<publication_id>:<version>")
    ikey        TEXT NOT NULL UNIQUE,            -- идемпотентность: kind + ref + версия подсказки
    state       TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','leased','done','failed','dead','skipped')),
    priority    INTEGER NOT NULL DEFAULT 50,
    attempts    INTEGER NOT NULL DEFAULT 0,
    next_at     TEXT NOT NULL,
    lease_until TEXT,
    error       TEXT,
    result      TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX tasks_ready ON tasks(state, next_at, priority);

CREATE TABLE analyses (
    id             INTEGER PRIMARY KEY,
    publication_id INTEGER NOT NULL REFERENCES publications(id),
    pub_version    INTEGER NOT NULL,
    prompt_version TEXT NOT NULL,
    provider       TEXT NOT NULL,
    model          TEXT,
    status         TEXT NOT NULL CHECK (status IN ('done','rejected','error')),
    language       TEXT,
    summary_ru     TEXT,
    input_tokens   INTEGER,
    output_tokens  INTEGER,
    notional_cost_usd REAL,
    accepted       TEXT NOT NULL DEFAULT '{}',   -- JSON: сколько элементов принято по типам
    rejected       TEXT NOT NULL DEFAULT '[]',   -- JSON: отклонённые элементы и причины
    created_at     TEXT NOT NULL,
    UNIQUE (publication_id, pub_version, prompt_version)
);

CREATE TABLE methods (
    id             INTEGER PRIMARY KEY,
    key            TEXT NOT NULL UNIQUE,
    name_ru        TEXT NOT NULL,
    description_ru TEXT,
    components     TEXT NOT NULL DEFAULT '{}',   -- JSON: timeframe, markets, indicators, правила входа/выхода/риска
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);

CREATE TABLE method_citations (
    id             INTEGER PRIMARY KEY,
    method_id      INTEGER NOT NULL REFERENCES methods(id),
    publication_id INTEGER NOT NULL REFERENCES publications(id),
    quote          TEXT NOT NULL,
    quote_ru       TEXT,
    name_ru        TEXT,                          -- описание из ЭТОЙ публикации: публичная витрина собирает
    description_ru TEXT,                          -- методику только из открытых цитат (закрытое не раскрывается)
    components     TEXT NOT NULL DEFAULT '{}',
    UNIQUE (method_id, publication_id, quote)
);

CREATE TABLE claims (
    id             INTEGER PRIMARY KEY,
    publication_id INTEGER NOT NULL REFERENCES publications(id),
    claim_type     TEXT NOT NULL CHECK (claim_type IN ('price_level','price_change','performance','attribution','other')),
    text_ru        TEXT NOT NULL,
    quote          TEXT NOT NULL,
    quote_ru       TEXT,
    instrument     TEXT,
    date_from      TEXT,
    date_to        TEXT,
    value          REAL,
    attributed_to  TEXT,                          -- ключ автора, которому приписано высказывание
    status         TEXT NOT NULL DEFAULT 'unverified',
    status_detail  TEXT,
    extractor      TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    checked_at     TEXT,
    UNIQUE (publication_id, quote, claim_type)
);

CREATE TABLE flags (
    id             INTEGER PRIMARY KEY,
    entity_type    TEXT NOT NULL CHECK (entity_type IN ('author','source','publication')),
    entity_id      INTEGER NOT NULL,
    flag           TEXT NOT NULL,                 -- ads, referral, paid_signals, guarantee, pump, injection
    publication_id INTEGER REFERENCES publications(id),
    evidence       TEXT,
    detector       TEXT NOT NULL,                 -- rules / llm:<модель>
    created_at     TEXT NOT NULL,
    UNIQUE (entity_type, entity_id, flag, publication_id)
);

CREATE TABLE notes (
    id          INTEGER PRIMARY KEY,
    topic       TEXT NOT NULL,                    -- author:<key>, method:<key>, ...
    version     INTEGER NOT NULL,
    body        TEXT NOT NULL,                    -- JSON: досье; числа — только из базы
    created_at  TEXT NOT NULL,
    UNIQUE (topic, version)
);
"""

# Э3 (Dxxx): управление из ATLAS. ATLAS сам ничего не меняет — он кладёт запросы в свой каталог, движок проверяет
# и применяет их; переопределения хранятся отдельно от каталога, чтобы повторная загрузка каталога их не стирала.
_V3 = """
CREATE TABLE settings (
    key         TEXT PRIMARY KEY,                 -- paused, llm_tokens_per_day
    value       TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    updated_by  TEXT NOT NULL                     -- config / atlas:<хэш пользователя>
);

CREATE TABLE source_overrides (
    source_id   INTEGER PRIMARY KEY REFERENCES sources(id),
    status      TEXT CHECK (status IN ('active','paused')),
    priority    INTEGER CHECK (priority BETWEEN 0 AND 100),
    updated_at  TEXT NOT NULL,
    updated_by  TEXT NOT NULL
);

CREATE TABLE control_requests (
    request_id   TEXT PRIMARY KEY,                -- идентификатор, выданный ATLAS (повтор не применяется дважды)
    requester    TEXT NOT NULL,                   -- хэш пользователя ATLAS, не сам Telegram ID
    action       TEXT NOT NULL,
    args         TEXT NOT NULL,                   -- JSON
    submitted_at TEXT,
    handled_at   TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('applied','rejected')),
    reason       TEXT
);
"""

# Э4 (Dxxx): коннекторы. Как источник опрашивается (коннектор, адрес ленты, интервал), его состояние (последняя
# проверка, ошибки, следующая проверка, ETag), журнал проверок, состояние хостов (частота, robots.txt) и нарезка длинных
# материалов для анализа частями с сохранением прогресса.
_V4 = """
ALTER TABLE sources ADD COLUMN connector TEXT;            -- rss / site / youtube / telegram_bot / manual
ALTER TABLE sources ADD COLUMN feed_url TEXT;             -- адрес ленты или страницы для опроса (не приглашение)
ALTER TABLE sources ADD COLUMN fetch_interval_s INTEGER;  -- интервал опроса; NULL — по умолчанию коннектора
ALTER TABLE sources ADD COLUMN category TEXT;             -- interview / publication / fund_report / news / macro / ...
ALTER TABLE sources ADD COLUMN external_ref TEXT;         -- идентификатор на площадке: channel_id, chat_id

ALTER TABLE publications ADD COLUMN media_kind TEXT;      -- post / video / article / transcript / report
ALTER TABLE publications ADD COLUMN meta TEXT;            -- JSON: длительность, главы, происхождение полей

CREATE TABLE source_health (
    source_id        INTEGER PRIMARY KEY REFERENCES sources(id),
    last_checked_at  TEXT,
    last_ok_at       TEXT,
    last_status      TEXT,          -- ok / not_modified / unavailable / forbidden / gone / rate_limited / robots /
                                    -- config / permission / error
    last_error       TEXT,
    failures         INTEGER NOT NULL DEFAULT 0,
    unavailable_since TEXT,
    next_check_at    TEXT,
    etag             TEXT,
    last_modified    TEXT,
    newest_published_at TEXT,
    items_last       INTEGER NOT NULL DEFAULT 0,
    new_last         INTEGER NOT NULL DEFAULT 0,
    changed_last     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE fetch_log (
    id          INTEGER PRIMARY KEY,
    source_id   INTEGER NOT NULL REFERENCES sources(id),
    started_at  TEXT NOT NULL,
    duration_ms INTEGER NOT NULL,
    status      TEXT NOT NULL,
    http_status INTEGER,
    items       INTEGER NOT NULL DEFAULT 0,
    new         INTEGER NOT NULL DEFAULT 0,
    changed     INTEGER NOT NULL DEFAULT 0,
    bytes       INTEGER NOT NULL DEFAULT 0,
    error       TEXT
);
CREATE INDEX fetch_log_source ON fetch_log(source_id, started_at);

CREATE TABLE net_hosts (
    host             TEXT PRIMARY KEY,
    next_allowed_at  TEXT,          -- ограничение частоты (с учётом Retry-After)
    robots           TEXT,          -- текст robots.txt (до 64 КБ) или '' — файла нет
    robots_fetched_at TEXT
);

CREATE TABLE analysis_chunks (
    publication_id INTEGER NOT NULL REFERENCES publications(id),
    version        INTEGER NOT NULL,
    idx            INTEGER NOT NULL,
    n_chunks       INTEGER NOT NULL,
    char_start     INTEGER NOT NULL,
    char_end       INTEGER NOT NULL,
    timecode_start TEXT,            -- [чч:мм:сс] первой строки части, если у материала есть тайм-коды
    timecode_end   TEXT,
    state          TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','done','skipped','error')),
    result         TEXT,
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (publication_id, version, idx)
);
"""

# Э5 (Dxxx): автономная работа. Журнал циклов движка и расписание шагов: когда шаг выполнялся, чем закончился,
# сколько ошибок подряд, когда следующий запуск. Цикл в состоянии running после сбоя закрывается как crashed.
_V5 = """
CREATE TABLE engine_runs (
    id             INTEGER PRIMARY KEY,
    started_at     TEXT NOT NULL,
    finished_at    TEXT,
    state          TEXT NOT NULL CHECK (state IN ('running','ok','partial','crashed')),
    trigger        TEXT NOT NULL DEFAULT 'manual' CHECK (trigger IN ('manual','timer')),
    pid            INTEGER,
    current_step   TEXT,
    steps_ok       INTEGER NOT NULL DEFAULT 0,
    steps_failed   INTEGER NOT NULL DEFAULT 0,
    steps_deferred INTEGER NOT NULL DEFAULT 0,
    recovered      TEXT,                          -- JSON: что восстановлено при старте цикла
    summary        TEXT,                          -- JSON: шаг → статус
    error          TEXT
);
CREATE INDEX engine_runs_started ON engine_runs (started_at);

CREATE TABLE engine_steps (
    name             TEXT PRIMARY KEY,
    next_due_at      TEXT,
    last_started_at  TEXT,
    last_finished_at TEXT,
    last_ok_at       TEXT,
    last_status      TEXT CHECK (last_status IN ('running','ok','error','crashed')),
    last_error       TEXT,
    failures         INTEGER NOT NULL DEFAULT 0,
    last_run_id      INTEGER,
    last_duration_ms INTEGER,
    last_summary     TEXT
);
"""

# Э6 (Dxxx): поиск новых источников. Кандидаты — каналы и сайты, на которые ссылаются изучаемые авторы, и их
# упоминания (какая публикация, какой источник, какие флажки). Пригласительные ссылки сюда не попадают вовсе.
_V6 = """
CREATE TABLE source_candidates (
    id              INTEGER PRIMARY KEY,
    platform        TEXT NOT NULL CHECK (platform IN ('youtube','telegram','site')),
    locator         TEXT NOT NULL UNIQUE,         -- нормализованный адрес (classify_url)
    first_seen_at   TEXT NOT NULL,
    last_seen_at    TEXT NOT NULL,
    mentions        INTEGER NOT NULL DEFAULT 0,
    sources_public  INTEGER NOT NULL DEFAULT 0,   -- разных открытых источников, где упомянут
    sources_private INTEGER NOT NULL DEFAULT 0,   -- разных закрытых источников (в витрине — только число)
    red_flags       TEXT,                         -- JSON: referral, ads, paid_signals, guarantee, pump
    score           REAL NOT NULL DEFAULT 0,
    status          TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new','promoted','known','dismissed')),
    source_key      TEXT,                         -- источник «proposed», созданный по правилу продвижения
    updated_at      TEXT NOT NULL
);
CREATE INDEX source_candidates_score ON source_candidates (status, score);

CREATE TABLE candidate_mentions (
    candidate_id   INTEGER NOT NULL REFERENCES source_candidates(id),
    publication_id INTEGER NOT NULL REFERENCES publications(id),
    source_id      INTEGER NOT NULL REFERENCES sources(id),
    seen_at        TEXT NOT NULL,
    flags          TEXT,
    PRIMARY KEY (candidate_id, publication_id)
);
"""

MIGRATIONS: dict[int, str] = {1: _V1, 2: _V2, 3: _V3, 4: _V4, 5: _V5, 6: _V6}


def connect(path: Path | str) -> sqlite3.Connection:
    """Открыть базу и довести схему до текущей версии. `:memory:` — для тестов."""
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path), isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    if str(path) != ":memory:":
        con.execute("PRAGMA journal_mode = WAL")
    migrate(con)
    return con


def migrate(con: sqlite3.Connection) -> int:
    current = con.execute("PRAGMA user_version").fetchone()[0]
    if current > SCHEMA_VERSION:
        raise RuntimeError(f"схема базы {current} новее кода {SCHEMA_VERSION}")
    for version in range(current + 1, SCHEMA_VERSION + 1):
        # executescript сам завершает открытую транзакцию, поэтому скрипт оборачивается в собственную:
        # при ошибке в середине миграции изменения откатываются целиком.
        try:
            con.executescript("BEGIN;\n" + MIGRATIONS[version] + f"\nPRAGMA user_version = {version};\nCOMMIT;")
        except sqlite3.Error:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return SCHEMA_VERSION
