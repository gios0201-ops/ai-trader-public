"""Сетевые запросы исследователя (этап Э4, Dxxx). Единственный модуль пакета `intel`, которому разрешена сеть.

Правила безопасности (проверяются тестами `test_intel_e4.py`):
- только `https://` на порт 443, без логина в адресе, без IP-литералов; хост — имя в ASCII (IDNA);
- **SSRF:** все адреса из DNS должны быть публичными (`ipaddress.is_global`, не multicast). Достаточно одного
  внутреннего адреса — запрос не выполняется. Соединение открывается **с уже проверенным IP** (имя — только для SNI и
  проверки сертификата), поэтому повторный ответ DNS (DNS rebinding) не подменит адрес;
- **перенаправления** обрабатываются вручную, не больше `max_redirects`; каждый шаг проверяется заново (схема, хост,
  белый список хостов источника, адреса);
- пределы: размер ответа (по `Content-Length` и по факту чтения), тайм-аут каждой операции и общий срок запроса,
  разрешённые типы содержимого (видео и аудио не скачиваются никогда), без сжатия (нет «zip-бомб»);
- частота: не чаще одного запроса к хосту за `min_interval_s`, с учётом `Retry-After` (таблица `net_hosts`, переживает
  перезапуск); robots.txt соблюдается для всех адресов, кроме официальных API (RFC 9309: 4xx — можно всё,
  5xx и недоступность — нельзя ничего);
- переменные окружения с прокси не используются; ответ на условный запрос (`ETag`, `If-Modified-Since`) — 304;
- в ошибках нет адресов с ключами и токенов: `redact` убирает `key=`, `token=` и `/bot<токен>/`.
"""
from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import sqlite3
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Protocol
from urllib.parse import quote, urljoin, urlsplit
from urllib.robotparser import RobotFileParser

USER_AGENT = "AI-TRADER-research/1.0 (personal research; low rate)"
TEXT_TYPES = ("text/", "application/xml", "application/rss+xml", "application/atom+xml", "application/json",
              "application/xhtml+xml", "application/feed+json")
FORBIDDEN_TYPES = ("video/", "audio/", "image/", "application/octet-stream", "application/zip")
ROBOTS_TTL = timedelta(hours=24)
MAX_ROBOTS = 500 * 1024                     # больше — обрезается (RFC 9309, п. 2.5), а не отказ
NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"), ipaddress.ip_network("::/96"))
SAFE_PATH = "/%?=&:;,+@!$'()*[]"            # остальное (в т. ч. кириллица) кодируется: http.client принимает только ASCII
HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")


class NetError(Exception):
    """Ошибка запроса. `kind` — для состояния источника; текст без адресов с ключами."""

    def __init__(self, kind: str, message: str, *, http_status: int | None = None,
                 retry_after_s: int | None = None):
        super().__init__(message)
        self.kind = kind
        self.http_status = http_status
        self.retry_after_s = retry_after_s


@dataclass
class Response:
    url: str
    status: int
    headers: dict[str, str]
    body: bytes = b""

    @property
    def not_modified(self) -> bool:
        return self.status == 304

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().lower()

    def text(self) -> str:
        m = re.search(r"charset=([A-Za-z0-9_.-]+)", self.headers.get("content-type", ""))
        try:
            return self.body.decode(m.group(1) if m else "utf-8", errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")


# Хосты, правила которых требуют контакт в User-Agent (SEC: «Sample Company Name AdminContact@<domain>»).
CONTACT_UA_HOSTS = frozenset({"sec.gov", "www.sec.gov", "data.sec.gov", "efts.sec.gov"})


@dataclass(frozen=True)
class NetPolicy:
    timeout_s: float = 20.0
    total_timeout_s: float = 60.0
    max_bytes: int = 5 * 1024 * 1024
    max_redirects: int = 3
    min_interval_s: float = 5.0
    max_wait_s: float = 30.0               # ждать очереди к хосту не дольше; иначе — «rate_limited», следующий запуск
    user_agent: str = USER_AGENT
    host_intervals: dict[str, float] = field(default_factory=dict)
    # User-Agent для отдельных хостов. SEC EDGAR требует в нём контакт владельца (имя и почта); значение задаётся
    # только в рабочей конфигурации вне git, без него запросы к SEC не отправляются (`CONTACT_UA_HOSTS`).
    host_user_agents: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict) -> NetPolicy:
        kw = {k: d[k] for k in ("timeout_s", "total_timeout_s", "max_bytes", "max_redirects", "min_interval_s",
                                "max_wait_s", "user_agent", "host_intervals", "host_user_agents") if k in d}
        return cls(**kw)

    def interval(self, host: str) -> float:
        return float(self.host_intervals.get(host, self.min_interval_s))

    def user_agent_for(self, host: str) -> str:
        """User-Agent для хоста. Для хостов из `CONTACT_UA_HOSTS` без заданного контакта — отказ (`config`)."""
        ua = self.host_user_agents.get(host)
        if host in CONTACT_UA_HOSTS or host.endswith(".sec.gov"):
            if not ua or "@" not in ua:
                raise NetError("config", f"{host}: правила площадки требуют контакт в User-Agent — владелец ещё не "
                                         "задал его (http.host_user_agents в рабочей конфигурации)")
            return ua
        return ua or self.user_agent


class Fetcher(Protocol):
    def get(self, url: str, *, accept: str = "*/*", max_bytes: int | None = None, etag: str | None = None,
            last_modified: str | None = None, allowed_hosts: frozenset[str] | None = None,
            respect_robots: bool = True, auth_headers: dict[str, str] | None = None) -> Response: ...


def urlquote(value: str, safe: str = "") -> str:
    """Экранирование параметра адреса (для коннекторов: им самим urllib не разрешён)."""
    return quote(value, safe=safe)


def redact(text: str) -> str:
    text = re.sub(r"/bot\d+:[A-Za-z0-9_-]+", "/bot***", text)
    return re.sub(r"(?i)\b(key|token|access_token|api_key)=[^&\s]+", r"\1=***", text)


def check_url(url: str, allowed_hosts: frozenset[str] | None = None) -> tuple[str, str]:
    """(хост, путь с запросом) для допустимого адреса или NetError('blocked')."""
    if not isinstance(url, str) or len(url) > 2000 or any(c.isspace() or ord(c) < 32 for c in url):
        raise NetError("blocked", "адрес не распознан")
    try:
        u = urlsplit(url)
        port = u.port
    except ValueError as e:
        raise NetError("blocked", "адрес не распознан") from e
    if u.scheme != "https":
        raise NetError("blocked", "разрешён только https")
    if u.username or u.password or "@" in u.netloc:
        raise NetError("blocked", "логин в адресе запрещён")
    if port not in (None, 443):
        raise NetError("blocked", "разрешён только порт 443")
    host = (u.hostname or "").rstrip(".")
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as e:
        raise NetError("blocked", "имя хоста не распознано") from e
    try:
        ipaddress.ip_address(host.strip("[]"))
        raise NetError("blocked", "IP-адрес вместо имени хоста запрещён")
    except ValueError:
        pass
    if not HOST_RE.match(host) or host == "localhost" or host.endswith((".local", ".internal", ".localhost", ".lan",
                                                                         ".home", ".arpa", ".ts.net")):
        raise NetError("blocked", "недопустимое имя хоста")
    if allowed_hosts is not None and host not in allowed_hosts:
        raise NetError("blocked", f"хост {host} не входит в разрешённые для источника")
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    return host, path


Resolver = Callable[[str], list[str]]


def system_resolver(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise NetError("unavailable", f"DNS: имя {host} не найдено") from e
    return sorted({i[4][0] for i in infos}, key=lambda a: (":" in a, a))   # IPv4 первым: IPv6 есть не везде


def public_addresses(host: str, resolver: Resolver) -> list[str]:
    """Все адреса хоста, если ВСЕ они публичные; иначе NetError('blocked')."""
    addrs = resolver(host)
    if not addrs:
        raise NetError("unavailable", f"DNS: у {host} нет адресов")
    for a in addrs:
        ip = ipaddress.ip_address(a.split("%")[0])
        checks = [ip]
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.ipv4_mapped:
                checks = [ip.ipv4_mapped]
            elif any(ip in n for n in NAT64):               # NAT64 и IPv4-compatible: проверяется и вложенный IPv4
                checks.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        if any(not c.is_global or c.is_multicast for c in checks):
            raise NetError("blocked", f"{host} указывает на внутренний адрес — запрос запрещён (SSRF)")
    return addrs


class _PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS к заранее проверенному IP: имя хоста — для SNI и проверки сертификата."""

    def __init__(self, host: str, ip: str, timeout: float, context: ssl.SSLContext):
        super().__init__(host, 443, timeout=timeout, context=context)
        self._ip = ip

    def connect(self) -> None:
        sock = socket.create_connection((self._ip, 443), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


Transport = Callable[[str, str, str, dict[str, str], float], tuple[int, dict[str, str], "http.client.HTTPResponse"]]


class _Watchdog:
    """Общий срок запроса. Тайм-аут сокета действует на каждый recv, а «капающий» сервер (байт раз в N секунд)
    растянул бы чтение заголовков и тела на часы. По истечении срока сокет закрывается из отдельного потока."""

    def __init__(self, conn: http.client.HTTPConnection, seconds: float):
        self.conn, self.fired = conn, False
        self.timer = threading.Timer(max(seconds, 0.1), self._fire)
        self.timer.daemon = True
        self.timer.start()

    def _fire(self) -> None:
        self.fired = True
        sock = self.conn.sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass                                        # сокет уже закрыт — срок и так соблюдён

    def cancel(self) -> None:
        self.timer.cancel()


def _https_transport(host: str, ip: str, path: str, headers: dict[str, str], timeout: float,
                     total: float | None = None):
    conn = _PinnedHTTPS(host, ip, timeout, ssl.create_default_context())
    dog = _Watchdog(conn, total if total is not None else timeout * 3)
    try:
        conn.request("GET", path, headers=headers)
        r = conn.getresponse()
    except (OSError, http.client.HTTPException, ValueError) as e:     # ValueError: не-ASCII в адресе/заголовке
        dog.cancel()
        conn.close()
        why = "превышен общий срок запроса" if dog.fired else type(e).__name__
        raise NetError("unavailable", f"соединение с {host}: {why}") from e
    return r.status, {k.lower(): v for k, v in r.getheaders()}, _Body(r, conn, dog)


class _Body:
    def __init__(self, r: http.client.HTTPResponse, conn: http.client.HTTPConnection, dog: _Watchdog | None = None):
        self.r, self.conn, self.dog = r, conn, dog

    def read(self, n: int) -> bytes:
        try:
            data = self.r.read1(n)
        except (OSError, http.client.HTTPException) as e:
            if self.dog is not None and self.dog.fired:
                raise NetError("unavailable", "превышен общий срок запроса") from e
            raise NetError("unavailable", f"обрыв при чтении: {type(e).__name__}") from e
        if not data and self.dog is not None and self.dog.fired:
            raise NetError("unavailable", "превышен общий срок запроса")   # закрытый по сроку сокет — не «конец ответа»
        return data

    def close(self) -> None:
        if self.dog is not None:
            self.dog.cancel()
        self.conn.close()


def _quota_reset_s(now: datetime) -> int:
    """Квота Google API сбрасывается в полночь по тихоокеанскому времени: берём 08:00 UTC (не раньше реального)."""
    nxt = now.replace(hour=8, minute=0, second=0, microsecond=0)
    if nxt <= now:
        nxt += timedelta(days=1)
    return int((nxt - now).total_seconds()) + 300


def _retry_after(v: str | None, now: datetime) -> int | None:
    if not v:
        return None
    if v.strip().isdigit():
        return min(int(v.strip()), 7 * 86400)
    try:
        dt = parsedate_to_datetime(v)
    except (TypeError, ValueError):
        return None
    return max(0, min(int((dt - now).total_seconds()), 7 * 86400)) if dt.tzinfo else None


class HostGate:
    """Не чаще одного запроса к хосту за интервал; состояние — в `net_hosts`."""

    def __init__(self, con: sqlite3.Connection | None, policy: NetPolicy, clock: Callable[[], datetime],
                 sleep: Callable[[float], None]):
        self.con, self.policy, self.clock, self.sleep = con, policy, clock, sleep
        self.mem: dict[str, datetime] = {}

    def _next(self, host: str) -> datetime | None:
        if self.con is None:
            return self.mem.get(host)
        r = self.con.execute("SELECT next_allowed_at FROM net_hosts WHERE host = ?", (host,)).fetchone()
        return datetime.fromisoformat(r[0]) if r and r[0] else None

    def _set(self, host: str, at: datetime) -> None:
        if self.con is None:
            self.mem[host] = at
            return
        self.con.execute("INSERT INTO net_hosts (host, next_allowed_at) VALUES (?, ?) ON CONFLICT (host) DO UPDATE "
                         "SET next_allowed_at = excluded.next_allowed_at", (host, at.isoformat()))

    def acquire(self, host: str) -> None:
        nxt = self._next(host)
        now = self.clock()
        if nxt is not None and nxt > now:
            wait = (nxt - now).total_seconds()
            if wait > self.policy.max_wait_s:
                raise NetError("rate_limited", f"{host}: следующий запрос не раньше {nxt:%H:%M} UTC",
                               retry_after_s=int(wait))
            self.sleep(wait)
        self._set(host, self.clock() + timedelta(seconds=self.policy.interval(host)))

    def backoff(self, host: str, seconds: int) -> None:
        self._set(host, self.clock() + timedelta(seconds=seconds))


class Robots:
    """robots.txt с кэшем на сутки (`net_hosts`)."""

    def __init__(self, con: sqlite3.Connection | None, fetch: Callable[[str], Response], clock: Callable[[], datetime],
                 user_agent: str):
        self.con, self.fetch, self.clock, self.ua = con, fetch, clock, user_agent
        self.mem: dict[str, tuple[str, datetime]] = {}

    def _cached(self, host: str) -> str | None:
        if self.con is None:
            v = self.mem.get(host)
            return v[0] if v and self.clock() - v[1] < ROBOTS_TTL else None
        r = self.con.execute("SELECT robots, robots_fetched_at FROM net_hosts WHERE host = ?", (host,)).fetchone()
        if r and r[1] and self.clock() - datetime.fromisoformat(r[1]) < ROBOTS_TTL:
            return r[0]
        return None

    def _store(self, host: str, text: str) -> None:
        if self.con is None:
            self.mem[host] = (text, self.clock())
            return
        self.con.execute("INSERT INTO net_hosts (host, robots, robots_fetched_at) VALUES (?, ?, ?) ON CONFLICT (host) "
                         "DO UPDATE SET robots = excluded.robots, robots_fetched_at = excluded.robots_fetched_at",
                         (host, text, self.clock().isoformat()))

    def allowed(self, url: str) -> bool:
        host = urlsplit(url).hostname or ""
        text = self._cached(host)
        if text is None:
            try:
                r = self.fetch(f"https://{host}/robots.txt")
                text = r.text()[:MAX_ROBOTS] if r.status == 200 else ""
            except NetError as e:
                if e.http_status is not None and 400 <= e.http_status < 500 and e.http_status != 429:
                    text = ""                               # RFC 9309: 4xx — ограничений нет
                elif e.kind in ("rate_limited", "unavailable"):
                    # 429, 5xx, обрыв: robots неизвестен — сейчас нельзя ничего, но это временно (не 7 дней паузы)
                    raise NetError(e.kind, f"robots.txt {host} временно недоступен — запрос отложен",
                                   http_status=e.http_status, retry_after_s=e.retry_after_s) from e
                else:
                    raise NetError("robots", f"robots.txt {host} недоступен — запрос отложен") from e
            self._store(host, text)
        rp = RobotFileParser()
        rp.parse(text.splitlines())
        return rp.can_fetch(self.ua, url)


class HttpsFetcher:
    """Реальный клиент. Для тестов `resolver` и `transport` подменяются (сети в тестах нет)."""

    def __init__(self, policy: NetPolicy, con: sqlite3.Connection | None = None, *,
                 resolver: Resolver = system_resolver, transport: Transport | None = None,
                 clock: Callable[[], datetime] = lambda: datetime.now(UTC), sleep: Callable[[float], None] = time.sleep,
                 monotonic: Callable[[], float] = time.monotonic):
        self.policy, self.resolver, self.clock, self.monotonic = policy, resolver, clock, monotonic
        self.transport = transport
        self._real = transport is None
        self.gate = HostGate(con, policy, clock, sleep)
        self.robots = Robots(con, lambda u: self._get(u, accept="text/plain", max_bytes=MAX_ROBOTS, etag=None,
                                                      last_modified=None, allowed_hosts=None, truncate=True), clock, policy.user_agent)
        self.requests = 0
        self.bytes = 0

    def get(self, url: str, *, accept: str = "*/*", max_bytes: int | None = None, etag: str | None = None,
            last_modified: str | None = None, allowed_hosts: frozenset[str] | None = None,
            respect_robots: bool = True, auth_headers: dict[str, str] | None = None) -> Response:
        """`auth_headers` (ключи API в заголовках) уходят только хосту исходного адреса: при перенаправлении на другой
        хост они отбрасываются. В ошибки и журналы заголовки не попадают."""
        host, _ = check_url(url, allowed_hosts)
        self.policy.user_agent_for(host)            # нет обязательного контакта — отказ до любого запроса, и robots.txt тоже
        if respect_robots and not self.robots.allowed(url):
            raise NetError("robots", "robots.txt сайта запрещает этот адрес — не запрашивается")
        return self._get(url, accept=accept, max_bytes=max_bytes, etag=etag, last_modified=last_modified,
                         allowed_hosts=allowed_hosts, respect_robots=respect_robots,
                         auth=(host, dict(auth_headers)) if auth_headers else None)

    def _get(self, url: str, *, accept: str, max_bytes: int | None, etag: str | None, last_modified: str | None,
             allowed_hosts: frozenset[str] | None, respect_robots: bool = False, truncate: bool = False,
             auth: tuple[str, dict[str, str]] | None = None) -> Response:
        limit = min(max_bytes or self.policy.max_bytes, self.policy.max_bytes)
        deadline = self.monotonic() + self.policy.total_timeout_s
        for _hop in range(self.policy.max_redirects + 1):
            host, path = check_url(url, allowed_hosts)
            if respect_robots and _hop and not self.robots.allowed(url):
                raise NetError("robots", "robots.txt запрещает адрес перенаправления")
            ua = self.policy.user_agent_for(host)
            ip = public_addresses(host, self.resolver)[0]
            self.gate.acquire(host)
            headers = {"Host": host, "User-Agent": ua, "Accept": accept,
                       "Accept-Encoding": "identity", "Connection": "close"}
            if etag:
                headers["If-None-Match"] = etag
            if last_modified:
                headers["If-Modified-Since"] = last_modified
            if auth and auth[0] == host:
                for k, v in auth[1].items():
                    if k.lower() in ("host", "user-agent", "accept", "accept-encoding", "connection") or \
                            not re.fullmatch(r"[A-Za-z0-9-]{1,64}", k) or any(c in v for c in "\r\n"):
                        raise NetError("config", "недопустимый заголовок авторизации")
                    headers[k] = v
            self.requests += 1
            path = quote(path, safe=SAFE_PATH)
            if self._real:
                status, hdrs, body = _https_transport(host, ip, path, headers, self.policy.timeout_s,
                                                      total=max(deadline - self.monotonic(), 0.1))
            else:
                status, hdrs, body = self.transport(host, ip, path, headers, self.policy.timeout_s)
            try:
                if status in (301, 302, 303, 307, 308):
                    loc = hdrs.get("location")
                    if not loc:
                        raise NetError("error", f"{host}: перенаправление без адреса", http_status=status)
                    url = urljoin(url, loc)
                    etag = last_modified = None
                    continue
                if status == 304:
                    return Response(url, 304, hdrs)
                if status == 429 or status == 503 and "retry-after" in hdrs:
                    ra = _retry_after(hdrs.get("retry-after"), self.clock()) or 3600
                    self.gate.backoff(host, ra)
                    raise NetError("rate_limited", f"{host}: сервер просит подождать", http_status=status,
                                   retry_after_s=ra)
                if status == 403 and host.endswith("googleapis.com"):
                    head = body.read(8192)
                    if any(r in head for r in (b"quotaExceeded", b"dailyLimitExceeded", b"rateLimitExceeded")):
                        ra = _quota_reset_s(self.clock())   # квота кончилась — ждать сброса, а не 7 дней паузы
                        raise NetError("rate_limited", f"{host}: квота API исчерпана до сброса", http_status=status,
                                       retry_after_s=ra)
                if status in (401, 402, 403, 451):
                    raise NetError("forbidden", f"{host}: доступ закрыт (HTTP {status})", http_status=status)
                if status in (404, 410):
                    raise NetError("gone", f"{host}: адрес не найден (HTTP {status})", http_status=status)
                if status >= 500:
                    raise NetError("unavailable", f"{host}: ошибка сервера (HTTP {status})", http_status=status)
                if status != 200:
                    raise NetError("error", f"{host}: неожиданный ответ HTTP {status}", http_status=status)
                ctype = hdrs.get("content-type", "").split(";")[0].strip().lower()
                if not ctype or ctype.startswith(FORBIDDEN_TYPES) or not ctype.startswith(TEXT_TYPES):
                    raise NetError("bad_content", f"{host}: тип {ctype or '—'} не загружается (только текст)",
                                   http_status=status)
                if hdrs.get("content-encoding", "identity").lower() not in ("identity", ""):
                    raise NetError("bad_content", f"{host}: сжатый ответ не принимается", http_status=status)
                cl = hdrs.get("content-length")
                if cl and cl.isdigit() and int(cl) > limit and not truncate:
                    raise NetError("too_large", f"{host}: ответ {int(cl)} байт больше предела {limit}",
                                   http_status=status)
                chunks, total = [], 0
                while True:
                    if self.monotonic() > deadline:
                        raise NetError("unavailable", f"{host}: превышен общий срок запроса")
                    part = body.read(min(65536, limit + 1 - total))
                    if not part:
                        break
                    chunks.append(part)
                    total += len(part)
                    if total > limit:
                        if truncate:
                            self.bytes += total
                            return Response(url, 200, hdrs, b"".join(chunks)[:limit])
                        raise NetError("too_large", f"{host}: ответ больше предела {limit} байт", http_status=status)
                self.bytes += total
                return Response(url, 200, hdrs, b"".join(chunks))
            finally:
                body.close()
        raise NetError("blocked", f"больше {self.policy.max_redirects} перенаправлений")


class OfflineFetcher:
    """Сеть выключена (по умолчанию): любой запрос — понятный отказ, а не тихий пропуск."""

    def get(self, url: str, **kw) -> Response:
        raise NetError("disabled", "сеть выключена в конфигурации (network.enabled = false) или без --allow-network")
