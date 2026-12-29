"""Разбор адресов открытых источников: нормализация и ключ тождества (Dxxx).

Общий модуль для слоя сбора (каталог, `store.load_catalog`), предложений источника из ATLAS (`control`) и поиска
новых источников (`discovery`). Вынесен из них без изменения поведения, чтобы слой сбора не зависел от модулей
управления и поиска. Сетевых библиотек не импортирует: только разбор строки https://хост/путь.
"""
from __future__ import annotations

import re

URL_RE = re.compile(r"https://(?P<host>[A-Za-z0-9.-]+)(?P<path>/[^?#]*)?(?:[?#].*)?")


class Rejected(ValueError):
    """Запрос отклонён: причина — для пользователя ATLAS."""


def classify_url(url: str) -> tuple[str, str]:
    """(платформа, нормализованный адрес) для открытого источника или Rejected."""
    if not isinstance(url, str) or len(url) > 300 or any(c.isspace() for c in url):
        raise Rejected("адрес не распознан")
    # разбор без сетевых библиотек (пакет intel их не импортирует): только https://хост/путь[?…]
    m = URL_RE.fullmatch(url)
    if not m:
        raise Rejected("нужен адрес https:// без логина и порта")
    host = m.group("host").lower().removeprefix("www.").removeprefix("m.")
    path = (m.group("path") or "").rstrip("/")
    low = url.lower()
    if host in ("t.me", "telegram.me"):
        if "/+" in low or "joinchat" in low or path.startswith("/c/") or "/addlist/" in low:
            raise Rejected("пригласительные и закрытые ссылки Telegram не принимаются")
        m = re.fullmatch(r"/(?:s/)?([A-Za-z][A-Za-z0-9_]{4,31})", path)
        if not m:
            raise Rejected("нужен адрес публичного канала: https://t.me/имя_канала")
        return "telegram", f"https://t.me/{m.group(1)}"
    if host in ("youtube.com", "youtu.be"):
        m = re.fullmatch(r"/(@[A-Za-z0-9_.-]{3,100}|channel/UC[A-Za-z0-9_-]{22}|c/[A-Za-z0-9_.-]{1,100}|user/[A-Za-z0-9_.-]{1,100})",
                         path)
        if not m or host != "youtube.com":
            raise Rejected("нужен адрес канала YouTube: https://www.youtube.com/@имя")
        return "youtube", f"https://www.youtube.com/{m.group(1)}"
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", host):
        raise Rejected("адрес не распознан")
    return "site", f"https://{host}{path}"


def url_host(url: str) -> str:
    """Хост адреса без схемы, порта, логина, www. и m., в нижнем регистре ('' если не разобрать)."""
    rest = url.split("://", 1)[1] if "://" in url else url
    h = re.split(r"[/?#]", rest, maxsplit=1)[0].rsplit("@", 1)[-1].split(":", 1)[0].lower().rstrip(".")
    return h.removeprefix("www.").removeprefix("m.")


def identity(url: str | None) -> str | None:
    """Ключ тождества источника: канал Telegram/YouTube (без учёта регистра имени) или хост сайта.
    Одинаков для адреса из каталога (`https://www.site.com/`, `substack`) и для кандидата."""
    if not url:
        return None
    try:
        platform, loc = classify_url(url.split("?", 1)[0].split("#", 1)[0])
    except Rejected:
        platform, loc = "site", None
    if platform == "telegram":
        return "tg:" + loc.rsplit("/", 1)[1].lower()
    if platform == "youtube":
        tail = loc.split("youtube.com/", 1)[1]
        return "yt:" + (tail.lower() if tail.startswith("@") else tail)   # id канала UC… регистрозависим
    h = url_host(url)
    return f"site:{h}" if h else None
