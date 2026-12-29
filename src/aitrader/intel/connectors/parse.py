"""Разбор полученного содержимого без сети (Э4, Dxxx): RSS/Atom, HTML, расшифровки WebVTT/SRT, главы, нарезка.

Сторонний текст — данные, а не инструкции (AGENTS, п. 7): здесь он только очищается и структурируется.
XML с объявлениями сущностей (`<!ENTITY`) не разбирается (защита от «billion laughs» и внешних сущностей).
"""
from __future__ import annotations

import itertools
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from xml.parsers import expat

from aitrader.intel.store import iso

NS = {"atom": "http://www.w3.org/2005/Atom", "content": "http://purl.org/rss/1.0/modules/content/",
      "media": "http://search.yahoo.com/mrss/", "yt": "http://www.youtube.com/xml/schemas/2015",
      "dc": "http://purl.org/dc/elements/1.1/"}
RDF_NS = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
TC_RE = re.compile(r"^\[(\d{2}):(\d{2}):(\d{2})\] ", re.MULTILINE)


class ParseError(ValueError):
    """Содержимое не разобрано."""


@dataclass
class FeedItem:
    id: str
    url: str | None
    title: str | None
    published: str | None
    updated: str | None
    html: str
    extra: dict = field(default_factory=dict)


@dataclass
class Feed:
    title: str | None
    items: list[FeedItem]


def parse_date(s: str | None) -> str | None:
    """RFC 822 (RSS) или ISO 8601 (Atom) → UTC ISO. Без часового пояса — None (время недостоверно)."""
    if not s or not s.strip():
        return None
    s = s.strip()
    dt: datetime | None = None
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        try:
            dt = parsedate_to_datetime(s)
        except (TypeError, ValueError, IndexError):
            return None
    if dt is None or dt.tzinfo is None:
        return None
    return iso(dt.astimezone(UTC))


def _deny_entities(*_args) -> None:
    raise ParseError("XML с объявлениями сущностей не разбирается")


def _safe_xml(body: bytes) -> ET.Element:
    # Объявления сущностей отклоняет сам expat (EntityDeclHandler) — при любой кодировке, которую он распознаёт,
    # включая UTF-16BE/LE без BOM (ревью Dxxx). Быстрая проверка текста — для обычного случая.
    if b"<!entity" in body.lower():
        raise ParseError("XML с объявлениями сущностей не разбирается")
    probe = expat.ParserCreate()
    probe.EntityDeclHandler = _deny_entities
    try:
        probe.Parse(body, True)                    # отдельный проход только ради проверки; дерево строит ET
        return ET.fromstring(body)
    except (expat.ExpatError, ET.ParseError) as e:
        raise ParseError(f"XML не разобран: {e}") from e


def _t(el: ET.Element | None) -> str | None:
    if el is None:
        return None
    s = "".join(el.itertext()).strip()
    return s or None


def parse_feed(body: bytes) -> Feed:
    root = _safe_xml(body)
    tag = root.tag.split("}")[-1]
    if tag == "rss" or tag == "RDF":
        # RSS 1.0 (RDF; так публикуют некоторые центральные банки): channel, item и их поля — в пространстве имён RSS 1.0
        q = "{http://purl.org/rss/1.0/}" if tag == "RDF" else ""
        ch = root.find(f"{q}channel")
        items_el = (ch.findall("item") if ch is not None and not q else []) or root.findall(f"{q}item")
        items = []
        for it in items_el:
            link = _t(it.find(f"{q}link")) or (it.get(f"{{{RDF_NS}}}about") if q else None)
            guid = _t(it.find("guid")) or link
            if not guid:
                continue
            html = _t(it.find("content:encoded", NS)) or _t(it.find(f"{q}description")) or ""
            items.append(FeedItem(guid[:500], link, _t(it.find(f"{q}title")),
                                  parse_date(_t(it.find("pubDate")) or _t(it.find("dc:date", NS))), None, html))
        return Feed(_t(ch.find(f"{q}title")) if ch is not None else None, items)
    if tag == "feed":
        items = []
        for e in root.findall("atom:entry", NS):
            eid = _t(e.find("atom:id", NS))
            link = None
            for ln in e.findall("atom:link", NS):
                if ln.get("rel", "alternate") == "alternate" and ln.get("href"):
                    link = ln.get("href")
                    break
            if not eid and not link:
                continue
            content = e.find("atom:content", NS)
            html = _t(content) or _t(e.find("atom:summary", NS)) or _t(e.find("media:group/media:description", NS)) or ""
            extra = {}
            vid = _t(e.find("yt:videoId", NS))
            if vid:
                extra["video_id"] = vid
            items.append(FeedItem((eid or link)[:500], link, _t(e.find("atom:title", NS)),
                                  parse_date(_t(e.find("atom:published", NS))),
                                  parse_date(_t(e.find("atom:updated", NS))), html, extra))
        return Feed(_t(root.find("atom:title", NS)), items)
    raise ParseError(f"неизвестный формат ленты: <{tag}>")


_SKIP = {"script", "style", "noscript", "nav", "header", "footer", "aside", "form", "svg", "iframe", "template",
         "button", "select"}
_BLOCK = {"p", "div", "br", "li", "ul", "ol", "h1", "h2", "h3", "h4", "h5", "h6", "tr", "section", "article",
          "blockquote", "pre", "table", "hr", "main", "figure", "dd", "dt"}


@dataclass
class Page:
    title: str | None
    text: str
    published: str | None
    modified: str | None
    canonical: str | None
    feeds: list[str]


class _Html(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.skip = 0
        self.in_title = False
        self.title = ""
        self.meta: dict[str, str] = {}
        self.canonical: str | None = None
        self.feeds: list[str] = []
        self.times: list[str] = []
        self.article = 0
        self.article_parts: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag in _SKIP:
            self.skip += 1
        elif tag == "title":
            self.in_title = True
        elif tag == "meta":
            k = (a.get("property") or a.get("name") or a.get("itemprop") or "").lower()
            if k and a.get("content"):
                self.meta.setdefault(k, a["content"])
        elif tag == "link":
            rel = a.get("rel", "").lower()
            if rel == "canonical" and a.get("href"):
                self.canonical = a["href"]
            if "alternate" in rel and a.get("type") in ("application/rss+xml", "application/atom+xml") and a.get("href"):
                self.feeds.append(a["href"])
        elif tag == "time" and a.get("datetime"):
            self.times.append(a["datetime"])
        if tag in ("article", "main"):
            self.article += 1
        if tag in _BLOCK:
            self._add("\n")

    def handle_endtag(self, tag):
        if tag in _SKIP and self.skip:
            self.skip -= 1
        elif tag == "title":
            self.in_title = False
        if tag in ("article", "main") and self.article:
            self.article -= 1
        if tag in _BLOCK:
            self._add("\n")

    def _add(self, s: str) -> None:
        self.parts.append(s)
        if self.article:
            self.article_parts.append(s)

    def handle_data(self, data):
        if self.in_title:
            self.title += data
        elif not self.skip:
            self._add(data)


def _clean(parts: list[str]) -> str:
    text = "".join(parts).replace("\xa0", " ")
    lines = [re.sub(r"[ \t\r\f\v]+", " ", ln).strip() for ln in text.split("\n")]
    out: list[str] = []
    for ln in lines:
        if ln or (out and out[-1]):
            out.append(ln)
    return "\n".join(out).strip()


def html_to_text(html: str) -> str:
    p = _Html()
    p.feed(html)
    p.close()
    return _clean(p.parts)


def parse_page(html: str) -> Page:
    p = _Html()
    p.feed(html)
    p.close()
    main = _clean(p.article_parts)
    text = main if len(main) >= 200 else _clean(p.parts)
    pub = parse_date(p.meta.get("article:published_time") or p.meta.get("datepublished")
                     or p.meta.get("date") or (p.times[0] if p.times else None))
    mod = parse_date(p.meta.get("article:modified_time") or p.meta.get("datemodified"))
    title = (p.meta.get("og:title") or p.title or "").strip() or None
    return Page(title, text, pub, mod, p.canonical, p.feeds)


# ---------------------------------------------------------------- расшифровки и тайм-коды

@dataclass
class Cue:
    start_ms: int
    end_ms: int
    text: str


_CUE_RE = re.compile(r"(?:(\d+):)?(\d{1,2}):(\d{2})[.,](\d{3})\s*-->\s*(?:(\d+):)?(\d{1,2}):(\d{2})[.,](\d{3})")


def _ms(h, m, s, ms) -> int:
    return ((int(h or 0) * 60 + int(m)) * 60 + int(s)) * 1000 + int(ms)


def parse_captions(text: str) -> list[Cue]:
    """WebVTT или SRT → реплики. Разметка (<c>, <00:00:01.000>, {\\an8}) убирается, повторы автосубтитров — тоже."""
    cues: list[Cue] = []
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    i = 0
    while i < len(lines):
        m = _CUE_RE.search(lines[i])
        if not m:
            i += 1
            continue
        start, end = _ms(*m.group(1, 2, 3, 4)), _ms(*m.group(5, 6, 7, 8))
        i += 1
        body = []
        while i < len(lines) and lines[i].strip():
            body.append(lines[i])
            i += 1
        t = re.sub(r"<[^>]+>|\{\\[^}]*\}", "", " ".join(body))
        t = re.sub(r"\s+", " ", t).strip()
        if t and not (cues and t == cues[-1].text):
            if cues and t.startswith(cues[-1].text) and start - cues[-1].start_ms < 10_000:
                t = t[len(cues[-1].text):].strip()           # «нарастающая» строка автосубтитров
            if t:
                cues.append(Cue(start, end, t))
    if not cues:
        raise ParseError("в файле нет реплик WebVTT/SRT")
    return cues


def tc(ms: int) -> str:
    s = ms // 1000
    return f"{s // 3600:02d}:{s // 60 % 60:02d}:{s % 60:02d}"


def captions_to_text(cues: list[Cue], line_s: int = 30) -> str:
    """Реплики → строки «[чч:мм:сс] текст», объединённые примерно по `line_s` секунд: тайм-коды сохраняются."""
    out: list[str] = []
    buf: list[str] = []
    start: int | None = None
    for c in cues:
        if start is not None and c.start_ms - start >= line_s * 1000:
            out.append(f"[{tc(start)}] {' '.join(buf)}")
            buf, start = [], None
        if start is None:
            start = c.start_ms
        buf.append(c.text)
    if buf and start is not None:
        out.append(f"[{tc(start)}] {' '.join(buf)}")
    return "\n".join(out)


_CHAPTER_RE = re.compile(r"^\s*(?:(\d{1,2}):)?(\d{1,2}):(\d{2})\s*[-–—:]?\s+(.{2,120})$", re.MULTILINE)


def chapters(description: str) -> list[dict]:
    """Главы из описания видео («00:00 Вступление»): действительны, если первая — с нуля и их ≥ 3 (правило YouTube)."""
    out = []
    for m in _CHAPTER_RE.finditer(description or ""):
        sec = (int(m.group(1) or 0) * 60 + int(m.group(2))) * 60 + int(m.group(3))
        out.append({"t": tc(sec * 1000), "s": sec, "title": m.group(4).strip()})
    if len(out) < 3 or out[0]["s"] != 0 or any(b["s"] <= a["s"] for a, b in itertools.pairwise(out)):
        return []
    return out


def timecode_at(text: str, pos: int) -> str | None:
    """Тайм-код строки, в которой стоит позиция `pos` (последний «[чч:мм:сс]» до неё)."""
    last = None
    for m in TC_RE.finditer(text, 0, max(0, pos) + 1):
        if m.start() > pos:
            break
        last = m
    return f"{last.group(1)}:{last.group(2)}:{last.group(3)}" if last else None


def plan_chunks(text: str, max_chars: int) -> list[tuple[int, int]]:
    """Нарезка длинного текста по границам строк (тайм-коды не режутся). Строка длиннее предела режется по пробелу."""
    if max_chars < 200:
        raise ValueError("слишком маленький размер части")
    out: list[tuple[int, int]] = []
    start, n = 0, len(text)
    while start < n:
        end = min(n, start + max_chars)
        if end < n:
            cut = text.rfind("\n", start + max_chars // 2, end)
            if cut == -1:
                cut = text.rfind(" ", start + max_chars // 2, end)
            end = cut + 1 if cut != -1 else end
        out.append((start, end))
        start = end
    return out
