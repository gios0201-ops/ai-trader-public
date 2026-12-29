"""Нормализация текста, хэши, simhash и детерминированный разбор чисел.

Используется дедупликацией и валидатором «каждое число прогноза есть в цитате» (внутренний документ, раздел 5).
"""
from __future__ import annotations

import hashlib
import re
import unicodedata

_WS = re.compile(r"\s+")
_WORD = re.compile(r"\w+", re.UNICODE)


def normalize(text: str) -> str:
    """NFKC, единые пробелы, нижний регистр, ё→е. Для сравнения, не для хранения."""
    t = unicodedata.normalize("NFKC", text).replace("ё", "е").replace("Ё", "Е")
    return _WS.sub(" ", t).strip().lower()


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def simhash(text: str, shingle: int = 3) -> int:
    """64-битный simhash по словесным шинглам (близкие тексты — малое расстояние Хэмминга)."""
    words = _WORD.findall(normalize(text))
    if not words:
        return 0
    grams = [" ".join(words[i:i + shingle]) for i in range(max(1, len(words) - shingle + 1))]
    acc = [0] * 64
    for g in grams:
        h = int.from_bytes(hashlib.blake2b(g.encode("utf-8"), digest_size=8).digest(), "big")
        for bit in range(64):
            acc[bit] += 1 if (h >> bit) & 1 else -1
    return sum(1 << bit for bit in range(64) if acc[bit] > 0)


def hamming(a: int, b: int) -> int:
    return (a ^ b).bit_count()


# Число: необязательный знак, цифры с разделителями тысяч (пробел, тонкий пробел, апостроф, запятая),
# десятичная часть через точку или запятую, суффикс k/к/K/К (тысячи) или m/м/M/М (миллионы), процент.
_NUM = re.compile(
    r"(?<![\w.])(?P<num>\d{1,3}(?:[ \u00a0\u202f'’,]\d{3})+(?:[.,]\d+)?|\d+(?:[.,]\d+)?)"
    r"\s?(?P<suf>[kкKКmмMМ](?![\w]))?",
    re.UNICODE,
)


def _to_float(raw: str) -> float | None:
    s = raw.replace("\u00a0", " ").replace("\u202f", " ").replace("'", " ").replace("’", " ")
    groups = re.fullmatch(r"\d{1,3}(?:[ ,]\d{3})+(?:[.,]\d+)?", s)
    if groups:
        # разделитель тысяч — пробел или запятая; дробная часть — после последней точки/запятой, если не 3 цифры
        m = re.fullmatch(r"(?P<int>\d{1,3}(?:[ ,]\d{3})+)(?:[.,](?P<frac>\d+))?", s)
        if m is None:
            return None
        integer = re.sub(r"[ ,]", "", m.group("int"))
        frac = m.group("frac")
        return float(f"{integer}.{frac}") if frac else float(integer)
    try:
        return float(s.replace(",", "."))
    except ValueError:
        return None


def extract_numbers(text: str) -> list[float]:
    """Все числа текста в виде float, с учётом суффиксов k/к и m/м.

    Неоднозначные формы дают несколько кандидатов: «69,000» → 69000 и 69.0 — валидатору достаточно совпадения
    с любым кандидатом (проверка «число встречается», а не «число извлечено правильно»).
    """
    t = unicodedata.normalize("NFKC", text)
    out: list[float] = []
    for m in _NUM.finditer(t):
        raw, suf = m.group("num"), m.group("suf")
        mult = 1.0
        if suf:
            mult = 1e3 if suf.lower() in ("k", "к") else 1e6
        cands = {_to_float(raw)}
        if re.fullmatch(r"\d{1,3},\d{3}", raw):     # «69,000»: тысячи или десятичная запятая
            cands.add(float(raw.replace(",", ".")))
        for v in cands:
            if v is not None:
                out.append(v * mult)
    return out


def number_in_text(value: float, text: str, rel_tol: float = 1e-9) -> bool:
    for v in extract_numbers(text):
        if abs(v - value) <= rel_tol * max(1.0, abs(value)):
            return True
    return False
